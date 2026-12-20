use crate::profile::{ScanOptions, checkpoint};
use crate::{
    analyze,
    model::*,
    privacy::label,
    rules::Pack,
    scope,
    vault::{open, seal},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::sync::atomic::AtomicBool;
use std::{
    io::{BufReader, Read, Seek},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Store {
    pub path: PathBuf,
}

fn count_within(current: usize, result: &Analysis, limit: usize) -> Result<usize> {
    [
        result.issues.len(),
        result.edges.len(),
        result.symbols.len(),
        result.notes.len(),
        result.documents.len(),
        result.module.observations(),
        result.session_responses.len(),
        result.facts.len(),
    ]
    .into_iter()
    .chain(result.tool_evidence.values().map(|items| items.len()))
    .try_fold(current, usize::checked_add)
    .filter(|&n| n <= limit)
    .context("workspace exceeds configured observation budget. Select a narrower directory")
}

fn check_final_budget(s: &Snapshot) -> Result<()> {
    if let Some(options) = &s.profile {
        let count = s
            .assets
            .iter()
            .try_fold(0, |n, a| count_within(n, &a.result, options.observations))?;
        ensure!(
            s.correlations
                .values()
                .try_fold(count, |n, origins| n.checked_add(origins.len()))
                .is_some_and(|n| n <= options.observations),
            "Correlated evidence exceeds the configured observation budget"
        );
    }
    Ok(())
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum ApprovedScope {
    File { file: PathBuf },
    Website { url: String },
    // Existing workspace databases encode folder scope as a single path string.
    Folder(PathBuf),
}
impl ApprovedScope {
    fn path(&self) -> Result<&Path> {
        match self {
            Self::Folder(p) | Self::File { file: p } => Ok(p),
            Self::Website { .. } => anyhow::bail!("Open Website review to approve a new request."),
        }
    }
}
impl Store {
    pub fn default_path() -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::env::var_os("LOCALAPPDATA").context("missing local application directory")?,
        )
        .join("Fieldglass")
        .join("workspace.sqlite"))
    }
    pub fn init(path: PathBuf) -> Result<Self> {
        let parent = path.parent().context("database directory required")?;
        std::fs::create_dir_all(parent)?;
        let s = Self { path };
        let mut c = s.conn()?;
        c.execute_batch("PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE,root BLOB NOT NULL,approved INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS cache(project INTEGER NOT NULL REFERENCES projects(id),key TEXT NOT NULL,value BLOB NOT NULL, PRIMARY KEY(project,key));
        CREATE TABLE IF NOT EXISTS capture_checkpoints(project INTEGER NOT NULL REFERENCES projects(id),key TEXT NOT NULL, epoch INTEGER NOT NULL, value BLOB NOT NULL, PRIMARY KEY(project,key));
        CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY,project INTEGER NOT NULL REFERENCES projects(id),at INTEGER NOT NULL DEFAULT(unixepoch()),files INTEGER NOT NULL,findings INTEGER NOT NULL,us INTEGER NOT NULL,hits INTEGER NOT NULL,snapshot BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS project_history ON runs(project,id);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,at INTEGER NOT NULL DEFAULT(unixepoch()),key TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS header_checks(id INTEGER PRIMARY KEY,project INTEGER NOT NULL REFERENCES projects(id),at INTEGER NOT NULL DEFAULT(unixepoch()),value BLOB);
        CREATE TABLE IF NOT EXISTS review_decisions(run INTEGER NOT NULL REFERENCES runs(id),finding TEXT NOT NULL,value BLOB NOT NULL,PRIMARY KEY(run,finding));
        CREATE TABLE IF NOT EXISTS answers(key TEXT PRIMARY KEY,value BLOB NOT NULL);")?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let migrated: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('runs') WHERE name='coverage_status')",
            [],
            |r| r.get(0),
        )?;
        if !migrated {
            tx.execute("ALTER TABLE runs ADD COLUMN coverage_status TEXT", [])?;
        }
        let epoch: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('projects') WHERE name='epoch')",
            [],
            |r| r.get(0),
        )?;
        if !epoch {
            tx.execute(
                "ALTER TABLE projects ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        for field in ["envelope", "review_revision"] {
            let present: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('runs') WHERE name=?)",
                [field],
                |r| r.get(0),
            )?;
            if !present {
                tx.execute(
                    &format!("ALTER TABLE runs ADD COLUMN {field} INTEGER NOT NULL DEFAULT 0"),
                    [],
                )?;
            }
        }
        tx.commit()?;
        Ok(s)
    }
    pub fn conn(&self) -> Result<Connection> {
        let c = Connection::open(&self.path)?;
        c.busy_timeout(Duration::from_secs(10))?;
        c.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")?;
        Ok(c)
    }
    pub fn capture_quality(&self, file: &Path) -> Result<(crate::quality::Preflight, bool)> {
        let opts = self.setting::<ScanOptions>("analysis")?;
        opts.validate()?;
        ensure!(
            file.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("har")),
            "Choose a HAR file for capture preflight."
        );
        let path = scope::authorize_file_with(file, opts.workspace_mib)?;
        let mut f = scope::open_with(&path, &path, opts.workspace_mib)?;
        let (_, invalid) = crate::har::fingerprint(&mut f, &AtomicBool::new(false))?;
        f.rewind()?;
        let input = BufReader::with_capacity(128 * 1024, f.take(invalid.unwrap_or(u64::MAX)));
        let (quality, enumerated) = crate::har::preflight(input, &opts);
        Ok((quality, enumerated && invalid.is_none()))
    }

    pub fn permit(&self, root: &Path) -> Result<i64> {
        let path = scope::authorize(root)?;
        let key = hash(path.to_string_lossy().as_bytes());
        self.save_scope(key, ApprovedScope::Folder(path))
    }
    pub fn permit_file(&self, selected: &Path) -> Result<i64> {
        let options = self.setting::<ScanOptions>("analysis")?;
        options.validate()?;
        let file = scope::authorize_file_with(selected, options.workspace_mib)?;
        let key = hash(format!("file/{}", file.display()).as_bytes());
        self.save_scope(key, ApprovedScope::File { file })
    }
    fn save_scope(&self, key: String, scope: ApprovedScope) -> Result<i64> {
        let c = self.conn()?;
        Ok(c.query_row("INSERT INTO projects(digest,root) VALUES(?,?) ON CONFLICT(digest) DO UPDATE SET approved=1 RETURNING id",params![key,seal(&scope)?],|r|r.get(0))?)
    }
    pub fn revoke(&self, id: i64) -> Result<()> {
        let changed = self.conn()?.execute(
            "UPDATE projects SET approved=0,epoch=epoch+1 WHERE id=? AND approved=1",
            [id],
        )?;
        ensure!(changed == 1, "Unknown or already revoked project");
        Ok(())
    }
    pub fn projects(&self) -> Result<Vec<Project>> {
        let c = self.conn()?;
        let mut stmt =
            c.prepare("SELECT id,root FROM projects WHERE approved=1 ORDER BY id DESC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.map(|row| {
            let (id, bytes) = row?;
            let scope = open::<ApprovedScope>(bytes)?;
            if let ApprovedScope::Website { url } = scope {
                let display = crate::privacy::route(&url).unwrap_or_default();
                return Ok(Project {
                    id,
                    name: display.clone(),
                    root: PathBuf::new(),
                    website: Some(url),
                });
            }
            let root = scope.path()?.to_path_buf();
            Ok(Project {
                id,
                name: label(&root.file_name().unwrap_or_default().to_string_lossy()),
                root,
                website: None,
            })
        })
        .collect()
    }
    pub fn history(&self, id: i64) -> Result<Vec<Run>> {
        let c = self.conn()?;
        let approved: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1)",
            [id],
            |r| r.get(0),
        )?;
        ensure!(approved, "Project scope is not approved");
        let mut q = c.prepare(
            "SELECT id,at,files,findings,us,hits,COALESCE(coverage_status,'Historical coverage unavailable') FROM runs WHERE project=? ORDER BY id DESC",
        )?;
        let rows = q.query_map([id], |r| {
            Ok(Run {
                id: r.get(0)?,
                at: r.get(1)?,
                files: r.get::<_, u32>(2)? as usize,
                findings: r.get::<_, u32>(3)? as usize,
                us: r.get::<_, i64>(4)? as u64,
                hits: r.get::<_, u32>(5)? as usize,
                coverage_status: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    pub fn snapshot(&self, project: i64, id: i64) -> Result<Snapshot> {
        let mut c = self.conn()?;
        let tx = c.transaction()?;
        let s = Self::read_snapshot(&tx, project, id)?;
        tx.commit()?;
        Ok(s)
    }
    pub(crate) fn read_snapshot(c: &Connection, project: i64, id: i64) -> Result<Snapshot> {
        let (envelope,data)=c.query_row(
            "SELECT envelope,snapshot FROM runs WHERE project=? AND id=? AND EXISTS(SELECT 1 FROM projects WHERE id=runs.project AND approved=1)",
            params![project, id],
            |r| Ok((r.get(0)?,r.get(1)?)),
        ).context("approved project and saved run required")?;
        let mut snap = crate::saved::decode(project, id, envelope, data)?;
        let mut reviews = Vec::new();
        let mut q = c.prepare("SELECT finding,value FROM review_decisions WHERE run=?")?;
        for row in q.query_map([id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })? {
            let (key, data) = row?;
            let (rid, annotation): (i64, crate::evidence::Review) = open(data)?;
            ensure!(
                rid == id && key == annotation.finding,
                "Review evidence integrity check failed"
            );
            annotation.check_scope(project, id)?;
            reviews.push(annotation);
        }
        crate::saved::attach(&mut snap, reviews, envelope == 0)?;
        Ok(snap)
    }
    pub fn review_finding(&self, project: i64, run: i64, decision: &Path) -> Result<()> {
        self.review_selected(project, run, decision, None)
    }
    pub fn review_selected(
        &self,
        project: i64,
        run: i64,
        decision: &Path,
        selected: Option<&str>,
    ) -> Result<()> {
        let r = crate::evidence::Review::from_file(decision)?;
        ensure!(
            selected.is_none_or(|key| key == r.finding),
            "The review form belongs to a different finding"
        );
        r.check_scope(project, run)?;
        // Serialize the decision and duplicate-link validation with its commit.
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        r.validate(&Self::read_snapshot(&tx, project, run)?)?;
        let n=tx.execute("INSERT INTO review_decisions(run,finding,value) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM runs JOIN projects ON runs.project=projects.id WHERE runs.id=? AND projects.id=? AND approved=1) ON CONFLICT(run,finding) DO UPDATE SET value=excluded.value",params![run,r.finding,seal(&(run,&r))?,run,project])?;
        ensure!(n == 1, "Project approval required");
        tx.execute(
            "UPDATE runs SET review_revision=review_revision+1 WHERE id=?",
            [run],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn setting<T: serde::de::DeserializeOwned + Default>(&self, key: &str) -> Result<T> {
        let value = self
            .conn()?
            .query_row("SELECT value FROM settings WHERE key=?", [key], |r| {
                r.get(0)
            })
            .optional()?;
        value.map(open).transpose().map(Option::unwrap_or_default)
    }
    pub fn set<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.conn()?.execute(
            "INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, seal(value)?],
        )?;
        Ok(())
    }

    pub fn scan(&self, id: i64) -> Result<Snapshot> {
        self.scan_controlled(id, false, &AtomicBool::new(false))
    }
    pub fn scan_controlled(&self, id: i64, force: bool, stop: &AtomicBool) -> Result<Snapshot> {
        self.scan_impl(id, force, None, stop)
    }
    pub fn scan_tool(
        &self,
        id: i64,
        tool: crate::analyzers::Tool,
        stop: &AtomicBool,
    ) -> Result<Snapshot> {
        self.scan_impl(id, false, Some(tool), stop)
    }
    fn scan_impl(
        &self,
        id: i64,
        force: bool,
        tool: Option<crate::analyzers::Tool>,
        stop: &AtomicBool,
    ) -> Result<Snapshot> {
        checkpoint(stop)?;
        let options = self.setting::<ScanOptions>("analysis")?;
        options.validate()?;
        let start = Instant::now();
        let mut c = self.conn()?;
        let (protected, epoch) = c
            .query_row(
                "SELECT root,epoch FROM projects WHERE id=? AND approved=1",
                [id],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
            .context("project scope is not approved")?;
        let approved: ApprovedScope = open(protected)?;
        let single_file = matches!(&approved, ApprovedScope::File { .. });
        let root = approved.path()?;
        let verified = if single_file {
            scope::authorize_file_with(root, options.workspace_mib)?
        } else {
            scope::authorize(root)?
        };
        ensure!(verified == root, "The authorized path has changed.");
        if tool == Some(crate::analyzers::Tool::Zap) {
            ensure!(
                single_file
                    && root
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("har")),
                "Select an authorized HAR file project for ZAP passive analysis."
            );
        }
        if tool == Some(crate::analyzers::Tool::Gitleaks) {
            ensure!(
                !root
                    .components()
                    .any(|part| part.as_os_str().eq_ignore_ascii_case(".git")),
                "Git history is excluded from source audits."
            );
            ensure!(
                !root
                    .extension()
                    .is_some_and(|ext| single_file && ext.eq_ignore_ascii_case("har")),
                "Select local source for Gitleaks. Use passive ZAP for HAR captures."
            );
        }
        let rules: Pack = c
            .query_row("SELECT value FROM settings WHERE key='rules'", [], |r| {
                r.get(0)
            })
            .optional()?
            .map(open)
            .transpose()?
            .unwrap_or_default();
        let fingerprint = hash(&serde_json::to_vec(&(
            &rules,
            &approved,
            &options,
            crate::VERSION,
        ))?);
        let version = env!("FIELDGLASS_ENGINE_HASH");
        let mut snap = Snapshot {
            audit_version: 3,
            profile: Some(options.clone()),
            rules_revision: Some(hash(&serde_json::to_vec(&rules)?)),
            engine: Some(env!("FIELDGLASS_ENGINE_HASH").into()),
            ..Default::default()
        };
        let excluded = std::cell::Cell::new(0u64);
        let linked = std::cell::Cell::new(0u64);
        let walk = walkdir::WalkDir::new(root)
            .max_depth(if single_file { 0 } else { usize::MAX })
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                if scope::linked(e.path()) {
                    linked.set(linked.get() + 1);
                    return false;
                }
                let skip = e.file_type().is_dir()
                    && e.depth() > 0
                    && (name.starts_with('.')
                        || matches!(name.as_ref(), "node_modules" | "target" | "vendor"));
                if skip {
                    excluded.set(excluded.get() + 1);
                }
                !skip
            });
        let mut observations = 0usize;
        for entry in walk {
            checkpoint(stop)?;
            ensure!(
                snap.skipped.len() < 15_000,
                "workspace contains too many unreadable files"
            );
            let e = match entry {
                Ok(e) => e,
                Err(_) => {
                    snap.skipped.push("Unreadable directory entry.".into());
                    continue;
                }
            };
            if !e.file_type().is_file() {
                continue;
            }
            let name = e.file_name().to_string_lossy();
            let Some(kind) = analyze::kind(&name) else {
                continue;
            };
            let rel = if single_file {
                name.to_string()
            } else {
                e.path()
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/")
            };
            let mut display = label(&rel);
            if display != rel {
                display.push_str(&format!(" ~{}", &hash(rel.as_bytes())[..8]));
            }
            let permitted: bool = c.query_row(
                "SELECT EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1 AND epoch=?)",
                params![id, epoch],
                |r| r.get(0),
            )?;
            ensure!(permitted, "Authorization changed during analysis");
            let mut file = match scope::open_with(root, e.path(), options.workspace_mib) {
                Ok(f) => f,
                Err(_) => {
                    let suffix = if matches!(kind, "HAR" | "XML") {
                        " · capture unread"
                    } else {
                        ""
                    };
                    snap.skipped.push(format!(
                        "{display} · unreadable, linked, or oversized{suffix}"
                    ));
                    continue;
                }
            };
            let bytes = file.metadata()?.len();
            snap.bytes += bytes;
            ensure!(
                snap.assets.len() < 15000 && snap.bytes <= options.workspace_mib * 1024 * 1024,
                "workspace limit reached (15,000 artifacts or configured byte budget); select a narrower directory"
            );
            let sensitive_name = if rules.rules.iter().any(|r| r.file == name) {
                name.as_ref()
            } else {
                ""
            };
            use sha2::Digest;
            let (digest, invalid_utf8) = if kind == "HAR" {
                crate::har::fingerprint(&mut file, stop)?
            } else {
                let mut digest = sha2::Sha256::new();
                std::io::copy(&mut file, &mut digest)?;
                (format!("{:x}", digest.finalize()), None)
            };
            let key = hash(
                format!("{version}/{fingerprint}/{kind}/{sensitive_name}/{digest}").as_bytes(),
            );
            let cached: Option<Vec<u8>> = if force {
                None
            } else {
                c.query_row(
                    "SELECT value FROM cache WHERE project=? AND key=?",
                    params![id, key],
                    |r| r.get(0),
                )
                .optional()?
            };
            let cached = cached.and_then(|v| match open::<(String, Analysis)>(v) {
                Ok((bound, result)) if bound == key => Some(result),
                _ => {
                    snap.diagnostics.push(format!(
                        "{display} · cache integrity check failed; recomputed from source."
                    ));
                    None
                }
            });
            let mut result = if let Some(result) = cached {
                observations = count_within(observations, &result, options.observations)?;
                snap.cached += 1;
                result
            } else {
                file.rewind()?;
                let result = if kind == "HAR" {
                    let previous: Option<Vec<u8>> = if force {
                        None
                    } else {
                        c.query_row("SELECT value FROM capture_checkpoints WHERE project=? AND key=? AND epoch=?",params![id,key,epoch],|r|r.get(0)).optional()?
                    };
                    let previous=previous.and_then(|raw|match open::<(String,i64,Analysis)>(raw) {
                        Ok((bound,saved_epoch,analysis)) if bound==key && saved_epoch==epoch
                            && analysis.coverage.as_ref().is_some_and(|c|!c.enumerated) => {
                            snap.diagnostics.push(format!("{display} · resumed after {} checkpointed entries.",analysis.coverage.as_ref().unwrap().imported));
                            Some(analysis)
                        }
                        _ => {
                            snap.diagnostics.push(format!("{display} · checkpoint integrity check failed; restarted capture."));
                            None
                        }
                    });
                    let mut save = |partial: &Analysis| -> Result<()> {
                        count_within(observations, partial, options.observations)?;
                        let row=c.execute("INSERT INTO capture_checkpoints SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1 AND epoch=?) ON CONFLICT(project,key) DO UPDATE SET epoch=excluded.epoch,value=excluded.value",
                            params![id,key,epoch,seal(&(&key,epoch,partial))?,id,epoch])?;
                        ensure!(
                            row == 1,
                            "Authorization changed during capture checkpointing"
                        );
                        Ok(())
                    };
                    let mut a = crate::har::read_incremental(
                        BufReader::with_capacity(
                            128 * 1024,
                            file.take(invalid_utf8.unwrap_or(bytes)),
                        ),
                        &options,
                        stop,
                        previous,
                        Some(&mut save),
                    )?;
                    if let Some(pos) = invalid_utf8 {
                        a.incomplete = true;
                        a.coverage.as_mut().unwrap().enumerated = false;
                        a.notes.insert(format!("Invalid UTF-8 at byte offset {pos}. Only the preceding entries could be read."));
                    }
                    a
                } else {
                    let mut buf = Vec::with_capacity(bytes as usize);
                    file.read_to_end(&mut buf)?;
                    let Ok(source) = std::str::from_utf8(&buf) else {
                        let suffix = if kind == "XML" {
                            " · capture unread"
                        } else {
                            ""
                        };
                        snap.skipped
                            .push(format!("{display} · unsupported text encoding{suffix}"));
                        continue;
                    };
                    analyze::with_options(
                        &name,
                        kind,
                        source.trim_start_matches('\u{feff}'),
                        &rules,
                        &options,
                        stop,
                    )
                };
                checkpoint(stop)?;
                observations = count_within(observations, &result, options.observations)?;
                let written=c.execute(
                    "INSERT INTO cache SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1 AND epoch=?) ON CONFLICT(project,key) DO UPDATE SET value=excluded.value",
                    params![id,key,seal(&(&key,&result))?,id,epoch],
                )?;
                ensure!(written == 1, "Authorization changed during analysis");
                if kind == "HAR" {
                    c.execute(
                        "DELETE FROM capture_checkpoints WHERE project=? AND key=? AND epoch=?",
                        params![id, key, epoch],
                    )?;
                }
                snap.parsed += 1;
                result
            };
            // Cache entries are content-addressed. Entry zero is a standalone
            // document, so its locator belongs to this use of the cached bytes.
            if result.coverage.is_none()
                && result
                    .documents
                    .iter()
                    .any(|d| d.entry == 0 && d.resource != display)
            {
                result.documents = std::mem::take(&mut result.documents)
                    .into_iter()
                    .map(|mut d| {
                        if d.entry == 0 {
                            d.resource.clone_from(&display);
                        }
                        d
                    })
                    .collect();
            }
            snap.assets.push(Asset {
                path: display,
                sha256: Some(digest),
                kind: kind.into(),
                bytes,
                result,
            });
        }
        checkpoint(stop)?;
        if options.profile == crate::profile::Profile::MaximumQuality {
            crate::source::semantic::resolve(&mut snap);
            checkpoint(stop)?;
        }
        if linked.get() > 0 {
            snap.diagnostics.push(format!(
                "{} linked entries excluded from authorized traversal.",
                linked.get()
            ));
        }
        if excluded.get() > 0 {
            snap.diagnostics.push(format!(
                "{} hidden, vendor, build or dependency directories excluded from inventory.",
                excluded.get()
            ));
        }
        if let Some(tool) = tool {
            let result =
                crate::analyzers::run(tool, root, single_file, &options, &mut snap.assets, stop);
            checkpoint(stop)?;
            match result {
                Ok(run) => snap.tool_run = Some(run),
                Err(error)
                    if tool == crate::analyzers::Tool::Zap
                        && snap.assets.iter().any(|a| a.kind == "HAR") =>
                {
                    snap.zap_failure = Some(format!(
                        "ZAP analysis incomplete ({}). {error} Only native Fieldglass results are saved.",
                        tool.version()
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        snap.elapsed_us = start.elapsed().as_micros() as u64;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approved: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE id=? AND approved=1 AND epoch=?)",
            params![id, epoch],
            |r| r.get(0),
        )?;
        ensure!(approved, "Authorization changed during analysis");
        Self::insert_snapshot(&tx, id, &mut snap)?;
        tx.commit()?;
        Ok(snap)
    }

    fn insert_snapshot(tx: &rusqlite::Transaction<'_>, id: i64, snap: &mut Snapshot) -> Result<()> {
        snap.audit_version = 3;
        snap.engine = Some(env!("FIELDGLASS_ENGINE_HASH").into());
        let previous = tx
            .query_row(
                "SELECT id,envelope,snapshot FROM runs WHERE project=? ORDER BY id DESC LIMIT 1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .map(|(run, envelope, bytes)| crate::saved::decode(id, run, envelope, bytes))
            .transpose();
        let previous = match previous {
            Ok(value) => value,
            Err(_) => {
                snap.comparison_note = Some(
                    "Earlier snapshot failed its integrity check. Historical changes unavailable."
                        .into(),
                );
                snap.diagnostics
                    .push("Previous saved snapshot could not be read.".into());
                None
            }
        };
        snap.correlate();
        check_final_budget(snap)?;
        let current = snap.keys();
        if let Some(prev) = previous {
            if prev.audit_version != snap.audit_version
                || prev.engine != snap.engine
                || prev.rules_revision != snap.rules_revision
                || prev.profile != snap.profile
                || prev.tool_run.as_ref().map(|t| (t.tool, &t.version))
                    != snap.tool_run.as_ref().map(|t| (t.tool, &t.version))
                || prev.status() == "Incomplete analysis"
                || snap.status() == "Incomplete analysis"
            {
                snap.comparison_note=Some("Change counts are unavailable because one run has incomplete or historical coverage.".into());
            } else {
                let baseline = prev.keys();
                snap.added = current.difference(&baseline).cloned().collect();
                snap.removed = baseline.difference(&current).cloned().collect();
            }
        } else if snap.comparison_note.is_none() {
            snap.added = current.into_iter().collect();
        }
        tx.execute(
            "INSERT INTO runs(project,files,findings,us,hits,snapshot,coverage_status,envelope) VALUES(?,?,?,?,?,zeroblob(0),?,1)",
            params![
                id,
                snap.assets.len() as i64,
                snap.findings().len() as i64,
                snap.elapsed_us as i64,
                snap.cached as i64,
                snap.status()
            ],
        )?;
        let run = tx.last_insert_rowid();
        tx.execute(
            "UPDATE runs SET snapshot=? WHERE id=?",
            params![crate::saved::encode(id, run, snap)?, run],
        )?;
        Ok(())
    }
    pub(crate) fn reserve_page(&self, url: &str) -> Result<(i64, i64)> {
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let recent: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM header_checks WHERE at>unixepoch()-60)",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            !recent,
            "A header request was made in the last minute. Wait one minute before reviewing another page."
        );
        let scope = ApprovedScope::Website { url: url.into() };
        let id=tx.query_row("INSERT INTO projects(digest,root) VALUES(?,?) ON CONFLICT(digest) DO UPDATE SET approved=1 RETURNING id",params![hash(format!("website/{url}").as_bytes()),seal(&scope)?],|r|r.get(0))?;
        tx.execute("INSERT INTO header_checks(project) VALUES(?)", [id])?;
        let check = tx.last_insert_rowid();
        tx.commit()?;
        Ok((id, check))
    }
    pub(crate) fn finish_page(
        &self,
        id: i64,
        check: i64,
        snapshot: &mut Snapshot,
        result: Option<&crate::headers::Check>,
    ) -> Result<()> {
        let mut c = self.conn()?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approved: bool =
            tx.query_row("SELECT approved FROM projects WHERE id=?", [id], |r| {
                r.get(0)
            })?;
        ensure!(
            approved,
            "Page authorization was revoked during the review."
        );
        if let Some(result) = result {
            tx.execute(
                "UPDATE header_checks SET value=? WHERE id=? AND project=?",
                params![seal(result)?, check, id],
            )?;
        }
        Self::insert_snapshot(&tx, id, snapshot)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;
    use crate::profile::Profile;

    #[test]
    fn saved_capture_checkpoint_is_resumed_and_retired() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::init(dir.path().join("state.sqlite")).unwrap();
        let file = dir.path().join("fixture.har");
        let entry = serde_json::json!({"request":{"method":"GET","url":"https://fixture.invalid/data"},
            "response":{"status":200,"headers":[],"content":{"mimeType":"application/json","text":"{}"}}});
        let entries = vec![entry; 1026];
        let content = serde_json::to_vec(&serde_json::json!({"log":{"entries":entries}})).unwrap();
        std::fs::write(&file, &content).unwrap();
        let project = store.permit_file(&file).unwrap();
        let opts = ScanOptions {
            profile: Profile::MaximumQuality,
            ..Default::default()
        };
        store.set("analysis", &opts).unwrap();

        let c = store.conn().unwrap();
        let (root, epoch): (Vec<u8>, i64) = c
            .query_row(
                "SELECT root,epoch FROM projects WHERE id=?",
                [project],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let scope: ApprovedScope = open(root).unwrap();
        let fingerprint =
            hash(&serde_json::to_vec(&(&Pack::default(), &scope, &opts, crate::VERSION)).unwrap());
        let version = env!("FIELDGLASS_ENGINE_HASH");
        let key = hash(format!("{version}/{fingerprint}/HAR//{}", hash(&content)).as_bytes());

        let interrupted = AtomicBool::new(false);
        let mut persist = |a: &Analysis| -> Result<()> {
            c.execute(
                "INSERT INTO capture_checkpoints VALUES(?,?,?,?)",
                params![project, key, epoch, seal(&(&key, epoch, a))?],
            )?;
            interrupted.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        };
        let partial = crate::har::read_incremental(
            std::io::Cursor::new(&content),
            &opts,
            &interrupted,
            None,
            Some(&mut persist),
        )
        .unwrap();
        assert_eq!(partial.coverage.unwrap().imported, 1024);
        assert!(store.history(project).unwrap().is_empty());

        let run = store.scan(project).unwrap();
        assert!(
            run.diagnostics
                .iter()
                .any(|d| d.contains("resumed after 1024"))
        );
        assert_eq!(
            run.assets[0].result.coverage.as_ref().unwrap().bodies["Analyzed body"],
            1026
        );
        assert_eq!(run.assets[0].result.documents.len(), 1026);
        let checkpoint_count: i64 = c
            .query_row("SELECT count(*) FROM capture_checkpoints", [], |r| r.get(0))
            .unwrap();
        assert_eq!(checkpoint_count, 0);
        assert_eq!(store.scan(project).unwrap().cached, 1);
    }
}
