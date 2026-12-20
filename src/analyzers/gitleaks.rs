use super::*;
use std::path::Component;

struct LocalArtifact {
    display: String,
    sha: String,
    bytes: u64,
    lines: u32,
}
fn safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}
fn stage_sources(
    root: &Path,
    single: bool,
    sandbox: &Sandbox,
    stop: &AtomicBool,
) -> Result<(BTreeMap<PathBuf, LocalArtifact>, u64)> {
    let dest = sandbox.path().join("source");
    fs::create_dir(&dest)?;
    let mut staged = BTreeMap::new();
    let (mut used, mut skipped) = (0, 0);
    let excluded = [
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "target",
        "vendor",
        ".gitleaksignore",
        ".gitleaks.toml",
        "gitleaks.toml",
    ];
    let mut walk = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter();
    while let Some(item) = walk.next() {
        checkpoint(stop)?;
        let Ok(item) = item else {
            skipped += 1;
            continue;
        };
        if item.depth() == 0 && !single {
            continue;
        }
        if scope::linked(item.path())
            || excluded
                .iter()
                .any(|n| item.file_name().eq_ignore_ascii_case(n))
        {
            if item.file_type().is_dir() {
                walk.skip_current_dir();
            }
            skipped += 1;
            continue;
        }
        if item
            .path()
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("har"))
            && item.file_type().is_file()
        {
            skipped += 1;
            continue;
        }
        if !item.file_type().is_file() {
            continue;
        }
        let rel = if single {
            Path::new(
                root.file_name()
                    .context("Authorized source filename unavailable")?,
            )
        } else {
            item.path().strip_prefix(root)?
        };
        if !safe_relative(rel) {
            skipped += 1;
            continue;
        }
        let Ok(file) = scope::open_bounded(root, item.path(), 8 * 1024 * 1024) else {
            skipped += 1;
            continue;
        };
        let mut bytes = Vec::new();
        file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 8 * 1024 * 1024
            || std::str::from_utf8(&bytes).is_err()
            || bytes.contains(&0)
        {
            skipped += 1;
            continue;
        }
        ensure!(
            staged.len() < 8_000 && used + bytes.len() <= 128 * 1024 * 1024,
            "The authorized folder exceeds the optional source audit budget. Select a smaller directory."
        );
        used += bytes.len();
        let display = rel.to_string_lossy().replace('\\', "/");
        let mut redacted = privacy::label(&display);
        if redacted != display {
            redacted.push_str(&format!(" ~{}", &hash(display.as_bytes())[..8]));
        }
        let destination = dest.join(rel);
        fs::create_dir_all(destination.parent().unwrap())?;
        let mut staged_file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(destination)?;
        staged_file.write_all(&bytes)?;
        let lines = bytes.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
        staged.insert(
            rel.to_path_buf(),
            LocalArtifact {
                sha: hash(&bytes),
                display: redacted,
                bytes: bytes.len() as u64,
                lines,
            },
        );
    }
    ensure!(
        !staged.is_empty(),
        "No eligible local UTF-8 source files were staged for Gitleaks."
    );
    Ok((staged, skipped))
}

pub(super) fn scan(
    root: &Path,
    single: bool,
    assets: &mut Vec<Asset>,
    stop: &AtomicBool,
) -> Result<ToolRun> {
    let sandbox = Sandbox::new()?;
    let installed = install_root()?;
    let path = stage_package("gitleaks", &installed, &sandbox, stop)?;
    let (sources, skipped) = stage_sources(root, single, &sandbox, stop)?;
    let base = sandbox.path();
    fs::write(
        base.join("rules.toml"),
        "title = \"Fieldglass pinned defaults\"\n[extend]\nuseDefault = true\n",
    )?;
    fs::write(base.join("empty.ignore"), [])?;
    let args: Vec<OsString> = [
        "dir",
        "--no-banner",
        "--redact=100",
        "--ignore-gitleaks-allow",
        "--exit-code",
        "23",
        "--config",
        "rules.toml",
        "--gitleaks-ignore-path",
        "empty.ignore",
        "--report-format",
        "json",
        "--report-path",
        "gitleaks.json",
        "source",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let status = sandbox.run(
        &path.join("gitleaks.exe"),
        &args,
        Duration::from_secs(180),
        stop,
    )?;
    ensure!(
        matches!(status, 0 | 23),
        "Gitleaks audit failed (exit {status}). Fieldglass kept no partial report."
    );
    let report = read_json(base, "gitleaks.json", 32 * 1024 * 1024)?;
    let count = normalize(&report, &base.join("source"), &sources, assets)?;
    let mut notes = vec![
        "Only staged UTF-8 files were eligible. Repository history and local rules were excluded."
            .into(),
    ];
    if skipped > 0 {
        notes.push(format!(
            "{skipped} linked, binary, oversized, inaccessible, HAR or excluded items were omitted."
        ));
    }
    Ok(ToolRun {
        tool: Tool::Gitleaks,
        version: Tool::Gitleaks.version().into(),
        eligible_inputs: sources.len() as u64,
        skipped_inputs: skipped,
        normalized_observations: count,
        incomplete: skipped > 0,
        incompleteness: notes,
        execution: None,
    })
}

fn normalize(
    report: &Value,
    root: &Path,
    sources: &BTreeMap<PathBuf, LocalArtifact>,
    assets: &mut Vec<Asset>,
) -> Result<u64> {
    let items = if report.is_null() {
        &[][..]
    } else {
        report
            .as_array()
            .context("Invalid Gitleaks findings list")?
    };
    let known: BTreeSet<_> = include_str!("../../data/gitleaks-rule-ids.txt")
        .lines()
        .collect();
    let mut by_line = BTreeMap::<_, BTreeSet<_>>::new();
    for item in items {
        let id = item["RuleID"]
            .as_str()
            .filter(|r| known.contains(r))
            .context("Gitleaks reported an unpinned rule ID")?;
        let file = Path::new(
            item["File"]
                .as_str()
                .context("Gitleaks source location absent")?,
        );
        let rel = if file.is_absolute() {
            file.strip_prefix(root)
                .context("Gitleaks reported an outside-scope file")?
        } else {
            file.strip_prefix("source").unwrap_or(file)
        };
        ensure!(
            safe_relative(rel),
            "Gitleaks reported an invalid source location."
        );
        let entry = sources
            .get(rel)
            .context("Gitleaks reported a file that was not staged")?;
        let line = item["StartLine"]
            .as_u64()
            .filter(|n| (1..=u64::from(entry.lines)).contains(n))
            .context("Gitleaks reported an invalid source line")? as u32;
        let columns = item["StartColumn"]
            .as_u64()
            .zip(item["EndColumn"].as_u64())
            .filter(|(start, end)| *start > 0 && start <= end && *end <= entry.bytes);
        by_line
            .entry((rel.to_path_buf(), line))
            .or_default()
            .insert((id, columns));
    }
    let mut count = 0;
    for ((rel, line), matches) in by_line {
        let entry = &sources[&rel];
        let asset_idx = assets.iter().position(|a| {
            a.path == entry.display && a.sha256.as_deref() == Some(entry.sha.as_str())
        });
        if asset_idx.is_none() {
            assets.push(Asset {
                sha256: Some(entry.sha.clone()),
                path: entry.display.clone(),
                kind: "Local source".into(),
                bytes: entry.bytes,
                result: Analysis::default(),
            });
        }
        let idx = asset_idx.unwrap_or(assets.len() - 1);
        let a = &mut assets[idx].result;
        let mut normalized = BTreeSet::new();
        for &(id, position) in &matches {
            let mut rule = id;
            if id == "generic-api-key"
                && let Some((start, end)) = position
            {
                let mut enclosed = matches.iter().filter(|(candidate, columns)| {
                    *candidate != id && columns.is_some_and(|(a, b)| start <= a && b <= end)
                });
                if let Some((candidate, _)) = enclosed.next()
                    && enclosed.next().is_none()
                {
                    rule = candidate;
                }
            }
            let family = match rule {
                "github-pat"
                | "github-oauth"
                | "github-app-token"
                | "github-refresh-token"
                | "github-fine-grained-pat" => Some("Source-hosting token format"),
                "stripe-access-token" => Some("Live-mode API secret format"),
                _ => None,
            };
            let equivalent = family
                .and_then(|f| {
                    a.issues.iter().find(|i| {
                        i.rule == "SEC-001" && i.line == line && i.evidence.starts_with(f)
                    })
                })
                .cloned();
            let issue = equivalent.unwrap_or_else(|| Issue {
                rule: format!("GITLEAKS-{rule}"),
                severity: "Low".into(),
                title: "Credential-shaped pattern in local source".into(),
                evidence: format!("Credential pattern category {rule} at source line {line}. Value withheld."),
                fix: "Check the value against owner-controlled configuration. If an active secret was distributed, rotate it and remove it from committed source.".into(),
                url: None,
                line,
            });
            let key = issue.reference_key();
            normalized.insert(key.clone());
            a.tool_evidence
                .entry(key)
                .or_default()
                .insert(ToolEvidence {
                    tool: ToolSource::Gitleaks,
                    version: Tool::Gitleaks.version().into(),
                    rule: id.into(),
                    artifact_sha256: entry.sha.clone(),
                    location: position.map_or_else(
                        || format!("Source line {line}"),
                        |(start, end)| format!("Source line {line}, columns {start}–{end}"),
                    ),
                    confidence_basis:
                        "Pinned format or contextual match. Validity and privileges are unknown."
                            .into(),
                    zap: None,
                });
            a.issues.insert(issue);
        }
        count += normalized.len() as u64;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_redaction_and_deduplication_of_gitleaks_report() {
        let root = Path::new(r"C:\isolated\source");
        let rel = PathBuf::from("fixture.js");
        let sources = BTreeMap::from([(
            rel,
            LocalArtifact {
                display: "fixture.js".into(),
                sha: hash(b"synthetic"),
                bytes: 80,
                lines: 2,
            },
        )]);
        let generic = json!({"RuleID":"generic-api-key","File":"fixture.js","StartLine":1,"StartColumn":2,"EndColumn":30,
            "Match":"untrusted-fixture-material","Secret":"untrusted-fixture-material"});
        let vendor = json!({"RuleID":"github-pat","File":"fixture.js","StartLine":1,"StartColumn":14,"EndColumn":27});
        let mut assets = vec![];
        assert_eq!(
            normalize(
                &json!([generic, generic, vendor]),
                root,
                &sources,
                &mut assets
            )
            .unwrap(),
            1
        );
        let result = &assets[0].result;
        assert_eq!(result.issues.len(), 1);
        assert_eq!(result.tool_evidence.values().next().unwrap().len(), 2);
        assert!(
            !serde_json::to_string(&assets)
                .unwrap()
                .contains("untrusted-fixture-material")
        );
        let outside = json!([{"RuleID":"github-pat","File":"../outside.js","StartLine":1}]);
        assert!(
            normalize(&outside, root, &sources, &mut vec![])
                .unwrap_err()
                .to_string()
                .contains("invalid source location")
        );
        let unknown =
            json!([{"RuleID":"untrusted-fixture-material","File":"fixture.js","StartLine":1}]);
        assert!(
            !normalize(&unknown, root, &sources, &mut vec![])
                .unwrap_err()
                .to_string()
                .contains("untrusted-fixture-material")
        );
    }
}
