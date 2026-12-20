use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Issue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
    pub fix: String,
    pub line: u32,
}

impl Issue {
    pub fn basis(&self) -> &'static str {
        match self.rule.as_str() {
            "HTTP-001" => "Observed HTTP status",
            rule if rule.starts_with("HDR-") => "Response header evidence",
            rule if rule.starts_with("GHSA-") => "Affected package version",
            rule if rule.starts_with("ZAP-") => "Passive ZAP observation",
            rule if rule.starts_with("GITLEAKS-") => "Gitleaks pattern match",
            "API-001" => "API schema declaration",
            "FORM-001" => "Parsed HTML form and declared action",
            "CACHE-001" => "Request credential presence and captured cache directives",
            "CORS-001" | "CORS-002" => "Two recorded CORS response headers",
            "MIX-001" => "Parsed plaintext resource declaration",
            "CSP-001" | "SESSION-001" => "Response header evidence",
            "DOM-001" => "Possible source-code flow",
            "DOM-002" => "Resolved module and modeled source-code flow",
            "SEC-001" => "Credential format match",
            "ACL-001" | "AUTH-001" => "Source code pattern",
            _ => "Configuration match",
        }
    }
    pub(crate) fn is_website(&self) -> bool {
        self.url.is_some() || self.rule.starts_with("HDR-") || self.rule == "HTTP-001"
    }
    pub(crate) fn shared(&self) -> bool {
        self.is_website() || self.rule.starts_with("GHSA-")
    }
    // Keep shared display grouping consistent with evidence::id.
    pub(crate) fn identity(&self) -> (&str, &Option<String>, &str, u32) {
        (&self.rule, &self.url, &self.evidence, self.line)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub method: String,
    pub route: String,
    pub relation: String,
    pub line: u32,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coverage {
    pub imported: u64,
    pub analyzed: u64,
    pub skipped: u64,
    pub failed: u64,
    pub enumerated: bool,
    #[serde(default)]
    pub bodies: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub modules: std::collections::BTreeMap<String, u64>,
    pub reasons: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub diagnostics: Vec<CaptureDiagnostic>,
    #[serde(default)]
    pub diagnostic_overflow: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight: Option<crate::quality::Preflight>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureDiagnostic {
    pub first: u64,
    pub last: u64,
    pub resource: String,
    pub status: Option<u64>,
    pub stage: String,
    pub reason: String,
    pub recovery: String,
}

impl CaptureDiagnostic {
    pub fn summary(&self) -> String {
        let entries = if self.first == self.last {
            self.first.to_string()
        } else {
            format!("{}–{}", self.first, self.last)
        };
        let status = self
            .status
            .map(|s| format!(" · HTTP {s}"))
            .unwrap_or_default();
        format!(
            "Entries {entries}{status} · {} · {} · {}. {}",
            self.resource, self.stage, self.reason, self.recovery
        )
    }
}

impl Coverage {
    pub(crate) fn diagnose(
        &mut self,
        resource: &str,
        status: Option<u64>,
        stage: &str,
        reason: &str,
        recovery: &str,
    ) {
        if let Some(last) = self.diagnostics.last_mut()
            && last.last + 1 == self.imported
            && last.resource == resource
            && last.status == status
            && last.stage == stage
            && last.reason == reason
            && last.recovery == recovery
        {
            last.last = self.imported;
        } else if self.diagnostics.len() < 4096 {
            self.diagnostics.push(CaptureDiagnostic {
                first: self.imported,
                last: self.imported,
                resource: resource.into(),
                status,
                stage: stage.into(),
                reason: reason.into(),
                recovery: recovery.into(),
            });
        } else {
            self.diagnostic_overflow += 1;
        }
    }

    pub(crate) fn capture_omitted(
        &mut self,
        url: Option<&str>,
        status: Option<u64>,
        reason: &str,
        failed: bool,
    ) {
        self.omitted(reason, failed);
        let resource = url
            .and_then(crate::privacy::route)
            .unwrap_or_else(|| "Resource unavailable".into());
        let recovery = match reason {
            "No HTTP response (status 0)" => {
                "The capture contains no HTTP response. Record a completed request and retain its response."
            }
            "Outside configured capture origins" => {
                "Only the configured origins were authorized for this import."
            }
            "Capture observation limit" => "Raise the observation budget or use a smaller capture.",
            _ => "Re-export the complete request and response metadata.",
        };
        self.diagnose(
            &resource,
            status,
            "HTTP parsing and body modules",
            reason,
            recovery,
        );
    }
    pub fn omitted(&mut self, reason: &str, failed: bool) {
        if failed {
            self.failed += 1;
        } else {
            self.skipped += 1;
        }
        *self.reasons.entry(reason.into()).or_default() += 1;
    }
    pub fn summary(&self) -> String {
        format!(
            "{} imported · {} analyzed · {} skipped · {} failed{}",
            self.imported,
            self.analyzed,
            self.skipped,
            self.failed,
            if self.enumerated {
                ""
            } else {
                " · unread remainder unknown"
            }
        )
    }
    fn partial(&self) -> bool {
        !self.enumerated || self.analyzed == 0 || self.failed + self.skipped > 0
    }
}
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Analysis {
    #[serde(default)]
    pub symbols: BTreeSet<(u32, String)>,
    #[serde(default)]
    pub documents: BTreeSet<crate::content::Document>,
    #[serde(default)]
    pub(crate) module: crate::source::semantic::Module,
    #[serde(default)]
    pub(crate) session_responses:
        std::collections::BTreeMap<String, crate::sessions::RecordedResponse>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) response_representations:
        std::collections::BTreeMap<String, crate::representation::Representation>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub evidence_entries: std::collections::BTreeMap<String, EvidenceEntries>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tool_evidence: std::collections::BTreeMap<String, BTreeSet<crate::analyzers::ToolEvidence>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub credential_observations: std::collections::BTreeMap<String, u64>,
    pub issues: BTreeSet<Issue>,
    pub edges: BTreeSet<Edge>,
    #[serde(default)]
    pub facts: BTreeSet<(String, String, String)>,
    pub notes: BTreeSet<String>,
    #[serde(default)]
    pub rule_runs: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EvidenceEntries {
    pub ranges: Vec<(u64, u64)>,
    pub overflow: u64,
}

impl Issue {
    pub(crate) fn reference_key(&self) -> String {
        hash(&serde_json::to_vec(self).expect("Issue contains only strings and an integer"))
    }
}

impl Analysis {
    pub(crate) fn capture_issue(&mut self, issue: Issue) {
        if let Some(coverage) = &self.coverage {
            let entry = coverage.imported;
            let refs = self
                .evidence_entries
                .entry(issue.reference_key())
                .or_default();
            let under_limit = refs.ranges.len() < 256;
            match refs.ranges.last_mut() {
                Some((_, last)) if *last == entry => (),
                Some((_, last)) if *last + 1 == entry => *last = entry,
                _ if under_limit => refs.ranges.push((entry, entry)),
                _ => refs.overflow += 1,
            }
        }
        self.issues.insert(issue);
    }
    pub fn fact(&mut self, subject: &str, relation: &str, object: &str) {
        self.facts
            .insert((subject.into(), relation.into(), object.into()));
    }
    pub fn executed(&mut self, ids: &[&str]) {
        for id in ids {
            *self.rule_runs.entry((*id).into()).or_default() += 1;
        }
    }
    pub fn merge_runs(&mut self, part: &std::collections::BTreeMap<String, u64>) {
        for (rule, n) in part {
            *self.rule_runs.entry(rule.clone()).or_default() += n;
        }
    }
    pub fn issue(
        &mut self,
        rule: &str,
        level: &str,
        title: &str,
        evidence: impl Into<String>,
        fix: &str,
        line: u32,
    ) {
        self.issues.insert(Issue {
            url: None,
            rule: rule.into(),
            severity: level.into(),
            title: title.into(),
            evidence: evidence.into(),
            fix: fix.into(),
            line,
        });
    }
    pub fn edge(&mut self, method: &str, route: &str, relation: &str, line: u32) {
        if let Some(route) = crate::privacy::route(route) {
            let method = match method.to_ascii_uppercase().as_str() {
                "GET" => "GET",
                "POST" => "POST",
                "PUT" => "PUT",
                "PATCH" => "PATCH",
                "DELETE" => "DELETE",
                "HEAD" => "HEAD",
                "OPTIONS" => "OPTIONS",
                "TRACE" => "TRACE",
                _ => "HTTP",
            };
            self.edges.insert(Edge {
                method: method.into(),
                route,
                relation: relation.into(),
                line,
            });
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Asset {
    #[serde(default)]
    pub sha256: Option<String>,
    pub path: String,
    pub kind: String,
    pub bytes: u64,
    pub result: Analysis,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_run: Option<crate::analyzers::ToolRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zap_failure: Option<String>,
    #[serde(default)]
    pub audit_version: u8,
    #[serde(default)]
    pub rules_revision: Option<String>,
    #[serde(default)]
    pub correlations: std::collections::BTreeMap<String, BTreeSet<String>>,

    #[serde(default)]
    pub profile: Option<crate::profile::ScanOptions>,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub reviews: std::collections::BTreeMap<String, crate::evidence::Review>,
    pub assets: Vec<Asset>,
    pub skipped: Vec<String>,
    pub parsed: usize,
    pub cached: usize,
    pub elapsed_us: u64,
    pub bytes: u64,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison_note: Option<String>,
}
/// An unreviewed display group can have several origins. A disposition is
/// scoped to one artifact digest, including identical copies of that artifact.
pub(crate) struct Group<'a> {
    pub asset: &'a Asset,
    pub issue: &'a Issue,
    other: Vec<(&'a Asset, &'a Issue)>,
}
impl<'a> Group<'a> {
    pub fn origins(&self) -> impl Iterator<Item = (&'a Asset, &'a Issue)> + '_ {
        std::iter::once((self.asset, self.issue)).chain(self.other.iter().copied())
    }
    pub fn tools(&self) -> BTreeSet<&'a crate::analyzers::ToolEvidence> {
        self.origins()
            .filter(|(a, _)| !a.result.tool_evidence.is_empty())
            .filter_map(|(a, i)| a.result.tool_evidence.get(&i.reference_key()))
            .flatten()
            .collect()
    }
}
impl Snapshot {
    pub fn status(&self) -> &'static str {
        if self.audit_version == 0 {
            return "Historical coverage unavailable";
        }
        if self.assets.is_empty() && self.skipped.is_empty() {
            return "No supported artifacts";
        }
        if !self.skipped.is_empty()
            || self.zap_failure.is_some()
            || self.tool_run.as_ref().is_some_and(|t| t.incomplete)
            || self.assets.iter().any(|a| {
                a.result.incomplete || a.result.coverage.as_ref().is_some_and(Coverage::partial)
            })
        {
            "Incomplete analysis"
        } else {
            "Supported checks completed"
        }
    }
    pub fn coverage_summary(&self) -> crate::quality::CoverageSummary {
        crate::quality::CoverageSummary::of(self)
    }

    pub fn request_summary(&self) -> Option<String> {
        let mut total = Coverage {
            enumerated: true,
            ..Default::default()
        };
        let mut found = false;
        for a in &self.assets {
            if let Some(c) = &a.result.coverage {
                found = true;
                total.imported += c.imported;
                total.analyzed += c.analyzed;
                total.skipped += c.skipped;
                total.failed += c.failed;
                total.enumerated &= c.enumerated;
            } else if matches!(a.kind.as_str(), "HAR" | "XML" | "HTTP") {
                return Some("Request counts unavailable for this historical run".into());
            }
        }
        if self
            .skipped
            .iter()
            .any(|name| name.ends_with(" · capture unread"))
        {
            found = true;
            total.enumerated = false;
        }
        found.then(|| total.summary())
    }
    pub fn findings(&self) -> Vec<(&Asset, &Issue)> {
        self.groups()
            .into_iter()
            .map(|g| (g.asset, g.issue))
            .collect()
    }
    /// A row opened from an artifact must retain that origin, even when the
    /// default row represents several byte-distinct records.
    pub(crate) fn selection(&self, row: usize, origin: Option<usize>) -> Option<(&Asset, &Issue)> {
        let group = self.groups().into_iter().nth(row)?;
        match origin {
            None => Some((group.asset, group.issue)),
            Some(index) => {
                let asset = self.assets.get(index)?;
                group.origins().find(|(a, _)| std::ptr::eq(*a, asset))
            }
        }
    }
    pub(crate) fn occurrences(&self) -> impl Iterator<Item = (&Asset, &Issue)> {
        self.assets
            .iter()
            .flat_map(|a| a.result.issues.iter().map(move |i| (a, i)))
    }
    fn disposition_key<'a>(&self, a: &'a Asset, i: &Issue) -> Option<&'a str> {
        if self.reviews.is_empty() || !self.reviews.contains_key(&crate::evidence::id(a, i)) {
            return None;
        }
        Some(a.sha256.as_deref().unwrap_or(&a.path))
    }
    pub(crate) fn groups(&self) -> Vec<Group<'_>> {
        let mut v: Vec<Group<'_>> = Vec::new();
        let mut seen = HashMap::<_, usize>::new();
        for (asset, issue) in self.occurrences() {
            if issue.shared() {
                let key = (issue.identity(), self.disposition_key(asset, issue));
                let idx = *seen.entry(key).or_insert(v.len());
                if idx < v.len() {
                    v[idx].other.push((asset, issue));
                    continue;
                }
            }
            v.push(Group {
                asset,
                issue,
                other: Vec::new(),
            });
        }
        v.sort_by_key(|g| {
            let (a, i) = (g.asset, g.issue);
            (
                match i.severity.as_str() {
                    "High" => 0,
                    "Medium" => 1,
                    "Low" => 2,
                    _ => 3,
                },
                &a.path,
                i.line,
            )
        });
        v
    }
    pub(crate) fn group_for<'a>(&'a self, asset: &'a Asset, issue: &'a Issue) -> Group<'a> {
        let mut group = Group {
            asset,
            issue,
            other: Vec::new(),
        };
        if issue.shared() {
            let key = self.disposition_key(asset, issue);
            group.other.extend(self.occurrences().filter(|(a, i)| {
                a.path != asset.path
                    && i.identity() == issue.identity()
                    && self.disposition_key(a, i) == key
            }));
        }
        group
    }
    pub fn locations(&self, asset: &Asset, issue: &Issue) -> Vec<String> {
        self.group_for(asset, issue)
            .origins()
            .map(|(a, _)| a.path.clone())
            .collect()
    }
    pub fn keys(&self) -> BTreeSet<String> {
        static LINE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"line [0-9]+").unwrap());
        let mut counts = std::collections::BTreeMap::new();
        self.findings()
            .into_iter()
            .map(|(a, i)| {
                let location = if i.shared() { "project" } else { &a.path };
                let base = format!(
                    "{location} · {} · {}",
                    i.rule,
                    LINE.replace_all(&i.evidence, "line")
                );
                let count = counts.entry(base.clone()).or_insert(0usize);
                *count += 1;
                if *count == 1 {
                    base
                } else {
                    format!("{base} · occurrence {count}")
                }
            })
            .collect()
    }
    pub fn route_count(&self) -> usize {
        self.assets
            .iter()
            .flat_map(|a| a.result.edges.iter().map(|e| (&e.method, &e.route)))
            .collect::<BTreeSet<_>>()
            .len()
    }
}
#[derive(Clone, Debug)]
pub struct Project {
    pub id: i64,
    pub name: String,
    pub root: std::path::PathBuf,
    pub website: Option<String>,
}
impl Project {
    pub fn location(&self) -> String {
        self.website
            .as_deref()
            .and_then(crate::privacy::route)
            .unwrap_or_else(|| {
                self.root
                    .display()
                    .to_string()
                    .trim_start_matches(r"\\?\")
                    .to_owned()
            })
    }
}
#[derive(Clone, Debug)]
pub struct Run {
    pub id: i64,
    pub at: i64,
    pub files: usize,
    pub findings: usize,
    pub us: u64,
    pub hits: usize,
    pub coverage_status: String,
}

pub fn utc(at: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(at)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}
