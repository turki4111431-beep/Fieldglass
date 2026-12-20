use crate::model::{Asset, Issue, Snapshot, hash};
use crate::reproduction::{Reproduction, Transcript, normalized};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
#[derive(Copy, Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verification {
    Informational,
    Suspected,
    #[serde(rename = "Needs Manual Verification")]
    Manual,
    #[serde(rename = "Strong evidence requiring confirmation")]
    Strong,
    Verified,
    #[serde(rename = "False Positive")]
    FalsePositive,
    Duplicate,
}
impl Verification {
    pub fn label(self) -> &'static str {
        match self {
            Self::Informational => "Informational",
            Self::Suspected => "Suspected",
            Self::Manual => "Needs Manual Verification",
            Self::Strong => "Strong evidence requiring confirmation",
            Self::Verified => "Verified",
            Self::FalsePositive => "False Positive",
            Self::Duplicate => "Duplicate",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub finding: String,
    pub state: Verification,
    /// Digest of the independent review record retained by the operator.
    pub evidence_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reproduction: Option<Reproduction>,
    pub duplicate_of: Option<String>,
    pub cvss: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    method: String,
    expected: String,
    observed: String,
    impact: String,
    reference: String,
    reproduction: Option<Transcript>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    finding: String,
    state: Verification,
    record: Option<Attestation>,
    duplicate_of: Option<String>,
    cvss: Option<String>,
}
impl Review {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let bytes = crate::scope::control_file(path, 65536)?;
        let input:Decision=serde_json::from_slice(&bytes).map_err(|_|anyhow::anyhow!("Invalid review JSON. For Verified, complete the saved review form and set impact_area to confidentiality, integrity or availability."))?;
        let mut reproduction = None;
        if matches!(
            input.state,
            Verification::Strong | Verification::Verified | Verification::FalsePositive
        ) {
            let r = input
                .record
                .as_ref()
                .context("Independent operator evidence record required")?;
            ensure!(
                [&r.method, &r.expected, &r.observed, &r.impact, &r.reference]
                    .iter()
                    .all(|s| crate::reproduction::visible(s)),
                "Complete the manual evidence record using visible text without hidden controls"
            );
            if matches!(input.state, Verification::Verified | Verification::Strong) {
                ensure!(
                    normalized(&r.expected) != normalized(&r.observed),
                    "The observed outcome must differ from the expected outcome"
                );
            }
            if input.state == Verification::Verified {
                reproduction = Some(r.reproduction.as_ref()
                    .context("Verification requires a control, two consistent observations and a run-bound reproduction record")?
                    .check(&r.reference, &r.expected, &r.observed)?);
            } else {
                ensure!(
                    r.reproduction.is_none(),
                    "Only Verified decisions accept reproduction records"
                );
            }
        } else {
            ensure!(
                input.record.is_none(),
                "This decision does not accept an evidence record"
            );
        }
        Ok(Self {
            finding: input.finding,
            state: input.state,
            evidence_sha256: input.record.as_ref().map(|_| hash(&bytes)),
            reproduction,
            duplicate_of: input.duplicate_of,
            cvss: input.cvss,
        })
    }
    pub(crate) fn check_scope(&self, project: i64, run: i64) -> Result<()> {
        if let Some(proof) = &self.reproduction {
            ensure!(
                proof.project == project
                    && proof.run == run
                    && self.state == Verification::Verified,
                "Reproduction record does not belong to this project and run"
            );
        }
        Ok(())
    }
    pub(crate) fn effective_state(&self) -> Verification {
        // Keep old attestations auditable without grandfathering their score or status.
        if self.state == Verification::Verified && self.reproduction.is_none() {
            Verification::Manual
        } else {
            self.state
        }
    }
    pub fn validate(&self, s: &Snapshot) -> Result<()> {
        let ids: std::collections::BTreeSet<_> = s.occurrences().map(|(a, i)| id(a, i)).collect();
        ensure!(
            ids.contains(&self.finding),
            "Finding absent from selected snapshot"
        );
        if matches!(
            self.state,
            Verification::Strong | Verification::Verified | Verification::FalsePositive
        ) {
            ensure!(
                self.evidence_sha256
                    .as_ref()
                    .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())),
                "A SHA-256 reference to independent manual verification evidence is required"
            );
        }
        if self.state == Verification::Verified {
            let proof = self
                .reproduction
                .as_ref()
                .context("Reproduction record required")?;
            ensure!(
                proof.artifact_sha256.len() == 64
                    && proof.artifact_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    && s.assets.iter().any(|a| {
                        a.sha256.as_ref() == Some(&proof.artifact_sha256)
                            && a.result.issues.iter().any(|i| id(a, i) == self.finding)
                    }),
                "The artifact digest must identify an artifact supporting this finding"
            );
        }
        if self.state == Verification::Duplicate {
            ensure!(
                self.duplicate_of
                    .as_ref()
                    .is_some_and(|v| v != &self.finding
                        && ids.contains(v)
                        && s.reviews
                            .get(v)
                            .is_none_or(|r| r.state != Verification::Duplicate))
                    && !s
                        .reviews
                        .values()
                        .any(|r| r.duplicate_of.as_ref() == Some(&self.finding)),
                "Use a distinct primary finding in this run. Duplicate chains and cycles are not allowed"
            );
        } else {
            ensure!(
                self.duplicate_of.is_none(),
                "Duplicate reference requires Duplicate status"
            );
        }
        if let Some(v) = &self.cvss {
            ensure!(
                self.state == Verification::Verified,
                "CVSS requires manual impact verification"
            );
            score(v)?;
        }
        Ok(())
    }
}
pub fn score(s: &str) -> Result<String> {
    ensure!(
        s.is_ascii() && s.starts_with("CVSS:4.0/") && s.len() < 512,
        "Expected a CVSS v4.0 vector"
    );
    let v = s
        .parse::<polycvss::v4::Vector>()
        .ok()
        .context("Invalid or incomplete CVSS v4.0 vector")?;
    Ok(polycvss::Score::from(v).to_string())
}
pub fn id(a: &Asset, i: &Issue) -> String {
    if i.shared() {
        let bytes = serde_json::to_vec(&(
            "artifact/v1",
            a.sha256.as_deref().unwrap_or(&a.path),
            i.identity(),
        ))
        .expect("primitive tuple");
        return format!("FG-{}", hash(&bytes));
    }
    legacy_id(a, i)
}
pub(crate) fn legacy_id(a: &Asset, i: &Issue) -> String {
    let loc = if i.shared() { "project" } else { &a.path };
    let v =
        serde_json::to_vec(&(loc, &i.rule, &i.url, &i.evidence, i.line)).expect("primitive tuple");
    format!("FG-{}", hash(&v))
}
pub struct Guide {
    pub category: &'static str,
    pub cwe: &'static str,
    pub expected: &'static str,
    pub impact: &'static str,
    pub limitation: &'static str,
    pub state: Verification,
}
pub fn guide(rule: &str) -> Guide {
    use Verification::*;
    let (category, cwe, expected, impact, limitation, state) = match rule {
        "HTTP-001" => (
            "Availability",
            "—",
            "Expected successful service response",
            "An error occurred for this request.",
            "An isolated error does not establish a security defect.",
            Informational,
        ),
        "HDR-001" | "HDR-002" | "HDR-003" => (
            "Browser security policy",
            "—",
            "Deploy the intended response policy",
            "A browser hardening control may be absent or disabled.",
            "A capture may be sanitized. Application impact requires independent review.",
            Informational,
        ),
        "HDR-004" | "HDR-005" | "HDR-006" => (
            "Cookie configuration",
            "—",
            "Emit cookie attributes accepted by the intended client",
            "The browser may reject this cookie.",
            "Cookie purpose, browser version and impact are unknown.",
            Informational,
        ),
        "HDR-007" => (
            "Referrer policy",
            "CWE-200",
            "Send only referrer information required by the receiving origin",
            "The explicit policy may disclose document paths or query strings in subsequent requests.",
            "The capture establishes the policy declaration. It does not establish a subsequent cross-origin request or disclosure.",
            Informational,
        ),
        "FORM-001" => (
            "Form transport",
            "CWE-319",
            "Deliver credential forms over HTTPS",
            "A submission could carry a password over plaintext HTTP.",
            "Form overrides, HSTS or client-side handlers can change the destination.",
            Manual,
        ),
        "CACHE-001" => (
            "Shared caching",
            "CWE-524",
            "Use an appropriate cache policy for personalized responses",
            "A shared cache could store a personalized response.",
            "Public content can be identical for all users. Cache reuse has not been observed.",
            Manual,
        ),
        "CORS-001" => (
            "Cross-origin policy",
            "—",
            "Use a compatible origin and credentials policy",
            "A credentialed browser client cannot read this wildcard response.",
            "The combination does not demonstrate unauthorized data access.",
            Informational,
        ),
        "CORS-002" => (
            "Cross-origin policy",
            "CWE-942",
            "Limit credentialed access to intended trusted origins",
            "An opaque origin may be permitted to read a credentialed response.",
            "Opaque-origin support may be intentional. Cookie policies, browser behavior and content sensitivity are unknown.",
            Manual,
        ),
        "CSP-001" => (
            "Browser security policy",
            "—",
            "Restrict the effective script-element source list",
            "The policy allows script sources from a broader set of hosts.",
            "Other enforcement layers and application script loading determine the security effect.",
            Informational,
        ),
        "SESSION-001" => (
            "Cookie configuration",
            "—",
            "Set protections appropriate to the cookie's purpose",
            "Transport or script access defenses may be weaker for this cookie.",
            "A conventional name does not prove an authentication role. Cookie history and additional policies are unknown.",
            Manual,
        ),
        "MIX-001" => (
            "Mixed content",
            "CWE-319",
            "Use HTTPS for subresources of an HTTPS page",
            "A declared reference could be blocked, upgraded or requested over plaintext.",
            "The capture shows a declaration. HSTS, browser upgrades and CSP may prevent a plaintext transfer.",
            Manual,
        ),
        "DOM-001" | "DOM-002" => (
            "DOM injection",
            "CWE-79",
            "Keep untrusted browser input out of HTML sinks",
            "The observed path may permit unintended markup interpretation.",
            "Runtime types, sanitizers, policy and reachability require review.",
            Suspected,
        ),
        "ACL-001" | "API-001" => (
            "Access control",
            "CWE-862",
            "Enforce the intended authorization policy",
            "The indicated local guard or schema permits a path without its expected check.",
            "Upstream guards and intentionally public operations may authorize access.",
            Manual,
        ),
        "AUTH-001" => (
            "Token validation",
            "CWE-613",
            "Validate token expiration",
            "Expired tokens may be accepted by this verifier.",
            "The library binding, upstream validation and deployment are unverified.",
            Suspected,
        ),
        "CFG-001" => (
            "Database access policy",
            "CWE-284",
            "Constrain access according to identity and purpose",
            "The recorded rule grants unconditional access.",
            "The file may be an example or inactive configuration.",
            Manual,
        ),
        "SEC-001" => (
            "Credential exposure",
            "CWE-200",
            "Exclude active credentials from distributed artifacts",
            "The artifact contains a recognized credential format or key marker.",
            "A format match cannot establish activity, privileges, revocation status or which code consumes the value. Public identifiers and explicit examples may be intentional.",
            Manual,
        ),
        r if r.starts_with("GITLEAKS-") => (
            "Credential exposure",
            "CWE-200",
            "Keep active credentials out of distributed source",
            "A pinned pattern matched an authorized file.",
            "Synthetic values and inactive credentials can match. No credential was validated.",
            Manual,
        ),
        r if r.starts_with("ZAP-") => (
            "Passive HTTP observation",
            "—",
            "Review the recorded application policy",
            "A pinned ZAP passive rule matched recorded traffic.",
            "The imported records establish only what was captured. Deployment impact and exploitability require separate evidence.",
            Manual,
        ),
        r if r.starts_with("GHSA-") => (
            "Dependency advisory",
            "—",
            "Use a version outside the published affected range",
            "The locked version matches the bundled advisory.",
            "The vulnerable component may be unreachable or patched locally.",
            Manual,
        ),
        _ => (
            "Extension predicate",
            "—",
            "Review the configured policy",
            "A declared extension predicate matched.",
            "A local policy match alone cannot establish deployment impact.",
            Manual,
        ),
    };
    Guide {
        category,
        cwe,
        expected,
        impact,
        limitation,
        state,
    }
}
impl Snapshot {
    pub fn correlate(&mut self) {
        if self
            .profile
            .as_ref()
            .is_none_or(|o| o.profile != crate::profile::Profile::MaximumQuality)
        {
            return;
        }
        let mut source = std::collections::BTreeMap::new();
        for a in &self.assets {
            if let Some(h) = &a.sha256 {
                for i in &a.result.issues {
                    source
                        .entry((h.as_str(), i.rule.as_str(), i.line))
                        .or_insert_with(Vec::new)
                        .push(a.path.as_str());
                }
            }
        }
        let mut linked = std::collections::BTreeMap::new();
        for a in &self.assets {
            let documents: std::collections::BTreeSet<_> = a
                .result
                .documents
                .iter()
                .map(|d| (d.resource.as_str(), d.sha256.as_str()))
                .collect();
            for i in &a.result.issues {
                let Some(url) = i.url.as_deref() else {
                    continue;
                };
                let Some((_, suffix)) = i.evidence.split_once(" · SHA-256 ") else {
                    continue;
                };
                let Some((digest, _)) = suffix.split_once(" · ") else {
                    continue;
                };
                if documents.contains(&(url, digest))
                    && let Some(paths) = source.get(&(digest, i.rule.as_str(), i.line))
                {
                    linked
                        .entry(id(a, i))
                        .or_insert_with(std::collections::BTreeSet::new)
                        .extend(paths.iter().map(|p| p.to_string()));
                }
            }
        }
        self.correlations = linked;
    }
    pub fn verification(&self, a: &Asset, i: &Issue) -> Verification {
        self.assess(a, i).state
    }
    pub fn details(&self, a: &Asset, i: &Issue) -> Vec<(&'static str, String)> {
        let group = self.group_for(a, i);
        self.details_with_tools(&group, &group.tools())
    }
    pub(crate) fn details_with_tools(
        &self,
        group: &crate::model::Group<'_>,
        optional_evidence: &std::collections::BTreeSet<&crate::analyzers::ToolEvidence>,
    ) -> Vec<(&'static str, String)> {
        let (a, i) = (group.asset, group.issue);
        let key = id(a, i);
        let g = guide(&i.rule);
        let review = self.reviews.get(&key);
        let assessment = self.assess(a, i);
        let severity = review
            .filter(|_| assessment.state == Verification::Verified)
            .and_then(|r| r.cvss.as_ref())
            .and_then(|v| score(v).ok().map(|s| format!("{s} · {v}")))
            .unwrap_or_else(|| "Undetermined".into());
        let mut rows = vec![
            ("Finding ID", key),
            ("Rule ID", i.rule.clone()),
            (
                "Rule revision",
                self.engine
                    .clone()
                    .unwrap_or_else(|| "Historical revision unavailable".into()),
            ),
            ("Category", g.category.into()),
            ("Assessment", assessment.label().into()),
            ("Assessment basis", assessment.reason.into()),
            (
                "Evidence sources",
                crate::assessment::sources(i, optional_evidence)
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(" · "),
            ),
            ("CWE", g.cwe.into()),
            (
                "Affected resource",
                i.url.clone().unwrap_or_else(|| a.path.clone()),
            ),
            ("Expected behavior", g.expected.into()),
            ("Observed behavior", i.evidence.clone()),
            ("Potential impact", g.impact.into()),
            (
                "Verification",
                match assessment.state {
                    Verification::Verified => "Verified (operator attestation)",
                    Verification::Duplicate | Verification::FalsePositive => {
                        "Closed without verification"
                    }
                    _ => "Unverified",
                }
                .into(),
            ),
            ("Vulnerability severity", severity),
            ("Evidence basis", i.basis().into()),
            (
                "Observation confidence",
                match g.state {
                    Verification::Informational => {
                        "3 / 3 · Observation about the supplied artifact"
                    }
                    Verification::Manual => {
                        "2 / 3 · Evidence supports a condition requiring context"
                    }
                    _ => "1 / 3 · Modeled behavior requires verification",
                }
                .into(),
            ),
            ("Limitations", g.limitation.into()),
        ];
        if let Some(digest) = &a.sha256 {
            rows.push(("Artifact SHA-256", digest.clone()));
        }
        let mut capture_refs = Vec::new();
        for (source, observed) in group.origins() {
            if !source.result.evidence_entries.is_empty()
                && let Some(entries) = source
                    .result
                    .evidence_entries
                    .get(&observed.reference_key())
            {
                let ranges = entries
                    .ranges
                    .iter()
                    .take(24)
                    .map(|(first, last)| {
                        if first == last {
                            first.to_string()
                        } else {
                            format!("{first}–{last}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let omitted = if entries.overflow > 0 || entries.ranges.len() > 24 {
                    " (additional entries in snapshot or summarized)"
                } else {
                    ""
                };
                capture_refs.push(format!(
                    "{} · request/response entries {ranges}{omitted}",
                    source.path
                ));
                if capture_refs.len() >= 16 {
                    break;
                }
            }
        }
        if !capture_refs.is_empty() {
            rows.push(("Capture evidence", capture_refs.join(" | ")));
        }
        if !optional_evidence.is_empty() {
            rows.push((
                "Optional tool provenance",
                optional_evidence
                    .iter()
                    .take(16)
                    .map(|p| {
                        format!(
                            "{:?} {} · rule {} · {} · SHA-256 {} · {}",
                            p.tool,
                            p.version,
                            p.rule,
                            p.location,
                            p.artifact_sha256,
                            p.confidence_basis
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            ));
        }
        if let Some(zap) = optional_evidence.iter().find_map(|e| e.zap.as_ref()) {
            rows.push((
                "ZAP alert",
                format!(
                    "{} · plugin {} · {} risk · {} confidence",
                    zap.name, zap.plugin_id, zap.risk, zap.confidence
                ),
            ));
            if !zap.description.is_empty() {
                rows.push(("ZAP rule description", zap.description.clone()));
            }
            let excerpts = optional_evidence
                .iter()
                .filter_map(|e| e.zap.as_ref())
                .map(|z| format!("{} · {}", z.method, z.evidence))
                .collect::<std::collections::BTreeSet<_>>();
            rows.push((
                "ZAP evidence excerpts",
                excerpts.into_iter().collect::<Vec<_>>().join(" | "),
            ));
        }
        if i.rule.starts_with("EXT-")
            && let Some(rev) = &self.rules_revision
        {
            rows.push(("Extension pack revision", rev.clone()));
        }
        if let Some(assets) = self.correlations.get(&id(a, i)) {
            rows.push((
                "Matching source evidence",
                assets.iter().cloned().collect::<Vec<_>>().join(", "),
            ));
        }
        if let Some(r) = review {
            rows.push(("Disposition source", "Operator review".into()));
            if let Some(proof) = &r.reproduction {
                rows.push((
                    "Reproduction scope",
                    format!(
                        "Project {} · Run {} · {:?} · Artifact SHA-256 {}",
                        proof.project, proof.run, proof.impact_area, proof.artifact_sha256
                    ),
                ));
                rows.push((
                    "Transcript digests",
                    format!(
                        "Control {} · Initial {} · Repeat {}",
                        proof.control_sha256, proof.initial_sha256, proof.repeat_sha256
                    ),
                ));
            } else if r.state == Verification::Verified {
                rows.push(("Prior decision", "Legacy verification lacks the required repeat record. The previous score is withheld pending review.".into()));
            }
            if let Some(h) = &r.evidence_sha256 {
                rows.push(("Review file SHA-256", h.clone()));
            }
            if let Some(d) = &r.duplicate_of {
                rows.push(("Duplicate of", d.clone()));
            }
        }
        rows
    }
}
