//! Capture-level evidence availability, independent of vulnerability checks.
use crate::{model::Snapshot, profile::ScanOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preflight {
    pub entries: u64,
    pub states: BTreeMap<String, u64>,
}
impl Preflight {
    pub(crate) fn observe(&mut self, entry: &Value, opts: &ScanOptions) {
        self.entries += 1;
        let method = entry.pointer("/request/method").and_then(Value::as_str);
        let url = entry
            .pointer("/request/url")
            .and_then(Value::as_str)
            .and_then(|s| url::Url::parse(s).ok());
        let response = &entry["response"];
        let status = response["status"].as_u64();
        let check = match (method, url, status) {
            (_, Some(u), _) if !matches!(u.scheme(), "http" | "https") => "Non-HTTP entry",
            (_, Some(u), _) if !opts.includes(u.as_str()) => "Outside configured origins",
            (None, _, _) | (_, None, _) | (_, _, None) => "Incomplete request or response metadata",
            (Some(m), _, _) if !crate::imports::valid_header(m, "") || m.starts_with(':') => {
                "Incomplete request or response metadata"
            }
            (_, _, Some(0)) => "Transport failure",
            (_, _, Some(s)) if !(100..600).contains(&s) => {
                "Incomplete request or response metadata"
            }
            (_, _, _) if !response["headers"].is_array() => "Missing or invalid response headers",
            (_, _, Some(304)) => "Cached response requires prior representation",
            (_, _, Some(206)) => "Partial representation",
            (_, _, Some(401 | 403 | 429)) => "Blocked or rate-limited",
            (_, _, Some(400..=599)) => "Error response",
            (Some("HEAD"), _, _) | (_, _, Some(100..=199 | 204 | 205 | 300..=399)) => {
                "Body inapplicable"
            }
            _ => match response["content"].get("text") {
                None => "Body absent from capture",
                Some(Value::Bool(false)) => "Body exceeded retention budget",
                Some(Value::String(t)) if t.is_empty() => "Empty recorded body",
                Some(Value::String(_) | Value::Bool(true)) => "Body field present",
                _ => "Malformed body field",
            },
        };
        *self.states.entry(check.into()).or_default() += 1;
    }

    pub fn guidance(&self) -> Vec<&'static str> {
        let has = |s: &str| self.states.get(s).copied().unwrap_or(0) > 0;
        let mut guidance = vec![];
        if has("Cached response requires prior representation") {
            guidance.push("For authorized testing, start recording before the first load and disable the browser cache while Developer Tools is open. Export the complete responses with content.");
        }
        if has("Transport failure")
            || has("Incomplete request or response metadata")
            || has("Missing or invalid response headers")
        {
            guidance.push("Wait for authorized requests to complete and export request and response headers. A status of 0 supplies no HTTP response.");
        }
        if has("Body absent from capture")
            || has("Empty recorded body")
            || has("Partial representation")
        {
            guidance.push("Use a HAR export with response content. Record a complete representation where a ranged response is insufficient.");
        }
        if has("Body exceeded retention budget") {
            guidance.push(
                "Use a smaller authorized capture or adjust the Maximum Quality body budget.",
            );
        }
        guidance
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CoverageSummary {
    pub http: HttpCoverage,
    pub bodies: BTreeMap<String, u64>,
    pub body_states: BTreeMap<&'static str, u64>,
    pub diagnostics_by_cause: BTreeMap<&'static str, u64>,
    pub body_evidence_required: u64,
    pub body_evidence_available: u64,
    pub parser_attempts: u64,
    pub complete_parse: u64,
    pub partial_parse: u64,
    pub rule_execution: BTreeMap<String, u64>,
    pub rule_applicability: BTreeMap<String, &'static str>,
    pub evidence: EvidenceCoverage,
    pub preflight: Option<Preflight>,
    pub historical_or_unknown_capture_artifacts: usize,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct HttpCoverage {
    pub imported: u64,
    pub analyzed: u64,
    pub skipped: u64,
    pub failed: u64,
    pub total_known: bool,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct EvidenceCoverage {
    pub observations: usize,
    pub by_class: BTreeMap<&'static str, usize>,
    pub closed: usize,
    pub in_focus: usize,
    pub with_capture_entries: usize,
    pub with_source_artifact: usize,
    pub operator_verified: usize,
}
impl CoverageSummary {
    pub(crate) fn of(s: &Snapshot) -> Self {
        let mut http = HttpCoverage {
            total_known: s.audit_version != 0,
            ..Default::default()
        };
        let mut bodies = BTreeMap::<String, u64>::new();
        let mut rule_execution = BTreeMap::<String, u64>::new();
        let mut preflight = None;
        let mut unknown = 0;
        let mut diagnostics_by_cause = BTreeMap::new();
        let mut parser_attempts = 0;
        for a in &s.assets {
            if let Some(c) = &a.result.coverage {
                http.imported += c.imported;
                http.analyzed += c.analyzed;
                http.skipped += c.skipped;
                http.failed += c.failed;
                http.total_known &= c.enumerated;
                for (k, v) in &c.bodies {
                    *bodies.entry(k.clone()).or_default() += v;
                }
                parser_attempts += c
                    .modules
                    .iter()
                    .filter(|(k, _)| {
                        matches!(
                            k.as_str(),
                            "HTML" | "XHTML" | "JS" | "JSON" | "CSS" | "XML" | "YAML"
                        )
                    })
                    .map(|(_, v)| v)
                    .sum::<u64>();
                for detail in &c.diagnostics {
                    let reason = detail.reason.as_str();
                    let cause = if reason.contains("budget") || reason.contains("observation limit")
                    {
                        "Processing limit"
                    } else if reason.starts_with("Unsupported")
                        || reason.starts_with("Ambiguous binary")
                    {
                        "Unsupported evidence"
                    } else if reason == "Outside configured capture origins"
                        || reason == "Non-HTTP protocol"
                    {
                        "Scope or protocol"
                    } else if reason == "Analysis interrupted" {
                        "Interruption"
                    } else {
                        "Capture or representation deficiency"
                    };
                    *diagnostics_by_cause.entry(cause).or_default() +=
                        detail.last - detail.first + 1;
                }
                if c.diagnostic_overflow > 0 {
                    *diagnostics_by_cause
                        .entry("Detail not retained")
                        .or_default() += c.diagnostic_overflow;
                }
                if let Some(q) = &c.preflight {
                    let combined: &mut Preflight = preflight.get_or_insert_with(Default::default);
                    combined.entries += q.entries;
                    for (k, v) in &q.states {
                        *combined.states.entry(k.clone()).or_default() += v;
                    }
                } else {
                    unknown += 1;
                }
            } else if a.kind == "HAR" || a.kind == "HTTP" {
                http.total_known = false;
                unknown += 1;
            }
            for (k, v) in &a.result.rule_runs {
                *rule_execution.entry(k.clone()).or_default() += v;
            }
        }
        if s.skipped.iter().any(|m| m.ends_with("capture unread")) {
            http.total_known = false;
        }
        let mut body_states = BTreeMap::new();
        for (outcome, n) in &bodies {
            let state = match outcome.as_str() {
                "Analyzed body" | "Recovered cached representation" => "Analyzed",
                "Partially analyzed body" => "Partially analyzed",
                "Body not applicable" | "Error response" | "Redirect response" => "Inapplicable",
                "Body outside Standard profile"
                | "Analysis interrupted"
                | "Body budget exceeded" => "Unassessed",
                v if v.starts_with("Unsupported") || v.starts_with("Ambiguous binary") => {
                    "Unsupported"
                }
                v if v.starts_with("Malformed") || v == "Conflicting content types" => "Failed",
                _ => "Unavailable",
            };
            *body_states.entry(state).or_default() += n;
        }
        let count = |s: &str| bodies.get(s).copied().unwrap_or(0);
        let complete_parse = count("Analyzed body");
        let partial_parse = count("Partially analyzed body");
        let body_evidence_available =
            complete_parse + partial_parse + count("Recovered cached representation");
        let body_evidence_required = bodies
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "Body not applicable"
                        | "Error response"
                        | "Redirect response"
                        | "Transport failure"
                )
            })
            .map(|(_, v)| v)
            .sum();
        let mut evidence = EvidenceCoverage::default();
        for class in crate::assessment::Class::ALL {
            evidence.by_class.insert(class.label(), 0);
        }
        for group in s.groups() {
            let (asset, i) = (group.asset, group.issue);
            evidence.observations += 1;
            let assessment = s.assess(asset, i);
            if let Some(class) = assessment.class {
                *evidence.by_class.entry(class.label()).or_default() += 1;
                evidence.in_focus += usize::from(assessment.in_focus());
            } else {
                evidence.closed += 1;
            }
            if group.origins().any(|(a, i)| {
                !a.result.evidence_entries.is_empty()
                    && a.result.evidence_entries.contains_key(&i.reference_key())
            }) {
                evidence.with_capture_entries += 1;
            }
            if asset.result.coverage.is_none() && asset.sha256.is_some() {
                evidence.with_source_artifact += 1;
            }
            if assessment.state == crate::evidence::Verification::Verified {
                evidence.operator_verified += 1;
            }
        }
        const BUILT_INS: &[&str] = &[
            "HTTP-001",
            "HDR-001",
            "HDR-002",
            "HDR-003",
            "HDR-004",
            "HDR-005",
            "HDR-006",
            "HDR-007",
            "CORS-001",
            "CORS-002",
            "CACHE-001",
            "CSP-001",
            "SESSION-001",
            "MIX-001",
            "FORM-001",
            "DOM-001",
            "DOM-002",
            "API-001",
            "ACL-001",
            "AUTH-001",
            "SEC-001",
            "CFG-001",
        ];
        let mut rule_applicability: BTreeMap<_, _> = BUILT_INS
            .iter()
            .map(|id| ((*id).into(), "Applicability not established"))
            .collect();
        for rule in rule_execution.keys() {
            rule_applicability.insert(rule.clone(), "Applicable input evaluated");
        }
        Self {
            http,
            bodies,
            body_states,
            diagnostics_by_cause,
            body_evidence_required,
            body_evidence_available,
            parser_attempts,
            complete_parse,
            partial_parse,
            rule_execution,
            rule_applicability,
            evidence,
            preflight,
            historical_or_unknown_capture_artifacts: unknown,
        }
    }
}

pub const RULE_LIMITATION: &str = "Rule counts describe observed inputs where a detector executed. Untested contexts, unavailable evidence and unsupported rules remain outside the result.";
