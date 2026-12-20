use crate::{model::Snapshot, privacy, profile::Profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordedResponse {
    count: u64,
    entry: u64,
    status: u64,
}

fn target(method: &str, raw: &str) -> Option<String> {
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.scheme(), "http" | "https")
    {
        return None;
    }
    // Redacted routes cannot establish that two observations addressed the same resource.
    let route = privacy::route(u.as_str())?;
    if route != u.as_str() {
        return None;
    }
    Some(crate::model::hash(format!("{method} {route}").as_bytes()))
}

pub(crate) fn record(a: &mut crate::model::Analysis, method: &str, url: &str, status: u64) {
    if let Some(key) = target(method, url) {
        let entry = a.coverage.as_ref().unwrap().imported;
        let row = a.session_responses.entry(key).or_insert(RecordedResponse {
            count: 0,
            entry,
            status,
        });
        row.count += 1;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    method: String,
    url: String,
    sessions: Vec<Session>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    capture: String,
    expected: Access,
}

#[derive(Serialize, Deserialize, PartialEq, Copy, Clone)]
#[serde(rename_all = "snake_case")]
enum Access {
    Allow,
    Deny,
}

pub fn compare(s: &Snapshot, plan: &Path) -> Result<serde_json::Value> {
    use serde_json::json;
    ensure!(
        s.profile
            .as_ref()
            .is_some_and(|o| o.profile == Profile::MaximumQuality),
        "Compare sessions from a Maximum Quality run."
    );
    let bytes = crate::scope::control_file(plan, 65536)?;
    let plan:Plan=serde_json::from_slice(&bytes).map_err(|_|anyhow::anyhow!("Invalid session plan. Specify method, URL, and sessions with capture and expected access."))?;
    ensure!(
        (2..=32).contains(&plan.sessions.len()),
        "Provide 2–32 session captures."
    );
    ensure!(
        plan.sessions.iter().any(|s| s.expected == Access::Allow)
            && plan.sessions.iter().any(|s| s.expected == Access::Deny),
        "Include both allow and deny policy expectations."
    );
    let key = target(&plan.method, &plan.url)
        .context("Use an exact HTTP URL with no query, fragment, credentials, or redaction.")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut digests = std::collections::BTreeSet::new();
    let mut evidence = Vec::new();
    for (index, session) in plan.sessions.iter().enumerate() {
        ensure!(
            seen.insert(&session.capture),
            "Use distinct capture artifacts for different sessions."
        );
        let asset = s
            .assets
            .iter()
            .find(|a| a.path == session.capture)
            .context("Session capture absent from the selected run.")?;
        ensure!(
            asset
                .sha256
                .as_ref()
                .is_some_and(|digest| digests.insert(digest)),
            "Each session must reference a distinct captured artifact digest."
        );
        let row = asset.result.session_responses.get(&key);
        let availability = match (asset.result.coverage.as_ref(), row) {
            (Some(c), Some(r))
                if c.enumerated && c.skipped == 0 && c.failed == 0 && r.count == 1 =>
            {
                Some(r)
            }
            _ => None,
        };
        let document =
            availability.and_then(|r| asset.result.documents.iter().find(|d| d.entry == r.entry));
        evidence.push((index + 1, session.expected, availability, document));
    }
    let authenticated = evidence
        .iter()
        .filter_map(|(_, p, r, d)| {
            (*p == Access::Allow && r.is_some_and(|r| matches!(r.status, 200 | 201)))
                .then_some(d.as_ref().map(|d| d.sha256.as_str()))
                .flatten()
        })
        .collect::<std::collections::BTreeSet<_>>();
    let rows=evidence.iter().map(|(slot,expected,response,document)| {
        let disposition=match (*expected,response.map(|r|r.status),document) {
            (_,None,_) => "Insufficient capture evidence",
            (Access::Deny,Some(401|403),_) | (Access::Allow,Some(200|201|204),_) => "Status consistent with declared access",
            (Access::Deny,Some(200|201),Some(d)) if authenticated.contains(d.sha256.as_str()) =>
                "Needs manual verification: successful responses share a body digest across opposing access expectations",
            (Access::Deny,Some(200|201|204),_) => "Unexpected success status; access remains unverified",
            (Access::Allow,Some(401|403),_) => "Unexpected denial status; access remains unverified",
            _ => "Insufficient evidence to classify the response",
        };
        json!({"session":slot,"expected":expected,"status":response.map(|r|r.status),"entry":response.map(|r|r.entry),
            "body_sha256":document.map(|d| &d.sha256),"disposition":disposition})
    }).collect::<Vec<_>>();
    Ok(json!({"sessions":rows,
            "classification":crate::assessment::Class::Information.label(),
            "impact_verified":false,
            "manual_checklist":[
                "Confirm account identity, role and authentication state against the operator's record for each capture.",
                "Check the policy owner's intended permissions, object ownership and whether the representation is public.",
                "Document missing or ambiguous evidence. Identifiers, matching bytes and status codes do not establish unauthorized access."
            ],
            "limitations":"Operator-supplied expectations and independent captures. Matching bodies can be public data, login pages or error envelopes. Session identity, policy enforcement and runtime impact require independent review."}))
}
