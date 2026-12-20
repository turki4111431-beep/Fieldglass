use super::{PEM, TOKEN};
use crate::model::Analysis;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["']?([a-z_][a-z_0-9-]{0,63})["']?\s*[:=]\s*["']?"#).unwrap()
});

fn slot(key: &str) -> (bool, bool) {
    let k = key.to_ascii_lowercase().replace(['_', '-'], "");
    let sensitive = |v: &str| {
        matches!(
            v,
            "password"
                | "apikey"
                | "token"
                | "accesskey"
                | "accesskeyid"
                | "authorization"
                | "secret"
                | "credential"
                | "clientsecret"
        )
    };
    let example = [
        "example",
        "sample",
        "dummy",
        "fixture",
        "test",
        "placeholder",
    ]
    .iter()
    .any(|prefix| k.strip_prefix(prefix).is_some_and(sensitive));
    (sensitive(&k) || example, example)
}
fn placeholder(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "redacted"
            | "[redacted]"
            | "changeme"
            | "change_me"
            | "your_api_key"
            | "your_token"
            | "your_password"
            | "placeholder"
            | "example"
            | "replace-me"
    ) || (value.starts_with("$")
        && value
            .get(1..)
            .is_some_and(|s| s.starts_with('{') && s.ends_with('}'))
        && value.len() > 3)
}
fn telemetry(key: &str, value: &str) -> bool {
    let key = key.to_ascii_lowercase().replace(['_', '-'], "");
    let known = |prefix: &str| {
        value.strip_prefix(prefix).is_some_and(|s| {
            (5..=24).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    };
    matches!(
        key.as_str(),
        "measurementid" | "trackingid" | "googleanalyticsid"
    ) && (known("G-") || known("GTM-"))
}
fn google_config_key(value: &str) -> bool {
    value.strip_prefix("AIza").is_some_and(|s| {
        s.len() == 35
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn count(out: &mut Analysis, category: &str) {
    *out.credential_observations
        .entry(category.into())
        .or_default() += 1;
}
fn emit(out: &mut Analysis, category: &str, line: u32, context: &str) {
    count(out, category);
    out.issue("SEC-001","Low","Artifact contains a credential-shaped value",
        format!("{category}. {context} Value withheld."),
        "Check the value's purpose against owner-controlled configuration. If an active secret was distributed, rotate it and remove it from public artifacts.",line);
}
fn inspect(s: &str, key: &str, line: u32, out: &mut Analysis) {
    let (sensitive, example) = slot(key);
    if sensitive && placeholder(s) {
        count(out, "Placeholder");
        return;
    }
    if telemetry(key, s) {
        count(out, "Telemetry identifier");
        return;
    }
    if google_config_key(s) {
        emit(
            out,
            "Google API key format",
            line,
            "The surrounding fields do not establish a browser configuration. Key restrictions and intended exposure require owner review.",
        );
        return;
    }
    if PEM.is_match(s) {
        emit(
            out,
            "Private-key marker",
            line,
            "The header is visible. Key material and validity were not established.",
        );
    }
    for matched in TOKEN.find_iter(s) {
        let token = matched.as_str();
        if token == "AKIAIOSFODNN7EXAMPLE" {
            count(out, "Known credential example");
            continue;
        }
        let suffix = token.split_once('_').map_or("", |(_, value)| value);
        if example
            && matched.start() == 0
            && matched.end() == s.len()
            && suffix
                .as_bytes()
                .first()
                .is_some_and(|first| suffix.bytes().all(|v| v == *first))
        {
            count(out, "Explicit synthetic credential");
            continue;
        }
        let kind = if token.starts_with("AKIA") {
            "Access-key identifier"
        } else if token.starts_with("eyJ") {
            "JWT-shaped token"
        } else if token.starts_with("sk_live_") {
            "Live-mode API secret format"
        } else {
            "Source-hosting token format"
        };
        let context = if kind == "Access-key identifier" {
            "It may identify a key pair. No paired secret or usable credential was established."
        } else if example {
            "An example-labeled field contains an opaque credential format. The label alone does not establish that the value is synthetic."
        } else {
            "The format matches a recognized credential family. Activity, scope and authenticity are unknown."
        };
        emit(out, kind, line, context);
    }
}

pub(crate) fn text(s: &str, out: &mut Analysis) {
    out.executed(&["SEC-001"]);
    for (line_no, line) in s.lines().enumerate() {
        let line_no = (line_no + 1) as u32;
        // Preserve non-assignment matches. Context comes only from an adjacent
        // recognizable key; prose elsewhere on a line cannot mask a value.
        let mut positions = ASSIGNMENT.captures_iter(line).peekable();
        if let Some(m) = positions.peek().and_then(|f| f.get(0)) {
            inspect(&line[..m.start()], "", line_no, out);
        } else {
            inspect(line, "", line_no, out);
        }
        while let Some(fields) = positions.next() {
            let end = positions
                .peek()
                .and_then(|v| v.get(0))
                .map_or(line.len(), |m| m.start());
            let value = line[fields.get(0).unwrap().end()..end]
                .trim()
                .trim_end_matches([';', ',', '"', '\'', '}'])
                .trim();
            // Suppression is possible only when the whole assignment is a
            // known placeholder or synthetic literal.
            inspect(value, fields.get(1).unwrap().as_str(), line_no, out);
        }
    }
}

pub(crate) fn json(value: &Value, out: &mut Analysis) {
    out.executed(&["SEC-001"]);
    let mut pending = vec![("", value)];
    while let Some((key, value)) = pending.pop() {
        match value {
            Value::Object(fields) => {
                let firebase = fields
                    .get("authDomain")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.ends_with(".firebaseapp.com"))
                    && fields
                        .get("projectId")
                        .and_then(Value::as_str)
                        .is_some_and(|v| !v.is_empty());
                for (key, value) in fields {
                    inspect(key, "", 0, out);
                    if firebase && key == "apiKey" && value.as_str().is_some_and(google_config_key)
                    {
                        count(out, "Firebase browser configuration key");
                    } else {
                        pending.push((key, value));
                    }
                }
            }
            Value::Array(values) => pending.extend(values.iter().map(|value| (key, value))),
            Value::String(text) => inspect(text, key, 0, out),
            _ => (),
        }
    }
}
