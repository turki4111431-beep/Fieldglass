use crate::model::Analysis;
use regex::Regex;
use std::sync::LazyLock;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255}|sk_live_[A-Za-z0-9]{16,255}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})\b").unwrap()
});
static PEM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----").unwrap()
});
static OPAQUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:[a-f0-9]{16,}|[a-z0-9_+=%-]{28,}|[0-9]{5,})").unwrap());

pub fn label(s: &str) -> String {
    bounded_label(s, 280)
}
/// Build and prerelease identifiers can be private deployment metadata.
/// Keep the exact parsed value for comparison, separate from its public label.
pub(crate) fn display_version(version: &semver::Version) -> String {
    let mut display = format!("{}.{}.{}", version.major, version.minor, version.patch);
    if !version.pre.is_empty() {
        display.push_str(" [prerelease withheld]");
    }
    display
}
pub(crate) fn bounded_label(s: &str, limit: usize) -> String {
    let v = TOKEN.replace_all(s, "[redacted]");
    let v = OPAQUE.replace_all(&v, "[id]");
    v.chars()
        .filter(|c| !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .take(limit)
        .collect()
}
pub fn route(s: &str) -> Option<String> {
    let s = s.split(['?', '#']).next()?;
    if s.contains('\\') || s.starts_with("//") {
        return None;
    }
    let (origin, path) = if s.starts_with('/') {
        ("".to_owned(), s.split(['?', '#']).next()?.to_owned())
    } else {
        let u = url::Url::parse(s).ok()?;
        if !matches!(u.scheme(), "http" | "https") {
            return None;
        }
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        (
            format!("{}://{}{port}", u.scheme(), label(u.host_str()?)),
            u.path().to_owned(),
        )
    };
    if path.len() > 1024 {
        return Some(format!(
            "{origin}/{{long-path-{}}}",
            &crate::model::hash(path.as_bytes())[..16]
        ));
    }
    let mut redact_next = false;
    let path = path
        .split('/')
        .map(|part| {
            let secret = redact_next
                || part.contains('%')
                || part.contains('@')
                || part.contains('=')
                || TOKEN.is_match(part)
                || OPAQUE.is_match(part);
            redact_next = matches!(
                part.to_ascii_lowercase().as_str(),
                "token" | "key" | "reset" | "invite" | "password" | "secret" | "credentials"
            );
            if secret {
                "{redacted}".into()
            } else {
                label(part)
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    Some(format!("{origin}{path}"))
}

#[path = "credentials.rs"]
mod credentials;

pub fn secrets(s: &str, out: &mut Analysis) {
    credentials::text(s, out);
}
pub(crate) fn secrets_json(value: &serde_json::Value, out: &mut Analysis) {
    credentials::json(value, out);
}
