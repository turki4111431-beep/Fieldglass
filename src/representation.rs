use crate::{
    capture_body::{self, Fields},
    content::{Document, Response},
    model::hash,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const VARIANT_HEADERS: &[&str] = &[
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "user-agent",
];

pub(crate) fn preserve_request_header(name: &str) -> bool {
    VARIANT_HEADERS.contains(&name)
        || matches!(
            name,
            "if-none-match" | "if-modified-since" | "range" | "if-range"
        )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Representation {
    pub document: Document,
    media: String,
    codings: Vec<String>,
    pub ambiguous: bool,
}

fn codings(fields: &Fields) -> Vec<String> {
    capture_body::values(fields, "content-encoding")
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s != "identity")
        .collect()
}
fn media(fields: &Fields) -> String {
    capture_body::values(fields, "content-type")
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}
impl Representation {
    pub(crate) fn new(document: Document, fields: &Fields) -> Self {
        Self {
            document,
            media: media(fields),
            codings: codings(fields),
            ambiguous: false,
        }
    }
    pub(crate) fn equivalent(&self, other: &Self) -> bool {
        self.document.sha256 == other.document.sha256
            && self.media == other.media
            && self.codings == other.codings
    }
    pub(crate) fn compatible(&self, fields: &Fields) -> bool {
        !self.ambiguous
            && (capture_body::values(fields, "content-encoding")
                .next()
                .is_none()
                || codings(fields) == self.codings)
            && capture_body::values(fields, "content-type").all(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(&self.media))
            })
    }
}

pub(crate) fn key(entry: &Value, r: &Response<'_>) -> Result<String, &'static str> {
    if r.method != "GET" || !matches!(r.status, 200 | 304) {
        return Err("The response does not describe a complete GET representation.");
    }
    let request = entry
        .pointer("/request/headers")
        .and_then(Value::as_array)
        .ok_or("The capture omitted the request header list.")?;
    let mut headers = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for field in request {
        let name = field["name"]
            .as_str()
            .ok_or("The request header list is malformed.")?
            .to_ascii_lowercase();
        let value = field["value"]
            .as_str()
            .ok_or("The request header list is malformed.")?;
        headers.entry(name).or_default().push(value.trim());
    }
    if ["authorization", "cookie", "range", "if-range"]
        .iter()
        .any(|h| headers.contains_key(*h))
        || capture_body::values(r.fields, "set-cookie")
            .next()
            .is_some()
    {
        return Err("Credentials, cookies or ranges prevent safe representation reuse.");
    }
    let mut tags = capture_body::values(r.fields, "etag");
    let tag = tags.next().ok_or(
        "The response has no strong ETag. Last-Modified alone cannot establish byte identity.",
    )?;
    if tags.next().is_some() || !strong_tag(tag) {
        return Err("The response uses a weak, malformed or ambiguous ETag.");
    }
    if r.status == 304
        && let Some(validators) = headers.get("if-none-match")
        && (validators.len() != 1 || validators[0] != tag)
    {
        return Err("The recorded request validator does not uniquely match the response ETag.");
    }
    let url = url::Url::parse(
        entry
            .pointer("/request/url")
            .and_then(Value::as_str)
            .ok_or("The request URL is missing.")?,
    )
    .map_err(|_| "The request URL is invalid.")?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("The captured URL cannot serve as an exact representation identity.");
    }
    let directives = capture_body::values(r.fields, "cache-control")
        .flat_map(|s| s.split(','))
        .map(|v| {
            v.split('=')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .collect::<BTreeSet<_>>();
    if directives.contains("private")
        || directives.contains("no-store")
        || r.status == 200 && !directives.contains("public")
    {
        return Err("The response is not an eligible public cache representation.");
    }
    let vary = capture_body::values(r.fields, "vary")
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut variant = Vec::new();
    for name in &vary {
        if !VARIANT_HEADERS.contains(&name.as_str()) {
            return Err("The Vary declaration includes wildcard or unsupported request fields.");
        }
        let observed = headers
            .get(name)
            .ok_or("A Vary request header is absent from the capture.")?;
        if observed.len() != 1 || observed[0].is_empty() {
            return Err("A Vary request header is ambiguous in the capture.");
        }
        variant.push((name, observed[0]));
    }
    Ok(hash(
        &serde_json::to_vec(&(url.as_str(), tag, variant)).expect("primitive identity fields"),
    ))
}

fn strong_tag(tag: &str) -> bool {
    tag.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|s| {
            s.bytes()
                .all(|b| b == b'!' || (b'#'..=b'~').contains(&b) || b >= 128)
        })
}
