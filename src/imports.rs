use crate::{
    model::Analysis,
    privacy::{label, route},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

pub(crate) fn captured(
    method: &str,
    url: &str,
    status: u64,
    headers: &[(String, String)],
    a: &mut Analysis,
) {
    let Some(resource) = route(url) else { return };
    a.edge(method, url, "observed", 0);
    a.executed(&["HTTP-001"]);
    if document_response(headers) && (200..300).contains(&status) && !matches!(status, 204..=206) {
        a.fact(
            &resource,
            "Captured CSP header",
            if headers
                .iter()
                .any(|(k, v)| k == "content-security-policy" && !v.trim().is_empty())
            {
                "present"
            } else {
                "absent"
            },
        );
    }
    let mut transport = Analysis::default();
    if (500..600).contains(&status) {
        let method = match method {
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" => method,
            _ => "HTTP",
        };
        transport.issue(
            "HTTP-001",
            "Info",
            "Server returned an error response",
            format!("{method} {resource} returned HTTP {status}."),
            "Inspect the server or gateway logs for this request and verify the expected response.",
            0,
        );
    }
    for (_, cookie) in headers.iter().filter(|(k, _)| k == "set-cookie") {
        a.executed(&["HDR-004", "HDR-005", "HDR-006"]);
        let mut parts = cookie.split(';');
        let Some((name, _)) = parts.next().and_then(|v| v.split_once('=')) else {
            continue;
        };
        let mut secure = false;
        let mut http_only = false;
        let mut same_site_none = false;
        let mut domain = false;
        let mut path = None;
        for attr in parts {
            let (key, value) = attr.trim().split_once('=').unwrap_or((attr.trim(), ""));
            if key.trim().eq_ignore_ascii_case("secure") {
                secure = true
            }
            if key.trim().eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
            if key.trim().eq_ignore_ascii_case("samesite") {
                same_site_none = value.trim().eq_ignore_ascii_case("none")
            }
            if key.trim().eq_ignore_ascii_case("domain") && !value.trim().is_empty() {
                domain = true
            }
            if key.trim().eq_ignore_ascii_case("path") {
                path = Some(value.trim())
            }
        }
        if name.trim().starts_with("__Host-") && (!secure || domain || path != Some("/")) {
            transport.issue("HDR-005","Low", "Host-prefixed cookie violates browser requirements",
                format!("A __Host- cookie at {resource} lacked Secure or Path=/, or specified a Domain attribute. Cookie value withheld."),
                "Serve the cookie over HTTPS with Secure and Path=/ and omit Domain.",0);
        } else if name.trim().starts_with("__Secure-") && !secure {
            transport.issue("HDR-006","Low","Secure-prefixed cookie lacks Secure",
                format!("A __Secure- Set-Cookie header at {resource} omitted Secure. Cookie value withheld."),
                "Serve the cookie over HTTPS and include the Secure attribute.",0);
        }
        if matches!(
            name.trim(),
            "PHPSESSID" | "JSESSIONID" | "ASP.NET_SessionId"
        ) && resource.starts_with("https://")
        {
            a.executed(&["SESSION-001"]);
            if !secure || !http_only {
                let missing = match (secure, http_only) {
                    (false, false) => "Secure and HttpOnly",
                    (false, true) => "Secure",
                    _ => "HttpOnly",
                };
                transport.issue("SESSION-001","Info","Recognized session-cookie name lacks protective attributes",
                    format!("At {resource}, a cookie using a conventional session-cookie name omitted {missing}. Cookie name and value withheld."),
                    "Confirm the cookie carries authentication state and enable the missing attributes where compatible.",0);
            }
        }
        if same_site_none && !secure {
            transport.issue("HDR-004","Low", "Cross-site cookie is missing Secure",
                format!("A Set-Cookie header at {resource} specified SameSite=None without Secure. Cookie value withheld."),
                "If cross-site use is intended, serve over HTTPS and set Secure. Otherwise choose an appropriate SameSite policy.",0);
        }
    }
    if resource.starts_with("https://") {
        a.executed(&["HDR-003"]);
    }
    if resource.starts_with("https://")
        && let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name == "strict-transport-security")
    {
        let ages = value
            .split(';')
            .filter_map(|v| v.trim().split_once('='))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("max-age"))
            .map(|(_, v)| {
                let s = v.trim();
                s.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(s)
            })
            .collect::<Vec<_>>();
        if ages.len() == 1 && !ages[0].is_empty() && ages[0].bytes().all(|b| b == b'0') {
            transport.issue("HDR-003","Low", "HTTPS response requests HSTS removal",
                format!("{resource} returned Strict-Transport-Security with max-age=0."),
                "Confirm this is intentional. If the host should enforce HTTPS, configure an appropriate positive max-age.",0);
        }
    }
    tag_findings(transport, &resource, a);
    if !(200..300).contains(&status) || matches!(status, 204..=206) {
        return;
    }
    if !document_response(headers) {
        return;
    }
    a.executed(&["HDR-001", "HDR-002"]);
    let mut matches = Analysis::default();
    if !headers
        .iter()
        .any(|(k, v)| k == "content-security-policy" && !v.trim().is_empty())
    {
        matches.issue("HDR-001","Low", "HTML response lacks an enforcing CSP header",
            format!("Captured HTTP {status} HTML response at {resource} has no enforcing CSP header."),
            "Review any document-level policy and deploy an appropriate Content-Security-Policy header.",0);
    }
    if !headers
        .iter()
        .any(|(k, v)| k == "x-content-type-options" && v.trim().eq_ignore_ascii_case("nosniff"))
    {
        matches.issue(
            "HDR-002",
            "Low",
            "HTML response lacks nosniff",
            format!("Captured HTML response at {resource} omits a valid nosniff directive."),
            "Set X-Content-Type-Options to nosniff and serve the correct media type.",
            0,
        );
    }
    tag_findings(matches, &resource, a);
}
fn tag_findings(matches: Analysis, resource: &str, a: &mut Analysis) {
    for mut finding in matches.issues {
        finding.url = Some(resource.to_owned());
        a.capture_issue(finding);
    }
}

pub(crate) fn document_response(headers: &[(String, String)]) -> bool {
    let mut types = headers
        .iter()
        .filter(|(k, _)| k == "content-type")
        .map(|(_, v)| v.split(';').next().unwrap_or("").trim());
    let Some(first) = types.next() else {
        return false;
    };
    (first.eq_ignore_ascii_case("text/html") || first.eq_ignore_ascii_case("application/xhtml+xml"))
        && types.all(|v| v.eq_ignore_ascii_case(first))
}
pub(crate) fn used_header(key: &str) -> bool {
    [
        "content-type",
        "content-security-policy",
        "x-content-type-options",
        "strict-transport-security",
        "set-cookie",
        "location",
        "cache-control",
        "referrer-policy",
        "content-encoding",
        "content-length",
        "transfer-encoding",
        "etag",
        "vary",
        "access-control-allow-origin",
        "access-control-allow-credentials",
    ]
    .iter()
    .any(|k| key.eq_ignore_ascii_case(k))
}
pub(crate) fn valid_header(name: &str, v: &str) -> bool {
    let key = name.strip_prefix(':').unwrap_or(name);
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && !v.bytes().any(|b| b == 127 || (b < 32 && b != 9))
}
fn address(url: Option<&str>) -> Result<&str, (&'static str, bool)> {
    let src = url
        .ok_or(("Missing request URL", true))?
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let u = url::Url::parse(src).map_err(|_| ("Invalid request URL", true))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(("Non-HTTP protocol", false));
    }
    if route(src).is_none() {
        return Err(("URL cannot be represented safely", true));
    }
    Ok(src)
}
// Compatibility entry point for callers that already decoded a HAR as JSON.
pub fn har(value: &Value, a: &mut Analysis) -> Result<()> {
    a.coverage = Some(Default::default());
    let entries = value
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .context("missing HAR entries")?;
    for entry in entries {
        har_entry(entry, a);
    }
    a.coverage.as_mut().unwrap().enumerated = true;
    Ok(())
}
pub(crate) fn har_entry(entry: &Value, a: &mut Analysis) {
    entry_with(
        entry,
        a,
        &Default::default(),
        &std::sync::atomic::AtomicBool::new(false),
    );
}
pub(crate) fn entry_with(
    entry: &Value,
    a: &mut Analysis,
    opts: &crate::profile::ScanOptions,
    stop: &std::sync::atomic::AtomicBool,
) {
    let c = a.coverage.as_mut().unwrap();
    c.imported += 1;
    c.preflight
        .get_or_insert_with(Default::default)
        .observe(entry, opts);
    if a.issues.len()
        + a.edges.len()
        + a.documents.len()
        + a.facts.len()
        + a.session_responses.len()
        >= opts.observations.saturating_sub(16)
    {
        c.capture_omitted(None, None, "Capture observation limit", false);
        return;
    }
    let url = match address(entry.pointer("/request/url").and_then(Value::as_str)) {
        Ok(url) => url,
        Err((reason, failed)) => {
            c.capture_omitted(None, None, reason, failed);
            return;
        }
    };
    if !opts.includes(url) {
        c.capture_omitted(Some(url), None, "Outside configured capture origins", false);
        return;
    }
    let Some(method) = entry
        .pointer("/request/method")
        .and_then(Value::as_str)
        .filter(|s| valid_header(s, "") && !s.starts_with(':'))
    else {
        c.capture_omitted(Some(url), None, "Missing or invalid HTTP method", true);
        return;
    };
    a.edge(method, url, "observed", 0);
    let c = a.coverage.as_mut().unwrap();
    let status = entry.pointer("/response/status").and_then(Value::as_u64);
    if status == Some(0) {
        *c.bodies.entry("Transport failure".into()).or_default() += 1;
        c.capture_omitted(Some(url), Some(0), "No HTTP response (status 0)", true);
        return;
    }
    let Some(status) = status.filter(|v| (100..600).contains(v)) else {
        c.capture_omitted(Some(url), None, "Missing or invalid response status", true);
        return;
    };
    let Some(headers) = entry.pointer("/response/headers").and_then(Value::as_array) else {
        c.capture_omitted(
            Some(url),
            Some(status),
            "Missing, malformed, or oversized response headers",
            true,
        );
        return;
    };
    let mut fields = Vec::new();
    let mut bytes = 0usize;
    for h in headers {
        let Some((name, value)) = h
            .get("name")
            .and_then(Value::as_str)
            .zip(h.get("value").and_then(Value::as_str))
            .filter(|(k, v)| valid_header(k, v))
        else {
            c.capture_omitted(
                Some(url),
                Some(status),
                "Missing, malformed, or oversized response headers",
                true,
            );
            return;
        };
        if used_header(name) {
            bytes += name.len() + value.len();
            if fields.len() >= 4096 || bytes > 1024 * 1024 {
                c.capture_omitted(
                    Some(url),
                    Some(status),
                    "Missing, malformed, or oversized response headers",
                    true,
                );
                return;
            }
            fields.push((name.to_ascii_lowercase(), value.to_owned()));
        }
    }
    if status != 304
        && !fields.iter().any(|(k, _)| k == "content-type")
        && let Some(mime) = entry
            .pointer("/response/content/mimeType")
            .and_then(Value::as_str)
    {
        fields.push(("content-type".into(), mime.into()));
    }
    c.analyzed += 1;
    *c.modules
        .entry("HTTP response metadata".into())
        .or_default() += 1;
    if opts.profile == crate::profile::Profile::MaximumQuality {
        crate::sessions::record(a, method, url, status);
    }
    crate::content::review(
        entry,
        &crate::content::Response {
            url,
            status,
            method,
            fields: &fields,
            wire: None,
        },
        opts,
        a,
        stop,
    );
    captured(method, url, status, &fields, a);
}
struct ResponseHead {
    status: u64,
    fields: Vec<(String, String)>,
    body_offset: usize,
}
fn response_head(bytes: &[u8]) -> Option<ResponseHead> {
    let mut offset = 0;
    let mut lines = bytes.split_inclusive(|b| *b == b'\n');
    loop {
        let first = std::str::from_utf8(lines.next()?).ok()?;
        offset += first.len();
        let mut status_line = first.split_ascii_whitespace();
        let version = status_line.next()?;
        if !matches!(
            version,
            "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0" | "HTTP/3" | "HTTP/3.0"
        ) {
            return None;
        }
        let code = status_line.next()?;
        let status: u64 = code.parse().ok()?;
        if code.len() != 3 || !(100..600).contains(&status) {
            return None;
        }
        let mut fields = Vec::new();
        loop {
            let raw = lines.next()?;
            offset += raw.len();
            let line = raw.strip_suffix(b"\n")?;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            let split = line.iter().position(|b| *b == b':')?;
            let name = std::str::from_utf8(&line[..split]).ok()?;
            let value = String::from_utf8_lossy(&line[split + 1..]);
            if !valid_header(name, &value) {
                return None;
            }
            if used_header(name) {
                if fields.len() >= 4096 || offset > 1024 * 1024 {
                    return None;
                }
                fields.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        if status >= 200 || status == 101 {
            return Some(ResponseHead {
                status,
                fields,
                body_offset: offset,
            });
        }
    }
}
fn decode_burp_message<'a>(node: roxmltree::Node<'a, '_>) -> Option<std::borrow::Cow<'a, [u8]>> {
    let raw = node.text().unwrap_or_default();
    if node.attribute("base64") == Some("true") {
        let input: Vec<_> = raw.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
        STANDARD.decode(input).ok().map(std::borrow::Cow::Owned)
    } else {
        Some(std::borrow::Cow::Borrowed(raw.as_bytes()))
    }
}

fn burp_request_headers(raw: &[u8], method: &str) -> Option<Vec<Value>> {
    let mut lines = raw.split_inclusive(|b| *b == b'\n');
    let first = std::str::from_utf8(lines.next()?).ok()?;
    if first.split_ascii_whitespace().next()? != method {
        return None;
    }
    let mut fields = Vec::new();
    let mut count = first.len();
    for raw in lines {
        count += raw.len();
        if count > 1024 * 1024 || fields.len() >= 4096 {
            return None;
        }
        let line = raw.strip_suffix(b"\n")?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return Some(fields);
        }
        let split = line.iter().position(|b| *b == b':')?;
        let key = std::str::from_utf8(&line[..split]).ok()?;
        let value = String::from_utf8_lossy(&line[split + 1..]);
        if !valid_header(key, &value) {
            return None;
        }
        if matches!(
            key.to_ascii_lowercase().as_str(),
            "authorization" | "cookie"
        ) && !value.trim().is_empty()
        {
            fields.push(serde_json::json!({"name":key,"value":"present"}));
        }
    }
    None
}

pub fn burp(s: &str, a: &mut Analysis) -> Result<()> {
    let doc = crate::content::xml(s, true)?;
    burp_document(
        &doc,
        a,
        &Default::default(),
        &std::sync::atomic::AtomicBool::new(false),
    )
}
pub(crate) fn burp_document(
    doc: &roxmltree::Document<'_>,
    a: &mut Analysis,
    options: &crate::profile::ScanOptions,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    a.coverage = Some(Default::default());
    ensure!(
        doc.root_element().has_tag_name("items"),
        "expected Burp HTTP history XML"
    );
    for item in doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name("item"))
    {
        crate::profile::checkpoint(stop)?;
        let c = a.coverage.as_mut().unwrap();
        c.imported += 1;
        let field = |key: &str| item.children().find(|n| n.has_tag_name(key));
        let url = match address(field("url").and_then(|n| n.text())) {
            Ok(url) => url,
            Err((reason, failed)) => {
                c.capture_omitted(None, None, reason, failed);
                continue;
            }
        };
        if !options.includes(url) {
            c.capture_omitted(Some(url), None, "Outside configured capture origins", false);
            continue;
        }
        let method = field("method").and_then(|n| n.text()).unwrap_or("HTTP");
        let Some(response) = field("response") else {
            c.capture_omitted(Some(url), None, "No captured response", false);
            a.edge(method, url, "observed", 0);
            continue;
        };
        let Some(bytes) = decode_burp_message(response) else {
            c.capture_omitted(Some(url), None, "Invalid base64 response", true);
            a.edge(method, url, "observed", 0);
            continue;
        };
        if let Some(ResponseHead {
            status,
            fields,
            body_offset,
        }) = response_head(&bytes)
        {
            c.analyzed += 1;
            let body = &bytes[body_offset..];
            let mut entry = serde_json::json!({"request":{"url":url}});
            if let Some(recorded) = field("request") {
                if let Some(raw_request) = decode_burp_message(recorded)
                    && let Some(headers) = burp_request_headers(&raw_request, method)
                {
                    entry["request"]["headers"] = headers.into();
                } else {
                    entry["request"]["headers"] = Value::Null;
                }
            }
            crate::content::review(
                &entry,
                &crate::content::Response {
                    url,
                    status,
                    method,
                    fields: &fields,
                    wire: Some(body),
                },
                options,
                a,
                stop,
            );
            captured(method, url, status, &fields, a)
        } else {
            c.capture_omitted(
                Some(url),
                None,
                "Invalid status or incomplete response headers",
                true,
            );
            a.edge(method, url, "observed", 0);
        }
    }
    a.coverage.as_mut().unwrap().enumerated = true;
    a.response_representations.clear();
    Ok(())
}
pub fn schema(v: &Value, a: &mut Analysis) -> Result<()> {
    let paths = v
        .get("paths")
        .and_then(Value::as_object)
        .context("schema lacks a paths object")?;
    let required = v
        .get("security")
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            !rules.is_empty()
                && rules
                    .iter()
                    .all(|r| r.as_object().is_some_and(|o| !o.is_empty()))
        });
    for (path, ops) in paths {
        let mut item = ops;
        let mut seen = std::collections::BTreeSet::new();
        while let Some(reference) = item.get("$ref") {
            let target = reference
                .as_str()
                .and_then(|r| r.strip_prefix('#'))
                .filter(|p| p.starts_with('/'));
            if let Some(ptr) = target
                && seen.len() < 32
                && seen.insert(ptr)
                && item.as_object().is_some_and(|o| o.len() == 1)
                && let Some(resolved) = v.pointer(ptr)
            {
                item = resolved;
            } else {
                a.incomplete = true;
                a.notes.insert("Unresolved, cyclic, or ambiguous path reference. Only local JSON pointers are followed.".into());
                break;
            }
        }
        let Some(ops) = item.as_object() else {
            a.incomplete = true;
            a.notes.insert("Invalid path item.".into());
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        for (method, op) in ops {
            if !matches!(
                method.as_str(),
                "get" | "post" | "patch" | "put" | "delete" | "head" | "options" | "trace"
            ) {
                continue;
            }
            if !op.is_object() {
                a.incomplete = true;
                a.notes.insert("Invalid operation definition.".into());
                continue;
            }
            a.executed(&["API-001"]);
            a.edge(method, path, "declares", 0);
            if let Some(resource) = route(path) {
                let auth = op
                    .get("security")
                    .or_else(|| v.get("security"))
                    .and_then(Value::as_array);
                if let Some(rules) = auth {
                    a.fact(
                        &resource,
                        "Declared authentication",
                        if rules.is_empty()
                            || rules
                                .iter()
                                .any(|r| r.as_object().is_some_and(|o| o.is_empty()))
                        {
                            "anonymous permitted"
                        } else {
                            "security requirement declared"
                        },
                    );
                }
                for p in op
                    .get("parameters")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(location) = p["in"]
                        .as_str()
                        .filter(|s| matches!(*s, "query" | "path" | "header" | "cookie"))
                    {
                        a.fact(&resource, "Parameter location", location);
                    }
                }
            }
            if required
                && op
                    .get("security")
                    .and_then(Value::as_array)
                    .is_some_and(|v| {
                        v.is_empty()
                            || v.iter()
                                .any(|r| r.as_object().is_some_and(|o| o.is_empty()))
                    })
            {
                a.issue("API-001","Low", "Operation permits anonymous access in schema",
                    format!("{} {} overrides the schema's security requirement.",method.to_ascii_uppercase(),route(path).unwrap_or_else(||"[path]".into())),
                    "Confirm that anonymous access is intentional and that server-side policy matches the schema.",0);
            }
        }
    }
    Ok(())
}
pub fn source_map(v: &Value, a: &mut Analysis) -> Result<()> {
    ensure!(
        v.get("version").and_then(Value::as_u64) == Some(3),
        "unsupported source-map version"
    );
    let names = v
        .get("sources")
        .and_then(Value::as_array)
        .context("flat source-map sources required")?;
    let embedded = v.get("sourcesContent").and_then(Value::as_array);
    let mut count = 0;
    for (i, name) in names.iter().enumerate() {
        let Some(s) = embedded.and_then(|v| v.get(i)).and_then(Value::as_str) else {
            continue;
        };
        count += 1;
        let mut part = Analysis::default();
        crate::privacy::secrets(s, &mut part);
        let ext = name
            .as_str()
            .unwrap_or_default()
            .rsplit('.')
            .next()
            .unwrap_or_default();
        if matches!(ext, "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
            && crate::source::analyze(&ext.to_ascii_uppercase(), s, &mut part).is_err()
        {
            a.incomplete = true;
            a.notes
                .insert(format!("Embedded source {i} contains invalid syntax."));
        }
        for mut issue in part.issues {
            issue.evidence = format!("Embedded source [{i}]. {}", issue.evidence);
            a.issues.insert(issue);
        }
        for mut edge in part.edges {
            edge.relation = format!("{} · source [{i}]", edge.relation);
            a.edges.insert(edge);
        }
        a.merge_runs(&part.rule_runs);
        a.incomplete |= part.incomplete;
        a.notes.extend(part.notes);
    }
    a.incomplete |= count < names.len();
    a.notes.insert(format!(
        "{} source references, {count} embedded bodies.",
        names.len()
    ));
    Ok(())
}
#[derive(serde::Deserialize)]
struct Advisory {
    id: String,
    package: String,
    range: String,
    level: String,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct AdvisorySnapshot {
    pub ecosystem: String,
    pub source: String,
    pub captured_on: String,
    pub sha256: String,
    pub ranges: usize,
    pub provenance: String,
}

type AdvisoryIndex = std::collections::HashMap<String, Vec<(Advisory, Vec<semver::VersionReq>)>>;

fn npm_ranges(raw: &str) -> Result<Vec<semver::VersionReq>> {
    raw.split("||")
        .map(|branch| {
            let branch = branch.trim();
            ensure!(
                !branch.is_empty(),
                "Unsupported empty npm comparator branch"
            );
            let normalized = if let Some((lo, hi)) = branch.split_once(" - ") {
                format!(
                    ">={},<={}",
                    semver::Version::parse(lo)?,
                    semver::Version::parse(hi)?
                )
            } else {
                // GitHub provides comma-separated comparator sets. Bare complete
                // versions identify an exact npm release.
                let compact = branch.replace(' ', "");
                if semver::Version::parse(&compact).is_ok() {
                    format!("={compact}")
                } else {
                    compact
                }
            };
            ensure!(
                !normalized
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_digit),
                "Ambiguous npm range without comparator"
            );
            Ok(semver::VersionReq::parse(&normalized)?)
        })
        .collect()
}

fn load_advisories() -> Result<(AdvisorySnapshot, AdvisoryIndex)> {
    let raw = include_bytes!("../data/advisories.json");
    let meta: AdvisorySnapshot =
        serde_json::from_str(include_str!("../data/advisory-snapshot.json"))?;
    ensure!(
        meta.ecosystem == "npm" && crate::model::hash(raw) == meta.sha256,
        "Bundled npm advisory digest mismatch"
    );
    let rows = serde_json::from_slice::<Vec<Advisory>>(raw)?;
    ensure!(
        !rows.is_empty() && rows.len() == meta.ranges,
        "Bundled npm advisory count mismatch"
    );
    let mut index = AdvisoryIndex::new();
    for row in rows {
        ensure!(
            row.id.starts_with("GHSA-")
                && row.id.len() == 19
                && row
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "Invalid bundled advisory identifier"
        );
        let ranges = npm_ranges(&row.range)?;
        index
            .entry(row.package.clone())
            .or_default()
            .push((row, ranges));
    }
    Ok((meta, index))
}

static ADVISORIES: std::sync::LazyLock<Result<(AdvisorySnapshot, AdvisoryIndex)>> =
    std::sync::LazyLock::new(load_advisories);

pub fn advisory_snapshot() -> Result<&'static AdvisorySnapshot> {
    Ok(&ADVISORIES
        .as_ref()
        .map_err(|e| anyhow::anyhow!("Bundled advisory snapshot unavailable: {e}"))?
        .0)
}

pub fn advisory_count() -> usize {
    advisory_snapshot().map_or(0, |meta| meta.ranges)
}

fn check_version(name: &str, version: &str, db: &AdvisoryIndex, a: &mut Analysis) -> bool {
    let Ok(ver) = semver::Version::parse(version) else {
        return false;
    };
    if let Some(rows) = db.get(name) {
        for (row, range) in rows {
            a.executed(&[&row.id]);
            if range.iter().any(|branch| branch.matches(&ver)) {
                let evidence = format!(
                    "{} {} matches {} ({}). Published advisory severity is {}.",
                    label(name),
                    crate::privacy::display_version(&ver),
                    row.id,
                    row.range,
                    row.level
                );
                a.issue(&row.id, "Info", "Locked package matches a published advisory", evidence,
                    "Review the GHSA advisory, update the lockfile to a fixed version, and rerun tests.", 0);
            }
        }
    }
    true
}
pub fn lockfile(v: &Value, a: &mut Analysis) -> Result<()> {
    let meta = advisory_snapshot()?;
    let db = &ADVISORIES.as_ref().expect("validated above").1;
    let mut checked = 0;
    let mut unknown = 0;
    let mut check = |name: &str, version: Option<&str>| {
        if let Some(ver) = version.and_then(|s| semver::Version::parse(s).ok()) {
            a.fact(
                "npm lockfile",
                "Locked dependency",
                &format!(
                    "{} @ {}",
                    label(name),
                    crate::privacy::display_version(&ver)
                ),
            );
        }
        if version.is_some_and(|v| check_version(name, v, db, a)) {
            checked += 1;
        } else {
            unknown += 1;
        }
    };
    if let Some(packages) = v.get("packages").and_then(Value::as_object) {
        for (path, record) in packages {
            if let Some((_, name)) = path.rsplit_once("node_modules/")
                && record.get("link") != Some(&Value::Bool(true))
            {
                check(
                    record.get("name").and_then(Value::as_str).unwrap_or(name),
                    record.get("version").and_then(Value::as_str),
                );
            }
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        let mut stack = vec![deps];
        while let Some(items) = stack.pop() {
            for (name, item) in items {
                check(name, item.get("version").and_then(Value::as_str));
                if let Some(children) = item.get("dependencies").and_then(Value::as_object) {
                    stack.push(children)
                }
            }
        }
    } else {
        anyhow::bail!("unrecognized npm lockfile")
    }
    a.incomplete |= unknown > 0;
    a.notes.insert(format!(
        "Checked {checked} exact npm versions. {unknown} dependency records lacked an exact version. Compared against {} bundled npm advisory ranges from {}.",
        meta.ranges, meta.captured_on
    ));
    Ok(())
}

#[cfg(test)]
mod advisory_tests {
    use super::*;

    #[test]
    fn npm_comparator_sets_keep_bounds_and_prereleases() {
        let ranges = npm_ranges(">= 1.2.0, < 1.4.0 || 2.0.0 - 2.0.3").unwrap();
        let matches = |s: &str| {
            let version = semver::Version::parse(s).unwrap();
            ranges.iter().any(|range| range.matches(&version))
        };
        for version in ["1.2.0", "1.3.9", "2.0.0", "2.0.3"] {
            assert!(matches(version));
        }
        for version in ["1.2.0-beta.1", "1.4.0", "2.0.4"] {
            assert!(!matches(version));
        }
        assert!(!npm_ranges("1.2.3").unwrap()[0].matches(&"1.2.4".parse().unwrap()));
        assert!(npm_ranges("1.2").is_err());
        assert!(advisory_snapshot().is_ok());
    }
}
