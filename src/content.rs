use crate::{
    capture_body::{self, Failure, Input},
    model::{Analysis, Coverage, hash},
    privacy,
    profile::{Profile, ScanOptions},
};
use anyhow::{Result, anyhow};
use cssparser::{Parser, Token};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{LazyLock, atomic::AtomicBool};
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Document {
    pub resource: String,
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
    pub entry: u64,
    #[serde(default)]
    pub encoding: String,
}
fn outcome(a: &mut Analysis, state: &str, partial: bool) {
    *a.coverage
        .as_mut()
        .unwrap()
        .bodies
        .entry(state.into())
        .or_default() += 1;
    a.incomplete |= partial;
}
fn module(a: &mut Analysis, name: &str) {
    *a.coverage
        .as_mut()
        .unwrap()
        .modules
        .entry(name.into())
        .or_default() += 1;
}
fn resolved(base: &str, reference: &str) -> Option<String> {
    let u = url::Url::parse(reference)
        .or_else(|_| url::Url::parse(base)?.join(reference))
        .ok()?;
    privacy::route(u.as_str())
}
fn observation(a: &mut Analysis, rule: &str, url: &str, title: &str, evidence: &str, fix: &str) {
    if url.is_empty() {
        a.issue(rule, "Info", title, evidence, fix, 0);
    } else {
        let mut part = Analysis::default();
        part.issue(rule, "Info", title, format!("{url} · {evidence}"), fix, 0);
        for mut f in part.issues {
            f.url = Some(url.into());
            a.capture_issue(f);
        }
    }
}
fn media(m: &str) -> &str {
    m.split(';').next().unwrap_or("").trim()
}
fn kind(m: &str) -> &'static str {
    let m = media(m).to_ascii_lowercase();
    if m.ends_with("+json") || m == "application/json" {
        "JSON"
    } else if m == "text/css" {
        "CSS"
    } else if m == "text/html" {
        "HTML"
    } else if m == "application/xhtml+xml" {
        "XHTML"
    } else if matches!(
        m.as_str(),
        "application/yaml" | "text/yaml" | "application/x-yaml"
    ) || m.ends_with("+yaml")
    {
        "YAML"
    } else if m == "application/xml" || m == "text/xml" || m.ends_with("+xml") {
        "XML"
    } else if matches!(
        m.as_str(),
        "text/javascript" | "application/javascript" | "text/ecmascript" | "application/ecmascript"
    ) {
        "JS"
    } else {
        "Other"
    }
}
static FORMS: LazyLock<Selector> = LazyLock::new(|| Selector::parse("form").unwrap());
static PASSWORD: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("input[type=password i]").unwrap());
static BASE: LazyLock<Selector> = LazyLock::new(|| Selector::parse("base[href]").unwrap());
static SCRIPTS: LazyLock<Selector> = LazyLock::new(|| Selector::parse("script").unwrap());
static EMBEDDED: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("iframe[src], link[rel~=stylesheet i][href], style").unwrap());

fn mixed_reference(page: &str, dest: &str, category: &str, a: &mut Analysis) {
    if page.starts_with("https://") && dest.starts_with("http://") {
        observation(
            a,
            "MIX-001",
            page,
            "HTTPS content references a plaintext resource",
            &format!("Captured {category} declares an HTTP resource at {dest}."),
            "Serve the resource over HTTPS and verify browser enforcement and the effective resource URL.",
        );
    }
}

fn css(s: &str, page: &str, a: &mut Analysis) -> Result<()> {
    fn scan<'i>(
        p: &mut Parser<'i>,
        page: &str,
        a: &mut Analysis,
        d: u8,
    ) -> Result<(), cssparser::ParseError<()>> {
        if d >= 48 {
            return Err(cssparser::ParseError::custom(()));
        }
        let mut import = false;
        while !p.is_exhausted() {
            let token = p.next_including_whitespace_and_comments()?.clone();
            let dest = match &token {
                Token::UnquotedUrl(url) => Some(url.as_ref()),
                Token::QuotedString(url) if import => Some(url.as_ref()),
                Token::Function(name) if name.eq_ignore_ascii_case("url") => {
                    let url = p.parse_nested_block(|q| Ok(q.expect_string_cloned()?))?;
                    if let Some(dest) = resolved(page, &url) {
                        a.edge("GET", &dest, "CSS resource", 0);
                        mixed_reference(page, &dest, "CSS", a);
                    }
                    import = false;
                    continue;
                }
                Token::Function(_)
                | Token::ParenthesisBlock
                | Token::CurlyBracketBlock
                | Token::SquareBracketBlock => {
                    p.parse_nested_block(|q| scan(q, page, a, d + 1))?;
                    None
                }
                Token::WhiteSpace(_) | Token::Comment(_) => continue,
                Token::AtKeyword(name) if name.eq_ignore_ascii_case("import") => {
                    import = true;
                    continue;
                }
                token if token.is_parse_error() => return Err(cssparser::ParseError::custom(())),
                _ => None,
            };
            if let Some(dest) = dest.and_then(|url| resolved(page, url)) {
                a.edge("GET", &dest, "CSS resource", 0);
                mixed_reference(page, &dest, "CSS", a);
            }
            import = false;
        }
        Ok(())
    }
    if page.starts_with("https://") {
        a.executed(&["MIX-001"]);
    }
    let mut parser = Parser::new(s);
    scan(&mut parser, page, a, 0).map_err(|_| {
        anyhow!(
            "CSS token or nesting error near line {}.",
            parser.current_source_location().line + 1
        )
    })
}

fn html(s: &str, url: &str, a: &mut Analysis) {
    a.executed(&["FORM-001"]);
    let dom = Html::parse_document(s);
    let base = dom
        .select(&BASE)
        .next()
        .and_then(|el| el.attr("href"))
        .and_then(|v| {
            url::Url::parse(v)
                .or_else(|_| url::Url::parse(url)?.join(v))
                .ok()
        });
    let base = base.as_ref().map(|v| v.as_str()).unwrap_or(url);
    for form in dom.select(&FORMS) {
        let action = form.attr("action").filter(|v| !v.is_empty());
        let destination = match action {
            Some(v) => resolved(base, v),
            None => privacy::route(url),
        };
        if let Some(dest) = destination {
            let method = form.attr("method").unwrap_or("get");
            a.edge(method, &dest, "form action", 0);
            if let Some(page) = privacy::route(url) {
                a.fact(&page, "Form action", &dest);
            }
            if dest.starts_with("http://")
                && form.select(&PASSWORD).any(|n| {
                    n.attr("name").is_some_and(|v| !v.is_empty())
                        && n.attr("disabled").is_none()
                        && n.attr("form").is_none()
                })
            {
                observation(
                    a,
                    "FORM-001",
                    url,
                    "Password form declares an HTTP action",
                    &format!(
                        "The analyzed markup contains a named password input in a form with action {dest}. Browser submission was not observed."
                    ),
                    "Use an HTTPS form action and verify the effective submission destination.",
                );
            }
        }
    }
    if url.starts_with("https://") {
        a.executed(&["MIX-001"]);
    }
    for asset in dom.select(&EMBEDDED) {
        if asset.value().name() == "style" {
            if css(&asset.text().collect::<String>(), url, a).is_err() {
                a.incomplete = true;
                a.notes
                    .insert("An inline stylesheet could only be partially evaluated.".into());
            }
        } else if let Some(dest) = asset
            .attr("src")
            .or_else(|| asset.attr("href"))
            .and_then(|r| resolved(base, r))
        {
            a.edge("GET", &dest, "document resource", 0);
            mixed_reference(url, &dest, "HTML", a);
        }
    }
    for (index, script) in dom.select(&SCRIPTS).enumerate() {
        if let Some(src) = script.attr("src").and_then(|s| resolved(base, s)) {
            a.edge("GET", &src, "script reference", 0);
            mixed_reference(url, &src, "HTML script", a);
        } else if script.attr("src").is_none()
            && script
                .attr("type")
                .is_none_or(|m| m.trim().is_empty() || m == "module" || kind(m) == "JS")
        {
            let source = script.text().collect::<String>();
            let mut sub = Analysis::default();
            if crate::source::analyze("JS", &source, &mut sub).is_err() {
                a.incomplete = true;
                a.notes
                    .insert(format!("Inline script {} could not be parsed.", index + 1));
                continue;
            }
            a.incomplete |= sub.incomplete;
            a.notes.extend(sub.notes);
            a.merge_runs(&sub.rule_runs);
            for mut i in sub.issues {
                i.evidence = format!("Inline script {} · {}", index + 1, i.evidence);
                a.issues.insert(i);
            }
            for mut e in sub.edges {
                e.relation = format!("{} · inline script {}", e.relation, index + 1);
                a.edges.insert(e);
            }
        }
    }
}
pub(crate) fn xml(s: &str, allow_dtd: bool) -> Result<roxmltree::Document<'_>> {
    anyhow::ensure!(
        !allow_dtd || !s.contains("<!ENTITY"),
        "XML entity declarations are disabled."
    );
    roxmltree::Document::parse_with_options(
        s,
        roxmltree::ParsingOptions {
            allow_dtd,
            nodes_limit: 250_000,
        },
    )
    .map_err(|e| {
        if matches!(e, roxmltree::Error::DtdDetected) {
            return anyhow!("XML DTD and entity declarations are disabled for this format.");
        }
        anyhow!(
            "XML parse failed at row {}, column {} (250,000 node limit).",
            e.pos().row,
            e.pos().col
        )
    })
}

pub(crate) fn json(body: &str) -> Result<Value> {
    serde_json::from_str(body).map_err(|e| anyhow!("Invalid JSON at line {}.", e.line()))
}

pub(crate) fn inspect_value(v: &Value, resource: &str, kind: &str, a: &mut Analysis) -> Result<()> {
    let root = match v {
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::String(_) => "string",
        Value::Number(_) => "number",
    };
    a.fact(resource, &format!("{kind} root type"), root);
    if v.get("openapi").is_some() || v.get("swagger").is_some() {
        crate::imports::schema(v, a)?;
    }
    if let Some(rules) = v.get("rules").and_then(Value::as_object) {
        a.executed(&["CFG-001"]);
        for key in [".read", ".write"] {
            if rules.get(key).is_some_and(|v| v == true || v == "true") {
                a.issue("CFG-001","Medium","Database rules permit unconditional root access",
                    format!("Root database rule {key} is unconditionally true."),
                    "Restrict the root rule and test access decisions against the intended identities.",0);
            }
        }
    }
    Ok(())
}

pub(crate) fn structured(kind: &str, body: &str, resource: &str, a: &mut Analysis) -> Result<()> {
    match kind {
        "JS" | "TS" | "TSX" => crate::source::analyze(kind, body, a)?,
        "JSON" => {
            let value = json(body)?;
            inspect_value(&value, resource, kind, a)?;
            privacy::secrets_json(&value, a);
            return Ok(());
        }
        "YAML" => {
            let opts = serde_saphyr::options! {
                duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
                strict_booleans: true,
                budget: serde_saphyr::budget! {
                    max_documents: 1, max_events: 250_000, max_nodes: 125_000,
                    max_depth: 48, max_aliases: 256, max_anchors: 256,
                    max_recorded_anchor_events: 8192, max_recorded_anchor_bytes: 1024 * 1024,
                    max_inclusion_depth: 0,
                },
            };
            let value: Value = serde_saphyr::from_str_with_options(body, opts)
                .map_err(|_| anyhow!("YAML syntax, unsupported scalar mapping, duplicate key, or parser budget failure."))?;
            inspect_value(&value, resource, kind, a)?;
        }
        "XML" => {
            xml(body, false)?;
        }
        "XHTML" => {
            let doc = xml(body, false)?;
            anyhow::ensure!(
                doc.root_element()
                    .has_tag_name(("http://www.w3.org/1999/xhtml", "html")),
                "Expected an XHTML document in the XHTML namespace."
            );
            html(body, resource, a);
        }
        "HTML" => html(body, resource, a),
        "CSS" => css(body, resource, a)?,
        _ => anyhow::bail!("Unsupported structured content"),
    }
    privacy::secrets(body, a);
    Ok(())
}

pub(crate) struct Response<'a> {
    pub url: &'a str,
    pub status: u64,
    pub method: &'a str,
    pub fields: &'a capture_body::Fields,
    pub wire: Option<&'a [u8]>,
}

fn body_state(c: &mut Coverage, resource: &str, status: u64, stage: &str, f: Failure) {
    c.diagnose(resource, Some(status), stage, f.reason, f.recovery);
}

fn select_media<'a>(
    fields: &'a capture_body::Fields,
    fallback: &'a str,
) -> Result<(&'a str, bool), Failure> {
    let absent = |ty: &str| {
        matches!(
            media(ty).to_ascii_lowercase().as_str(),
            "" | "x-unknown" | "unknown/unknown"
        )
    };
    let same = |a: &str, b: &str| {
        media(a).eq_ignore_ascii_case(media(b)) || (kind(a) != "Other" && kind(a) == kind(b))
    };
    let mut headers = capture_body::values(fields, "content-type").filter(|s| !absent(s));
    let Some(head) = headers.next() else {
        return Ok((fallback, false));
    };
    if headers.any(|v| !same(v, head) || capture_body::charset(v) != capture_body::charset(head))
        || (!absent(fallback) && !same(head, fallback))
    {
        return Err(Failure {
            reason: "Conflicting content types",
            recovery: "Review conflicting response metadata or re-export a capture with a single consistent media type.",
        });
    }
    Ok((head, absent(fallback) && !fallback.is_empty()))
}

pub(crate) fn review(
    entry: &Value,
    response: &Response<'_>,
    opts: &ScanOptions,
    a: &mut Analysis,
    stop: &AtomicBool,
) {
    let Response {
        url,
        status,
        method,
        fields,
        wire,
    } = *response;
    let resource = privacy::route(url).unwrap_or_default();
    let values = |name: &str| {
        fields
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    if let Some(raw) = entry
        .pointer("/request/url")
        .and_then(Value::as_str)
        .and_then(|s| url::Url::parse(s).ok())
    {
        for (name, _) in raw.query_pairs() {
            let key = match name.as_ref() {
                "page" | "limit" | "offset" | "id" | "type" | "sort" | "q" | "lang" => {
                    name.as_ref()
                }
                _ => "other (name withheld)",
            };
            a.fact(&resource, "Query parameter", key);
        }
    }
    let req = entry.pointer("/request/headers").and_then(Value::as_array);
    if let Some(headers) = req {
        module(a, "Request header metadata");
        a.executed(&["CACHE-001"]);
        let credentialed = headers.iter().any(|h| {
            h["name"].as_str().is_some_and(|k| {
                matches!(k.to_ascii_lowercase().as_str(), "authorization" | "cookie")
            }) && h["value"].as_str().is_some_and(|v| !v.is_empty())
        });
        if credentialed {
            a.fact(&resource, "Observed request", "Credential-bearing header");
        }
        let cache = values("cache-control").join(",").to_ascii_lowercase();
        let directives: Vec<_> = cache
            .split(',')
            .map(|v| v.split('=').next().unwrap_or("").trim())
            .collect();
        if credentialed
            && directives.contains(&"public")
            && !directives
                .iter()
                .any(|d| matches!(*d, "private" | "no-store"))
        {
            observation(
                a,
                "CACHE-001",
                &resource,
                "Credentialed request received an explicitly public cache policy",
                "Credential-bearing request header present. Response Cache-Control includes public. Header values withheld.",
                "Review whether the representation is shared across identities and configure private or no-store when appropriate.",
            );
        }
    } else if entry.pointer("/request/headers").is_some() {
        a.incomplete = true;
        a.notes
            .insert("Malformed request header list. Request-context checks unavailable.".into());
        a.coverage.as_mut().unwrap().diagnose(
            &resource,
            Some(status),
            "Request metadata",
            "Malformed request header list",
            "Re-export the recorded request headers. Credential-context checks could not run.",
        );
    }
    a.executed(&["CORS-001", "CORS-002"]);
    if values("access-control-allow-origin") == ["*"]
        && values("access-control-allow-credentials") == ["true"]
    {
        observation(
            a,
            "CORS-001",
            &resource,
            "Credentialed CORS policy uses a wildcard origin",
            "The recorded response combines wildcard origin with credential allowance. Browsers reject credentialed cross-origin reads under this combination.",
            "Check intended browser clients and configure an explicit allowed origin where credentialed access is intended.",
        );
    }
    if values("access-control-allow-origin") == ["null"]
        && values("access-control-allow-credentials") == ["true"]
    {
        observation(
            a,
            "CORS-002",
            &resource,
            "Credentialed CORS policy permits the null origin",
            "The response explicitly permits the null Origin and credentialed reads. The response content and client context determine impact.",
            "Review whether an opaque origin is intended and allow only the explicitly trusted origins required by the application.",
        );
    }
    if opts.profile == Profile::MaximumQuality
        && (200..300).contains(&status)
        && crate::imports::document_response(fields)
    {
        let referrers = values("referrer-policy");
        // Only assess an explicit single supported directive on a declared
        // document. A document policy or per-link policy can still change behavior.
        if let [value] = referrers.as_slice()
            && matches!(
                *value,
                "no-referrer"
                    | "no-referrer-when-downgrade"
                    | "origin"
                    | "origin-when-cross-origin"
                    | "same-origin"
                    | "strict-origin"
                    | "strict-origin-when-cross-origin"
                    | "unsafe-url"
            )
        {
            a.executed(&["HDR-007"]);
            if *value == "unsafe-url" {
                observation(
                    a,
                    "HDR-007",
                    &resource,
                    "Document policy permits full referrer URLs",
                    "The recorded Referrer-Policy is unsafe-url. Browser requests may disclose the document path and query string to other origins.",
                    "Use strict-origin-when-cross-origin or a stricter policy where application behavior permits. Keep sensitive values out of URLs.",
                );
            }
        }
        let policies = values("content-security-policy");
        // Multiple enforcing policies intersect. Avoid inferring effective policy
        // from one header or from a comma-coalesced policy list.
        if let [policy] = policies.as_slice()
            && !policy.contains(',')
            && !policy.trim().is_empty()
        {
            a.executed(&["CSP-001"]);
            let directive = |key: &str| {
                policy
                    .split(';')
                    .filter_map(|s| {
                        let mut parts = s.split_ascii_whitespace();
                        parts
                            .next()?
                            .eq_ignore_ascii_case(key)
                            .then(|| parts.collect::<Vec<_>>())
                    })
                    .next()
            };
            if let Some(sources) = directive("script-src-elem")
                .or_else(|| directive("script-src"))
                .or_else(|| directive("default-src"))
                && sources.contains(&"*")
                && !sources
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("'strict-dynamic'"))
            {
                observation(
                    a,
                    "CSP-001",
                    &resource,
                    "Enforcing CSP script source uses a wildcard",
                    "The first applicable script-element source list in the single recorded enforcing policy contains a wildcard.",
                    "Use narrowly scoped trusted script sources or a nonce- or hash-based policy where appropriate.",
                );
            }
        }
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let targets = values("location");
        let target = entry
            .pointer("/response/redirectURL")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let header = targets.first().and_then(|s| resolved(url, s));
        let meta = target.and_then(|s| resolved(url, s));
        if targets.len() > 1 || (header.is_some() && meta.is_some() && header != meta) {
            a.incomplete = true;
            a.notes
                .insert("Conflicting redirect destinations in capture.".into());
        } else if let Some(dest) = header.or(meta) {
            a.edge("HTTP", &dest, &format!("redirect from {resource}"), 0);
        }
    }
    let entry_no = a.coverage.as_ref().unwrap().imported;
    let deep = opts.profile == Profile::MaximumQuality;
    let identity = if deep {
        crate::representation::key(entry, response)
    } else {
        Err("Maximum Quality is required for representation recovery.")
    };
    if status == 304 {
        let (reason, prior) = match identity.as_ref() {
            Ok(key) => match a.response_representations.get(key) {
                Some(previous) if previous.compatible(fields) => {
                    (None, Some(previous.document.clone()))
                }
                Some(_) => (
                    Some("Recorded encodings, media types or body identities conflict."),
                    None,
                ),
                None => (
                    Some(
                        "No earlier analyzed representation matches the exact URL, strong ETag and recorded Vary selectors.",
                    ),
                    None,
                ),
            },
            Err(reason) => (Some(*reason), None),
        };
        if let Some(mut doc) = prior {
            let prior = doc.entry;
            doc.entry = entry_no;
            doc.encoding = format!("Revalidated prior representation at entry {prior}");
            a.documents.insert(doc);
            a.fact(
                &resource,
                "Revalidated representation",
                &format!("Entries {prior} → {entry_no}"),
            );
            outcome(a, "Recovered cached representation", false);
        } else {
            let detail = format!(
                "{} Export a complete authorized response with the browser cache disabled.",
                reason.unwrap()
            );
            a.coverage.as_mut().unwrap().diagnose(
                &resource,
                Some(status),
                "Representation evidence",
                "Cached representation unavailable",
                &detail,
            );
            outcome(a, "Cached representation unavailable", true);
        }
        return;
    }
    let state = match status {
        401 | 403 => Some((
            "Access blocked",
            "The response is an access denial. Supply a capture recorded with the expected authorization.",
            true,
        )),
        429 => Some((
            "Rate limited",
            "Record a complete intended response within the service's normal rate limits.",
            true,
        )),
        206 => Some((
            "Partial response",
            "Capture the complete representation. A partial HTTP range cannot establish whole-body analysis.",
            true,
        )),
        400..=599 => Some((
            "Error response",
            "The recorded error is retained as metadata. Application body checks were inapplicable.",
            false,
        )),
        100..=199 | 204 | 205 => Some(("Body not applicable", "", false)),
        300..=399 => Some(("Redirect response", "", false)),
        _ => None,
    };
    if let Some((reason, recovery, partial)) = state {
        if partial || status >= 400 {
            body_state(
                a.coverage.as_mut().unwrap(),
                &resource,
                status,
                "Response body",
                Failure { reason, recovery },
            );
        }
        outcome(a, reason, partial);
        return;
    }
    if method.eq_ignore_ascii_case("HEAD") {
        outcome(a, "Body not applicable", false);
        return;
    }
    let content = &entry["response"]["content"];
    let missing = Failure {
        reason: "Missing response body",
        recovery: "Export a capture with response content. A body absent from the export cannot be reconstructed.",
    };
    let input = match (wire, content.get("text")) {
        (Some(v), _) if !v.is_empty() => Some(Ok(Input::Wire(v))),
        (_, None) => None,
        (_, Some(_)) if !deep => Some(Ok(Input::Text(""))),
        (_, Some(Value::Bool(false))) => Some(Err(Failure {
            reason: "Body budget exceeded",
            recovery: "Raise the per-body budget or split the capture.",
        })),
        (_, Some(Value::String(s))) => Some(match content.get("encoding") {
            None => Ok(Input::Text(s)),
            Some(x) if x.as_str().is_some_and(|v| v.eq_ignore_ascii_case("base64")) => {
                Ok(Input::Base64(s))
            }
            _ => Err(Failure {
                reason: "Unsupported content encoding",
                recovery: "Re-export as plain HAR text or Base64.",
            }),
        }),
        _ => Some(Err(Failure {
            reason: "Malformed body field",
            recovery: "Re-export the body as a text string.",
        })),
    };
    let Some(input) = input else {
        body_state(
            a.coverage.as_mut().unwrap(),
            &resource,
            status,
            "Response body",
            missing,
        );
        outcome(a, missing.reason, deep);
        return;
    };
    if !deep {
        outcome(a, "Body outside Standard profile", false);
        return;
    }
    let fallback = content["mimeType"].as_str().unwrap_or("");
    let available = select_media(fields, fallback);
    let (mime, recovered) = match available {
        Ok(v) => v,
        Err(f) => {
            body_state(
                a.coverage.as_mut().unwrap(),
                &resource,
                status,
                "MIME classification",
                f,
            );
            outcome(a, f.reason, true);
            return;
        }
    };
    let mut ty = kind(mime);
    let unknown = matches!(
        media(mime).to_ascii_lowercase().as_str(),
        "" | "x-unknown" | "unknown/unknown"
    );
    if ty == "Other" && !unknown {
        let f = Failure {
            reason: "Unsupported content type",
            recovery: "Binary assets and unsupported media are retained as HTTP metadata. Supply a supported textual representation for body analysis.",
        };
        body_state(
            a.coverage.as_mut().unwrap(),
            &resource,
            status,
            "MIME classification",
            f,
        );
        outcome(a, f.reason, true);
        return;
    }
    if recovered {
        a.fact(
            &resource,
            "MIME recovered",
            "Used the specific HTTP header because the capture declared an unknown type",
        );
        module(a, "MIME placeholder recovery");
    }
    let limit = opts.body_mib as usize * 1024 * 1024;
    let decoded = match input.and_then(|i| capture_body::decode(i, fields, mime, limit, stop)) {
        Ok(decoded) => decoded,
        Err(f) => {
            body_state(
                a.coverage.as_mut().unwrap(),
                &resource,
                status,
                "Response decoding",
                f,
            );
            outcome(a, f.reason, true);
            return;
        }
    };
    let body = decoded.text.as_ref();
    if ty == "Other" {
        let prefix = body
            .trim_start()
            .chars()
            .take(64)
            .collect::<String>()
            .to_ascii_lowercase();
        ty = if prefix.starts_with("<!doctype html")
            || prefix.starts_with("<html>")
            || prefix.starts_with("<html ")
        {
            "HTML"
        } else if prefix.starts_with("<?xml ") {
            "XML"
        } else if prefix.starts_with(['{', '[']) && json(body).is_ok() {
            "JSON"
        } else {
            "Other"
        };
        if ty == "Other" {
            let failure = Failure {
                reason: "Unsupported content type",
                recovery: "No reliable supported document signature was available. Re-export with a concrete media type.",
            };
            body_state(
                a.coverage.as_mut().unwrap(),
                &resource,
                status,
                "MIME classification",
                failure,
            );
            outcome(a, failure.reason, true);
            return;
        }
        module(a, "MIME signature inference");
        a.fact(&resource, "Inferred parser", ty);
    }
    let size = decoded.exact_bytes.or_else(|| {
        (body.is_ascii()
            && capture_body::charset(mime).is_none_or(|c| c.eq_ignore_ascii_case("utf-8")))
        .then_some(body.len())
    });
    if size
        .zip(content["size"].as_u64())
        .is_some_and(|(actual, declared)| declared > actual as u64)
    {
        let f = Failure {
            reason: "Body shorter than declared",
            recovery: "Capture the complete representation with content included.",
        };
        body_state(
            a.coverage.as_mut().unwrap(),
            &resource,
            status,
            "Length validation",
            f,
        );
        outcome(a, f.reason, true);
        return;
    }
    let structured_body = if ty == "JSON" {
        [")]}'\n", ")]}'\r\n", ")]}',\n", ")]}',\r\n"]
            .iter()
            .find_map(|prefix| body.strip_prefix(prefix))
            .unwrap_or(body)
    } else {
        body
    };
    let mut part = Analysis::default();
    module(a, ty);
    if let Err(error) = structured(ty, structured_body, &resource, &mut part) {
        let recovery = format!(
            "{error} A complete valid {ty} representation is needed for structural and content rules."
        );
        a.coverage.as_mut().unwrap().diagnose(
            &resource,
            Some(status),
            ty,
            "Malformed structured content",
            &recovery,
        );
        outcome(a, "Malformed structured content", true);
        return;
    }
    if structured_body.len() != body.len() {
        module(a, "Recognized JSON response prefix");
        a.fact(
            &resource,
            "Body decoding",
            "Known anti-XSSI line prefix removed for JSON parsing",
        );
    }
    if part.rule_runs.contains_key("API-001") {
        module(a, "API schema");
    }
    let digest = hash(body.as_bytes());
    let document = Document {
        resource: resource.clone(),
        kind: ty.into(),
        sha256: digest.clone(),
        bytes: body.len(),
        entry: entry_no,
        encoding: decoded.encoding,
    };
    if !part.incomplete
        && let Ok(key) = identity
    {
        let seen = crate::representation::Representation::new(document.clone(), fields);
        a.response_representations
            .entry(key)
            .and_modify(|prior| prior.ambiguous |= !prior.equivalent(&seen))
            .or_insert(seen);
    }
    a.documents.insert(document);
    if part.incomplete {
        let note = part
            .notes
            .iter()
            .next()
            .map_or("Some analysis modules could not finish.", String::as_str);
        a.coverage.as_mut().unwrap().diagnose(
            &resource,
            Some(status),
            ty,
            "Partially analyzed body",
            note,
        );
    }
    for mut issue in part.issues {
        issue.url = Some(resource.clone());
        issue.evidence = format!(
            "{} · {} · SHA-256 {} · {}",
            resource, ty, digest, issue.evidence
        );
        a.capture_issue(issue);
    }
    for mut edge in part.edges {
        edge.relation = format!("{} · in {resource}", edge.relation);
        a.edges.insert(edge);
    }
    a.facts.extend(part.facts);
    for (category, count) in part.credential_observations {
        *a.credential_observations.entry(category).or_default() += count;
    }
    a.merge_runs(&part.rule_runs);
    a.incomplete |= part.incomplete;
    a.notes.extend(part.notes);
    outcome(
        a,
        if part.incomplete {
            "Partially analyzed body"
        } else {
            "Analyzed body"
        },
        part.incomplete,
    );
}
