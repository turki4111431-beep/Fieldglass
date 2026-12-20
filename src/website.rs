use crate::{
    headers::Check,
    imports,
    model::{Analysis, Asset, Coverage, Snapshot},
    privacy,
    store::Store,
};
use anyhow::{Context, Result, ensure};
use std::time::{Duration, Instant};
use url::Url;

pub fn page_url(input: &str) -> Result<Url> {
    let s = input.trim();
    ensure!(
        !s.is_empty()
            && s.len() <= 2048
            && !s.chars().any(|c| c.is_control() || c.is_whitespace())
            && !s.contains('\\'),
        "Enter one page URL, such as https://example.com/."
    );
    let expanded = if s.contains("://") {
        s.to_owned()
    } else {
        format!("https://{s}")
    };
    let mut u = Url::parse(&expanded).context("Enter a valid website address.")?;
    ensure!(
        matches!(u.scheme(), "http" | "https")
            && u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none(),
        "Use an HTTP or HTTPS page URL without a username or password."
    );
    u.set_fragment(None);
    u.set_query(None);
    Ok(u)
}

/// Called only after the operator explicitly authorizes the exact page.
pub async fn review(store: Store, page: Url) -> Result<i64> {
    let u = page_url(page.as_str())?;
    ensure!(
        crate::headers::loopback_origin(u.as_str()).is_some(),
        "Live validation requires a numeric loopback address on your controlled local server. Import an authorized HAR for external sites."
    );
    let start = Instant::now();
    let (id, reservation) = store.reserve_page(u.as_str())?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()?;
    let url = privacy::route(u.as_str()).context("Invalid page address")?;
    let reply = match client
        .head(u.clone())
        .header("accept", "text/html,application/xhtml+xml")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let message = if e.is_timeout() {
                "Request timed out"
            } else if e.is_connect() {
                "Connection or TLS negotiation failed"
            } else {
                "HTTP request or response failed"
            };
            let mut c = Coverage {
                imported: 1,
                enumerated: true,
                ..Default::default()
            };
            c.omitted(message, true);
            let result = Analysis {
                coverage: Some(c),
                incomplete: true,
                notes: [format!(
                    "{message}. No HTTP response was available for review."
                )]
                .into(),
                ..Default::default()
            };
            let mut snapshot = Snapshot {
                assets: vec![Asset {
                    path: url,
                    sha256: None,
                    kind: "HTTP".into(),
                    bytes: 0,
                    result,
                }],
                elapsed_us: start.elapsed().as_micros() as u64,
                ..Default::default()
            };
            store.finish_page(id, reservation, &mut snapshot, None)?;
            return Ok(id);
        }
    };
    let status = reply.status().as_u16();
    let mut fields = Vec::new();
    for key in [
        "content-type",
        "content-security-policy",
        "x-content-type-options",
        "strict-transport-security",
        "set-cookie",
    ] {
        for value in reply.headers().get_all(key) {
            fields.push((
                key.to_owned(),
                value.as_bytes().iter().map(|b| char::from(*b)).collect(),
            ));
        }
    }
    let mut result = Analysis {
        coverage: Some(Coverage {
            imported: 1,
            analyzed: 1,
            enumerated: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    imports::captured("HEAD", u.as_str(), status.into(), &fields, &mut result);
    let is_html = imports::document_response(&fields);
    let note = match status {
        300..=399 => "Redirect received. To review the destination, enter its URL separately.",
        401 | 403 => {
            "The server restricted access. Import an authorized HAR to review a signed-in session."
        }
        405 | 501 => {
            "The server does not support HEAD here. Import a HAR from a normal browser visit."
        }
        204..=206 => "This response has no complete HTML document to assess.",
        200..=299 if !is_html => {
            "The response did not identify an HTML document. HTML header checks were skipped."
        }
        200..=299 => {
            "Reviewed the HTML response headers for CSP, nosniff and explicit HSTS removal."
        }
        _ => "HTML header checks require a successful document response.",
    };
    result.notes.insert(format!("HTTP {status} · {note}"));
    result.incomplete = !(200..300).contains(&status) || matches!(status, 204..=206) || !is_html;
    let check = Check {
        origin: u.origin().ascii_serialization(),
        page: Some(url.clone()),
        status,
        analysis: result.clone(),
    };
    let mut snapshot = Snapshot {
        assets: vec![Asset {
            path: url,
            sha256: None,
            kind: "HTTP".into(),
            bytes: 0,
            result,
        }],
        parsed: 1,
        elapsed_us: start.elapsed().as_micros() as u64,
        ..Default::default()
    };
    store.finish_page(id, reservation, &mut snapshot, Some(&check))?;
    Ok(id)
}
