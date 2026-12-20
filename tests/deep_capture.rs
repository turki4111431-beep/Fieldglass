use base64::{Engine, engine::general_purpose::STANDARD};
use fieldglass::{
    analyze,
    model::Analysis,
    profile::{Profile, ScanOptions},
    rules::Pack,
};
use serde_json::{Value, json};
use std::{io::Write, sync::atomic::AtomicBool};

fn quality() -> ScanOptions {
    ScanOptions {
        profile: Profile::MaximumQuality,
        body_mib: 1,
        ..Default::default()
    }
}
fn analyze(kind: &str, s: &str) -> Analysis {
    analyze::with_options(
        "fixture",
        kind,
        s,
        &Pack::default(),
        &quality(),
        &AtomicBool::new(false),
    )
}

fn wire_body(body: &[u8], codec: &str) -> Vec<u8> {
    match codec {
        "gzip" => {
            let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            w.write_all(body).unwrap();
            w.finish().unwrap()
        }
        "deflate" => {
            let mut w = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            w.write_all(body).unwrap();
            w.finish().unwrap()
        }
        "br" => {
            let mut w = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 20);
            w.write_all(body).unwrap();
            w.into_inner()
        }
        "zstd" => zstd::encode_all(body, 1).unwrap(),
        _ => panic!("unknown fixture codec"),
    }
}

fn burp(encoding: &str, extra: &str, payload: &[u8], mime: &str) -> String {
    let request=STANDARD.encode(b"GET /api HTTP/1.1\r\nHost: fixture.invalid\r\nAuthorization: Bearer private-test-credential\r\n\r\n");
    let mut response=format!("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Encoding: {encoding}\r\nCache-Control: public\r\n{extra}\r\n").into_bytes();
    response.extend_from_slice(payload);
    format!(
        "<items burpVersion='fixture'><item><url>https://fixture.invalid/api</url><method>GET</method><request base64='true'>{request}</request><response base64='true'>{}</response></item></items>",
        STANDARD.encode(response)
    )
}

#[test]
fn wire_codecs_and_base64_capture_provenance() {
    let body = r#"{"message":"fixture"}"#.as_bytes();
    for codec in ["gzip", "deflate", "br", "zstd"] {
        let bytes = wire_body(body, codec);
        let markup = burp(
            codec,
            &format!("Content-Length: {}\r\n", bytes.len()),
            &bytes,
            "application/json",
        );
        let result = analyze("XML", &markup);
        assert!(!result.incomplete, "{codec}: {:?}", result.coverage);
        let doc = result.documents.iter().next().unwrap();
        assert_eq!(doc.bytes, body.len());
        assert!(doc.encoding.contains("decompression"));
        assert!(result.issues.iter().any(|i| i.rule == "CACHE-001"));
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-test-credential")
        );
    }
    let bytes = wire_body(body, "gzip");
    let mut row = entry(
        "compressed",
        200,
        "application/json",
        &STANDARD.encode(bytes),
    );
    row["response"]["content"]["encoding"] = json!("base64");
    row["response"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(header("Content-Encoding", "gzip"));
    let result = har(vec![row]);
    assert_eq!(result.coverage.unwrap().bodies["Analyzed body"], 1);
}

#[test]
fn wire_framing_and_charset_diagnostics_never_claim_a_complete_body() {
    let body = b"{\"text\":\"caf\xe9\"}";
    let chunked = [
        format!("{:x}\r\n", body.len()).into_bytes(),
        body.to_vec(),
        b"\r\n0\r\n\r\n".to_vec(),
    ]
    .concat();
    let ok = analyze(
        "XML",
        &burp(
            "identity",
            "Transfer-Encoding: chunked\r\n",
            &chunked,
            "application/json; charset=windows-1252",
        ),
    );
    assert_eq!(ok.documents.len(), 1);
    assert!(
        ok.documents
            .iter()
            .next()
            .unwrap()
            .encoding
            .contains("windows-1252")
    );
    let bad = analyze(
        "XML",
        &burp(
            "identity",
            "Transfer-Encoding: chunked\r\n",
            b"f\r\n{}",
            "application/json",
        ),
    );
    assert!(bad.documents.is_empty());
    assert_eq!(
        bad.coverage.unwrap().bodies["Malformed or incomplete response framing"],
        1
    );
    let mut truncated = wire_body(br#"{"message":"fixture"}"#, "deflate");
    truncated.pop();
    let bad = analyze("XML", &burp("deflate", "", &truncated, "application/json"));
    assert!(bad.documents.is_empty());
    assert_eq!(
        bad.coverage.unwrap().bodies["Malformed compressed response"],
        1
    );
    let inflated = wire_body(&vec![b'x'; 2 * 1024 * 1024], "gzip");
    let bad = analyze("XML", &burp("gzip", "", &inflated, "application/json"));
    assert!(bad.documents.is_empty());
    assert_eq!(bad.coverage.unwrap().bodies["Body budget exceeded"], 1);
}

fn header(name: &str, value: &str) -> Value {
    json!({"name":name,"value":value})
}
fn entry(name: &str, status: u16, ty: &str, text: &str) -> Value {
    json!({"request":{"url":format!("https://fixture.invalid/{name}"),"method":"GET","headers":[]},
        "response":{"status":status,"headers":[header("Content-Type",ty)],"content":{"mimeType":ty,"text":text}}})
}
fn har(entries: Vec<Value>) -> Analysis {
    analyze("HAR", &json!({"log":{"entries":entries}}).to_string())
}

#[test]
fn mime_css_and_security_observations_preserve_unique_references() {
    let mut js = entry("js", 200, "text/javascript", "let output=location.hash;");
    js["response"]["content"]["mimeType"] = json!("x-unknown");
    js["response"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(header("Content-Encoding", "gzip"));
    let css = entry(
        "theme.css",
        200,
        "text/css",
        "/* url(http://ignored.invalid/a) */ @import 'http://asset.invalid/ui.css'; div{background:url(/image.svg)}",
    );
    let mut html = entry(
        "index",
        200,
        "text/html",
        "<html><script src='http://asset.invalid/app.js'></script></html>",
    );
    html["response"]["headers"].as_array_mut().unwrap().extend([
        header(
            "Content-Security-Policy",
            "default-src 'self'; script-src *",
        ),
        header("Set-Cookie", "JSESSIONID=private-test-cookie; Path=/"),
        header("X-Content-Type-Options", "nosniff"),
    ]);
    let mut guarded = html.clone();
    guarded["request"]["url"] = json!("https://fixture.invalid/guarded");
    guarded["response"]["headers"]
        .as_array_mut()
        .unwrap()
        .extend([header("Content-Security-Policy", "script-src 'none'")]);
    let mut conflict = js.clone();
    conflict["response"]["content"]["mimeType"] = json!("text/html");
    let result = har(vec![js, css, html.clone(), html, guarded, conflict]);
    let counts = result.coverage.as_ref().unwrap();
    assert_eq!(counts.bodies["Analyzed body"], 5);
    assert_eq!(counts.bodies["Conflicting content types"], 1);
    assert_eq!(counts.modules["MIME placeholder recovery"], 1);
    let csp = result.issues.iter().find(|i| i.rule == "CSP-001").unwrap();
    assert_eq!(
        result.issues.iter().filter(|i| i.rule == "CSP-001").count(),
        1
    );
    let snapshot = fieldglass::model::Snapshot {
        assets: vec![fieldglass::model::Asset {
            sha256: None,
            path: "fixture.har".into(),
            kind: "HAR".into(),
            bytes: 0,
            result: result.clone(),
        }],
        ..Default::default()
    };
    assert!(
        snapshot
            .details(&snapshot.assets[0], csp)
            .iter()
            .any(|(k, v)| *k == "Capture evidence" && v.contains("3–4"))
    );
    assert!(result.issues.iter().any(|i| i.rule == "SESSION-001"));
    assert!(
        result
            .edges
            .iter()
            .any(|e| e.route == "http://asset.invalid/ui.css")
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("private-test-cookie")
    );
}

#[test]
fn cache_recovers_only_a_prior_public_exact_representation() {
    let mut a = entry("public", 200, "application/json", "{}");
    a["response"]["headers"].as_array_mut().unwrap().extend([
        header("ETag", "\"version\""),
        header("Cache-Control", "public"),
    ]);
    let mut b = entry("public", 304, "application/json", "");
    b["response"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(header("ETag", "\"version\""));
    let mut wrong = b.clone();
    wrong["request"]["url"] = json!("https://fixture.invalid/public?variant=other");
    let mut tainted = b.clone();
    tainted["request"]["headers"] = json!([header("Cookie", "private-fixture")]);
    let out = har(vec![a, b, wrong, tainted]);
    let coverage = out.coverage.unwrap();
    assert_eq!(coverage.bodies["Recovered cached representation"], 1);
    assert_eq!(coverage.bodies["Cached representation unavailable"], 2);
    assert_eq!(out.documents.len(), 2);
    assert!(
        out.documents
            .iter()
            .any(|d| d.entry == 2 && d.encoding.contains("entry 1"))
    );
}

#[test]
fn known_json_prefix_and_deep_source_are_processed_with_original_provenance() {
    let body = ")]}'\n{\"example\":true}";
    let mut unknown = entry("no-content-type", 200, "", "<html><p>sample</p></html>");
    unknown["response"]["headers"] = json!([]);
    let code = format!(
        "{}box.innerHTML=location.hash;{}",
        "{".repeat(360),
        "}".repeat(360)
    );
    let result = har(vec![
        entry("prefixed", 200, "application/json", body),
        entry("nested-script", 200, "application/javascript", &code),
        unknown,
    ]);
    let c = result.coverage.as_ref().unwrap();
    assert_eq!(c.bodies["Analyzed body"], 3);
    assert_eq!(c.modules["Recognized JSON response prefix"], 1);
    assert_eq!(c.modules["MIME signature inference"], 1);
    assert!(result.issues.iter().any(|i| i.rule == "DOM-001"));
    assert_eq!(
        result
            .documents
            .iter()
            .find(|d| d.entry == 1)
            .unwrap()
            .sha256,
        fieldglass::model::hash(body.as_bytes())
    );
}
