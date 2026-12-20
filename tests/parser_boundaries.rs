//! In-memory parser contracts. The URLs label generated records only.
use base64::{Engine, engine::general_purpose::STANDARD};
use fieldglass::{
    analyze::with_options,
    model::{Analysis, hash},
    profile::{Profile, ScanOptions},
    rules::Pack,
};
use flate2::{Compression, write::ZlibEncoder};
use serde_json::{Value, json};
use std::{io::Write, sync::atomic::AtomicBool};

const LIMIT: usize = 1 << 20;
const PRIVATE: &str = "private-demo-note";

fn parse(kind: &str, fixture: &str) -> Analysis {
    let opts = ScanOptions {
        profile: Profile::MaximumQuality,
        body_mib: 1,
        ..Default::default()
    };
    let result = with_options(
        "fixture",
        kind,
        fixture,
        &Pack::default(),
        &opts,
        &AtomicBool::new(false),
    );
    assert!(!serde_json::to_string(&result).unwrap().contains(PRIVATE));
    result
}

fn entry(path: &str, mime: &str, text: &str) -> Value {
    json!({
        "request":{"method":"GET", "url":format!("https://docs.invalid/{path}?page=2&note={PRIVATE}"), "headers":[]},
        "response":{"status":200, "headers":[], "content":{"mimeType":mime,"text":text}}
    })
}
fn header(row: &mut Value, name: &str, value: &str) {
    row["response"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":name,"value":value}));
}
fn bytes(path: &str, mime: &str, encoding: &str, data: &[u8]) -> Value {
    let mut row = entry(path, mime, &STANDARD.encode(data));
    row["response"]["content"]["encoding"] = json!("base64");
    header(&mut row, "Content-Encoding", encoding);
    row
}
fn har(entries: Vec<Value>) -> Analysis {
    parse("HAR", &json!({"log":{"entries":entries}}).to_string())
}
fn wire(headers: &str, data: &[u8]) -> Analysis {
    let mut raw =
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}\r\n").into_bytes();
    raw.extend_from_slice(data);
    let xml = format!(
        "<items><item><url>https://docs.invalid/board?note={PRIVATE}</url><method>GET</method><response base64='true'>{}</response></item></items>",
        STANDARD.encode(raw)
    );
    parse("XML", &xml)
}
fn compressed(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}
fn rejected_body(a: &Analysis, reason: &str) {
    let c = a.coverage.as_ref().unwrap();
    assert_eq!((c.imported, c.analyzed, c.failed, c.skipped), (1, 1, 0, 0));
    assert!(c.enumerated && a.incomplete);
    assert!(a.documents.is_empty());
    assert_eq!(c.bodies.len(), 1);
    assert_eq!(c.bodies.get(reason), Some(&1));
    assert_eq!(c.diagnostics.len(), 1);
    assert_eq!(c.diagnostics[0].reason, reason);
    assert!(!c.diagnostics[0].recovery.is_empty());
}

#[test]
fn recorded_compression_and_browser_decoded_bytes_give_the_same_document() {
    let data = br#"{"count":3}"#;
    let compressed_once = compressed(data);
    let a = har(vec![
        bytes("zlib", "application/json", "deflate", &compressed_once),
        bytes(
            "zstd",
            "application/json",
            "zstd",
            &zstd::encode_all(&data[..], 1).unwrap(),
        ),
        bytes("already-decoded", "application/json", "deflate", data),
        bytes(
            "layered",
            "application/json",
            "deflate, deflate",
            &compressed(&compressed_once),
        ),
    ]);
    assert!(!a.incomplete);
    assert_eq!(a.documents.len(), 4);
    for doc in &a.documents {
        assert_eq!(doc.sha256, hash(data));
        assert_eq!(doc.bytes, data.len());
        assert_eq!(doc.encoding.contains("decompression"), doc.entry != 3);
    }
    let mut trailing = compressed_once;
    trailing.extend_from_slice(b"extra");
    rejected_body(
        &wire("Content-Encoding: deflate\r\n", &trailing),
        "Malformed compressed response",
    );
}

#[test]
fn malformed_or_ambiguous_encodings_do_not_produce_documents() {
    let mut malformed = entry("bad", "application/json", "a!");
    malformed["response"]["content"]["encoding"] = json!("base64");
    let mut unknown = entry("unknown", "application/json", "{}");
    unknown["response"]["content"]["encoding"] = json!("not-a-har-encoding");
    for (row, reason) in [
        (malformed, "Malformed base64"),
        (unknown, "Unsupported content encoding"),
        (
            bytes("binary", "application/json", "br", &[0x81, 0x92]),
            "Ambiguous binary HAR body with HTTP encoding",
        ),
        (
            bytes(
                "invalid",
                "application/json; charset=utf-8",
                "identity",
                &[0x81],
            ),
            "Malformed text encoding",
        ),
        (
            bytes(
                "charset",
                "application/json; charset=x-unknown-fixture",
                "identity",
                b"{}",
            ),
            "Unsupported text encoding",
        ),
    ] {
        rejected_body(&har(vec![row]), reason);
    }
    for coding in ["unknown", "deflate, deflate, deflate, deflate, deflate"] {
        rejected_body(
            &wire(&format!("Content-Encoding: {coding}\r\n"), b"{}"),
            "Unsupported content encoding",
        );
    }
}

#[test]
fn transfer_framing_must_be_complete_and_end_at_the_last_trailer() {
    let chunked = "Transfer-Encoding: chunked\r\n";
    let good = b"1;part=first\r\n{\r\n1\r\n}\r\n0\r\nX-Note: private-demo-note\r\n\r\n";
    let a = wire(chunked, good);
    assert!(!a.incomplete);
    assert_eq!(a.documents.first().unwrap().sha256, hash(b"{}"));
    for (headers, body) in [
        (chunked, &b"2\r\n{}\r\n0\r\nmissing-colon\r\n\r\n"[..]),
        (chunked, b"2\r\n{}\r\n0\r\n\r\nextra"),
        ("Transfer-Encoding: chunked\r\nContent-Length: 2\r\n", good),
        ("Content-Length: 5\r\n", b"{}"),
        ("Transfer-Encoding: other\r\n", b"{}"),
    ] {
        rejected_body(
            &wire(headers, body),
            "Malformed or incomplete response framing",
        );
    }
}

#[test]
fn byte_limit_is_inclusive_and_applies_after_decompression_and_transcoding() {
    // A small document padded only with trailing JSON whitespace.
    let mut padded = vec![b' '; LIMIT];
    padded[..2].copy_from_slice(b"{}");
    let coding = "Content-Encoding: deflate\r\n";
    let exact = wire(coding, &compressed(&padded));
    assert!(!exact.incomplete);
    assert_eq!(exact.documents.first().unwrap().bytes, LIMIT);
    padded.push(b' ');
    rejected_body(&wire(coding, &compressed(&padded)), "Body budget exceeded");
    rejected_body(&wire("", &padded), "Body budget exceeded");
    let mut chunk = format!("{:x}\r\n", padded.len()).into_bytes();
    chunk.extend_from_slice(&padded);
    chunk.extend_from_slice(b"\r\n0\r\n\r\n");
    rejected_body(
        &wire("Transfer-Encoding: chunked\r\n", &chunk),
        "Body budget exceeded",
    );
    let mut text = vec![0xe9; LIMIT / 2 + 2];
    text[0] = b'"';
    *text.last_mut().unwrap() = b'"';
    rejected_body(
        &har(vec![bytes(
            "text",
            "application/json; charset=windows-1252",
            "identity",
            &text,
        )]),
        "Body budget exceeded",
    );
}

#[test]
fn incomplete_and_ambiguous_body_fields_do_not_hide_later_records() {
    let mut wrong_type = entry("wrong", "application/json", "{}");
    wrong_type["response"]["content"]["text"] = json!([PRIVATE]);
    let mut missing_bytes = entry("short", "application/json", "{}");
    missing_bytes["response"]["content"]["size"] = json!(3);
    let mut conflict = entry("conflict", "application/json", "{}");
    header(&mut conflict, "Content-Type", "text/xml");
    let rows = vec![
        wrong_type,
        missing_bytes,
        conflict,
        entry("complete", "application/json", "[]"),
    ];
    let a = har(rows.clone());
    assert_eq!(
        serde_json::to_vec(&a).unwrap(),
        serde_json::to_vec(&har(rows)).unwrap()
    );
    let c = a.coverage.unwrap();
    assert!(a.incomplete && c.enumerated);
    assert_eq!((c.imported, c.analyzed, c.diagnostics.len()), (4, 4, 3));
    assert_eq!(a.documents.len(), 1);
    assert_eq!(a.documents.first().unwrap().entry, 4);
    for reason in [
        "Malformed body field",
        "Body shorter than declared",
        "Conflicting content types",
        "Analyzed body",
    ] {
        assert_eq!(c.bodies.get(reason), Some(&1));
    }
}

#[test]
fn reliable_signatures_recover_missing_media_but_cannot_override_a_declared_type() {
    let a = har(vec![
        entry("xml", "unknown/unknown", "<?xml version='1.0'?><board/>"),
        entry("json", "", " [1,2] "),
        entry("broken", "", "{"),
        entry("plain", "", "private-demo-note"),
        entry("binary", "application/octet-stream", "{}"),
    ]);
    let c = a.coverage.unwrap();
    assert!(a.incomplete && c.enumerated);
    assert_eq!(c.modules["MIME signature inference"], 2);
    assert_eq!(c.bodies["Unsupported content type"], 3);
    assert_eq!(a.documents.len(), 2);
    assert!(a.documents.iter().any(|d| d.entry == 1 && d.kind == "XML"));
    assert!(a.documents.iter().any(|d| d.entry == 2 && d.kind == "JSON"));
}

#[test]
fn valid_json_scalar_roots_are_complete_and_values_stay_private() {
    let entries = ["null", "false", "1", r#""private-demo-note""#, "[]", "{}"]
        .into_iter()
        .enumerate()
        .map(|(index, body)| entry(&format!("root-{index}"), "application/vnd.board+json", body))
        .collect();
    let a = har(entries);
    assert!(!a.incomplete);
    assert_eq!(a.documents.len(), 6);
    assert_eq!(a.coverage.unwrap().bodies["Analyzed body"], 6);
}

#[test]
fn relative_html_references_respect_a_base_and_do_not_keep_query_values() {
    let document = r#"<html><head><base href="/assets/"><link rel="stylesheet" href="board.css?note=private-demo-note"></head>
        <body><form><button>OK</button></form><iframe src="card"></iframe>
        <style>body{background:url("tile.png?note=private-demo-note")}</style></body></html>"#;
    let a = har(vec![entry("page", "text/html", document)]);
    assert!(!a.incomplete);
    for path in ["assets/board.css", "assets/card", "page"] {
        assert!(
            a.edges
                .iter()
                .any(|e| e.route == format!("https://docs.invalid/{path}"))
        );
    }
    assert!(a.edges.iter().any(|e| e.route.ends_with("/tile.png")));
    assert!(a.facts.iter().any(
        |(_, relation, dest)| relation == "Form action" && dest == "https://docs.invalid/page"
    ));
}

#[test]
fn unsupported_inline_syntax_keeps_the_parent_as_partial_and_css_depth_is_bounded() {
    let css = format!("body{{width:{}1px{}}}", "(".repeat(50), ")".repeat(50));
    let markup = format!("<html><style>{css}</style><script>const x = ;</script></html>");
    let a = har(vec![entry("page", "text/html", &markup)]);
    let c = a.coverage.unwrap();
    assert!(a.incomplete && c.enumerated);
    assert_eq!(a.documents.len(), 1);
    assert_eq!(c.bodies["Partially analyzed body"], 1);
    assert!(a.notes.iter().any(|n| n.contains("inline stylesheet")));
    assert!(a.notes.iter().any(|n| n.contains("Inline script")));
    rejected_body(
        &har(vec![entry("css", "text/css", &css)]),
        "Malformed structured content",
    );
}

#[test]
fn head_and_redirect_metadata_keep_bodies_inapplicable() {
    let mut head = entry("head", "application/json", "private-demo-note");
    head["request"]["method"] = json!("HEAD");
    let mut redirect = entry("move", "application/json", "private-demo-note");
    redirect["response"]["status"] = json!(302);
    header(&mut redirect, "Location", "/one");
    redirect["response"]["redirectURL"] = json!("/two");
    let a = har(vec![head, redirect]);
    let c = a.coverage.unwrap();
    assert!(a.incomplete && c.enumerated);
    assert_eq!(c.bodies["Body not applicable"], 1);
    assert_eq!(c.bodies["Redirect response"], 1);
    assert!(a.documents.is_empty());
    assert!(a.notes.iter().any(|n| n.contains("Conflicting redirect")));
}
