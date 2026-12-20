//! Offline intake controls. HAR, XML and source strings here are data only.
use anyhow::Result;
use fieldglass::{
    analyze::{artifact, kind, with_options},
    imports,
    model::Analysis,
    profile::ScanOptions,
    rules::Pack,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, sync::atomic::AtomicBool};

const NOTE: &str = "museum-draft";

fn inspect(name: &str, input: &str) -> Analysis {
    let a = artifact(name, kind(name).unwrap(), input, &Pack::default());
    assert!(!serde_json::to_string(&a).unwrap().contains(NOTE), "{name}");
    a
}

fn has_fact(a: &Analysis, relation: &str, value: &str) -> bool {
    a.facts.iter().any(|(_, r, v)| r == relation && v == value)
}

#[test]
fn dispatch_handles_document_types_and_declines_unrecognized_files() {
    for name in ["sample.PEM", "fixture.key", "local.env"] {
        assert_eq!(kind(name), Some("TEXT"));
        assert!(inspect(name, NOTE).issues.is_empty());
    }
    assert!(kind("catalog").is_none());
    assert!(kind("catalog.bin").is_none());
    let toml = inspect(
        "catalog.TOML",
        r#"[collection]
title="museum-draft""#,
    );
    assert!(has_fact(&toml, "TOML root type", "table"));
    assert!(!toml.incomplete && toml.issues.is_empty());
    assert!(inspect("catalog.toml", "[museum-draft").incomplete);
    let xml = inspect(
        "page.xml",
        r#"<html xmlns="http://www.w3.org/1999/xhtml"><body><p>museum-draft</p></body></html>"#,
    );
    assert!(!xml.incomplete && xml.issues.is_empty());
    assert!(!has_fact(&xml, "XML applicability", "Generic XML document"));
}

#[test]
fn log_counts_omit_free_text_and_separate_unknown_from_invalid_records() {
    let logs = inspect(
        "events.ndjson",
        r#"
        {"level":"FATAL","note":"museum-draft"}
        {"level":"warn"}
        {"level":"WARNING"}
        {"level":"museum-draft"}
        {"level":1}
        {}
        []
        museum-draft
    "#,
    );
    assert!(logs.incomplete);
    for (level, total) in [
        ("Valid records", "6"),
        ("fatal", "1"),
        ("warning", "2"),
        ("other", "3"),
    ] {
        assert!(has_fact(&logs, level, total), "{level}");
    }
    assert!(logs.issues.is_empty());
}

#[test]
fn malformed_inventory_rows_never_erase_valid_declarations_or_echo_rejected_values() {
    let npm = inspect(
        "package.json",
        r#"{
        "dependencies":{"paper":"file:museum-draft","museum-draft invalid":"1"},
        "optionalDependencies":{"museum-draft":true},
        "peerDependencies":{"ink":"^2.0.0"}
    }"#,
    );
    assert!(npm.incomplete && npm.issues.is_empty());
    assert!(has_fact(&npm, "dependencies", "paper"));
    assert!(has_fact(&npm, "peerDependencies", "ink"));
    let cargo = inspect(
        "Cargo.lock",
        r#"
        [[package]]
        name = "museum-draft invalid"
        version = "1.0.0"
        [[package]]
        name = "drawing"
        version = "museum-draft"
        [[package]]
        name = "palette"
        version = "2.0.0"
    "#,
    );
    assert!(cargo.incomplete && cargo.issues.is_empty());
    assert!(has_fact(&cargo, "Resolved package", "palette @ 2.0.0"));
    for (name, input) in [
        ("package.json", "[]"),
        ("package.json", r#"{"dependencies":["museum-draft"]}"#),
        ("Cargo.lock", "version=3"),
        ("npm-shrinkwrap.json", r#"{"note":"museum-draft"}"#),
    ] {
        let rejected = inspect(name, input);
        assert!(rejected.incomplete && rejected.issues.is_empty() && rejected.documents.is_empty());
    }
}

#[test]
fn nested_and_linked_inventory_records_count_only_resolved_packages() {
    let legacy = inspect(
        "package-lock.json",
        r#"{"dependencies":{
        "paintbox":{"version":"1.0.0","dependencies":{
            "paper":{"version":"2.0.3"},"unknown":{"version":"file:museum-draft"}
        }}
    }}"#,
    );
    assert!(legacy.incomplete && legacy.issues.is_empty());
    assert!(has_fact(&legacy, "Locked dependency", "paper @ 2.0.3"));
    assert!(has_fact(&legacy, "Locked dependency", "paintbox @ 1.0.0"));
    let modern = inspect(
        "npm-shrinkwrap.json",
        r#"{"packages":{
        "node_modules/museum-draft":{"link":true},
        "node_modules/paintbox/node_modules/paper":{"version":"2.0.3"}
    }}"#,
    );
    assert!(!modern.incomplete && modern.issues.is_empty());
    assert!(has_fact(&modern, "Locked dependency", "paper @ 2.0.3"));
}

#[test]
fn invalid_schema_rows_and_cycles_leave_only_supported_declarations() -> Result<()> {
    let mut a = Analysis::default();
    let schema = json!({"paths":{
        "x-comment":{"get":{}},
        "/bad-path":42,
        "/bad-op":{"get":"museum-draft"},
        "/loop":{"$ref":"#/paths/~1loop"},
        "/book":{"get":{"security":[{"sample":[]}],"parameters":[
            {"in":"query","name":NOTE},{"in":"path"},{"in":"header"},{"in":"cookie"},{"in":NOTE}
        ]}}
    }});
    imports::schema(&schema, &mut a)?;
    assert!(a.incomplete && a.issues.is_empty());
    assert_eq!(a.rule_runs["API-001"], 1);
    assert_eq!(a.edges.len(), 1);
    assert_eq!(a.edges.first().unwrap().route, "/book");
    for location in ["query", "path", "header", "cookie"] {
        assert!(has_fact(&a, "Parameter location", location));
    }
    assert!(!serde_json::to_string(&a)?.contains(NOTE));
    Ok(())
}

#[test]
fn map_keeps_the_correct_source_index_after_missing_or_malformed_entries() {
    let map = json!({"version":3,"sources":["museum-draft.js","broken.ts","catalog.js"],
        "sourcesContent":[null,"function (","fetch('/book?note=museum-draft')"]});
    let a = inspect("catalog.map", &map.to_string());
    assert!(a.incomplete && a.issues.is_empty());
    let edge = a.edges.first().unwrap();
    assert_eq!(edge.route, "/book");
    assert!(edge.relation.contains("[2]"));
    assert!(a.notes.iter().any(|n| n.contains("source 1")));
    for invalid in [
        r#"{"version":2,"sources":[]}"#,
        r#"{"version":3,"sources":null}"#,
    ] {
        assert!(inspect("bad.map", invalid).incomplete);
    }
}

#[test]
fn empty_pack_at_the_byte_limit_is_read_without_silently_truncating_larger_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("empty.json");
    assert!(Pack::read(&path).is_err());
    let mut bytes = br#"{"rules":[]}"#.to_vec();
    bytes.resize(128 * 1024, b' ');
    fs::write(&path, &bytes)?;
    assert!(Pack::read(&path)?.rules.is_empty());
    bytes.push(b' ');
    fs::write(&path, &bytes)?;
    assert!(Pack::read(&path).is_err());
    Ok(())
}

fn row(segment: &str) -> Value {
    json!({"request":{"url":format!("https://fixture.invalid/{segment}?note={NOTE}"),
        "method":"GET","headers":[{"name":"X-Example","value":NOTE}]},
        "response":{"status":204,"headers":[{"name":"X-Example","value":NOTE}]}})
}

fn check_counts(a: &Analysis, expected: (u64, u64, u64, u64)) {
    let c = a.coverage.as_ref().unwrap();
    assert!(c.enumerated);
    assert_eq!((c.imported, c.analyzed, c.failed, c.skipped), expected);
    assert_eq!(c.imported, c.analyzed + c.failed + c.skipped);
    assert_eq!(c.reasons.values().sum::<u64>(), c.skipped + c.failed);
    assert!(!serde_json::to_string(a).unwrap().contains(NOTE));
    assert!(a.issues.is_empty());
}

#[test]
fn streamed_and_decoded_har_preserve_record_counts_after_rejected_metadata() -> Result<()> {
    let mut entries = vec![row("book"); 7];
    entries[0]["request"]["url"] = json!("https://fixture.invalid\\museum-draft");
    entries[1]["request"]["url"] = json!("file:///museum-draft");
    entries[2]["request"]["method"] = json!("invalid method");
    entries[3]["response"]["status"] = json!(700);
    entries[4]["response"]["headers"][0]["name"] = json!("bad header");
    entries[5]["response"]["headers"] = json!(vec![json!({"name":"Vary","value":"Accept"}); 4097]);
    entries[6]["response"]["headers"] = json!([
        {"name":"Set-Cookie","value":"JSESSIONID=museum-draft; Secure; HttpOnly; SameSite=Strict"},
        {"name":"X-Example","value":NOTE}
    ]);
    let input = json!({"log":{"entries":entries}});
    let mut decoded = Analysis::default();
    imports::har(&input, &mut decoded)?;
    let streamed = inspect("case.har", &input.to_string());
    for result in [&decoded, &streamed] {
        check_counts(result, (7, 1, 5, 1));
        assert_eq!(result.rule_runs["SESSION-001"], 1);
        assert_eq!(
            result
                .coverage
                .as_ref()
                .unwrap()
                .preflight
                .as_ref()
                .unwrap()
                .entries,
            7
        );
    }
    assert!(imports::har(&json!({"log":{"entries":null}}), &mut Analysis::default()).is_err());
    Ok(())
}

#[test]
fn ambiguous_fields_and_oversized_scalars_do_not_hide_later_rows() {
    let ambiguous = r#"{"request":{"url":"https://fixture.invalid/record","method":"GET"},"response":{"status":204,"status":200,"headers":[]}}"#;
    let mut too_large = row("oversize");
    too_large["request"]["method"] = json!("A".repeat(1024 * 1024 + 1));
    let input = format!(
        r#"{{"log":{{"entries":[{ambiguous},{too_large},{}]}}}}"#,
        row("last")
    );
    let a = inspect("metadata.har", &input);
    check_counts(&a, (3, 1, 2, 0));
    assert!(a.edges.iter().any(|e| e.route.ends_with("/last")));
}

#[test]
fn observation_budget_reports_unprocessed_rows_without_losing_the_denominator() -> Result<()> {
    let entries = (0..80)
        .map(|n| row(&format!("book-{n}")))
        .collect::<Vec<_>>();
    let input = json!({"log":{"entries":entries}}).to_string();
    let options = ScanOptions {
        observations: 32,
        ..Default::default()
    };
    options.validate()?;
    let a = with_options(
        "budget.har",
        "HAR",
        &input,
        &Pack::default(),
        &options,
        &AtomicBool::new(false),
    );
    let c = a.coverage.as_ref().unwrap();
    assert!(c.analyzed > 0 && c.skipped > 0);
    check_counts(&a, (80, c.analyzed, 0, c.skipped));
    assert_eq!(c.reasons["Capture observation limit"], c.skipped);
    assert_eq!(c.preflight.as_ref().unwrap().entries, 80);
    Ok(())
}

#[test]
fn preflight_distinguishes_empty_recorded_text_from_absent_and_nonempty_text() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Store::init(dir.path().join("counts.db"))?;
    let file = dir.path().join("bodies.har");
    let mut entries = vec![row("plain"); 3];
    for entry in &mut entries {
        entry["response"]["status"] = json!(200);
    }
    entries[0]["response"]["content"] = json!({"text":""});
    entries[1]["response"]["content"] = json!({"text":"a"});
    let input = json!({"log":{"entries":entries}});
    fs::write(&file, input.to_string())?;
    let (preflight, complete) = db.capture_quality(&file)?;
    assert!(complete);
    assert_eq!(preflight.entries, 3);
    let streamed = inspect("bodies.har", &input.to_string());
    let mut decoded = Analysis::default();
    imports::har(&input, &mut decoded)?;
    for q in [
        &preflight,
        streamed
            .coverage
            .as_ref()
            .unwrap()
            .preflight
            .as_ref()
            .unwrap(),
        decoded
            .coverage
            .as_ref()
            .unwrap()
            .preflight
            .as_ref()
            .unwrap(),
    ] {
        assert_eq!(q.states.get("Empty recorded body"), Some(&1));
        assert_eq!(q.states.get("Body absent from capture"), Some(&1));
        assert_eq!(q.states.get("Body field present"), Some(&1));
    }
    Ok(())
}

#[test]
fn bom_and_truncated_utf8_preserve_completed_capture_prefixes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Store::init(dir.path().join("texts.db"))?;
    let file = dir.path().join("utf8.har");
    let bytes = format!("\u{feff}{}", json!({"log":{"entries":[row("valid")]}})).into_bytes();
    fs::write(&file, &bytes)?;
    let project = db.permit_file(&file)?;
    let (summary, complete) = db.capture_quality(&file)?;
    assert!(complete && summary.entries == 1);
    for suffix in [vec![0xe2, 0x82], vec![0xff; 70_000]] {
        let mut invalid = bytes.clone();
        invalid.extend(suffix);
        fs::write(&file, invalid)?;
        let (summary, complete) = db.capture_quality(&file)?;
        assert!(!complete);
        assert_eq!(summary.entries, 1);
        let s = db.scan(project)?;
        let a = &s.assets[0].result;
        let c = a.coverage.as_ref().unwrap();
        assert!(!c.enumerated && a.incomplete);
        assert_eq!((c.imported, c.analyzed), (1, 1));
    }
    Ok(())
}

fn burp_item(request: &str, response: &str) -> String {
    format!(
        "<item><url>https://fixture.invalid/book?note={NOTE}</url><method>GET</method><request><![CDATA[{request}]]></request><response><![CDATA[{response}]]></response></item>"
    )
}

#[test]
fn burp_separates_invalid_response_heads_from_unavailable_request_context() -> Result<()> {
    const OK_REQ: &str = "GET /book HTTP/1.1\n\n";
    const OK_RES: &str = "HTTP/1.1 204 Done\n\n";
    let mut xml = String::from("<items>");
    for bad in [
        "UNKNOWN 204 Done\n\n".to_owned(),
        "HTTP/1.1 700 Unknown\n\n".to_owned(),
        "HTTP/1.1 204 Done\nBad Header: museum-draft\n\n".to_owned(),
        format!("HTTP/1.1 204 Done\nVary: {}\n\n", "x".repeat(1024 * 1024)),
    ] {
        xml.push_str(&burp_item(OK_REQ, &bad));
    }
    for req in [
        "HEAD /book HTTP/1.1\n\n".to_owned(),
        "GET /book HTTP/1.1\nBad Header: museum-draft\n\n".to_owned(),
        "GET /book HTTP/1.1\nX-Example: museum-draft\n".to_owned(),
        format!(
            "GET /book HTTP/1.1\nX-Example: {}\n\n",
            "x".repeat(1024 * 1024)
        ),
    ] {
        xml.push_str(&burp_item(&req, OK_RES));
    }
    xml.push_str(&burp_item(OK_REQ, OK_RES));
    xml.push_str("</items>");
    let mut a = Analysis::default();
    imports::burp(&xml, &mut a)?;
    check_counts(&a, (9, 5, 4, 0));
    assert!(a.incomplete);
    assert_eq!(a.rule_runs["CACHE-001"], 1);
    assert!(imports::burp("<catalog/>", &mut Analysis::default()).is_err());
    let scoped = ScanOptions {
        origins: vec!["https://other.invalid".into()],
        ..Default::default()
    };
    let small = format!("<items>{}</items>", burp_item(OK_REQ, OK_RES));
    let outside = with_options(
        "history.xml",
        "XML",
        &small,
        &Pack::default(),
        &scoped,
        &AtomicBool::new(false),
    );
    check_counts(&outside, (1, 0, 0, 1));
    assert!(outside.rule_runs.is_empty());
    Ok(())
}
