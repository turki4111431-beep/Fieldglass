use fieldglass::{
    analyze::artifact,
    model::{Analysis, Snapshot},
    rules::Pack,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufWriter, Write},
};
fn analyze(text: &str) -> Analysis {
    artifact("input.har", "HAR", text, &Pack::default())
}
fn record(path: &str, status: u16, headers: Value) -> Value {
    json!({"request":{"url":format!("https://owned.example/{path}"),"method":"GET"},
    "response":{"status":status,"headers":headers}})
}
#[test]
fn every_capture_item_has_one_outcome_and_bad_entries_cannot_hide_later_entries() {
    let normal = record("same", 200, json!([]));
    let cases = json!({"log":{"entries":[normal,normal,null,{"request":{"url":"data:text/plain,hello","method":"GET"}},
       record("broken",0,json!([])),record("bad-header",200,json!([{"name":"Content-Type","value":"text/html"},{"bad":true}])),
       record("no-header",200,Value::Null),record("very/last",503,json!([]))]}});
    let a = analyze(&cases.to_string());
    let c = a.coverage.unwrap();
    assert_eq!(
        (c.imported, c.analyzed, c.skipped, c.failed, c.enumerated),
        (8, 3, 1, 4, true)
    );
    assert_eq!(c.reasons.values().sum::<u64>(), 5);
    assert_eq!(a.issues.len(), 1);
    assert!(a.issues.first().unwrap().evidence.contains("very/last"));
    assert_eq!(a.issues.first().unwrap().severity, "Info");
}
#[test]
fn structurally_incomplete_json_preserves_only_verified_prefix_and_hides_private_input() {
    let entry = record("before", 502, json!([]));
    for s in [
        format!(r#"{{"log":{{"entries":[{entry},"#),
        format!(r#"{{"log":{{"entries":[{entry}]}}}} trailing-private"#),
    ] {
        let a = analyze(&s);
        let c = a.coverage.as_ref().unwrap();
        assert!(a.incomplete && !c.enumerated);
        assert_eq!((c.imported, c.analyzed, a.issues.len()), (1, 1, 1));
        assert!(
            !serde_json::to_string(&a)
                .unwrap()
                .contains("trailing-private")
        );
    }
    for text in [
        "{}",
        "[]",
        "null",
        r#"{"log":{"entries":{}}}"#,
        r#"{"log":{"entries":[],"entries":[]}}"#,
    ] {
        assert!(analyze(text).incomplete, "{text}");
    }
    let c = analyze(r#"{"log":{"entries":[]}}"#).coverage.unwrap();
    assert!(c.enumerated && c.imported == 0);
}
#[test]
fn har_size_boundary_applies_to_file_and_folder_import() {
    use fieldglass::scope::{authorize, authorize_file, open_file};
    let tmp = tempfile::tempdir().unwrap();
    let root = authorize(tmp.path()).unwrap();
    let path = root.join("capture.HaR");
    let limit = 1_u64 << 30;
    let file = fs::File::create(&path).unwrap();
    file.set_len(limit).unwrap();
    drop(file);
    assert_eq!(authorize_file(&path).unwrap(), path);
    assert!(open_file(&root, &path).is_ok());
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(limit + 1)
        .unwrap();
    assert!(
        authorize_file(&path)
            .unwrap_err()
            .to_string()
            .contains("1024 MiB")
    );
    assert!(open_file(&root, &path).is_err());
}
#[test]
fn large_har_survives_import_cache_reopen_and_report() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("audit.sqlite")).unwrap();
    let path = tmp.path().join("large.HAR");
    let mut w = BufWriter::new(fs::File::create(&path).unwrap());
    w.write_all(b"\xef\xbb\xbf{\"log\":{\"entries\":[").unwrap();
    let normal = record("same", 200, json!([])).to_string();
    for _ in 0..60_000 {
        write!(w, "{normal},").unwrap();
    }
    // One 32 MiB response body. Its bytes are outside the evidence contract.
    write!(w, r#"{{"response":{{"content":{{"text":""#).unwrap();
    let block = vec![b'x'; 65536];
    for _ in 0..512 {
        w.write_all(&block).unwrap();
    }
    w.write_all(br#""},"status":200,"headers":[]},"request":{"method":"POST","url":"https://owned.example/big"}},"#).unwrap();
    write!(w, "{}]}}}}", record("tail", 503, json!([]))).unwrap();
    w.flush().unwrap();
    drop(w);
    let id = db.permit_file(&path).unwrap();
    let first = db.scan(id).unwrap();
    let warm = db.scan(id).unwrap();
    let run = &db.history(id).unwrap()[0];
    let saved = db.snapshot(id, run.id).unwrap();
    assert_eq!(warm.cached, 1);
    assert_eq!(first.status(), "Supported checks completed");
    let c = saved.assets[0].result.coverage.as_ref().unwrap();
    assert_eq!(
        (c.imported, c.analyzed, c.failed, c.skipped),
        (60002, 60002, 0, 0)
    );
    assert_eq!(saved.route_count(), 3);
    assert!(fieldglass::report::html("test", run, &saved).contains("60002 analyzed"));
}
#[test]
fn malformed_artifacts_and_legacy_snapshots_cannot_look_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("audit.db")).unwrap();
    let path = tmp.path().join("broken.har");
    fs::write(&path, "{").unwrap();
    let id = db.permit_file(&path).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.status(), "Incomplete analysis");
    let html = fieldglass::report::html("test", &db.history(id).unwrap()[0], &s);
    assert!(html.contains("unread remainder unknown") && html.contains("Incomplete analysis"));
    let mut old = serde_json::to_value(&s).unwrap();
    old.as_object_mut().unwrap().remove("audit_version");
    old["assets"][0]["result"]
        .as_object_mut()
        .unwrap()
        .remove("coverage");
    let legacy: Snapshot = serde_json::from_value(old).unwrap();
    assert_eq!(legacy.status(), "Historical coverage unavailable");
    assert!(legacy.request_summary().unwrap().contains("unavailable"));
}
#[test]
fn burp_counts_invalid_records_and_handles_long_headers() {
    let padding = "a".repeat(70_000);
    let xml = format!(
        r#"<items><item/><item><url>https://owned.example/a</url></item><item><url>https://owned.example/b</url><response base64="true">?</response></item><item><url>https://owned.example/c</url><response><![CDATA[HTTP/1.1 503 Error
X-Padding: {padding}

]]></response></item></items>"#
    );
    let a = artifact("input.xml", "XML", &xml, &Pack::default());
    let c = a.coverage.unwrap();
    assert_eq!((c.imported, c.analyzed, c.failed, c.skipped), (4, 1, 2, 1));
    assert_eq!(a.issues.len(), 1);
}
#[tokio::test]
async fn failed_network_request_persists_diagnostic_without_inventing_response() {
    let t = tempfile::tempdir().unwrap();
    let db = Store::init(t.path().join("net.db")).unwrap();
    let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url =
        fieldglass::website::page_url(&format!("http://{}/", s.local_addr().unwrap())).unwrap();
    let server = std::thread::spawn(move || {
        drop(s.accept().unwrap());
    });
    let id = fieldglass::website::review(db.clone(), url).await.unwrap();
    server.join().unwrap();
    let snap = db.snapshot(id, db.history(id).unwrap()[0].id).unwrap();
    assert_eq!(snap.status(), "Incomplete analysis");
    assert!(snap.findings().is_empty());
    let c = snap.assets[0].result.coverage.as_ref().unwrap();
    assert_eq!((c.imported, c.analyzed, c.failed), (1, 0, 1));
}

#[test]
fn incomplete_scan_and_recovery_do_not_invent_history_changes() {
    let t = tempfile::tempdir().unwrap();
    let db = Store::init(t.path().join("workspace.db")).unwrap();
    let p = t.path().join("flow.har");
    let good = json!({"log":{"entries":[record("error",500,json!([]))]}}).to_string();
    fs::write(&p, &good).unwrap();
    let id = db.permit_file(&p).unwrap();
    db.scan(id).unwrap();
    fs::write(&p, b"{").unwrap();
    let partial = db.scan(id).unwrap();
    assert!(partial.removed.is_empty() && partial.comparison_note.is_some());
    assert_eq!(
        db.history(id).unwrap()[0].coverage_status,
        "Incomplete analysis"
    );
    fs::write(&p, good).unwrap();
    let recovered = db.scan(id).unwrap();
    assert!(recovered.added.is_empty() && recovered.comparison_note.is_some());
    let rid = db.history(id).unwrap()[0].id;
    db.revoke(id).unwrap();
    assert!(db.history(id).is_err() && db.snapshot(id, rid).is_err());
}
#[test]
fn unsupported_schema_reference_and_dependency_versions_are_visible() {
    for (kind, v) in [
        (
            "JSON",
            json!({"openapi":"3.0.0","paths":{"/a":{"$ref":"https://owned.example/a"}}}),
        ),
        (
            "JSON",
            json!({"openapi":"3.1.0","paths":{"/a":{"$ref":"#/paths/~1a"}}}),
        ),
        (
            "NPM",
            json!({"dependencies":{"local":{"version":"file:../a"},"missing":{}}}),
        ),
    ] {
        let a = artifact("input", kind, &v.to_string(), &Pack::default());
        assert!(a.incomplete && !a.notes.is_empty() && a.issues.is_empty());
    }
    let data: Vec<Value> = serde_json::from_str(include_str!("../data/advisories.json")).unwrap();
    assert_eq!(fieldglass::imports::advisory_count(), data.len());
}
#[test]
fn utf8_errors_in_ignored_bodies_never_report_a_complete_capture() {
    let t = tempfile::tempdir().unwrap();
    let db = Store::init(t.path().join("bad.db")).unwrap();
    let path = t.path().join("bad.har");
    let mut data = br#"{"log":{"entries":[]},"body":""#.to_vec();
    data.push(255);
    data.extend_from_slice(b"\"}");
    fs::write(&path, data).unwrap();
    let id = db.permit_file(&path).unwrap();
    let snap = db.scan(id).unwrap();
    let a = &snap.assets[0].result;
    assert!(a.incomplete && !a.coverage.as_ref().unwrap().enumerated);
}

#[test]
fn multibyte_text_crossing_hash_buffers_and_long_urls_preserve_the_ending_request() {
    let t = tempfile::tempdir().unwrap();
    let db = Store::init(t.path().join("large.db")).unwrap();
    let p = t.path().join("utf8.har");
    let prefix = r#"{"padding":""#;
    let pad = "a".repeat(65538 - prefix.len());
    let entry = record(&"segment/".repeat(700), 503, json!([]));
    let data = format!(r#"{prefix}{pad}🟢","log":{{"entries":[{entry}]}}}}"#);
    fs::write(&p, data).unwrap();
    let id = db.permit_file(&p).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!(s.status(), "Supported checks completed");
    assert_eq!(s.findings().len(), 1);
    assert_eq!(s.assets[0].result.coverage.as_ref().unwrap().analyzed, 1);
}

#[test]
fn json_named_capture_uses_the_same_rules_and_ignores_body_secrets() {
    let mut row = record("last", 502, json!([]));
    row["response"]["content"] = json!({"text":format!("ghp_{}","Z".repeat(36))});
    let capture = json!({"log":{"entries":[row,record("invalid",200,json!([false]))]}});
    let normal = analyze(&capture.to_string());
    let renamed = artifact(
        "capture.json",
        "JSON",
        &capture.to_string(),
        &Pack::default(),
    );
    assert_eq!(normal.coverage, renamed.coverage);
    assert_eq!(normal.issues, renamed.issues);
    assert_eq!(renamed.issues.len(), 1);
}

#[test]
fn sample_button_leaves_unrelated_files_in_the_existing_sample_folder() {
    let t = tempfile::tempdir().unwrap();
    let original = fieldglass::example::create(t.path()).unwrap();
    fs::write(original.join("personal.ts"), "fetch('/private')").unwrap();
    let clean = fieldglass::example::create(t.path()).unwrap();
    assert_ne!(original, clean);
    assert_eq!(clean.read_dir().unwrap().count(), 7);
    assert!(original.join("personal.ts").exists());
    assert_eq!(clean, fieldglass::example::create(t.path()).unwrap());
}
