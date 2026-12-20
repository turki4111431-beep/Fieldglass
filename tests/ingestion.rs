use fieldglass::{
    analyze::{artifact, kind},
    profile::{Profile, ScanOptions},
    rules::Pack,
    store::Store,
};
use serde_json::json;
use std::fs;

#[test]
fn standalone_and_captured_structured_formats_share_detectors() {
    let json = r#"{"openapi":"3.1.0","security":[{"session":[]}],"paths":{"/profile":{"get":{"security":[]}}}}"#;
    let yaml = "openapi: 3.1.0\nsecurity:\n- session: []\npaths:\n  /profile:\n    get:\n      security: []\n";
    let html = "<html><body><form action='http://fixture.invalid/signin'><input type='password' name='pw'/></form></body></html>";
    let xhtml = html.replace("<html>", "<html xmlns='http://www.w3.org/1999/xhtml'>");
    let cases = [
        ("spec.json", "application/json", json, "API-001"),
        ("spec.yaml", "application/yaml", yaml, "API-001"),
        ("page.html", "text/html", html, "FORM-001"),
        ("page.xhtml", "application/xhtml+xml", &xhtml, "FORM-001"),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let mut entries = Vec::new();
    for (name, mime, body, id) in cases {
        let a = artifact(name, kind(name).unwrap(), body, &Pack::default());
        assert!(!a.incomplete, "{name}: {:?}", a.notes);
        assert!(a.issues.iter().any(|f| f.rule == id), "{name}");
        fs::write(workspace.join(name), body).unwrap();
        entries.push(json!({"request":{"method":"GET","url":format!("https://fixture.invalid/{name}")},
            "response":{"status":200,"headers":[{"name":"Content-Type","value":mime}],"content":{"text":body,"mimeType":mime}}}));
    }
    fs::write(
        workspace.join("browser.har"),
        json!({"log":{"entries":entries}}).to_string(),
    )
    .unwrap();
    let db = Store::init(tmp.path().join("coverage.sqlite")).unwrap();
    db.set(
        "analysis",
        &ScanOptions {
            profile: Profile::MaximumQuality,
            ..Default::default()
        },
    )
    .unwrap();
    let project = db.permit(&workspace).unwrap();
    let scan = db.scan(project).unwrap();
    assert_eq!(scan.assets.len(), 5);
    let captured = &scan.assets.iter().find(|x| x.kind == "HAR").unwrap().result;
    assert!(!captured.incomplete);
    assert_eq!(
        captured.coverage.as_ref().unwrap().bodies["Analyzed body"],
        4
    );
    assert_eq!(captured.documents.len(), 4);
    assert_eq!(
        captured
            .issues
            .iter()
            .filter(|f| f.rule == "FORM-001")
            .count(),
        2
    );
    assert_eq!(
        captured
            .issues
            .iter()
            .filter(|f| f.rule == "API-001")
            .count(),
        2
    );
}

#[test]
fn non_capture_xml_and_unsafe_or_malformed_structures_are_distinct() {
    let pack = Pack::default();
    for (name, content) in [
        ("inventory.xml", "<items><item>one</item></items>"),
        ("build.xml", "<project/>"),
        ("compose.yaml", "services:\n  db:\n    image: fixture\n"),
    ] {
        let a = artifact(name, kind(name).unwrap(), content, &pack);
        assert!(a.coverage.is_none() && !a.incomplete && a.issues.is_empty());
    }
    for (name, content) in [
        (
            "entity.xml",
            "<!DOCTYPE doc [<!ENTITY bad 'ordinary text'>]><doc>&bad;</doc>",
        ),
        ("not.xhtml", "<html><input></html>"),
        ("duplicate.yaml", "rules:\n  .read: false\n  .read: true\n"),
        ("cycle.yaml", "loop: &a [*a]\n"),
        ("multiple.yaml", "x: 1\n---\ny: 2\n"),
    ] {
        let a = artifact(name, kind(name).unwrap(), content, &pack);
        assert!(a.incomplete && a.issues.is_empty(), "{name}: {:?}", a.notes);
    }
    let capture =
        "<items burpVersion='test'><item><url>https://fixture.invalid/</url></item></items>";
    let a = artifact("burp.xml", "XML", capture, &pack);
    assert_eq!(a.coverage.unwrap().imported, 1);
}

#[test]
fn inventory_and_json_lines_keep_declarations_and_private_values_separate() {
    let pack = Pack::default();
    let logs = "{\"level\":\"ERROR\",\"message\":\"private-value@example.invalid\"}\nbroken\n{\"level\":\"info\"}\n";
    let result = artifact(
        "service.ndjson",
        kind("service.ndjson").unwrap(),
        logs,
        &pack,
    );
    assert!(result.incomplete);
    assert!(
        result
            .facts
            .contains(&("Structured logs".into(), "Valid records".into(), "2".into()))
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("private-value")
    );
    let manifest = artifact(
        "package.json",
        kind("package.json").unwrap(),
        r#"{"dependencies":{"lodash":"^4.17.10"}}"#,
        &pack,
    );
    assert!(manifest.issues.is_empty());
    assert!(manifest.facts.contains(&(
        "npm manifest".into(),
        "dependencies".into(),
        "lodash".into()
    )));
    let cargo = artifact(
        "Cargo.lock",
        kind("Cargo.lock").unwrap(),
        "[[package]]\nname = \"sample\"\nversion = \"0.9.1\"\n",
        &pack,
    );
    assert!(!cargo.incomplete && cargo.issues.is_empty());
    assert!(cargo.facts.contains(&(
        "Cargo lock".into(),
        "Resolved package".into(),
        "sample @ 0.9.1".into()
    )));
}
