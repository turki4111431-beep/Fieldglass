use fieldglass::{
    analyze,
    model::Analysis,
    profile::{Profile, ScanOptions},
    rules::Pack,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, sync::atomic::AtomicBool};
fn options() -> ScanOptions {
    ScanOptions {
        profile: Profile::MaximumQuality,
        ..Default::default()
    }
}
fn row(path: &str, status: u16, mime: &str, text: &str) -> Value {
    json!({"request":{"method":"GET","url":format!("https://owned.example/{path}"),"headers":[]},"response":{"status":status,"headers":[{"name":"Content-Type","value":mime}],"content":{"mimeType":mime,"text":text}}})
}
fn analyze(rows: Vec<Value>, o: &ScanOptions) -> Analysis {
    analyze::with_options(
        "web.har",
        "HAR",
        &json!({"log":{"entries":rows}}).to_string(),
        &Pack::default(),
        o,
        &AtomicBool::new(false),
    )
}
#[test]
fn four_content_parsers_and_base64_preserve_provenance() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut js = row(
        "code",
        200,
        "application/javascript",
        &STANDARD.encode("box.innerHTML = location['hash'];"),
    );
    js["response"]["content"]["encoding"] = json!("base64");
    let a = analyze(
        vec![
            js,
            row(
                "page",
                200,
                "text/html",
                "<form action='http://owned.example/signin'><input type='password' name='pw'></form>",
            ),
            row(
                "schema",
                200,
                "application/json",
                r#"{"openapi":"3.1.0","security":[{"session":[]}],"paths":{"/ping":{"get":{"security":[]}}}}"#,
            ),
            row("xml", 200, "application/xml", "<doc/>"),
        ],
        &options(),
    );
    assert!(!a.incomplete);
    assert_eq!(a.documents.len(), 4);
    for id in ["DOM-001", "FORM-001", "API-001"] {
        let i = a.issues.iter().find(|i| i.rule == id).unwrap();
        assert!(i.url.is_some() && i.evidence.contains("SHA-256"));
    }
    assert_eq!(a.coverage.unwrap().bodies["Analyzed body"], 4);
}
#[test]
fn excluded_bodies_and_error_documents_cannot_generate_application_findings() {
    let mut rows: Vec<_> = [304, 401, 403, 429, 206, 503]
        .into_iter()
        .map(|n| {
            row(
                "file",
                n,
                "application/javascript",
                "box.innerHTML=location.hash;",
            )
        })
        .collect();
    let mut missing = row("gone", 200, "application/json", "");
    missing["response"]["content"]
        .as_object_mut()
        .unwrap()
        .remove("text");
    rows.push(missing);
    rows.push(row("bad", 200, "application/json", "{"));
    rows.push(row("binary", 200, "image/png", "AAA"));
    let mut invalid = row("bad64", 200, "application/json", "?");
    invalid["response"]["content"]["encoding"] = json!("base64");
    rows.push(invalid);
    let a = analyze(rows, &options());
    assert!(a.incomplete);
    assert!(a.documents.is_empty());
    assert!(!a.issues.iter().any(|i| i.rule == "DOM-001"));
    let c = a.coverage.unwrap();
    assert_eq!(c.bodies.values().sum::<u64>(), 10);
    assert_eq!(c.bodies["Access blocked"], 2);
    assert_eq!(c.bodies["Cached representation unavailable"], 1);
}
#[test]
fn budget_scope_redirect_and_credentials_are_accounted_without_leaking_values() {
    let mut small = options();
    small.body_mib = 1;
    small.origins = vec!["https://owned.example".into()];
    let mut excluded = row("external", 200, "application/json", "{}");
    excluded["request"]["url"] = json!("https://other.example/data");
    let mut redirect = row("old", 302, "text/plain", "");
    redirect["response"]["redirectURL"] = json!("/new?auth=private-marker");
    redirect["response"]["headers"] =
        json!([{"name":"Location","value":"/new?auth=private-marker"}]);
    let mut api = row("cache", 200, "application/json", "{}");
    api["request"]["headers"] = json!([{"name":"Authorization","value":"Bearer private-marker"}]);
    api["response"]["headers"] = json!([{"name":"Cache-Control","value":"public"}]);
    let a = analyze(
        vec![
            excluded,
            redirect,
            row("big", 200, "application/json", &"x".repeat(1024 * 1024 + 8)),
            api,
        ],
        &small,
    );
    let c = a.coverage.as_ref().unwrap();
    assert_eq!(c.imported, 4);
    assert_eq!(c.skipped, 1);
    assert_eq!(c.bodies["Body budget exceeded"], 1);
    assert!(a.issues.iter().any(|i| i.rule == "CACHE-001"));
    assert!(
        a.edges
            .iter()
            .any(|e| e.route == "https://owned.example/new")
    );
    assert!(
        !serde_json::to_string(&a)
            .unwrap()
            .contains("private-marker")
    );
}
#[test]
fn cache_force_profile_corruption_and_cancellation_are_transactional() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("store.db")).unwrap();
    let file = tmp.path().join("a.har");
    fs::write(&file,json!({"log":{"entries":[row("x",200,"application/javascript","el.innerHTML=location.hash;")]}}).to_string()).unwrap();
    let id = db.permit_file(&file).unwrap();
    assert!(db.scan(id).unwrap().findings().is_empty());
    assert_eq!(db.scan(id).unwrap().cached, 1);
    db.set("analysis", &options()).unwrap();
    let s = db.scan(id).unwrap();
    assert_eq!((s.parsed, s.cached, s.findings().len()), (1, 0, 1));
    db.conn()
        .unwrap()
        .execute("UPDATE cache SET value=x'00'", [])
        .unwrap();
    let fixed = db.scan(id).unwrap();
    assert_eq!(fixed.parsed, 1);
    assert_eq!(fixed.diagnostics.len(), 1);
    assert_eq!(
        db.scan_controlled(id, true, &AtomicBool::new(false))
            .unwrap()
            .parsed,
        1
    );
    let count = db.history(id).unwrap().len();
    assert!(
        db.scan_controlled(id, false, &AtomicBool::new(true))
            .is_err()
    );
    assert_eq!(db.history(id).unwrap().len(), count);
}
#[tokio::test]
async fn external_validation_is_refused_before_a_request_is_reserved() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("store.db")).unwrap();
    let e = fieldglass::website::review(
        db.clone(),
        fieldglass::website::page_url("https://example.invalid/").unwrap(),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("loopback"));
    assert!(db.projects().unwrap().is_empty());
    let n: i64 = db
        .conn()
        .unwrap()
        .query_row("SELECT count(*) FROM header_checks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[path = "fixtures/board.rs"]
mod board;
#[test]
fn referenced_operator_review_is_bound_to_its_run_and_redacted() {
    use fieldglass::evidence::{Verification, id};
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("review.sqlite")).unwrap();
    let path = tmp.path().join("source.js");
    fs::write(&path, "box.innerHTML=location.hash;").unwrap();
    let project = db.permit_file(&path).unwrap();
    let snapshot = db.scan(project).unwrap();
    let run = db.history(project).unwrap().remove(0);
    let (asset, finding) = snapshot.findings()[0];
    assert_eq!(
        snapshot.verification(asset, finding),
        Verification::Suspected
    );
    let finding_id = id(asset, finding);
    let form = tmp.path().join("decision.json");
    let mut decision = json!({"finding":finding_id,"state":"Verified"});
    fs::write(&form, decision.to_string()).unwrap();
    assert!(db.review_finding(project, run.id, &form).is_err());
    decision["record"] = json!({"method":"Separate manual review","expected":"Expected test result","observed":"Observed test result","impact":"Independent test impact","reference":"private-test-reference"});
    fs::write(&form, decision.to_string()).unwrap();
    assert!(db.review_finding(project, run.id, &form).is_err());
    decision = board::decision(&finding_id, project, run.id, asset.sha256.as_ref().unwrap());
    decision["record"]["reference"] = json!("private-test-reference");
    decision["record"]["reproduction"]["initial"]["reference"] = json!("private-test-reference");
    decision["cvss"] = json!("CVSS:4.0/AV:N");
    fs::write(&form, decision.to_string()).unwrap();
    assert!(db.review_finding(project, run.id, &form).is_err());
    decision["cvss"] = json!("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N");
    fs::write(&form, decision.to_string()).unwrap();
    db.review_finding(project, run.id, &form).unwrap();
    let restored = db.snapshot(project, run.id).unwrap();
    let html = fieldglass::report::html("Fixture", &run, &restored);
    assert!(html.contains("Verified (operator attestation)"));
    assert!(html.contains("0.0 · CVSS:4.0/"));
    assert!(!html.contains("private-test-reference"));
    assert!(!html.contains("Board transcript"));
    assert_eq!(restored.coverage_summary().evidence.operator_verified, 1);
    assert!(db.snapshot(project, run.id + 1).is_err());
    db.revoke(project).unwrap();
    assert!(db.review_finding(project, run.id, &form).is_err());
}

#[test]
fn capture_correlation_requires_matching_artifact_content() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("state.sqlite")).unwrap();
    let scope = tmp.path().join("scope");
    fs::create_dir(&scope).unwrap();
    let body = "box.innerHTML=location.hash;";
    fs::write(scope.join("same.js"), body).unwrap();
    fs::write(scope.join("different.js"), format!("{body}\n")).unwrap();
    fs::write(
        scope.join("web.har"),
        json!({"log":{"entries":[row("script",200,"application/javascript",body)]}}).to_string(),
    )
    .unwrap();
    let project = db.permit(&scope).unwrap();
    db.set("analysis", &options()).unwrap();
    let s = db.scan(project).unwrap();
    assert_eq!(s.correlations.len(), 1);
    assert_eq!(
        s.correlations.values().flatten().collect::<Vec<_>>(),
        vec!["same.js"]
    );
    let r = db.history(project).unwrap().remove(0);
    assert_eq!(
        db.snapshot(project, r.id).unwrap().correlations,
        s.correlations
    );
    // Save the same evidence in the historical envelope under an obsolete key.
    // Reopening must rebuild links even when the original file is no longer current.
    let mut legacy = s.clone();
    legacy.audit_version = 2;
    let (_, paths) = legacy.correlations.pop_first().unwrap();
    legacy.correlations.insert("obsolete".into(), paths);
    db.set("prior", &legacy).unwrap();
    db.conn().unwrap().execute(
        "UPDATE runs SET envelope=0,snapshot=(SELECT value FROM settings WHERE key='prior') WHERE id=?",
        [r.id],
    ).unwrap();
    fs::write(scope.join("same.js"), "changed").unwrap();
    assert_eq!(
        db.snapshot(project, r.id).unwrap().correlations,
        s.correlations
    );
}

#[test]
fn cache_rejects_swapped_authentic_ciphertext() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("state.sqlite")).unwrap();
    let scope = tmp.path().join("scope");
    fs::create_dir(&scope).unwrap();
    fs::write(scope.join("a.js"), "box.innerHTML=location.hash;").unwrap();
    fs::write(scope.join("b.js"), "box.textContent=location.hash;").unwrap();
    let project = db.permit(&scope).unwrap();
    let first = db.scan(project).unwrap();
    let c = db.conn().unwrap();
    c.execute_batch("CREATE TEMP TABLE swap AS SELECT key,value FROM cache; UPDATE cache SET value=(SELECT value FROM swap WHERE swap.key<>cache.key);").unwrap();
    let fixed = db.scan(project).unwrap();
    assert_eq!(
        (fixed.parsed, fixed.cached, fixed.diagnostics.len()),
        (2, 0, 2)
    );
    assert_eq!(first.keys(), fixed.keys());
    assert_eq!(db.scan(project).unwrap().cached, 2);
}
