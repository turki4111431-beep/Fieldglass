use fieldglass::{
    analyze,
    model::Analysis,
    profile::{Profile, ScanOptions},
    report,
    rules::Pack,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, sync::atomic::AtomicBool};

fn quality() -> ScanOptions {
    ScanOptions {
        profile: Profile::MaximumQuality,
        ..Default::default()
    }
}
fn wrap(rows: Vec<Value>) -> String {
    json!({"log":{"entries":rows}}).to_string()
}
fn row(path: &str, status: u16, kind: &str, body: Option<&str>) -> Value {
    let mut v = json!({"request":{"url":format!("https://fixture.invalid/{path}"),"method":"GET","headers":[]},
        "response":{"status":status,"headers":[],"content":{"mimeType":kind}}});
    if let Some(body) = body {
        v["response"]["content"]["text"] = json!(body);
    }
    v
}
fn set_field(v: &mut Value, side: &str, name: &str, value: &str) {
    v[side]["headers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":name,"value":value}));
}
fn har(rows: Vec<Value>) -> Analysis {
    analyze::with_options(
        "fixture.har",
        "HAR",
        &wrap(rows),
        &Pack::default(),
        &quality(),
        &AtomicBool::new(false),
    )
}
fn synthetic_token() -> String {
    // Fixture value has a supported spelling with no live provider account.
    "ghp_Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0UvWxyZ".into()
}

#[test]
fn run_91_shape_preserves_every_coverage_denominator() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::init(temp.path().join("local.sqlite")).unwrap();
    store.set("analysis", &quality()).unwrap();
    let path = temp.path().join("shape.har");
    let source = format!("const token = '{}';", synthetic_token());
    let mut rows = vec![
        row(
            "document",
            200,
            "text/html",
            Some("<html><p>fixture</p></html>"),
        ),
        row("app.js", 200, "text/javascript", Some(&source)),
        row(
            "other.js",
            200,
            "text/javascript",
            Some("const status = 'ready';"),
        ),
        row("data", 200, "application/json", Some("{}")),
        row("layout.css", 200, "text/css", Some("body {color:#555}")),
        row("tree", 200, "application/xml", Some("<doc/>")),
        row("image", 200, "image/png", Some("unsupported")),
    ];
    rows.extend((0..37).map(|n| row(&format!("cached/{n}"), 304, "text/javascript", None)));
    rows.extend((0..4).map(|n| row(&format!("transport/{n}"), 0, "", None)));
    fs::write(&path, wrap(rows)).unwrap();
    let (preflight, complete) = store.capture_quality(&path).unwrap();
    assert!(complete && store.projects().unwrap().is_empty());
    assert_eq!(preflight.entries, 48);
    assert_eq!(
        preflight.states["Cached response requires prior representation"],
        37
    );
    assert_eq!(preflight.states["Transport failure"], 4);
    assert_eq!(preflight.states["Body field present"], 7);
    let pid = store.permit_file(&path).unwrap();
    let snapshot = store.scan(pid).unwrap();
    let run = store.history(pid).unwrap().remove(0);
    let summary = snapshot.coverage_summary();
    assert_eq!(
        (
            summary.http.imported,
            summary.http.analyzed,
            summary.http.failed
        ),
        (48, 44, 4)
    );
    assert_eq!(summary.bodies["Cached representation unavailable"], 37);
    assert_eq!(summary.bodies["Unsupported content type"], 1);
    assert_eq!((summary.complete_parse, summary.parser_attempts), (6, 6));
    assert_eq!(
        (
            summary.body_evidence_available,
            summary.body_evidence_required
        ),
        (6, 44)
    );
    assert_eq!(summary.rule_execution.len(), 13);
    assert_eq!(
        summary.rule_applicability["CSP-001"],
        "Applicability not established"
    );
    assert_eq!(
        summary.rule_applicability["SEC-001"],
        "Applicable input evaluated"
    );
    assert_eq!(summary.evidence.observations, 3);
    assert_eq!(summary.evidence.with_capture_entries, 3);
    assert_eq!(summary.evidence.operator_verified, 0);
    assert!(snapshot.findings().iter().all(|(_, i)| i.severity == "Low"));
    let json = report::json("fixture", &run, &snapshot).unwrap();
    let html = report::html("fixture", &run, &snapshot);
    assert!(html.contains("6 available / 44") && html.contains("Rule applicability"));
    let structured: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        structured["coverage"]["evidence"]["with_capture_entries"],
        3
    );
    assert!(structured["findings"][1]["details"]["Capture evidence"].is_string());
    assert!(!json.contains(&synthetic_token()) && !html.contains(&synthetic_token()));
}

fn varied(status: u16, language: &str, etag: &str, body: Option<&str>) -> Value {
    let mut v = row("asset", status, "application/json", body);
    set_field(&mut v, "request", "Accept-Language", language);
    set_field(&mut v, "response", "Vary", "Accept-Language");
    set_field(&mut v, "response", "ETag", etag);
    set_field(&mut v, "response", "Cache-Control", "public");
    v
}
#[test]
fn representation_revalidation_checks_variants_validators_and_encoding() {
    let mut uri = varied(200, "en", "\"same\"", Some("{}"));
    set_field(&mut uri, "response", "Content-Encoding", "gzip");
    let mut valid = varied(304, "en", "\"same\"", None);
    set_field(&mut valid, "request", "If-None-Match", "\"same\"");
    let wrong_variant = varied(304, "fr", "\"same\"", None);
    let weak = varied(304, "en", "W/\"same\"", None);
    let mut conflicting = valid.clone();
    set_field(&mut conflicting, "response", "Content-Encoding", "br");
    let mut wrong_conditional = valid.clone();
    wrong_conditional["request"]["headers"][1]["value"] = json!("\"different\"");
    let mut unknown_selector = valid.clone();
    set_field(&mut unknown_selector, "response", "Vary", "*");
    let conflicting_body = varied(200, "en", "\"same\"", Some("{\"other\":1}"));
    let a = har(vec![
        uri,
        valid.clone(),
        wrong_variant,
        weak,
        conflicting,
        wrong_conditional,
        unknown_selector,
        conflicting_body,
        valid,
    ]);
    let c = a.coverage.unwrap();
    assert_eq!(c.bodies["Recovered cached representation"], 1);
    assert_eq!(c.bodies["Cached representation unavailable"], 6);
    assert_eq!(a.documents.len(), 3);
    assert!(c.diagnostics.iter().any(|v| v.recovery.contains("weak")));
    assert!(
        c.diagnostics
            .iter()
            .any(|v| v.recovery.contains("recorded Vary selectors"))
    );
}

#[test]
fn preflight_reports_invalid_shape_and_incomplete_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::init(tmp.path().join("preflight.sqlite")).unwrap();
    let f = tmp.path().join("broken.har");
    let prefix = wrap(vec![row("absent", 200, "application/json", None)]);
    fs::write(&f, format!("{}, {{", prefix.strip_suffix("]}}").unwrap())).unwrap();
    let (q, complete) = store.capture_quality(&f).unwrap();
    assert!(!complete);
    assert_eq!(q.entries, 1);
    assert_eq!(q.states["Body absent from capture"], 1);
    assert_eq!(store.projects().unwrap().len(), 0);
}

#[test]
fn credential_labels_are_contextual_and_redacted() {
    let token = synthetic_token();
    let sample = format!("ghp_{}", "Z".repeat(36));
    let public = format!("AIza{}", "P".repeat(35));
    let data = json!({"firebase":{"apiKey":public,"authDomain":"fixture.firebaseapp.com","projectId":"fixture"},
        "measurementId":"G-ABC123XYZ","exampleToken":sample,
        "password":"YOUR_PASSWORD","legacy":"AKIAIOSFODNN7EXAMPLE",
        "sampleSecret":token});
    let a = analyze::artifact("config.json", "JSON", &data.to_string(), &Pack::default());
    assert_eq!(a.issues.len(), 1);
    let finding = a.issues.first().unwrap();
    assert_eq!(finding.rule, "SEC-001");
    assert!(finding.evidence.contains("opaque credential format"));
    for key in [
        "Firebase browser configuration key",
        "Telemetry identifier",
        "Explicit synthetic credential",
        "Placeholder",
        "Known credential example",
    ] {
        assert_eq!(a.credential_observations[key], 1, "{key}");
    }
    let prose = serde_json::to_string(&a).unwrap();
    for secret in [public, sample, token, "G-ABC123XYZ".into()] {
        assert!(!prose.contains(&secret));
    }
}

#[test]
fn frozen_evidence_cases_match_expected_rules_and_parser_outcomes() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("evidence-evaluation.json")).unwrap();
    let entries: Vec<_> = cases
        .iter()
        .map(|case| {
            let mut entry = row(
                case["id"].as_str().unwrap(),
                case["status"].as_u64().unwrap_or(200) as u16,
                case["mime"].as_str().unwrap(),
                case["body"].as_str(),
            );
            set_field(&mut entry, "response", "X-Content-Type-Options", "nosniff");
            if let Some(headers) = case["headers"].as_object() {
                for (key, value) in headers {
                    set_field(&mut entry, "response", key, value.as_str().unwrap());
                }
            }
            entry
        })
        .collect();
    let a = har(entries);
    let mut expected_positive = 0;
    for case in cases {
        let resource = format!("https://fixture.invalid/{}", case["id"].as_str().unwrap());
        let findings = a
            .issues
            .iter()
            .filter(|i| i.url.as_deref() == Some(resource.as_str()))
            .filter(|i| matches!(i.rule.as_str(), "SEC-001" | "HDR-007"))
            .map(|i| i.rule.as_str())
            .collect::<Vec<_>>();
        let expected = case["expected"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        expected_positive += expected.len();
        assert_eq!(findings, expected, "fixture {}", case["id"]);
    }
    let c = a.coverage.unwrap();
    assert_eq!(expected_positive, 2);
    assert_eq!(c.bodies["Analyzed body"], 8);
    assert_eq!(c.bodies["Malformed structured content"], 1);
    assert_eq!(c.bodies["Cached representation unavailable"], 1);
    assert_eq!(c.bodies["Missing response body"], 1);
    assert_eq!(c.bodies["Unsupported content type"], 1);
    assert_eq!(c.bodies["Transport failure"], 1);
}
