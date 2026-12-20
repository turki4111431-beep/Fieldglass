use fieldglass::{
    profile::{Profile, ScanOptions},
    sessions,
    store::Store,
};
use serde_json::json;
use std::fs;

#[test]
fn recorded_access_expectations_require_independent_unambiguous_capture_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("sessions");
    fs::create_dir(&root).unwrap();
    let route = "https://fixture.invalid/profile";
    let row = |status: u32, body: &str, label: &str| {
        json!({"request":{"method":"GET","url":route,"headers":[{"name":"Authorization","value":label}]},
        "response":{"status":status,"headers":[],"content":{"mimeType":"application/json","text":body}}})
    };
    let allowed = row(200, r#"{"example":"test data"}"#, "fixture-private-allow");
    let unexpected = row(200, r#"{"example":"test data"}"#, "fixture-private-deny");
    for (name, entries) in [
        ("allow.har", vec![allowed]),
        ("deny.har", vec![row(403, "", "fixture-private-deny")]),
        ("repeat.har", vec![unexpected.clone(), unexpected.clone()]),
        ("test.har", vec![unexpected]),
    ] {
        fs::write(
            root.join(name),
            json!({"log":{"entries":entries}}).to_string(),
        )
        .unwrap();
    }
    let db = Store::init(tmp.path().join("suite.sqlite")).unwrap();
    db.set(
        "analysis",
        &ScanOptions {
            profile: Profile::MaximumQuality,
            ..Default::default()
        },
    )
    .unwrap();
    let project = db.permit(&root).unwrap();
    db.scan(project).unwrap();
    let run = db.history(project).unwrap().remove(0);
    let snap = db.snapshot(project, run.id).unwrap();
    let file = tmp.path().join("policy.json");
    let mut plan = json!({"url":route,"method":"GET","sessions":[{"capture":"allow.har","expected":"allow"},{"capture":"deny.har","expected":"deny"},{"capture":"test.har","expected":"deny"},{"capture":"repeat.har","expected":"deny"}]});
    fs::write(&file, plan.to_string()).unwrap();
    let result = sessions::compare(&snap, &file).unwrap();
    assert_eq!(result["classification"], "Informational observation");
    assert_eq!(result["impact_verified"], false);
    assert_eq!(result["manual_checklist"].as_array().unwrap().len(), 3);
    assert_eq!(result["sessions"][0]["status"], 200);
    assert_eq!(result["sessions"][1]["status"], 403);
    assert!(
        result["sessions"][2]["disposition"]
            .as_str()
            .unwrap()
            .starts_with("Needs manual verification")
    );
    assert_eq!(
        result["sessions"][3]["disposition"],
        "Insufficient capture evidence"
    );
    assert!(!result.to_string().contains("fixture-private"));
    plan["url"] = json!("https://fixture.invalid/profile?private=other");
    fs::write(&file, plan.to_string()).unwrap();
    assert!(sessions::compare(&snap, &file).is_err());
}
