//! Independent defensive regression cases. Only generated local fixtures are used.
use fieldglass::{
    model::{Run, Snapshot},
    privacy,
    profile::ScanOptions,
    report,
    rules::Pack,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn identical_files_retain_distinct_document_provenance_after_cache_reuse() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("input");
    fs::create_dir(&dir).unwrap();
    for name in ["alpha.json", "beta.json"] {
        fs::write(dir.join(name), br#"{"sample": true}"#).unwrap();
    }
    let db = Store::init(tmp.path().join("cache.db")).unwrap();
    let project = db.permit(&dir).unwrap();
    let cold = db.scan(project).unwrap();
    let warm = db.scan(project).unwrap();
    assert_eq!(warm.cached, 2);
    let saved = db
        .snapshot(project, db.history(project).unwrap()[0].id)
        .unwrap();
    for snapshot in [&cold, &warm, &saved] {
        assert_eq!(snapshot.assets.len(), 2);
        assert_eq!(snapshot.assets[0].sha256, snapshot.assets[1].sha256);
        for a in &snapshot.assets {
            assert_eq!(a.result.documents.len(), 1);
            let document = a.result.documents.first().unwrap();
            assert_eq!(document.entry, 0);
            assert_eq!(document.resource, a.path);
        }
    }
}

#[test]
fn over_budget_manifest_does_not_publish_oversized_cache_or_run() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("package.json");
    let packages = (0..40)
        .map(|n| (format!("board-item-{n}"), json!("1.0.0")))
        .collect::<serde_json::Map<String, Value>>();
    fs::write(&path, json!({"dependencies":packages}).to_string()).unwrap();
    let db = Store::init(tmp.path().join("budget.db")).unwrap();
    let project = db.permit_file(&path).unwrap();
    let opts = ScanOptions {
        observations: 32,
        ..Default::default()
    };
    opts.validate().unwrap();
    db.set("analysis", &opts).unwrap();
    assert!(db.scan(project).is_err());
    assert!(db.history(project).unwrap().is_empty());
    let conn = db.conn().unwrap();
    let retained: i64 = conn.query_row(
        "SELECT (SELECT count(*) FROM cache WHERE project=?1) + (SELECT count(*) FROM capture_checkpoints WHERE project=?1)",
        [project], |row|row.get(0)
    ).unwrap();
    assert_eq!(retained, 0);
    db.set("analysis", &ScanOptions::default()).unwrap();
    let accepted = db.scan(project).unwrap();
    assert_eq!(accepted.assets.len(), 1);
    assert_eq!(
        accepted.assets[0]
            .result
            .facts
            .iter()
            .filter(|(_, _, name)| name.starts_with("board-item-"))
            .count(),
        40
    );
    assert_eq!(db.history(project).unwrap().len(), 1);
}

#[test]
fn npm_and_cargo_version_annotations_do_not_become_public_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("inventory");
    fs::create_dir(&dir).unwrap();
    let version = "1.2.3-privateprerelease.7+privatebuildtag";
    let npm = json!({"packages":{"node_modules/sample-board":{"version":version}}});
    fs::write(dir.join("package-lock.json"), npm.to_string()).unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        format!("[[package]]\nname = \"sample-board\"\nversion = \"{version}\"\n"),
    )
    .unwrap();
    let db = Store::init(tmp.path().join("inventory.db")).unwrap();
    let project = db.permit(&dir).unwrap();
    let s = db.scan(project).unwrap();
    let run = db.history(project).unwrap().remove(0);
    assert_eq!(s.assets.len(), 2);
    for asset in &s.assets {
        assert!(!asset.result.incomplete);
        assert!(
            asset
                .result
                .facts
                .iter()
                .any(|(_, _, item)| item.contains("sample-board"))
        );
    }
    for public in [
        serde_json::to_string(&s).unwrap(),
        report::html("Inventory", &run, &s),
        report::json("Inventory", &run, &s).unwrap(),
    ] {
        assert!(!public.contains("privateprerelease"));
        assert!(!public.contains("privatebuildtag"));
    }
}

#[test]
fn rule_pack_diagnostic_does_not_echo_unknown_input() {
    let raw = br#"{"rules":[],"privatefixturefield":false}"#;
    let error = Pack::parse(raw)
        .err()
        .expect("Unknown fields must be rejected");
    let message = format!("{error:#}");
    assert!(!message.is_empty());
    assert!(!message.contains("privatefixturefield"));
}

#[test]
fn invalid_cli_input_is_rejected_without_copying_private_values_to_output() {
    let tmp = tempfile::tempdir().unwrap();
    let database = tmp.path().join("forms.db");
    let path = tmp.path().join("data.json");
    for (command, data) in [
        ("configure", json!({"profile":"privatefixturevalue"})),
        ("ai-config", json!({"context_tokens":"privatefixturevalue"})),
        ("rules", json!({"rules":[],"privatefixturevalue":false})),
    ] {
        fs::write(&path, data.to_string()).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_fieldglass-cli"))
            .arg("--db")
            .arg(&database)
            .arg(command)
            .arg(&path)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{command}");
        assert!(!result.stderr.is_empty(), "{command}");
        for bytes in [result.stdout, result.stderr] {
            assert!(
                !String::from_utf8_lossy(&bytes).contains("privatefixturevalue"),
                "{command}"
            );
        }
    }
}

#[test]
fn project_name_is_consistently_redacted_and_html_escaped() {
    let private = "a".repeat(36);
    let name = format!("Example <board> & {private}");
    let s = Snapshot::default();
    let run = Run {
        id: 1,
        at: 0,
        files: 0,
        findings: 0,
        us: 0,
        hits: 0,
        coverage_status: String::new(),
    };
    let expected = privacy::label(&name);
    let html = report::html(&name, &run, &s);
    let json = report::json(&name, &run, &s).unwrap();
    assert!(!expected.contains(&private));
    assert_eq!(
        serde_json::from_str::<Value>(&json).unwrap()["project"],
        expected
    );
    assert!(html.contains(&format!("<h1>{}</h1>", report::esc(&expected))));
    assert!(!html.contains("<board>"));
    assert!(!html.contains(&private) && !json.contains(&private));
}
