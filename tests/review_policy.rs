use fieldglass::{
    analyzers::{ToolEvidence, ToolSource},
    assessment::Class,
    evidence::{self, Verification},
    model::{Analysis, Asset, Issue, Run, Snapshot, hash},
    report,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, process::Command};

fn asset(name: &str, rules: &[&str]) -> Asset {
    let mut result = Analysis::default();
    for (n, rule) in rules.iter().enumerate() {
        result.issue(
            rule,
            "High",
            "Synthetic title",
            format!("Observation {n}"),
            "Review",
            n as u32 + 1,
        );
    }
    Asset {
        path: name.into(),
        kind: "Test".into(),
        bytes: 1,
        sha256: Some(hash(name.as_bytes())),
        result,
    }
}
fn run() -> Run {
    Run {
        id: 1,
        at: 0,
        files: 1,
        findings: 1,
        us: 0,
        hits: 0,
        coverage_status: String::new(),
    }
}
fn export(s: &Snapshot) -> Value {
    serde_json::from_str(&report::json("Test", &run(), s).unwrap()).unwrap()
}

#[test]
fn unreviewed_report_preserves_uncertainty_and_the_owner_checklist() {
    // Exercise presentation with synthetic rows. No inputs or scanners are run.
    let rows = [
        ("HDR-004", Class::Configuration, "identity owner"),
        ("HDR-007", Class::Configuration, "policy"),
        ("FORM-001", Class::Potential, "transport"),
        ("CACHE-001", Class::Information, "audience"),
        ("CORS-001", Class::Configuration, "policy"),
        ("CORS-002", Class::Information, "audience"),
        ("SESSION-001", Class::Information, "identity owner"),
        ("MIX-001", Class::Configuration, "transport"),
        ("AUTH-001", Class::Potential, "identity owner"),
        ("GITLEAKS-example", Class::Potential, "inventory"),
        ("EXT-example", Class::Information, "policy"),
    ];
    let rules: Vec<_> = rows.iter().map(|(rule, _, _)| *rule).collect();
    let snapshot = Snapshot {
        assets: vec![asset("example.json", &rules)],
        rules_revision: Some("fixture-revision".into()),
        ..Default::default()
    };
    let report = export(&snapshot);
    let records = report["findings"].as_array().unwrap();
    assert_eq!(records.len(), rows.len());
    let html = report::html("Test", &run(), &snapshot);
    for (rule, class, context) in rows {
        let entry = records.iter().find(|entry| entry["rule"] == rule).unwrap();
        assert_eq!(entry["classification"], class.label(), "{rule}");
        assert_eq!(entry["impact_verified"], false, "{rule}");
        assert_eq!(entry["details"]["Verification"], "Unverified");
        assert!(entry["vulnerability_severity"].is_null());
        assert!(
            entry["manual_checklist"][1]
                .as_str()
                .unwrap()
                .contains(context)
        );
        let limitation = entry["details"]["Limitations"].as_str().unwrap();
        assert!(!limitation.is_empty());
        assert!(html.contains(&report::esc(limitation)), "{rule}");
        if rule.starts_with("EXT-") {
            assert_eq!(
                entry["details"]["Extension pack revision"],
                "fixture-revision"
            );
        }
    }
}

#[test]
fn passive_priority_and_tool_agreement_never_prove_impact() {
    let mut first = asset(
        "a.har",
        &[
            "HDR-001",
            "CSP-001",
            "API-001",
            "GHSA-sample",
            "SEC-001",
            "ZAP-1",
        ],
    );
    let mut second = asset("b.har", &["HDR-001"]);
    for a in [&mut first, &mut second] {
        let issue = a
            .result
            .issues
            .iter()
            .find(|i| i.rule == "HDR-001")
            .unwrap();
        let key = hash(&serde_json::to_vec(issue).unwrap());
        a.result
            .tool_evidence
            .entry(key)
            .or_default()
            .insert(ToolEvidence {
                tool: ToolSource::Zap,
                version: "fixture".into(),
                rule: "test".into(),
                artifact_sha256: a.sha256.clone().unwrap(),
                location: "HAR entry 1".into(),
                confidence_basis: "Synthetic fixture".into(),
                zap: None,
            });
    }
    let snapshot = Snapshot {
        assets: vec![first, second],
        ..Default::default()
    };
    let rows = snapshot.review_rows();
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0].assessment.class, Some(Class::Potential));
    assert!(
        rows.iter()
            .all(|r| r.issue == snapshot.findings()[r.index].1)
    );
    let summary = snapshot.coverage_summary().evidence;
    assert_eq!(
        (summary.operator_verified, summary.in_focus, summary.closed),
        (0, 2, 0)
    );
    assert_eq!(summary.by_class[Class::Configuration.label()], 1);
    assert_eq!(summary.by_class[Class::Information.label()], 3);
    let value = export(&snapshot);
    let findings = value["findings"].as_array().unwrap();
    let header = findings.iter().find(|i| i["rule"] == "HDR-001").unwrap();
    assert_eq!(header["classification"], "Informational observation");
    assert_eq!(header["details"]["Verification"], "Unverified");
    assert_eq!(header["impact_verified"], false);
    assert_eq!(
        header["evidence_sources"],
        json!(["Fieldglass", "OWASP ZAP"])
    );
    assert_eq!(header["tool_evidence"].as_array().unwrap().len(), 2);
    assert!(
        findings
            .iter()
            .all(|f| f["vulnerability_severity"].is_null()
                && f["manual_checklist"].as_array().unwrap().len() == 4)
    );
    let html = report::html("Test", &run(), &snapshot);
    assert!(!html.contains("Triage High"));
    assert!(html.contains("Manual verification checklist"));
    assert!(html.contains("a.har, b.har"));
}

#[test]
fn identical_excerpts_do_not_merge_different_recorded_locations() {
    let mut a = asset("case.har", &[]);
    for (url, line) in [("one", 1), ("two", 1), ("two", 2)] {
        a.result.issues.insert(Issue {
            url: Some(format!("https://fixture.invalid/{url}")),
            rule: "HDR-001".into(),
            line,
            severity: "Low".into(),
            title: "Test".into(),
            evidence: "Same description".into(),
            fix: "Review".into(),
        });
    }
    let s = Snapshot {
        assets: vec![a],
        ..Default::default()
    };
    let ids = s
        .findings()
        .into_iter()
        .map(|(a, i)| evidence::id(a, i))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 3);
    assert_eq!(export(&s)["findings"].as_array().unwrap().len(), 3);
}

#[test]
fn legacy_verified_records_remain_auditable_without_status_or_score() {
    let mut s = Snapshot {
        assets: vec![asset("sample", &["DOM-001"])],
        ..Default::default()
    };
    let (a, i) = s.findings()[0];
    let key = evidence::id(a, i);
    let vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N";
    s.reviews.insert(
        key.clone(),
        serde_json::from_value(json!({"finding":key,"state":"Verified",
        "cvss":vector,"evidence_sha256":hash(b"legacy")}))
        .unwrap(),
    );
    let value = export(&s);
    assert_eq!(value["coverage"]["evidence"]["operator_verified"], 0);
    let finding = &value["findings"][0];
    assert_eq!(finding["verification_state"], "Needs Manual Verification");
    assert_eq!(finding["classification"], "Potential vulnerability");
    assert!(
        finding["details"]["Prior decision"]
            .as_str()
            .unwrap()
            .contains("Legacy")
    );
    assert!(!value.to_string().contains(vector));
    assert!(!report::html("Fixture", &run(), &s).contains(vector));
}

#[test]
fn review_decisions_are_atomic_and_closed_rows_are_separate() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("scope");
    fs::create_dir(&folder).unwrap();
    for file in ["a.json", "b.json", "c.json"] {
        fs::write(folder.join(file), r#"{"rules":{".read":true}}"#).unwrap();
    }
    let db = Store::init(tmp.path().join("trial.db")).unwrap();
    let project = db.permit(&folder).unwrap();
    let snapshot = db.scan(project).unwrap();
    let ids = snapshot
        .findings()
        .into_iter()
        .map(|(a, i)| evidence::id(a, i))
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), 3);
    let run_id = db.history(project).unwrap()[0].id;
    let form = tmp.path().join("review.json");
    let submit = |v: Value| {
        fs::write(&form, v.to_string()).unwrap();
        db.review_finding(project, run_id, &form)
    };
    let duplicate =
        |a: usize, b: usize| json!({"finding":ids[a],"state":"Duplicate","duplicate_of":ids[b]});
    submit(duplicate(1, 0)).unwrap();
    assert!(submit(duplicate(0, 1)).is_err());
    assert!(submit(duplicate(0, 2)).is_err());
    assert!(submit(duplicate(2, 1)).is_err());
    let record = json!({"method":"Redacted owner report","reference":"private-control-record",
        "expected":"one item","observed":"two items","impact":"Tally changed"});
    let mut strong = json!({"finding":ids[0],"state":Class::Strong.label(),"record":record});
    submit(strong.clone()).unwrap();
    strong["record"]["observed"] = json!(" one   item ");
    assert!(submit(strong).is_err());
    submit(json!({"finding":ids[2],"state":"False Positive","record":record})).unwrap();
    let saved = db.snapshot(project, run_id).unwrap();
    let summary = saved.coverage_summary().evidence;
    assert_eq!(
        (summary.closed, summary.in_focus, summary.operator_verified),
        (2, 1, 0)
    );
    let rows = saved.review_rows();
    assert_eq!(rows[0].assessment.class, Some(Class::Strong));
    assert_eq!(rows[0].assessment.short(), "Needs confirmation");
    assert!(
        rows[1..]
            .iter()
            .all(|r| r.assessment.class.is_none()
                && r.assessment.checklist(&r.issue.rule).is_empty())
    );
    let output = export(&saved);
    assert!(!output.to_string().contains("private-control-record"));
    assert!(
        output["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["duplicate_of"] == ids[0])
    );
    assert_eq!(
        output["findings"][0]["classification"],
        Class::Strong.label()
    );
}

#[test]
fn cli_generates_a_bound_blank_form_and_never_overwrites_it() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("input.json");
    fs::write(&file, r#"{"rules":{".read":true}}"#).unwrap();
    let db = Store::init(tmp.path().join("cli.db")).unwrap();
    let project = db.permit_file(&file).unwrap();
    let s = db.scan(project).unwrap();
    let (a, i) = s.findings()[0];
    let run = db.history(project).unwrap()[0].id;
    let form = tmp.path().join("new.json");
    let generate = || {
        Command::new(env!("CARGO_BIN_EXE_fieldglass-cli"))
            .arg("--db")
            .arg(&db.path)
            .arg("review-template")
            .arg(project.to_string())
            .arg(run.to_string())
            .arg(evidence::id(a, i))
            .arg(&form)
            .output()
            .unwrap()
    };
    assert!(generate().status.success());
    let bytes = fs::read(&form).unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        parsed["record"]["reproduction"]["artifact_sha256"],
        a.sha256.as_ref().unwrap().as_str()
    );
    assert_eq!(parsed["record"]["reproduction"]["project"], project);
    assert_eq!(parsed["record"]["reproduction"]["run"], run);
    assert!(!generate().status.success());
    assert_eq!(bytes, fs::read(&form).unwrap());
    assert!(db.review_finding(project, run, &form).is_err());
    assert_ne!(
        db.snapshot(project, run).unwrap().verification(a, i),
        Verification::Verified
    );
}

#[test]
fn saved_exports_use_current_approval_and_the_selected_finding() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("document.json");
    fs::write(&source, r#"{"rules":{".read":true}}"#)?;
    let store = Store::init(temp.path().join("fixture.db"))?;
    let project = store.permit_file(&source)?;
    let original = store.scan(project)?;
    let run = store.history(project)?[0].id;
    let (a, i) = original.findings()[0];
    let selected = evidence::id(a, i);
    let form = temp.path().join("decision.json");
    fs::write(
        &form,
        json!({"finding":selected,"state":"Informational"}).to_string(),
    )?;
    let e = store
        .review_selected(project, run, &form, Some("different"))
        .unwrap_err();
    assert!(e.to_string().contains("different finding"));
    assert!(store.snapshot(project, run)?.reviews.is_empty());
    store.review_selected(project, run, &form, Some(&selected))?;
    let file = temp.path().join("saved.json");
    report::export(&store, project, run, report::Export::Json, &file)?;
    let body: Value = serde_json::from_slice(&fs::read(file)?)?;
    assert_eq!(
        body["findings"][0]["classification"],
        "Informational observation"
    );
    store.revoke(project)?;
    for format in [
        report::Export::Json,
        report::Export::Html,
        report::Export::Form(selected),
    ] {
        let output = temp.path().join("revoked");
        let err = report::export(&store, project, run, format, &output).unwrap_err();
        assert!(err.to_string().contains("approved project"));
        assert!(!output.exists());
    }
    Ok(())
}
