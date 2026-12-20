//! Public review and storage contract checks. SQLite is used only to simulate a
//! legacy row or a storage mix-up. All workspaces and records are synthetic.
use anyhow::{Context, Result};
use fieldglass::{
    model::{Run, Snapshot},
    report,
    store::Store,
};
use serde_json::{Value, json};
use std::{fs, path::Path};

// Only the HAR comment differs. The displayed request and observation match.
fn write_capture(path: &Path, label: &str) -> Result<()> {
    let capture = json!({"log":{"comment":label, "entries":[{
        "request":{"method":"GET","url":"https://fixture.invalid/document"},
        "response":{"status":200,"headers":[
            {"name":"Content-Type","value":"text/html"},
            {"name":"X-Content-Type-Options","value":"nosniff"}
        ]}
    }]}});
    fs::write(path, serde_json::to_vec(&capture)?)?;
    Ok(())
}

fn capture_run(store: &Store, project: i64) -> Result<Run> {
    store.scan(project)?;
    store
        .history(project)?
        .into_iter()
        .next()
        .context("missing saved run")
}

fn check_swapped_runs(separate_projects: bool) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::init(temp.path().join("isolated.db"))?;
    let a = temp.path().join("first.har");
    let b = if separate_projects {
        temp.path().join("second.har")
    } else {
        a.clone()
    };
    write_capture(&a, "first")?;
    let p = store.permit_file(&a)?;
    let r = capture_run(&store, p)?;
    write_capture(&b, "second")?;
    let q = if separate_projects {
        store.permit_file(&b)?
    } else {
        p
    };
    assert_eq!(p != q, separate_projects);
    let s = capture_run(&store, q)?;
    assert_ne!(r.id, s.id);
    assert_ne!(
        store.snapshot(p, r.id)?.assets[0].sha256,
        store.snapshot(q, s.id)?.assets[0].sha256
    );

    let connection = store.conn()?;
    let read = |id| {
        connection.query_row("SELECT snapshot FROM runs WHERE id=?1", [id], |row| {
            row.get::<_, Vec<u8>>(0)
        })
    };
    let first = read(r.id)?;
    let second = read(s.id)?;
    let exchange = |left: &[u8], right: &[u8]| -> Result<()> {
        let count = connection.execute(
            "UPDATE runs SET snapshot=CASE WHEN id=?1 THEN ?2 ELSE ?3 END WHERE id IN (?1,?4)",
            rusqlite::params![r.id, left, right, s.id],
        )?;
        assert_eq!(count, 2);
        Ok(())
    };
    exchange(&second, &first)?;
    assert!(store.snapshot(p, r.id).is_err());
    assert!(store.snapshot(q, s.id).is_err());
    // Rule out an unrelated read failure by restoring the exact records.
    exchange(&first, &second)?;
    store.snapshot(p, r.id)?;
    store.snapshot(q, s.id)?;
    Ok(())
}

#[test]
fn protected_runs_are_not_interchangeable_within_a_project() -> Result<()> {
    check_swapped_runs(false)
}

#[test]
fn protected_runs_are_not_interchangeable_across_projects() -> Result<()> {
    check_swapped_runs(true)
}

#[test]
fn historical_bare_snapshot_is_readable_in_a_legacy_row() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::init(temp.path().join("historical.db"))?;
    let path = temp.path().join("legacy.har");
    write_capture(&path, "historical")?;
    let project = store.permit_file(&path)?;
    let run = capture_run(&store, project)?;
    let mut prior = store.snapshot(project, run.id)?;
    prior.audit_version = 2;
    // Store::set applies the same user-local protection to plain serialized
    // data that 0.8.3 used for a bare snapshot. No OS-specific test API.
    store.set("historical-snapshot", &prior)?;
    let connection = store.conn()?;
    assert_eq!(connection.execute(
        "UPDATE runs SET envelope=0,snapshot=(SELECT value FROM settings WHERE key='historical-snapshot') WHERE id=?1",
        [run.id])?,1);
    let restored = store.snapshot(project, run.id)?;
    assert_eq!(restored.assets[0].sha256, prior.assets[0].sha256);
    assert_eq!(restored.findings()[0].1.rule, "HDR-001");
    assert_eq!(restored.coverage_summary().evidence.operator_verified, 0);
    Ok(())
}

fn rendered(snapshot: &Snapshot, run: &Run) -> Result<Value> {
    Ok(serde_json::from_str(&report::json(
        "Test project",
        run,
        snapshot,
    )?)?)
}

// Fill the application's own blank form with a toy operator attestation.
// The synthetic HAR provides an observation ID, never evidence of impact.
fn completed_form(project: i64, run: i64, snapshot: &Snapshot, id: &str) -> Result<Value> {
    let mut form: Value =
        serde_json::from_str(&report::review_template(project, run, snapshot, id)?)?;
    let record = &mut form["record"];
    record["method"] = json!("Compare the classroom display transcripts");
    record["expected"] = json!("Class total");
    record["observed"] = json!("Individual row");
    record["impact"] = json!("An individual row was visible");
    record["reference"] = json!("display A");
    let proof = &mut record["reproduction"];
    proof["impact_area"] = json!("confidentiality");
    proof["preconditions"] = json!("Two invented class rows");
    proof["steps"] = json!(["Read the display", "Record its summary"]);
    proof["control"] = json!({"reference":"control", "outcome":"Class total", "excerpt":"Control displayed the sum"});
    proof["initial"] = json!({"reference":"display A", "outcome":"Individual row", "excerpt":"First display showed one row"});
    proof["repeat"] = json!({"reference":"display B", "outcome":"Individual row", "excerpt":"Second display showed one row"});
    Ok(form)
}

#[test]
fn invisible_review_text_cannot_establish_impact() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::init(temp.path().join("review.db"))?;
    let path = temp.path().join("sample.har");
    write_capture(&path, "example")?;
    let project = store.permit_file(&path)?;
    let run = capture_run(&store, project)?;
    let snapshot = store.snapshot(project, run.id)?;
    let json = rendered(&snapshot, &run)?;
    let id = json["findings"][0]["id"]
        .as_str()
        .context("missing finding ID")?;
    let valid = completed_form(project, run.id, &snapshot, id)?;
    let file = temp.path().join("review.json");
    for (pointer, value) in [
        ("/record/method", "\u{200b}"),
        ("/record/impact", "\u{202e}\u{202c}"),
        (
            "/record/reproduction/steps/0",
            "\u{2066}hidden direction\u{2069}",
        ),
        (
            "/record/reproduction/repeat/excerpt",
            "First display showed one row\u{200b}",
        ),
        ("/record/reproduction/repeat/reference", "display A\u{feff}"),
    ] {
        let mut candidate = valid.clone();
        *candidate
            .pointer_mut(pointer)
            .context("missing review field")? = json!(value);
        fs::write(&file, serde_json::to_vec(&candidate)?)?;
        assert!(
            store.review_finding(project, run.id, &file).is_err(),
            "{pointer}"
        );
        assert_eq!(
            store
                .snapshot(project, run.id)?
                .coverage_summary()
                .evidence
                .operator_verified,
            0
        );
    }
    fs::write(&file, serde_json::to_vec(&valid)?)?;
    store.review_finding(project, run.id, &file)?;
    assert_eq!(
        store
            .snapshot(project, run.id)?
            .coverage_summary()
            .evidence
            .operator_verified,
        1
    );
    Ok(())
}

#[test]
fn one_attestation_cannot_promote_a_different_artifact_with_the_same_display() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::init(temp.path().join("grouping.db"))?;
    let folder = temp.path().join("captures");
    fs::create_dir(&folder)?;
    write_capture(&folder.join("a.har"), "first")?;
    write_capture(&folder.join("copy.har"), "first")?;
    write_capture(&folder.join("b.har"), "second")?;
    let project = store.permit(&folder)?;
    let run = capture_run(&store, project)?;
    let snapshot = store.snapshot(project, run.id)?;
    assert_eq!(snapshot.assets.len(), 3);
    let digest = |name: &str| {
        snapshot
            .assets
            .iter()
            .find(|a| a.path == name)
            .and_then(|a| a.sha256.as_deref())
            .expect("recorded digest")
    };
    assert_eq!(digest("a.har"), digest("copy.har"));
    assert_ne!(digest("a.har"), digest("b.har"));
    let output = rendered(&snapshot, &run)?;
    let findings = output["findings"]
        .as_array()
        .context("missing observations")?;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "HDR-001");
    assert_eq!(findings[0]["classification"], "Informational observation");
    let occurrences = findings[0]["occurrences"]
        .as_array()
        .context("missing occurrences")?;
    assert_eq!(occurrences.len(), 3);
    let occurrence_id = |name: &str| {
        let item = occurrences
            .iter()
            .find(|o| o["artifact"] == name)
            .expect("missing artifact");
        assert_eq!(item["sha256"], digest(name));
        item["id"].as_str().expect("missing occurrence id")
    };
    assert_eq!(occurrence_id("a.har"), occurrence_id("copy.har"));
    assert_ne!(occurrence_id("a.har"), occurrence_id("b.har"));
    let selected = completed_form(project, run.id, &snapshot, occurrence_id("b.har"))?;
    assert_eq!(
        selected["record"]["reproduction"]["artifact_sha256"],
        digest("b.har")
    );
    let file = temp.path().join("decision.json");
    let mut mismatch = selected.clone();
    mismatch["record"]["reproduction"]["artifact_sha256"] = json!(digest("a.har"));
    fs::write(&file, serde_json::to_vec(&mismatch)?)?;
    assert!(store.review_finding(project, run.id, &file).is_err());
    fs::write(&file, serde_json::to_vec(&selected)?)?;
    store.review_finding(project, run.id, &file)?;
    let saved = store.snapshot(project, run.id)?;
    assert_eq!(saved.coverage_summary().evidence.operator_verified, 1);
    let updated = rendered(&saved, &run)?;
    let rows = updated["findings"]
        .as_array()
        .context("missing observations")?;
    assert_eq!(rows.len(), 2);
    let mut verified_rows = 0;
    for row in rows {
        let locations = row["occurrences"]
            .as_array()
            .context("missing scoped occurrences")?;
        if row["impact_verified"] == true {
            verified_rows += 1;
            assert_eq!(locations.len(), 1);
            assert_eq!(locations[0]["id"], selected["finding"]);
            assert_eq!(locations[0]["artifact"], "b.har");
            assert_eq!(
                row["operator_reproduction"]["artifact_sha256"],
                digest("b.har")
            );
        } else {
            assert_eq!(row["impact_verified"], false);
            assert_eq!(locations.len(), 2);
            assert!(locations.iter().all(|o| o["sha256"] == digest("a.har")));
            assert_eq!(row["classification"], "Informational observation");
            assert!(row["operator_reproduction"].is_null());
        }
    }
    assert_eq!(verified_rows, 1);
    Ok(())
}
