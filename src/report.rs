use crate::assessment::{Class, sources};
use crate::model::{Run, Snapshot, utc};
use std::fmt::Write;
pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
pub fn html(name: &str, r: &Run, s: &Snapshot) -> String {
    let mut h = String::from(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta http-equiv=Content-Security-Policy content=\"default-src 'none';style-src 'unsafe-inline'\"><title>Fieldglass assessment</title><style>*{box-sizing:border-box}body{font:15px/1.55 system-ui;color:#152322;max-width:980px;margin:45px auto;padding:0 30px}header{border-top:6px solid #158570;padding:25px 0}h1{font-size:34px;margin:6px 0}h2{margin-top:32px;border-bottom:1px solid #abbcb6}h3{margin:7px 0}article{break-inside:avoid;border-left:3px solid #429680;padding:4px 15px;margin:20px 0}small{font-weight:650;color:#436255}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px;border-bottom:1px solid #cddbd5}code{overflow-wrap:anywhere}@media print{body{margin:0;max-width:none}h2{break-after:avoid}}</style>",
    );
    let method = if s.assets.iter().any(|a| a.kind == "HTTP") {
        "Website response-header review"
    } else {
        "Offline artifact review"
    };
    let coverage = s.coverage_summary();
    let summary = &coverage.evidence;
    write!(h,"<header><small>FIELDGLASS &nbsp; / &nbsp; ASSESSMENT REPORT</small><h1>{}</h1><p>{method} · Run {} · {}</p></header><h2>Summary</h2><p>{} artifacts · {} observations · {} distinct displayed endpoints · {} skipped files</p><p>Only the operator can attest to reproduced impact. Passive matches and scanner agreement cannot verify a vulnerability.</p>",
        esc(&crate::privacy::label(name)),r.id,utc(r.at),s.assets.len(),summary.observations,s.route_count(),s.skipped.len()).unwrap();
    h.push_str("<table><tr><th scope=col>Evidence class</th><th scope=col>Count</th></tr>");
    for class in Class::ALL {
        write!(
            h,
            "<tr><td>{}</td><td>{}</td></tr>",
            class.label(),
            summary.by_class[class.label()]
        )
        .unwrap();
    }
    write!(
        h,
        "</table><p>Closed as false positives or duplicates · {}</p>",
        summary.closed
    )
    .unwrap();
    write!(h, "<p><b>{}</b></p>", s.status()).unwrap();
    if let Some(counts) = s.request_summary() {
        write!(h, "<p>HTTP metadata coverage · {}</p>", esc(&counts)).unwrap();
    }
    if let Some(p) = &s.profile {
        write!(
            h,
            "<p>Run profile · {} · {} MiB per captured body</p>",
            p.label(),
            p.body_mib
        )
        .unwrap();
    }
    for d in &s.diagnostics {
        write!(h, "<p>{}</p>", esc(d)).unwrap();
    }
    if coverage.http.imported > 0 {
        write!(h,"<h2>Evidence coverage</h2><dl><dt>HTTP metadata</dt><dd>{} analyzed / {} imported{}</dd><dt>Supported body evidence</dt><dd>{} available / {} entries with a body outcome that requires evidence</dd><dt>Body parser execution</dt><dd>{} complete and {} partial / {} attempts</dd><dt>Observation provenance</dt><dd>{} with capture entries and {} with source artifacts / {} observations</dd><dt>Operator-verified observations</dt><dd>{}</dd></dl>",
            coverage.http.analyzed,coverage.http.imported,
            if coverage.http.total_known{""}else{" · unread remainder unknown"},
            coverage.body_evidence_available,coverage.body_evidence_required,coverage.complete_parse,coverage.partial_parse,coverage.parser_attempts,
            coverage.evidence.with_capture_entries,coverage.evidence.with_source_artifact,coverage.evidence.observations,coverage.evidence.operator_verified).unwrap();
    }
    if !coverage.body_states.is_empty() {
        h.push_str("<h3>Body evidence states</h3><ul>");
        for (state, n) in &coverage.body_states {
            write!(h, "<li>{n} · {state}</li>").unwrap();
        }
        h.push_str("</ul>");
    }
    if !coverage.diagnostics_by_cause.is_empty() {
        h.push_str("<p>Diagnostic causes represent captured input, supported coverage, scope or processing limits. A failed analysis job is reported separately.</p><ul>");
        for (cause, n) in &coverage.diagnostics_by_cause {
            write!(h, "<li>{n} · {cause}</li>").unwrap();
        }
        h.push_str("</ul>");
    }
    if let Some(preflight) = &coverage.preflight {
        write!(h,"<h3>Capture preflight</h3><p>{} recorded entries assessed before content rules</p><ul>",preflight.entries).unwrap();
        for (state, n) in &preflight.states {
            write!(h, "<li>{n} · {}</li>", esc(state)).unwrap();
        }
        for guidance in preflight.guidance() {
            write!(h, "<li>{}</li>", esc(guidance)).unwrap();
        }
        h.push_str("</ul>");
    }
    let mut credentials = std::collections::BTreeMap::<&str, u64>::new();
    for asset in &s.assets {
        for (category, count) in &asset.result.credential_observations {
            *credentials.entry(category).or_default() += count;
        }
    }
    if !credentials.is_empty() {
        h.push_str("<h3>Credential context (values withheld)</h3><ul>");
        for (category, count) in credentials {
            write!(h, "<li>{count} · {}</li>", esc(category)).unwrap();
        }
        h.push_str("</ul>");
    }
    if let Some(error) = &s.zap_failure {
        write!(h, "<h3>Optional analyzer</h3><p>{}</p>", esc(error)).unwrap();
    }
    if let Some(t) = &s.tool_run {
        write!(h,"<h3>Optional analyzer</h3><p>{} {} · {} submitted · {} excluded · {} normalized observations</p><ul>",
            esc(t.tool.name()),esc(&t.version),t.eligible_inputs,t.skipped_inputs,t.normalized_observations).unwrap();
        for n in &t.incompleteness {
            write!(h, "<li>{}</li>", esc(n)).unwrap();
        }
        h.push_str("</ul>");
    }
    h.push_str("<h3>Rule applicability and execution</h3>");
    write!(
        h,
        "<p>{}</p><table><tr><th>Rule</th><th>Applicability</th><th>Executions</th></tr>",
        crate::quality::RULE_LIMITATION
    )
    .unwrap();
    for (id, state) in &coverage.rule_applicability {
        write!(
            h,
            "<tr><td>{}</td><td>{state}</td><td>{}</td></tr>",
            esc(id),
            coverage.rule_execution.get(id).copied().unwrap_or(0)
        )
        .unwrap();
    }
    h.push_str("</table><h2>Findings and evidence</h2>");
    if summary.observations == 0 {
        h.push_str("<p>No enabled rule matched the reviewed artifacts.</p>")
    }
    let mut section = "";
    for row in s.review_rows() {
        let (i, assessment) = (row.issue, row.assessment);
        let label = assessment
            .class
            .map_or("Closed review records", Class::label);
        if section != label {
            section = label;
            write!(h, "<h3>{section}</h3>").unwrap();
        }
        let locations = row
            .group
            .origins()
            .map(|(a, _)| a.path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        write!(h,"<article><small>{} &nbsp; / &nbsp; {} &nbsp; / &nbsp; {}</small><h3>{}</h3><code>{}{}</code><p>{}</p>",assessment.short(),esc(&i.rule),i.basis(),esc(&i.title),esc(&locations),if i.line>0{format!(" · line {}",i.line)}else{String::new()},esc(&i.evidence)).unwrap();
        h.push_str("<dl>");
        for (k, v) in s.details_with_tools(&row.group, &row.group.tools()) {
            if k != "Observed behavior" {
                write!(h, "<dt><b>{}</b></dt><dd>{}</dd>", esc(k), esc(&v)).unwrap();
            }
        }
        h.push_str("</dl>");
        let checklist = assessment.checklist(&i.rule);
        if !checklist.is_empty() {
            h.push_str("<b>Manual verification checklist</b><ol>");
            for step in checklist {
                write!(h, "<li>{}</li>", esc(step)).unwrap();
            }
            h.push_str("</ol>");
        }
        if assessment.class.is_some() {
            write!(h, "<p><b>Remediation</b> &nbsp;{}</p>", esc(&i.fix)).unwrap();
        }
        h.push_str("</article>");
    }
    h.push_str("<h2>Scope and coverage</h2><table><tr><th>Artifact</th><th>Type</th><th>Bytes</th><th>Analysis notes</th></tr>");
    for a in &s.assets {
        write!(
            h,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&a.path),
            esc(&a.kind),
            a.bytes,
            {
                let mut notes: Vec<_> = a.result.notes.iter().cloned().collect();
                notes.extend(
                    a.result
                        .rule_runs
                        .iter()
                        .map(|(r, n)| format!("{r} executed {n} time(s).")),
                );
                if let Some(c) = &a.result.coverage {
                    notes.push(c.summary());
                    notes.extend(
                        c.reasons
                            .iter()
                            .chain(&c.bodies)
                            .chain(&c.modules)
                            .map(|(why, n)| format!("{n} · {why}")),
                    );
                }
                esc(&notes.join(" "))
            }
        )
        .unwrap();
    }
    h.push_str("</table><h2>Capture diagnostics</h2>");
    for asset in &s.assets {
        if let Some(c) = &asset.result.coverage
            && (!c.diagnostics.is_empty() || c.diagnostic_overflow > 0)
        {
            write!(h, "<h3>{}</h3><ul>", esc(&asset.path)).unwrap();
            for d in &c.diagnostics {
                write!(h, "<li>{}</li>", esc(&d.summary())).unwrap();
            }
            if c.diagnostic_overflow > 0 {
                write!(
                    h,
                    "<li>{} more entry details omitted. Aggregate counts include them.</li>",
                    c.diagnostic_overflow
                )
                .unwrap();
            }
            h.push_str("</ul>");
        }
    }
    h.push_str("<h2>Recorded relationships</h2><ul>");
    for (from, kind, to) in s
        .assets
        .iter()
        .flat_map(|a| &a.result.facts)
        .collect::<std::collections::BTreeSet<_>>()
    {
        write!(h, "<li>{} · {} · {}</li>", esc(from), esc(kind), esc(to)).unwrap();
    }
    h.push_str("</ul><h2>Changes since previous run</h2>");
    if let Some(note) = &s.comparison_note {
        write!(h, "<p>{}</p>", esc(note)).unwrap();
    }
    for (heading, items) in [
        ("New observations", &s.added),
        ("Previously observed, absent in this run", &s.removed),
        ("Skipped files", &s.skipped),
    ] {
        if s.comparison_note.is_some() && heading != "Skipped files" {
            continue;
        }
        write!(h, "<h3>{heading} ({})</h3><ul>", items.len()).unwrap();
        for item in items {
            write!(h, "<li>{}</li>", esc(item)).unwrap()
        }
        h.push_str("</ul>");
    }
    h.push_str("</html>");
    h
}
pub fn json(name: &str, run: &Run, s: &Snapshot) -> anyhow::Result<String> {
    use serde_json::json;
    let artifacts=s.assets.iter().map(|a|json!({"artifact":a.path,"type":a.kind,"sha256":a.sha256,
        "bytes":a.bytes,"coverage":a.result.coverage,"credential_context":a.result.credential_observations,
        "observed_documents":a.result.documents,"coverage_notes":a.result.notes})).collect::<Vec<_>>();
    let findings = s.review_rows().into_iter().map(|row| {
        let (a,i,assessment) = (row.asset,row.issue,row.assessment);
        let tools = row.group.tools();
        let occurrences = row.group.origins().map(|(a,i)|json!({
            "id":crate::evidence::id(a,i), "artifact":a.path, "sha256":a.sha256
        })).collect::<Vec<_>>();
        let key = crate::evidence::id(a,i);
        let review = s.reviews.get(&key);
        let score = review.filter(|_| assessment.class == Some(Class::Verified))
            .and_then(|r| r.cvss.as_deref())
            .and_then(|v| crate::evidence::score(v).ok().map(|score| json!({"score":score, "vector":v})));
        json!({
            "id":key,"rule":i.rule,"title":i.title,"line":i.line,"occurrences":occurrences,
            "classification":assessment.class.map(Class::label),"closed":assessment.class.is_none(),
            "assessment_basis":assessment.reason,"verification_state":assessment.state.label(),
            "impact_verified":assessment.class == Some(Class::Verified),
            "rule_priority":i.severity,"vulnerability_severity":score,
            "manual_checklist":assessment.checklist(&i.rule),
            "operator_reproduction":review.and_then(|r|r.reproduction.as_ref()),
            "duplicate_of":review.and_then(|r|r.duplicate_of.as_ref()),
            "remediation":i.fix,"evidence_sources":sources(i,&tools),"tool_evidence":tools,
            "details":s.details_with_tools(&row.group,&tools).into_iter().collect::<std::collections::BTreeMap<_,_>>()
        })
    }).collect::<Vec<_>>();
    Ok(serde_json::to_string_pretty(
        &json!({"schema":"fieldglass-evidence-report-v2","project":crate::privacy::label(name),
        "run":run.id,"timestamp_utc":utc(run.at),"status":s.status(),"analysis_profile":s.profile.as_ref().map(|p|p.label()),
        "coverage":s.coverage_summary(),"optional_analyzer":s.tool_run,"zap_failure":s.zap_failure,"rule_limitations":crate::quality::RULE_LIMITATION,
        "verified_status_basis":"An operator attests to the control and repeated outcome. Fieldglass validates consistency and scope without replay. Rule priorities and scanner agreement do not establish severity or impact.",
        "artifacts":artifacts,"findings":findings,"analysis_notices":s.diagnostics,"excluded_artifacts":s.skipped}),
    )?)
}

/// An intentionally incomplete form. Nothing about the reported impact or
/// outcome is preselected by the engine.
pub fn review_template(
    project: i64,
    run: i64,
    s: &Snapshot,
    finding: &str,
) -> anyhow::Result<String> {
    use anyhow::Context;
    use serde_json::json;
    let artifact = s
        .occurrences()
        .find(|(a, i)| crate::evidence::id(a, i) == finding)
        .context("Finding absent from selected snapshot")?
        .0
        .sha256
        .as_deref()
        .context("Verification requires a supporting artifact with a recorded digest")?;
    let trial = json!({"reference":"","outcome":"","excerpt":""});
    Ok(serde_json::to_string_pretty(&json!({
        "finding":finding,"state":"Verified",
        "record":{
            "method":"","expected":"","observed":"","impact":"","reference":"",
            "reproduction":{
                "project":project,"run":run,"artifact_sha256":artifact,
                "impact_area":"","preconditions":"","steps":[""],
                "control":trial,"initial":trial,"repeat":trial
            }
        }
    }))?)
}
pub enum Export {
    Html,
    Json,
    Form(String),
}

fn revision(c: &rusqlite::Connection, project: i64, run: i64) -> anyhow::Result<(i64, i64)> {
    use anyhow::Context;
    c.query_row("SELECT p.epoch,r.review_revision FROM runs r JOIN projects p ON p.id=r.project WHERE p.id=? AND r.id=? AND p.approved=1",
        [project,run],|r|Ok((r.get(0)?,r.get(1)?))).context("Select a saved run from an approved project")
}

/// Refresh the run after any file picker. Stage on the destination volume
/// and serialize only the final authorization check and no-clobber rename.
pub fn export(
    store: &crate::store::Store,
    project: i64,
    run: i64,
    format: Export,
    path: &std::path::Path,
) -> anyhow::Result<()> {
    use anyhow::Context;
    let mut conn = store.conn()?;
    let before = revision(&conn, project, run)?;
    let snapshot = store.snapshot(project, run)?;
    let body = match format {
        Export::Form(key) => review_template(project, run, &snapshot, &key)?,
        Export::Json | Export::Html => {
            let name = store
                .projects()?
                .into_iter()
                .find(|p| p.id == project)
                .context("Project unavailable")?
                .name;
            let record = store
                .history(project)?
                .into_iter()
                .find(|r| r.id == run)
                .context("Run unavailable")?;
            if matches!(format, Export::Json) {
                json(&name, &record, &snapshot)?
            } else {
                html(&name, &record, &snapshot)
            }
        }
    };
    let f = stage(path, &body)?;
    publish(&mut conn, project, run, before, f, path)
}

fn publish(
    conn: &mut rusqlite::Connection,
    project: i64,
    run: i64,
    before: (i64, i64),
    f: tempfile::NamedTempFile,
    path: &std::path::Path,
) -> anyhow::Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    anyhow::ensure!(
        revision(&tx, project, run)? == before,
        "Authorization or review changed during export. Save a fresh report."
    );
    f.persist_noclobber(path)?;
    tx.commit()?;
    Ok(())
}

fn stage(path: &std::path::Path, body: &str) -> anyhow::Result<tempfile::NamedTempFile> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(parent)?;
    f.write_all(body.as_bytes())?;
    f.as_file().sync_all()?;
    Ok(f)
}

pub fn write_new(path: &std::path::Path, body: &str) -> anyhow::Result<()> {
    stage(path, body)?.persist_noclobber(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_review_or_revoking_during_export_discards_the_staged_file() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let store = crate::store::Store::init(temp.path().join("export.db"))?;
        let input = temp.path().join("empty.json");
        std::fs::write(&input, "{}")?;
        let project = store.permit_file(&input)?;
        store.scan(project)?;
        let run = store.history(project)?[0].id;
        let path = temp.path().join("result.json");
        let mut conn = store.conn()?;
        for revoke in [false, true] {
            let before = revision(&conn, project, run)?;
            let file = stage(&path, "earlier contents")?;
            let staging = file.path().to_owned();
            if revoke {
                store.revoke(project)?;
            } else {
                store.conn()?.execute(
                    "UPDATE runs SET review_revision=review_revision+1 WHERE id=?",
                    [run],
                )?;
            }
            assert!(publish(&mut conn, project, run, before, file, &path).is_err());
            assert!(!path.exists());
            assert!(!staging.exists());
        }
        Ok(())
    }
}
