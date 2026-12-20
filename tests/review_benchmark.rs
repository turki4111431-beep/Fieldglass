//! This file and the tiny board fixture compile unchanged on 0.8.2.
#[path = "fixtures/board.rs"]
mod board;

use fieldglass::{
    VERSION,
    analyze::{kind, with_options},
    evidence::{Verification, id},
    model::hash,
    profile::{Profile, ScanOptions},
    rules::Pack,
    store::Store,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::atomic::AtomicBool,
};

const DEVELOPMENT: &str = include_str!("corpus.json");
const EVALUATION: &str = include_str!("evaluation-cases.json");

#[derive(Deserialize)]
struct Case {
    id: String,
    file: Option<String>,
    kind: Option<String>,
    input: String,
    #[serde(alias = "labels")]
    expected: BTreeSet<String>,
    #[serde(default)]
    quality: bool,
}

#[derive(Default)]
struct Counts {
    tp: usize,
    fp: usize,
    missed: usize,
    tn: usize,
}
impl Counts {
    fn record(&mut self, expected: bool, observed: bool) {
        match (expected, observed) {
            (true, true) => self.tp += 1,
            (true, false) => self.missed += 1,
            (false, true) => self.fp += 1,
            (false, false) => self.tn += 1,
        }
    }
    fn metrics(&self) -> Value {
        let ratio = |n: usize| (n != 0).then(|| self.tp as f64 / n as f64);
        json!({"tp":self.tp, "fp":self.fp, "fn":self.missed,
            "precision":ratio(self.tp+self.fp), "recall":ratio(self.tp+self.missed)})
    }
}

fn category(rule: &str) -> &'static str {
    match rule.split('-').next().unwrap() {
        "DOM" => "DOM flow",
        "ACL" => "Guard declaration",
        "API" => "API access declaration",
        "AUTH" => "JWT options",
        "CACHE" => "Cache policy",
        "CFG" => "Access configuration",
        "CORS" => "Origin policy",
        "FORM" => "Form transport",
        "GHSA" => "Dependency advisory",
        "HDR" if matches!(rule, "HDR-004" | "HDR-005" | "HDR-006") => "Cookie attributes",
        "HDR" => "Header policy",
        "HTTP" => "HTTP status",
        "SEC" => "Credential format",
        _ => "Unclassified",
    }
}

fn observations() -> Value {
    let mut total = Counts::default();
    let mut per_class = BTreeMap::<_, Counts>::new();
    let mut outputs = Vec::new();
    let mut negative_files = 0;
    for (suite, corpus) in [("development", DEVELOPMENT), ("evaluation", EVALUATION)] {
        for case in serde_json::from_str::<Vec<Case>>(corpus).unwrap() {
            let file = case.file.as_deref().unwrap_or("fixture");
            let kind = case.kind.as_deref().or_else(|| kind(file)).unwrap();
            let options = ScanOptions {
                profile: if case.quality {
                    Profile::MaximumQuality
                } else {
                    Profile::Standard
                },
                ..Default::default()
            };
            let a = with_options(
                file,
                kind,
                &case.input,
                &Pack::default(),
                &options,
                &AtomicBool::new(false),
            );
            let actual: BTreeSet<_> = a.issues.into_iter().map(|f| f.rule).collect();
            for rule in case.expected.union(&actual) {
                let expected = case.expected.contains(rule);
                let observed = actual.contains(rule);
                total.record(expected, observed);
                per_class
                    .entry(category(rule))
                    .or_default()
                    .record(expected, observed);
            }
            negative_files += usize::from(case.expected.is_empty() && actual.is_empty());
            outputs.push(
                json!({"suite":suite, "case":case.id,"expected":case.expected,"actual":actual}),
            );
        }
    }
    let by_class = per_class
        .into_iter()
        .map(|(k, n)| (k, n.metrics()))
        .collect::<BTreeMap<_, _>>();
    json!({"unit":"fixture and rule", "cases":outputs.len(),"true_negative_files":negative_files,
        "overall":total.metrics(), "by_class":by_class, "predictions":outputs})
}

fn decisions(
    finding: &str,
    project: i64,
    run: i64,
    artifact: &str,
) -> Vec<(&'static str, bool, Value)> {
    let good = board::decision(finding, project, run, artifact);
    let mut legacy = good.clone();
    legacy["record"]
        .as_object_mut()
        .unwrap()
        .remove("reproduction");
    let mut same = legacy.clone();
    same["record"]["observed"] = same["record"]["expected"].clone();
    let mut missing = legacy.clone();
    missing["record"]["method"] = json!(" ");
    let mut score = legacy.clone();
    score["cvss"] = json!("CVSS:4.0/AV:N");
    let mut cases = vec![
        ("legacy-no-repeat", false, legacy),
        ("legacy-same-outcome", false, same),
        ("legacy-empty-method", false, missing),
        ("legacy-invalid-score", false, score),
        (
            "legacy-no-record",
            false,
            json!({"finding":finding,"state":"Verified"}),
        ),
        ("complete", true, good.clone()),
    ];
    let test = |path: &str, value: Value| {
        let mut changed = good.clone();
        *changed["record"]["reproduction"].pointer_mut(path).unwrap() = value;
        changed
    };
    cases.extend([
        ("missing-repeat", false, test("/repeat", Value::Null)),
        (
            "reused-reference",
            false,
            test("/repeat/reference", json!("primary-01")),
        ),
        (
            "copied-transcript",
            false,
            test(
                "/repeat/excerpt",
                good["record"]["reproduction"]["initial"]["excerpt"].clone(),
            ),
        ),
        (
            "repeat-disagrees",
            false,
            test("/repeat/outcome", good["record"]["expected"].clone()),
        ),
        (
            "control-disagrees",
            false,
            test("/control/outcome", good["record"]["observed"].clone()),
        ),
        ("missing-steps", false, test("/steps", json!([]))),
        ("missing-context", false, test("/preconditions", json!(" "))),
        (
            "wrong-artifact",
            false,
            test("/artifact_sha256", json!(hash(b"different"))),
        ),
        ("wrong-run", false, test("/run", json!(run + 1))),
        ("wrong-project", false, test("/project", json!(project + 1))),
    ]);
    cases
}

fn verification() -> Value {
    let tmp = tempfile::tempdir().unwrap();
    let db = Store::init(tmp.path().join("review.sqlite")).unwrap();
    let path = tmp.path().join("board.json");
    // A stable observation provides a real saved finding ID to exercise the importer.
    let seed = serde_json::from_str::<Vec<Case>>(DEVELOPMENT)
        .unwrap()
        .into_iter()
        .find(|c| c.id == "root-read")
        .unwrap();
    fs::write(&path, seed.input).unwrap();
    let project = db.permit_file(&path).unwrap();
    let snapshot = db.scan(project).unwrap();
    let run = db.history(project).unwrap()[0].id;
    let (asset, issue) = snapshot.findings()[0];
    let finding = id(asset, issue);
    let form = tmp.path().join("review.json");
    let mut outputs = Vec::new();
    let mut total = Counts::default();
    let mut groups = BTreeMap::<_, Counts>::new();
    for (case, expected, decision) in
        decisions(&finding, project, run, asset.sha256.as_ref().unwrap())
    {
        // Always reset the previous decision before submitting the next form.
        fs::write(
            &form,
            json!({"finding":finding,"state":"Needs Manual Verification"}).to_string(),
        )
        .unwrap();
        db.review_finding(project, run, &form).unwrap();
        let body = serde_json::to_vec(&decision).unwrap();
        fs::write(&form, &body).unwrap();
        let outcome = db.review_finding(project, run, &form);
        if let Err(error) = &outcome {
            // Infrastructure failures must never earn credit as a form rejection.
            let diagnostic = match (VERSION, case) {
                (_, "legacy-no-record") => "Independent operator evidence record required",
                (_, "legacy-empty-method") => "Complete the manual evidence record",
                ("0.8.2", "legacy-same-outcome") => "Verified impact requires",
                ("0.8.2", "legacy-invalid-score") => "Invalid or incomplete CVSS",
                ("0.8.2", _) | (_, "missing-repeat") => "Invalid review JSON.",
                (_, "legacy-same-outcome") => "The observed outcome must differ",
                (_, "legacy-no-repeat" | "legacy-invalid-score") => {
                    "Verification requires a control"
                }
                (_, "copied-transcript" | "reused-reference") => "Provide three distinct",
                (_, "repeat-disagrees" | "control-disagrees") => "The control must match",
                (_, "missing-steps" | "missing-context") => "Provide preconditions",
                (_, "wrong-artifact") => "The artifact digest must identify",
                (_, "wrong-run" | "wrong-project") => "Reproduction record does not belong",
                _ => panic!("Unexpected rejection for {case}: {error:#}"),
            };
            assert!(
                error.to_string().starts_with(diagnostic),
                "{case}: {error:#}"
            );
        }
        let accepted = outcome.is_ok();
        let saved = db.snapshot(project, run).unwrap();
        let observed = saved.verification(asset, issue) == Verification::Verified;
        assert_eq!(accepted, observed, "{case}");
        let group = if case.starts_with("legacy-") {
            "legacy"
        } else {
            "with_reproduction"
        };
        groups.entry(group).or_default().record(expected, observed);
        total.record(expected, observed);
        outputs.push(
            json!({"case":case,"input_sha256":hash(&body),"expected":expected,"actual":observed}),
        );
    }
    let by_format = groups
        .into_iter()
        .map(|(k, n)| (k, n.metrics()))
        .collect::<BTreeMap<_, _>>();
    json!({"unit":"eligibility to retain a Verified decision", "cases":outputs.len(),
        "overall":total.metrics(),"tn":total.tn,"by_format":by_format,"predictions":outputs})
}

#[test]
fn offline_review_comparison() {
    let observations = observations();
    let reviews = verification();
    let output = json!({"version":VERSION,"corpora_sha256":[hash(DEVELOPMENT.as_bytes()), hash(EVALUATION.as_bytes())],
        "observations":observations,"reviews":reviews});
    if let Some(path) = std::env::var_os("FIELDGLASS_REVIEW_BENCHMARK_OUTPUT") {
        fs::write(path, serde_json::to_vec_pretty(&output).unwrap()).unwrap();
    }
    assert_eq!(observations["overall"]["fp"], 0);
    assert_eq!(observations["overall"]["fn"], 0);
    if VERSION != "0.8.2" {
        assert_eq!(reviews["overall"]["fp"], 0);
        assert_eq!(reviews["overall"]["fn"], 0);
    }
}
