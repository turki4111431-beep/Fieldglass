use fieldglass::{
    analyze::{artifact, kind},
    model::hash,
    rules::Pack,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
const CASES: &str = include_str!("evaluation-cases.json");

#[derive(Deserialize)]
struct Fixture {
    id: String,
    file: String,
    category: String,
    input: String,
    labels: BTreeSet<String>,
    incomplete: bool,
}

#[derive(Default, Serialize)]
struct Metrics {
    cases: usize,
    matched: usize,
    tp: usize,
    tn_cases: usize,
    fp: usize,
    missed: usize,
    parser_matches: usize,
    reproducible: usize,
    applicable: BTreeSet<String>,
}

impl Metrics {
    fn measure(&mut self, fixture: &Fixture, result: &fieldglass::model::Analysis, stable: bool) {
        let actual: BTreeSet<_> = result.issues.iter().map(|f| f.rule.clone()).collect();
        self.cases += 1;
        self.matched += usize::from(actual == fixture.labels);
        self.tp += actual.intersection(&fixture.labels).count();
        self.tn_cases += usize::from(actual.is_empty() && fixture.labels.is_empty());
        self.fp += actual.difference(&fixture.labels).count();
        self.missed += fixture.labels.difference(&actual).count();
        self.parser_matches += usize::from(result.incomplete == fixture.incomplete);
        self.reproducible += usize::from(stable);
        self.applicable.extend(result.rule_runs.keys().cloned());
    }

    fn scores(&self) -> serde_json::Value {
        let ratio = |a, b| {
            if b == 0 {
                None
            } else {
                Some(a as f64 / b as f64)
            }
        };
        serde_json::json!({"counts":self,"precision":ratio(self.tp,self.tp+self.fp),
            "recall":ratio(self.tp,self.tp+self.missed),
            "f1":ratio(2*self.tp,2*self.tp+self.fp+self.missed)})
    }
}

#[test]
fn measure_separate_frozen_evaluation_corpus() {
    let fixtures: Vec<Fixture> = serde_json::from_str(CASES).unwrap();
    let mut total = Metrics::default();
    let mut per_category = BTreeMap::<String, Metrics>::new();
    let mut unmatched = Vec::new();
    for f in &fixtures {
        let run = || artifact(&f.file, kind(&f.file).unwrap(), &f.input, &Pack::default());
        let result = run();
        let stable = serde_json::to_vec(&result).unwrap() == serde_json::to_vec(&run()).unwrap();
        total.measure(f, &result, stable);
        per_category
            .entry(f.category.clone())
            .or_default()
            .measure(f, &result, stable);
        let actual: BTreeSet<_> = result.issues.iter().map(|f| f.rule.clone()).collect();
        if actual != f.labels || result.incomplete != f.incomplete || !stable {
            unmatched.push(serde_json::json!({"case":f.id,"expected":f.labels,"reported":actual,
                "expected_incomplete":f.incomplete,"incomplete":result.incomplete,"reproducible":stable}));
        }
    }
    let output = serde_json::json!({
        "method":"Separate frozen synthetic artifacts. Match units are artifact/rule pairs; true negative counts are whole cases. Parser correctness is compared to the declared incomplete state. Reproducibility means byte-identical serialized observations on two fresh evaluations.",
        "limitations":"Same-project labels and sanitized controls with no live application sessions. Scores apply only to this corpus. Zero denominators are null.",
        "corpus_sha256":hash(CASES.as_bytes()),
        "overall":total.scores(),
        "categories":per_category.into_iter().map(|(k,v)|(k,v.scores())).collect::<BTreeMap<_,_>>(),
        "unmatched":unmatched,
    });
    if let Some(path) = std::env::var_os("FIELDGLASS_EVALUATION_OUTPUT") {
        std::fs::write(path, serde_json::to_vec_pretty(&output).unwrap()).unwrap();
    }
    assert!(unmatched.is_empty(), "{unmatched:#?}");
}
