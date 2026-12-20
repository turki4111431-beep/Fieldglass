use fieldglass::{
    analyze::with_options,
    profile::{Profile, ScanOptions},
    rules::Pack,
    store::Store,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Instant,
};
#[derive(Deserialize)]
struct Case {
    id: String,
    kind: String,
    input: String,
    expected: BTreeSet<String>,
    #[serde(default)]
    quality: bool,
}
#[test]
fn measure_labeled_corpus_and_incremental_runs() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("corpus.json")).unwrap();
    let mut tp = 0;
    let mut fp = 0;
    let mut fn_count = 0;
    let mut exact = 0;
    let mut negative_files = 0;
    let mut true_negative_files = 0;
    let mut decisions = BTreeSet::new();
    let mut differences = vec![];
    let mut by_rule = BTreeMap::new();
    for c in &cases {
        let opts = ScanOptions {
            profile: if c.quality {
                Profile::MaximumQuality
            } else {
                Profile::Standard
            },
            ..Default::default()
        };
        let a = with_options(
            "fixture",
            &c.kind,
            &c.input,
            &Pack::default(),
            &opts,
            &std::sync::atomic::AtomicBool::new(false),
        );
        decisions.extend(a.rule_runs.keys().cloned());
        let actual = a
            .issues
            .into_iter()
            .map(|f| f.rule)
            .collect::<BTreeSet<_>>();
        if c.expected.is_empty() {
            negative_files += 1;
            if actual.is_empty() {
                true_negative_files += 1;
            }
        }
        let extra = actual.difference(&c.expected).collect::<Vec<_>>();
        let missed = c.expected.difference(&actual).collect::<Vec<_>>();
        tp += actual.intersection(&c.expected).count();
        fp += extra.len();
        fn_count += missed.len();
        for rule in actual.union(&c.expected) {
            let counts = by_rule.entry(rule.clone()).or_insert([0, 0, 0]);
            counts[match (actual.contains(rule), c.expected.contains(rule)) {
                (true, true) => 0,
                (true, false) => 1,
                _ => 2,
            }] += 1;
        }
        if actual == c.expected {
            exact += 1
        } else {
            differences.push(json!({"case":c.id,"extra":extra,"missed":missed}));
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path().join("source");
    fs::create_dir(&folder).unwrap();
    let count = 256;
    for i in 0..count {
        let mut source = String::new();
        for j in 0..64 {
            source += &format!(
                "export function read{j}() {{ return fetch('/api/resource/{i}/{j}', {{method:'GET'}}); }}\n"
            );
        }
        fs::write(folder.join(format!("client-{i}.ts")), source).unwrap();
    }
    let mut trials = Vec::new();
    let mut cold = Vec::new();
    let mut warm = Vec::new();
    let mut total_bytes = 0;
    for pass in 0..5 {
        let db = Store::init(temp.path().join(format!("bench-{pass}.db"))).unwrap();
        let id = db.permit(&folder).unwrap();
        let start = Instant::now();
        let first = db.scan(id).unwrap();
        let cold_ms = start.elapsed().as_secs_f64() * 1000.;
        let start = Instant::now();
        let second = db.scan(id).unwrap();
        let warm_ms = start.elapsed().as_secs_f64() * 1000.;
        assert_eq!(first.parsed, count);
        assert_eq!(second.cached, count);
        assert_eq!(second.parsed, 0);
        total_bytes = second.bytes;
        cold.push(cold_ms);
        warm.push(warm_ms);
        trials.push(
            json!({"empty_cache_ms":cold_ms,"warm_cache_ms":warm_ms,"cache_hits":second.cached}),
        );
    }
    cold.sort_by(f64::total_cmp);
    warm.sort_by(f64::total_cmp);
    let output = json!({"build":if cfg!(debug_assertions){"debug"}else{"release"},"platform":std::env::consts::OS,"arch":std::env::consts::ARCH,
      "advisory_ranges":fieldglass::imports::advisory_count(),
      "accuracy":{"corpus":"Hand-labeled synthetic cases. Each file/rule pair is one observation. This corpus is not an independent field evaluation.","cases":cases.len(),"exact_cases":exact,"true_positives":tp,"false_positives":fp,"false_negatives":fn_count,"negative_control_files":negative_files,"true_negative_files":true_negative_files,"executed_rule_ids":decisions,"f1":(2*tp) as f64/(2*tp+fp+fn_count) as f64,
      "precision":tp as f64/(tp+fp) as f64,"recall":tp as f64/(tp+fn_count) as f64,"by_rule_tp_fp_fn":by_rule,"differences":differences},
      "performance":{"method":"Wall-clock from scan entry through SQLite commit, five fresh app databases followed by unchanged rescans. OS file cache uncontrolled. Excludes fixture creation, DB initialization and UI rendering.","files":count,"bytes":total_bytes,"endpoints_per_file":64,"empty_cache_median_ms":cold[2],"warm_cache_median_ms":warm[2],"trials":trials}});
    if let Some(path) = std::env::var_os("FIELDGLASS_BENCHMARK_OUTPUT") {
        fs::write(path, serde_json::to_vec_pretty(&output).unwrap()).unwrap();
    }
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
    assert_eq!(fp, 0, "unexpected finding on the labeled corpus");
    assert_eq!(fn_count, 0, "missed labeled observations: {differences:?}");
    assert_eq!(exact, cases.len());
}
