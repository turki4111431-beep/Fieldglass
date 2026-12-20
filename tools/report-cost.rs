//! Identical reporting workload for baseline and candidate, independent of detectors.
use fieldglass::{
    VERSION,
    model::{Analysis, Asset, Run, Snapshot, hash},
    report,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, time::Instant};

#[test]
fn measure_rendering() {
    let mut sample = Snapshot {
        audit_version: 2,
        ..Default::default()
    };
    for n in 0..3000 {
        let path = format!("record-{n}.txt");
        let mut result = Analysis::default();
        result.issue(
            "EXT-POLICY",
            "Info",
            "Policy observation",
            "Observed test configuration",
            "Review owner record",
            1,
        );
        sample.assets.push(Asset {
            sha256: Some(hash(path.as_bytes())),
            path,
            kind: "TEXT".into(),
            bytes: 64,
            result,
        });
    }
    let run = Run {
        id: 1,
        at: 0,
        files: 3000,
        findings: 3000,
        us: 0,
        hits: 0,
        coverage_status: String::new(),
    };
    let mut times = Vec::new();
    let mut bytes = 0;
    let expected: BTreeSet<_> = sample.assets.iter().map(|a| a.path.as_str()).collect();
    for n in 0..6 {
        let clock = Instant::now();
        let result = report::json("Sample", &run, std::hint::black_box(&sample)).unwrap();
        let elapsed = clock.elapsed().as_micros();
        if n > 0 {
            times.push(elapsed);
        }
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 3000);
        assert_eq!(parsed["coverage"]["evidence"]["operator_verified"], 0);
        let actual: BTreeSet<_> = parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["details"]["Affected resource"].as_str().unwrap())
            .collect();
        assert_eq!(expected, actual);
        bytes = result.len();
    }
    let mut sorted = times.clone();
    sorted.sort_unstable();
    let metrics = json!({"version":VERSION,"assets":sample.assets.len(),"rendered_bytes":bytes,
        "timings_us":times,"median_us":sorted[2],"method":"In-memory report::json for 3000 distinct local observations, including grouping, assessment and rendering. One warm-up and five samples. Output validation runs outside the timed interval."});
    fs::write(
        std::env::var_os("FIELDGLASS_REPORT_COST").unwrap(),
        serde_json::to_vec_pretty(&metrics).unwrap(),
    )
    .unwrap();
}
