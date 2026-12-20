# Fieldglass 0.8.2 and 0.8.3 offline comparison

Historical report. See [the 0.8.4 scorecard](quality/SCORECARD.md) for the new release. The current comparison script validates both saved reference hashes and runs the 0.8.4 test with reason-specific checks for rejected forms.

**The existing observation results were unchanged.** The improvement measured here is a stricter check on operator verification claims. The suite supplies no independent estimate of how often either release discovers exploitable vulnerabilities in deployed applications.

The [Rust comparison test](tests/review_benchmark.rs) compiled unchanged against the original 0.8.2 code and this release on Windows x64 with Rust 1.98.1. Both ran in release mode with locked dependencies and offline Cargo. Each run used fresh local data. The [0.8.2 predictions](benchmarks/review/0.8.2.json) and [0.8.3 predictions](benchmarks/review/0.8.3.json) include per-case results, SHA-256 corpus digests, individual review input digests, expected labels and metrics. Replaying both builds reproduced those two files byte for byte.

## Results

| Task and version | Cases | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Existing rule observations · 0.8.2 | 90 | 44 | 0 | 0 | 100% | 100% |
| Existing rule observations · 0.8.3 | 90 | 44 | 0 | 0 | 100% | 100% |
| Review form eligibility · 0.8.2 | 16 | 0 | 1 | 1 | 0% | 0% |
| Review form eligibility · 0.8.3 | 16 | 1 | 0 | 0 | 100% | 100% |

Precision is TP / (TP + FP). Recall is TP / (TP + FN). The JSON uses null when a denominator is zero. Never pool the two tasks.

### Existing observation labels

The [development set](tests/corpus.json) contains 78 cases including 26 HAR captures, 29 JS or TS sources, two source maps, and structured data, package and text controls. The [separate evaluation](tests/evaluation-cases.json) contains 12 additional positive, negative and parser controls. These fixtures include both risky and benign source examples. Inputs are parsed as data. The fixtures, labels and profile selection are identical between releases.

Each unique fixture and rule pair is one prediction. Extra rules count as false positives and missing expected rules as false negatives. Both releases matched all 90 expected rule sets, with 41 positive pairs in development and 3 in the separate evaluation. **48 files** correctly had no observations. Negative files and positive rule pairs have different units. There is no per-rule true negative assumption for unrelated inputs.

| Observation class | Labeled positive pairs | TP in each build | FP in each build | FN in each build |
|---|---:|---:|---:|---:|
| DOM flow | 10 | 10 | 0 | 0 |
| Header policy | 8 | 8 | 0 | 0 |
| Cookie attributes | 5 | 5 | 0 | 0 |
| API access declaration | 4 | 4 | 0 | 0 |
| Access configuration | 3 | 3 | 0 | 0 |
| Dependency advisory | 3 | 3 | 0 | 0 |
| Credential format | 2 | 2 | 0 | 0 |
| Form transport | 2 | 2 | 0 | 0 |
| HTTP status | 2 | 2 | 0 | 0 |
| JWT options | 2 | 2 | 0 | 0 |
| Guard declaration | 1 | 1 | 0 | 0 |
| Cache policy | 1 | 1 | 0 | 0 |
| Origin policy | 1 | 1 | 0 | 0 |

These labels include hardening checks and informational observations. They measure agreement with project-authored rules. No positive ground truth for actual IDOR/BOLA, broken authentication, sensitive data disclosure, server-side injection, invalid JWT acceptance, business logic abuse or runtime DOM execution is represented. Those vulnerability-level coverage rates are unmeasured.

### Review form eligibility

A [small local board fixture](tests/fixtures/board.rs) displays a classroom total. A faulty variant also prints an individual tally. The restricted control and two fresh faulty boards generate an example transcript. A seeded configuration observation gives the importer a real saved finding to bind to. The toy display is a trusted test component. Its contents never serve as evidence of a real deployment.

A positive means a submitted form is eligible to retain a verified operator disposition under the 0.8.3 contract. Each submission begins from a reset review and the test reloads its saved disposition. There is **one positive** and 15 negatives. The same exact form bytes are supplied to both versions.

| Cohort | 0.8.2 behavior | 0.8.3 behavior |
|---|---|---|
| 5 legacy controls | Accepted one note without repeat evidence. Rejected the other four. | Rejected all five unsupported claims. |
| 1 complete record | Rejected the unfamiliar reproduction field. | Saved the verified, run-bound record. |
| 10 inconsistent new records | Rejected the unfamiliar field in all ten. | Rejected missing or conflicting evidence, copied transcripts, reused references, absent context or steps, and scope mismatches. |

The earlier release did not support the new form. Its false negative reflects that incompatibility. Its one false positive reflects the stricter eligibility policy applied retrospectively. The new score is a contract regression result with a single positive, unsuitable for estimating reviewer reliability or detection accuracy. A well-formed fictitious transcript can still pass.

### Optional runtime checks

The [adapter controls](benchmarks/review/adapter-controls.json) cover six synthetic HAR entries and two scoped source files. One missing-policy case and one synthetic credential-pattern case each have a negative counterpart. The older native run and the newer run using the installed adapters each returned 1 TP, 1 TN, 0 FP and 0 FN per pair. The optional adapters differ between those runs, so this check serves only as an integration regression. It is outside the 90-case comparison. The checks exercised redaction, shared provenance, tool failure fallback and fresh execution. Timing is machine-specific.

## Reproduce on Windows

Use the [build prerequisites](README.md#build-on-windows-x64) with the locked dependency cache. Run these commands from the directory containing Cargo.toml.

```powershell
.\tools\compare-review.ps1
.\tools\compare-review.ps1 -BaselineSource 'C:\path\to\original-0.8.2\fieldglass'
```

The first command reruns the current build against the saved baseline. The second stages the supplied original source in a new folder, verifies corpus bytes and runs both versions. The script reports the output directory. It compares the full deterministic output files with the saved predictions. The baseline directory must contain the original Cargo.toml, build inputs and tests. If changed line endings cause a digest mismatch, restore the original LF files before comparing.

The sample HTML and JSON reports linked in the [build guide](README.md) are separate from the scored fixtures. They deliberately preserve an incomplete run with two missing bodies. Their timestamps and the optional adapter timings are outside the byte-for-byte comparison.

```powershell
cargo test --release --offline --locked
cargo test --release --offline --locked -- --include-ignored
```

The second command includes the installed ZAP bootstrap test and requires the existing [offline installation](OFFLINE_TOOLS.md). With the optional installed tools the 0.8.3 run passed **84 tests**, with zero failures or skipped tests. The 0.8.2 run passed 77 default tests plus the separate ZAP test. Both Windows release binaries built, formatting and strict Clippy passed. Cargo emitted the existing future-compatibility notice for `proc-macro-error2` 2.0.1.

To repeat the optional adapter check, provide the original release CLI and an existing scratch directory. Its output includes elapsed times, which are excluded from deterministic comparisons.

```powershell
.\tools\verify-offline-analyzers.ps1 -Executable '.\target\release\fieldglass-cli.exe' -ToolDirectory "$env:LOCALAPPDATA\Fieldglass\OfflineTools" -WorkDirectory $env:TEMP -BaselineExecutable 'C:\path\to\0.8.2\fieldglass-cli.exe'
```

No customer captures, third-party services or live applications were used. Existing transport regressions use local test servers. The comparison test needs no running service. Earlier benchmark documents and root JSON files describe their own historical measurements.
