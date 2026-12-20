# Fieldglass 0.8.4

The [architecture audit](quality/AUDIT-0.8.3.md), [saved phase results](quality/CHECKPOINT.json) and [scorecard](quality/SCORECARD.md) document the current release. The scorecard separates evidence quality from vulnerability detection accuracy and lists outstanding work.

## Fieldglass 0.8.3

- The [paired benchmark](REVIEW_BENCHMARK.md) reproduced 44 expected observation pairs on 90 fixtures in both builds. The new review policy rejected 15 incomplete or inconsistent verification forms and accepted one complete form.
- The Windows release suite passed 84 tests including the optional installed ZAP test. Formatting, strict Clippy, both release builds, the CLI review form and the offline ZAP and Gitleaks control script passed. The existing proc-macro-error2 future-compatibility notice remains.
- Checked the overview, filters and evidence checklist with the bundled sample in an isolated GPUI workspace. Opened a local 0.8.2 operator decision in 0.8.3 and confirmed its previous digest remained visible while its verified status and score were withheld.

## Fieldglass 0.8.2 — ZAP alert integration

- ZAP findings expose the original alert name, plugin ID, alert reference, risk, confidence, and a plain-text rule description. Equivalent alerts retain the native finding and its captured evidence. Standalone alerts use the ZAP title. Exact repeated instances are collapsed while distinct instances retain their redacted evidence and HAR references.
- ZAP status records fresh verified passive completion separately from coverage gaps and native cache hits. Re-running the same fixture reused native analysis and completed a new offline ZAP analysis.
- Retested the approved 47-entry HAR with the rebuilt CLI and an isolated workspace database. ZAP freshly processed 44 entries and produced 28 normalized observations. Three transport failures and two unavailable cached representations explain the incomplete coverage.
- Formatting, strict Clippy, all 77 release tests, the additional installed-ZAP runtime test, and both release binaries passed. The local fixture suite verified original alert metadata, deduplication, redaction, fresh execution, and the native fallback on ZAP failure.

## Fieldglass 0.8.1 — offline ZAP import repair

- Reproduced exit 1 with 0.8.0 and a previously approved 47-entry HAR in an isolated database copy. The original production run discarded its console output. A synthetic Chrome-style HTTP/3 message reproduced the start-line parser failure and zero imported messages in the pinned ZAP console. Verified installed ZAP 2.17.1, exim 0.22.0, automation 0.62.0, passive add-ons and Temurin 21.0.13.1+2 against the manifest.
- The staged HAR now uses HTTP/3 for h3 request and response version fields. A compatibility run with this change imported all 44 eligible messages and retained the three transport failures and two unavailable cached representations. The original capture stays intact.
- The launcher drains ZAP stdout and stderr through a bounded in-memory reader. Only fixed failure descriptions and exit status are reported. Import count, queue activity, passive wait completion, report completion and plan success must be confirmed in order before reading alerts. Passive-only operation uses the existing zero-capability AppContainer and disabled replay.
- Failed ZAP runs save native findings and distinct incomplete status. Cancellation still discards the interrupted run. No partial ZAP observations enter the fallback snapshot.

### Verified on Windows x64

- Passed `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --release --locked` (77 passed, one installed-runtime test run separately), `cargo test --release --locked --lib synthetic_zap_bootstrap -- --ignored` (one passed), and `cargo build --release --locked --bins`. Cargo retains the existing future-compatibility notice for proc-macro-error2.
- The final CLI returned exit 0 on the same approved HAR and recorded 29 normalized passive observations. These are unverified. The real-tool fixture suite passed HTTP/3 import, deliberately short import, malformed start-line exit 1, redaction, independent native history and HTML/JSON fallback checks. The GUI started with a responsive window and isolated workspace. Analyzer validation used the CLI and shared Rust engine.
- The optional ZAP limit remains 48 MiB. Incomplete capture evidence can still appear on a successful ZAP run. Unsupported HTTP start lines fail explicitly. Next task if another exporter fails is to reproduce its version notation with a synthetic fixture.

## Fieldglass 0.8.0

Baseline is `2eb4792` (0.7.0). The native analysis and report paths remain available without optional tools.

- Pinned and integrity-checked ZAP 2.17.1, Temurin 21.0.13.1+2, Gitleaks 8.30.1, and the selected bundled ZAP add-ons. Generated an installer manifest from the verified official archives.
- Implemented the Windows AppContainer launcher, isolated staging, process-tree cancellation, and the ZAP automation plan with `sendRequests: false`, passive queue wait and local report export. A synthetic startup test confirmed the JVM runs in the AppContainer and identified ZAP's mandatory Call Home add-on. The package includes that pin, uses ZAP silent mode and relies on OS network isolation at runtime.
- Implemented the optional Gitleaks directory command with bounded local staging and enumerated, normalized source evidence. Git history and project rule overrides are excluded.

## Integration validation

- A fresh install from official archives verified every selected tool file. The pinned ZAP Automation Framework uses a local HAR import with replay disabled, confirms the imported-message count and validates that its passive queue received messages before collecting a report. A credential fixture established that Gitleaks also emits an overlapping generic rule, so Fieldglass consolidates enclosed matches and retains the rule references.
- The first full release gate passed. Installed-analyzer tests verified five submitted HAR records, one transport exclusion, two staged source files, Git metadata exclusion, redacted exports, and explicit missing-tool failure. The baseline and upgraded builds each recorded one true positive and one true negative for each of the two labeled checks, with zero false positives and false negatives.
- Added explicit cached-representation and body gap reporting and extended Gitleaks to a single authorized source file.

- Verified successful and deliberately short ZAP imports in separate AppContainers. The short import failed on its message-count assertion and produced no report. Installed the verified packages in the default per-user Windows directory. Added source-scope guards for Git history and HAR files.

## Release verification

- Passed cargo fmt --all, cargo clippy --all-targets --all-features -- -D warnings, cargo test --release --locked (76 passed) and cargo build --release --locked --bins. The separately enabled installed-ZAP test also passed. Cargo reports a future compatibility notice for proc-macro-error2 2.0.1.
- Verified the packaged GUI and CLI against the release SHA-256 hashes. The GUI started, created an isolated SQLite workspace and responded. The analyzer flows were exercised through the shared engine and packaged CLI. Interactive GUI controls were not exercised.
- The packaged CLI passed the six-entry HAR fixture, selected file and directory scope, history exclusion, missing tools, provenance, deduplication and HTML/JSON redaction tests. [Measured results](OFFLINE_BENCHMARK.json) cover two labeled responses and two labeled files. Both builds had two true positives, two true negatives and zero errors. ZAP took 10.659 seconds and Gitleaks took 0.609 seconds including startup and staging.
- Reproduce with tools/verify-offline-analyzers.ps1 using -Executable, -BaselineExecutable, -ToolDirectory and -WorkDirectory. Use the 0.7.0 CLI as the baseline.
- Limits include the 48 MiB ZAP import budget, 8 MiB per source file, 128 MiB of staged source and 8,000 files. Repeated method/URL pairs can have ambiguous entry references. The next validation task is independent labeled capture and source evaluation within authorized scope.
