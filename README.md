# Fieldglass 0.8.4

Fieldglass is a Windows Rust and GPUI workspace for offline review of approved artifacts. This release binds reviews to the selected evidence, protects saved runs, limits input processing and improves report generation. The scope of the detection rules remains that of 0.8.2. A reviewer must document reproduced impact before Fieldglass displays a verified disposition.

| Start here | Contents |
|---|---|
| [Quality scorecard](quality/SCORECARD.md) | Measured results, acceptance gaps, test coverage and reproducibility |
| [Architecture audit](quality/AUDIT-0.8.3.md) and [checkpoints](quality/CHECKPOINT.json) | Pre-change baseline and completed phases |
| [Review guide](REVIEW_GUIDE.md) | Evidence classes, operator records, desktop and CLI workflows, JSON migration |
| [Capability matrix](CAPABILITIES.md) | Supported evidence by area, conservative defaults and unsupported conclusions |
| [Historical comparison](REVIEW_BENCHMARK.md) | Versions 0.8.2 and 0.8.3 with original labels. The scorecard includes the 0.8.4 comparison. |
| Sample reports in [HTML](benchmarks/review/sample/sample.html) and [JSON](benchmarks/review/sample/sample.json) | Seven bundled artifacts, two potential issues, one configuration concern and three informational observations. No verified vulnerabilities. Two response bodies are missing, so coverage is incomplete. |
| [Optional analyzers](OFFLINE_TOOLS.md) | Existing offline ZAP and Gitleaks installations and scope requirements |

## Build on Windows x64

Use Rust 1.98.1 for the MSVC target, MSVC Build Tools and the Windows SDK. Put the SDK x64 directory containing `fxc.exe` on PATH. The commands below assume the pinned toolchain and locked crates are already cached locally. Keep the [local stacksafe macro patch](vendor/stacksafe-macro/PATCH.md) with the source.

```powershell
cargo build --release --locked --offline --bins
cargo test --release --locked --offline
cargo fmt --all -- --check
cargo clippy --release --locked --offline --all-targets -- -D warnings
.\tools\compare-review.ps1
```

With the default Cargo output location, start `target\release\fieldglass.exe` or use `target\release\fieldglass-cli.exe --help`. The installed-runtime ZAP test is opt-in. See [reproduction instructions](REVIEW_BENCHMARK.md#reproduce-on-windows).

## Review a saved run

Open **Overview** for class counts, then **Security findings** for all records. The overview highlights operator-verified, strong and potential items. Configuration concerns, informational observations and closed records remain accessible. Open a record for provenance, limitations and a manual checklist. **Report generator** saves self-contained HTML or JSON.

The bundled sample uses invented data. Analysis and review need no paid service, Docker or live target. The existing local header check requires explicit approval. Optional model assistance remains off by default. Supplied JavaScript and review steps are data and are never executed by the review workflow.

**Upgrading** Close Fieldglass and back up the workspace including any SQLite sidecars before upgrading. Version 0.8.4 reads earlier databases and adds columns. Older clients cannot read newly protected runs. Use the backup if you need to roll back. Legacy runs carry a warning because they lack the new project and run binding. Older verified decisions without repeat evidence need review. Ambiguous historical decisions and inconsistent duplicate links are left unapplied. The JSON export keeps `fieldglass-evidence-report-v2` and adds per-artifact occurrence IDs.

Treat original captures, review forms and exported files as sensitive. The application protects stored values with the current Windows account. Reports and temporary files staged for export use the destination directory's access controls. Use a private local directory and inspect reports before sharing.
