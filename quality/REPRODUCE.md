# Reproducing the Windows measurements

Use a private local path, Windows x64, PowerShell 7.2 or newer, the MSVC tools, Windows SDK and the pinned Rust 1.98.1 MSVC toolchain. Put the x64 SDK bin folder containing `fxc.exe` on PATH. Keep Cargo.lock and the vendored macro intact. Build dependencies, the matching LLVM tools and optional analyzers must already be installed for an entirely disconnected run. The source archive does not bundle those items. See [offline tools](../OFFLINE_TOOLS.md) for the optional installations. Keep ordinary and instrumented builds in different target directories. Use one checkout per target and run these commands sequentially.

## Complete release run

From the directory containing Cargo.toml, use an empty output directory. The environment variables only select destinations for measurements. The ordinary tests do not consume the archived predictions.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$env:CARGO_NET_OFFLINE = 'true'
$out = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))).FullName
$env:CARGO_TARGET_DIR = Join-Path $out 'release-target'
$env:FIELDGLASS_BENCHMARK_OUTPUT = Join-Path $out 'performance.json'
$env:FIELDGLASS_EVALUATION_OUTPUT = Join-Path $out 'evaluation.json'
$env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT = Join-Path $out 'review.json'
cargo fmt --all -- --check
if ($LASTEXITCODE) { throw 'Format' }
rustfmt --edition 2021 --check vendor\stacksafe-macro\src\lib.rs
if ($LASTEXITCODE) { throw 'Vendored format' }
rustfmt --edition 2024 --check tools\coverage-wrapper.rs tools\report-cost.rs
if ($LASTEXITCODE) { throw 'Tools format' }
cargo clippy --release --locked --offline --all-targets --all-features -- -D warnings
if ($LASTEXITCODE) { throw 'Clippy' }
cargo build --release --locked --offline --bins
if ($LASTEXITCODE) { throw 'Build' }
cargo test --release --locked --offline --all-features -- --include-ignored
if ($LASTEXITCODE) { throw 'Regression' }
$cli = Join-Path $env:CARGO_TARGET_DIR 'release\fieldglass-cli.exe'
.\tools\compare-review.ps1 -OutputDirectory "$out\comparison"
.\tools\verify-large-har.ps1 -Executable $cli -Directory $out
$env:FIELDGLASS_BENCHMARK_OUTPUT = $null
$env:FIELDGLASS_EVALUATION_OUTPUT = $null
$env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT = $null
```

The full regression command includes an installed ZAP test. Omit `-- --include-ignored` for a native-only test run and record the skipped test. The large HAR script generates a 1 GiB file and removes it after the run. The explicitly selected local tests use synthetic data and disposable loopback listeners. The ordinary offline analysis path does not require a listener, Docker or a cloud service.

## Reference releases and paired tests

Set `$source082` and `$source083` to trusted prior source directories containing Cargo.toml. Set `$cli083` to the independently built 0.8.3 release CLI. The [audit](AUDIT-0.8.3.md) identifies the reference archive. The saved predictions let you verify current output without old binaries. Rebuilding the original requires those earlier sources and their cached dependencies. The old dependency graph can emit its original future-compatibility warning.

```powershell
.\tools\compare-review.ps1 -BaselineSource $source082 -OutputDirectory "$out\comparison"
.\quality\heldout\Test-ReviewHoldout.ps1 -BaselineExecutable $cli083 -Executable $cli -Workspace $out
.\tools\verify-offline-analyzers.ps1 -Executable $cli -BaselineExecutable $cli083 -ToolDirectory "$env:LOCALAPPDATA\Fieldglass\OfflineTools" -WorkDirectory $out
.\tools\report-cost.ps1 -Source $source083 -WorkDirectory "$out\report-old"
.\tools\report-cost.ps1 -Source . -WorkDirectory "$out\report-new"
```

The comparison test rejects an unexpected error even if a form was intended to fail. The archived 0.8.2 and 0.8.3 files have checksums in the comparison script. It compares corpus hashes, expected rule sets, form bytes, dispositions and version-specific predictions. `true_negative_files` in that historical format means a file with no expected or observed labels, including incomplete inputs. Three evaluation cases are deliberately incomplete. The second corpus reports parser status and repeatability independently.

The first 26-form result is preserved under [heldout](heldout/result.json). The original guide in the freeze manifest is archived as [REVIEW_GUIDE-0.8.3.md](heldout/REVIEW_GUIDE-0.8.3.md). The harness uses the same synthetic observation for every submission. Every new run after publication is a regression check. Keep the original labels and record mismatches. A fresh independent study needs new labels and unseen material.

For adjacent scan timing run the identical `tests/benchmark.rs` release tests in both versions with `FIELDGLASS_BENCHMARK_OUTPUT` set separately. First build both executables with `cargo test --release --locked --offline --test benchmark --no-run` in separate target directories. Run the printed test executables in sequence without another build in progress. Each pass uses a fresh database and an unchanged rescan. The operating system file cache and background activity remain uncontrolled. Timing results will vary.

## Coverage and advisory checks

Use matching `llvm-tools-preview` from the pinned Rust toolchain. Run in a fresh shell or with the measurement variables cleared as above. See [Rust compiler coverage instrumentation](https://doc.rust-lang.org/rustc/instrument-coverage.html). The script builds a workspace-only compiler wrapper. It leaves third-party crates in their usual release configuration. Compiler line records include production source files under src. Trailing inline test modules and integration test code are excluded. The wrapper uses optimization level zero for the workspace. Line coverage does not establish branch, path or input-space coverage.

```powershell
.\tools\measure-coverage.ps1 -OutputDirectory "$out\coverage" -IncludeInstalledTools -IncludeAdapterControls
$run = Get-ChildItem "$out\coverage" -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'summary.json') } | Select-Object -First 1
$measured = Get-Content (Join-Path $run.FullName 'summary.json') -Raw | ConvertFrom-Json
if (100 * $measured.critical.covered -lt 95 * $measured.critical.lines) { throw 'Critical line coverage below 95%' }
```

The script writes `suite-only.json` before running the optional adapter controls and `summary.json` afterwards. Use the full report to match the expanded workload. The control script reuses the instrumented CLI for its native and optional modes. The independent release adapter comparison above uses two release binaries. Coverage relies on actual profiles from the children. Machine-readable counts include the full file lists. The baseline on this machine needed `RUST_MIN_STACK=16777216` only for its unoptimized coverage run. Clear that variable for the current run. The normal release tests use the default stack.

The [dependency summary](dependency-audit.json) pins the [RustSec advisory database](https://rustsec.org/) revision and tool version used for this review. With cargo-audit 0.23.0 and a local advisory checkout at that commit, run the following in each checkout. Check the commit with `git -C $db rev-parse HEAD` first.

```powershell
cargo audit --db $db --no-fetch --no-yanked --json
```

This intentionally excludes registry yank checks. Compare the whole unmaintained list and vulnerability count. Local patches, application logic and third-party executables require separate review. Version pins preserve reproducibility as advisory data changes.
