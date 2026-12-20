# Fieldglass project state

The current source release is **0.8.4**. Start with [the build guide](README.md), [evidence review](REVIEW_GUIDE.md), [the capability matrix](CAPABILITIES.md) and [the quality scorecard](quality/SCORECARD.md). Resume from the [phase checkpoints](quality/CHECKPOINT.json). Earlier results below and the old TASK_QUEUE.json are historical.

## Fieldglass 0.5.0 verified baseline

## Run on Windows x64

Open Fieldglass-0.5.0.exe. For offline capture review, select **Website review → Maximum Quality (recommended) → Open HAR or Burp capture**. Use **Try sample** for a local demonstration. The run shows HTTP metadata counts separately from parsed and omitted bodies. Quick Header Review sends one approved HEAD request to a numeric loopback test server.

Build from the Cargo.toml directory with the pinned Rust 1.98.1 MSVC toolchain, MSVC Build Tools, and the Windows SDK including FXC. Use `cargo build --release --locked --bins` or `cargo run --release --locked --bin fieldglass`.

## Architecture and changes

- GPUI desktop and CLI share the scoped offline engine and the SQLite workspace with Windows DPAPI. Cache identity includes content, analysis options, scope, rule-pack digest and engine digest. Force reanalysis bypasses the cache.
- Maximum Quality streams HAR input and parses bounded HTML, XHTML, JavaScript, JSON, YAML and XML response bodies. The standalone parser also recognizes TOML, JSON Lines, npm manifests and Cargo locks. Imported text uses UTF-8. Non-HAR files have a 16 MiB cap.
- Quality mode links a supported subset of relative named JavaScript and TypeScript module imports to local return summaries. It correlates captured and source evidence using byte identities. The CLI compares pre-recorded sessions using operator-supplied allow/deny expectations. It never initiates network validation from a capture.
- Operator evidence decisions are bound to saved runs. Evidence attestation is explicitly attributed to the operator. A valid CVSS 4.0 vector is required for scoring. Deterministic checks require zero AI credits. Optional Ollama assistance is disabled by default and requires a local model and opt-in budget.
- The advisory loader verifies the bundled npm snapshot digest and comparator syntax. The refresh script can stage a reviewable extract and excludes withdrawn entries.

## Verified

- Formatting, all 56 release tests, strict release Clippy and both release binaries passed. The two release target directories produced matching desktop and CLI SHA-256 digests. The GPUI dependency graph still emits a transitive future-compatibility notice for proc-macro-error2.
- The packaged desktop opened in an isolated Windows workspace. The guided website page displayed the active profile, the local header action and a saved Maximum Quality sample with body omissions.
- A 1,073,741,824-byte Maximum Quality HAR completed in 3,275.96 ms at a measured 9,334,784-byte process peak working set. Both requests had metadata analyzed. The 1 MiB body budget omitted the first body, and the second body produced line evidence. Export and cached replay preserved the counts.
- The development corpus matched 78 of 78 cases. The separate frozen corpus matched 12 of 12. Three pinned upstream artifacts passed parser and digest checks. [EVALUATION.md](EVALUATION.md) and [BENCHMARKS.json](BENCHMARKS.json) describe the inputs and counting units.

## Remaining work

The separate evaluation shares project authorship. No independently labeled runtime vulnerability corpus was measured. The static model and advisories cover bounded subsets. Full application and language limitations are in [CAPABILITIES.md](CAPABILITIES.md).

The next engineering task is to pin cached Ollama guidance to the installed model digest. See [TASK_QUEUE.json](TASK_QUEUE.json) for the acceptance cases.
