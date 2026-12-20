# Fieldglass 0.8.3 pre-implementation audit

Recorded on 2026-12-20 before product changes. The supplied workspace has no Git repository. The baseline source ZIP SHA-256 is `139dfac52c69e2ceca91f73998e86ac857a7fbd2afc0614e4606521014a3c197`. Sources are the unpacked local release, its pinned lockfile, tests and retained outputs. This is an engineering review of the local product. No outside application was evaluated.

## Baseline measurements

- Windows x64, Rust 1.98.1 MSVC, GPUI 0.2.2, 652 locked packages including the workspace. The release regression run with installed optional ZAP passed all 84 tests. Cargo still warns about the private `proc_macro` re-export in proc-macro-error2 2.0.1 through stacksafe-macro and GPUI.
- The 0.8.3 comparison export SHA-256 is `93a71dd32e47422fcdaf2396df9b82734b75c3daeadc543b54eb197778dbe5a1`. Replay matched the saved bytes. All 90 fixture rule sets matched, with 44 true positive rule pairs, zero additional and zero missed. Of 48 empty matches, three are expected-incomplete documents. The 78 development items supply 41 positives. The separate 12 evaluation items supply only three. Both share project authorship. Aggregate precision and recall on those rule labels are 100%. Real vulnerability precision and recall remain unmeasured.
- The review benchmark matched all 16 form dispositions. One example is eligible under the new contract. The other 15 should be refused. The only positive is a toy transcript attached to a seeded configuration observation. The harness treats every import failure as rejection, so it needs reason-specific support. No benchmark label attests to real harm.
- The existing 256-file benchmark recorded 1,346.57 ms cold median and 223.91 ms warm median over five passes. Its wall times include SQLite and depend on the machine and file cache. It has no report-generation cost measure.
- No previous compiler line coverage report was supplied. System LLVM 23 rejected Rust's raw format. A matching toolchain LLVM 22 smoke test succeeded. The critical set is fixed before instrumenting, below.
- Three independent read-only agent reviews challenged benchmark methodology, review integrity, and input/resource management. Their findings are incorporated below. They used the same project, so this does not constitute external certification or independent application truth labels.

## Architecture and trust boundaries

| Layer | Components and responsibilities | Baseline observations and risks |
|---|---|---|
| Build and dependencies | Cargo.lock, build.rs, MSVC manifest, GPUI resources, bundled rule/advisory data | Hash-based cache invalidation covers analysis sources. Source code and manifests from the baseline are available locally. The release has a future-compatibility warning. No current dependency audit or whole-product security assurance is on file. |
| Entrypoints | main, desktop, views, ui, website_dialog, fieldglass-cli | GPUI and CLI share Store. Scanning runs on a worker. Desktop renders a potentially large report on the UI thread before file selection. It can export earlier decisions or a revoked run. Import binds only the run, even from a different selected finding. |
| Scope and settings | scope, profile, rules, store, CLI | Windows local drives, canonical paths, reparse and hard-link exclusions, extension allowlist, file limits and revocation epochs. Auxiliary option readers check metadata then deserialize unbounded input. Parser diagnostics can echo untrusted fields. |
| Intake and completeness | har, content, capture_body, representation, imports, quality | Streaming HAR prefix, cancellation and checkpoints, decompression and parser limits, recorded MIME and 304 checks, bounded details and explicit omissions. Standard mode skips bodies. Non-HAR limit is 16 MiB. One entry can exceed the estimated observation reserve. Counts are checked after cache writes and before final enrichment. A workspace budget is not a peak memory guarantee. |
| Analysis | analyze, source, semantic, imports, credentials, privacy, rules | Structured language parsers and fixed scoped predicates operate on supplied data. No user JavaScript execution. Ordinary content cache can return another file's document label. Package versions may include private build or prerelease text. Redaction is heuristic. |
| Optional adapters | analyzers, analyzers/gitleaks, offline | Pinned binary validation, local staging, Windows AppContainer and job limits. Matching alerts attach to existing observations. ZAP failures retain native observations with explicit incompleteness. Adapter and tool provenance are distinct from proof of impact. No claim of comprehensive sandbox assurance. |
| Persistence | store, vault, model | SQLite WAL, Windows DPAPI, transactional reviews, scoped cache and checkpoint checks. The protected snapshot itself lacks project/run binding. Both previous-run comparisons and the approved header action deserialize it independently. Legacy workspace compatibility and misbinding must be tested together. |
| Decision model | evidence, reproduction, assessment, sessions | Five classes, separate dispositions, redacted transcript digests. Grouped rows can promote unrelated artifacts with identical public display identity. Whitespace-only tests do not reject all invisible characters. CVSS comes from a manual vector. Record consistency cannot authenticate the reviewer or prove causal impact. |
| Reporting | report, quality, graph, views | HTML escaping, CSP, JSON v2 and no-clobber persistence. HTML project label differs from JSON. Repeated all-asset searches for local issues and double sorting increase report work. Large reports are materialized in memory. A dismissed observation remains auditable. |
| Local services | website, headers, ai | Numeric loopback checks require approval. Local model support is disabled by default, with structured output and limits. Advice cache uses a mutable model name and configuration, without an installed model digest. No advice is verification evidence. |
| Quality and release | tests, sample, tools, benchmarks, documentation | Repeatable project controls, optional real adapter checks and a 1 GiB HAR harness. No independent representative vulnerability benchmark. Replay pins a current filename and trusts the default saved baseline. No branch, mutation or fuzz coverage guarantee. |

## Capability inventory before changes

| Area | Available signal | Unsupported conclusion |
|---|---|---|
| Access control | Selected guard declarations and root configuration | Effective authorization across middleware or enforcement layers |
| IDOR and BOLA | Comparison of exact unambiguous queryless requests with declared allow/deny expectations in distinct HAR files | Account identity, object ownership and unauthorized access from IDs, statuses or matching bytes |
| Authentication and sessions | Recorded cookie constraints, conventional names and reviewed differences | Session fixation, privilege lifecycle or effective revocation |
| Sensitive data | Selected credential formats, public examples and contextual counts, cache and origin metadata | Actual privileges, comprehensive sensitivity classification, observed third-party disclosure |
| API authorization | OpenAPI access declarations and local references | Runtime policy consistency across roles |
| Injection | Modeled browser markup flow only | Dedicated SQL, command, template and other server-side injection assessment |
| DOM XSS | Bounded AST and named-import source flow observations | Runtime execution, complete sanitization or framework behavior |
| JWT | Selected expiration option observations | Acceptance of invalid signatures or claims |
| Dependencies | Scoped bundled npm advisory comparisons, Cargo and npm inventory | Current global advisory coverage, deployed exploitability or call-path reachability |
| Hardcoded credentials | Native patterns and optional Gitleaks with values withheld | Validity, entitlement, or coverage of every format |
| Business logic | A human can document an existing observation. The toy board is a form test. | Automated workflow testing or business logic inference |
| HTTP hardening | Header, cookie, form, transport, mixed content and response policy observations | Missing controls or status codes alone cannot establish impact |

No independent real vulnerability labels are available in the workspace. The engineering scope is defensive review, correctness, resilience and quality measurement. Automated discovery against real or realistic targets is outside this implementation. Unsupported categories remain explicit. No placeholder engines, benchmark-specific filters or silent suppression are planned.

## Fixed measurement protocol and phases

Use the 0.8.3 source archive as the pre-change reference. Keep previous labels and predictions unchanged. Count automated LLVM **line** coverage on whole source files, including misses. The critical group is analyze.rs, analyzers.rs, analyzers/gitleaks.rs, capture_body.rs, content.rs, credentials.rs, har.rs, imports.rs, privacy.rs, representation.rs, rules.rs, semantic.rs, sessions.rs and source.rs. Report separate totals for all product sources and the decision layer (assessment.rs, evidence.rs and reproduction.rs). Disclose any missing files, instrumentation limitations and environment constraints. Do not equate coverage with correctness.

| Phase | Scope | Acceptance before checkpoint |
|---|---|---|
| 0 · Audit | Baseline and independent review | Freeze scope and denominators, rerun 84 tests and verify the existing comparison bytes. |
| 1 · Evidence integrity | Saved runs, provenance, review text and approvals | Reject swapped run records and mismatched review imports. Retain legacy access. Avoid cross-artifact promotion. Reject invisible evidence. Revalidate exports. Run the complete release suite and record counts. |
| 2 · Input and resource quality | Privacy, cache identity, resource enforcement, report work | Remove private metadata from outward text, bound malformed control inputs, preserve per-file labels, prevent over-budget persistence and measure the report path. Exercise a 1 GiB capture and run the complete suite. |
| 3 · Release assurance | Dependency maintenance, benchmark integrity and coverage | Eliminate build diagnostics without suppression where possible, audit locked crates, instrument the declared groups, compare original and new predictions, verify optional tools and desktop, rerun the complete suite and publish a scorecard. |

The 99% precision and 95% recall targets require independent, representative labels. External validation is a separate gate. Test coverage must be measured against the 95% target. No finite test suite, agent review or dependency database can establish that an entire application has zero unknown high-severity issues. Record known findings, residual risks, test failures and inconclusive gates separately.
