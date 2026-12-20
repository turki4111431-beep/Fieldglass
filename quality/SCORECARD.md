# Fieldglass 0.8.4 quality scorecard

**Release assessment · Partial acceptance on Windows x64, 20 December 2026.** The verified improvements concern review integrity, privacy, malformed input handling, reporting and storage. The scope of automated checks remains that of 0.8.2. **Representative vulnerability precision and recall are unknown.** There is no basis for a 10/10 rating or a claim that no serious defects remain.

[Pre-change audit](AUDIT-0.8.3.md) · [Phase records](CHECKPOINT.json) · [Reproduction guide](REPRODUCE.md) · [Capability matrix](../CAPABILITIES.md) · [Review workflow](../REVIEW_GUIDE.md) · [Performance](PERFORMANCE.md)

## Acceptance decisions

| Target | Status | Evidence and limits |
|---|---|---|
| 99% precision and 95% recall on representative independent vulnerability labels | Unmeasured | No such reference population was available. Project labels concern rule outputs. The separately authored controls measure review-form eligibility. |
| At least 95% of critical detection lines | Met with adapter controls | 4,268/4,476 executable lines across the 14 files specified in the audit. With only the Rust release suite and installed ZAP test, coverage is 3,940/4,476. |
| No failing tests, compiler warnings or Clippy errors | Passed for the measured configuration | [125 passed, zero failed, zero ignored](release.json). Both locked release binaries built. Formatting and strict Clippy passed. No warnings in the final build, test or lint output. Older reference builds still have their original warning. |
| No unresolved high or critical defects | Assurance incomplete | The pinned advisory check returned zero vulnerability matches. Ten packages have maintenance advisories. Source review and tests do not establish absence of defects across the product, dependencies and external tools. |
| Offline operation and Windows x64 | Passed within tested scope | Rust 1.98.1, MSVC x64, Windows build 22621, GPUI 0.2.2. Native review, local adapters, persistence and exports exercised. Setup requires cached or separately obtained dependencies. No external target testing. |
| Handling of malformed data, large files and private records | Passed specified controls | Bounded reads, parser boundaries, redacted errors, hidden proof text, budget enforcement and a 1 GiB capture. Remaining limits include memory for reports, heuristic redaction and unprotected files outside the workspace database. |
| Evidence-based classification | Passed tested review contract | Five classes plus closed dispositions. A verified state needs a bound operator record, control and repeat evidence. The application cannot authenticate an operator's account of events or independently establish causal impact. |
| Meaningful support for every requested category, with no placeholders | Partial | No dummy engines added. Standalone server-side injection, general business-logic analysis, effective access decisions and complete JWT validation remain outside the implemented capability. |
| Expanded autonomous discovery and representative vulnerable applications | Outside delivered scope | The release focuses on defensive product engineering. It adds no automated vulnerability discovery against real or realistic systems and no new vulnerable application suite. The supplied synthetic offline cases and form controls are separately identified. |

## Fourteen engineering ratings

These are engineering judgments about the evidence for each requested capability. They are not benchmark percentages. Scores of 8–9 reflect repeatable tests with stated gaps, 5–7 indicate useful but bounded support, and 1–4 indicate major gaps or missing validation. A low accuracy rating reflects insufficient evidence about field performance. It does not estimate a percentage of vulnerabilities found.

| Category | Rating | Evidence and reason for withholding a higher rating |
|---|---:|---|
| Software architecture | 8/10 | Shared snapshot codec, common CLI and desktop publication path, and per-artifact decisions. Persistence still coordinates several concerns and reports materialize in memory. |
| Security and privacy | 7/10 | DPAPI, bound run envelopes, transactional export checks and private-metadata regressions. Older snapshots lack the binding. Same-user compromise, arbitrary text and export destinations remain risks. |
| Secret detection | 5/10 | Two positive native credential-format labels plus a narrow optional Gitleaks control. No credential use or validity testing. General secret recall is unknown. |
| Passive vulnerability analysis | 6/10 | Local artifact provenance, explicit omissions and scoped checks. Passive evidence cannot establish deployed behavior or harm. |
| Static code analysis | 6/10 | Existing structured parsers and bounded source flow. General framework semantics and runtime reachability are unresolved. |
| Complex vulnerability detection | 2/10 | Offline comparisons and operator review exist. No general policy oracle, ownership inference or business workflow engine. |
| Detection accuracy | 3/10 | 44 correct rule pairs on 90 project cases. No independent deployment-level labels. |
| False-positive reduction | 5/10 | Four false review accepts corrected, including two unsupported verified decisions. Grouping prevents review spillover. A reduction in scanner false positives was not demonstrated. |
| Performance and resource efficiency | 8/10 | Paired timing recovered after bounded compression. Faster synthetic report rendering and successful 1 GiB run. No general upper bound on peak memory. |
| GUI quality and usability | 7/10 | GPUI sample overview, Asset explorer, evidence, review target and checklist inspected. No full accessibility, DPI or file-dialog matrix. The user stopped Computer Use before the final repeat. |
| Stability and reliability | 8/10 | 125 passing tests, cache identity, historical migration and interrupted-export controls. No extended soak, arbitrary fault injection or exhaustive parser testing. |
| Test coverage | 8/10 | Expanded workload reached 95.35% of critical lines and 98.46% of review-decision lines. All production sources reached 76.22%. Branch and mutation coverage are unmeasured. |
| Documentation | 8/10 | Pre-change audit, limits by category, replay commands, raw measurements, review contract and upgrade cautions. Independent replication on a separate machine remains outstanding. |
| Windows compatibility | 8/10 | Native x64 build, DPAPI, local sandbox tests and GPUI smoke check on one host. Other Windows builds and enterprise configurations remain unverified. |

## Which results actually changed

The identical comparison harness was run against the supplied 0.8.2 source in a private build directory. The saved 0.8.3 output was replayed before product changes. The current output agrees with both historical corpora and form input hashes. The release test now distinguishes expected validation diagnostics from unrelated failures. Each version's individual predictions are linked below.

| Unit and release | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| 90 project cases, rule pairs · [0.8.2](../benchmarks/review/0.8.2.json) | 44 | 0 | 0 | 100% | 100% |
| Same pairs · [0.8.3](../benchmarks/review/0.8.3.json) | 44 | 0 | 0 | 100% | 100% |
| Same pairs · [0.8.4](../benchmarks/review/0.8.4.json) | 44 | 0 | 0 | 100% | 100% |
| Original 16 forms, eligibility for Verified · 0.8.2 | 0 | 1 | 1 | 0% | 0% |
| Same 16 forms · 0.8.3 and 0.8.4, each | 1 | 0 | 0 | 100% | 100% |
| Separate 26 forms, any eligible review · 0.8.3 | 11 | 4 | 0 | 73.33% | 100% |
| Same 26 forms · first frozen 0.8.4 build | 11 | 0 | 0 | 100% | 100% |

The 78 development cases supply 41 positive pairs. The [12 evaluation cases](evaluation-0.8.4.json) supply three. All 12 matched parser status and repeated outputs. Of the combined 48 files with no expected or returned labels, three were expected to be incomplete. Counting those three as safe files would be misleading.

| Rule category | Positive pairs matched in each release | FP | FN |
|---|---:|---:|---:|
| API access declaration | 4 | 0 | 0 |
| Access configuration | 3 | 0 | 0 |
| Cache policy | 1 | 0 | 0 |
| Cookie attributes | 5 | 0 | 0 |
| Credential format | 2 | 0 | 0 |
| DOM flow | 10 | 0 | 0 |
| Dependency advisory | 3 | 0 | 0 |
| Form transport | 2 | 0 | 0 |
| Guard declaration | 1 | 0 | 0 |
| HTTP status | 2 | 0 | 0 |
| Header policy | 8 | 0 | 0 |
| JWT options | 2 | 0 | 0 |
| Origin policy | 1 | 0 | 0 |

These are counts of expected observations. None of the 13 categories supplies a denominator for real exploitability. The [optional adapter run](adapters.json) additionally compared native reference output with the new adapter-assisted release on two labeled HTML responses and two labeled files. Both modes matched one positive and one negative in each pair. The test also checked incomplete input, absent tooling, redaction and repeat behavior. Scanner agreement cannot verify a vulnerability.

### Independent form review

A separate reviewer froze the [cases](heldout/cases.json) and [manifest](heldout/PRETEST.sha256) before execution. One synthetic observation was reused. Both releases got all 22 direct guide controls right, including the 11 eligible forms. The remaining four controls independently specified that invisible text does not count as evidence. All four are negatives. The baseline accepted all four, resulting in two Verified states, one Strong and one False Positive. The new build rejected all four. Recall has no denominator for this subgroup.

The reviewer checked all 26 paired inputs and 104 before/after exports against the [first result](heldout/result.json). No unresolved infrastructure errors were counted as correct. The storage follow-up produced a different binary, so its [26/26 replay](heldout/regression.json) is labeled as a regression. The frozen cohort is no longer unseen. Independent agent authorship does not provide external certification or independent truth labels for real applications.

## Coverage and product security

| Workload | Critical files | Review decisions | Production source |
|---|---:|---:|---:|
| [0.8.3 Rust suite including installed test](coverage-0.8.3.json) | 3,670/4,470 · 82.10% | 586/701 · 83.59% | 6,386/9,494 · 67.26% |
| [0.8.4 same mode](coverage-0.8.4.json) | 3,940/4,476 · 88.03% | 681/712 · 95.65% | 7,060/9,840 · 71.75% |
| [0.8.3 with adapter controls](coverage-adapters-0.8.3.json) | 3,999/4,470 · 89.46% | 606/701 · 86.45% | 6,837/9,494 · 72.01% |
| [0.8.4 with adapter controls](coverage-adapters-0.8.4.json) | 4,268/4,476 · 95.35% | 701/712 · 98.46% | 7,500/9,840 · 76.22% |

The audit fixed the critical file set before the measurements. A reviewer independently recounted the original baseline and checked test-module exclusions. Baseline unoptimized instrumentation required a 16 MiB test thread stack for a nested capture. The candidate used the default stack. A trial with a concurrent rebuild lost CLI coverage. The final script copies the instrumented CLI and requires fresh profile output. The published expanded run completed with no merge or export diagnostics. See the [coverage method and commands](REPRODUCE.md).

The [dependency check](dependency-audit.json) used cargo-audit 0.23.0 with 1,663 [RustSec](https://rustsec.org/) advisories, excluding registry yanks. The original lockfile contained 652 packages with 11 unmaintained warnings. The current one contains 650 with 10 warnings. Both had zero listed vulnerability matches. A documented [local macro patch](../vendor/stacksafe-macro/PATCH.md) removed the obsolete diagnostics dependency. Invalid async and non-function declarations produced the expected diagnostics. Local override maintenance and all ten remaining advisories require continued review.

## Release notes and residual risk

- Back up the closed workspace before migration. Current protected runs cannot be opened by older builds. Earlier data cannot be retroactively authenticated. Review the notices on a legacy run.
- An independently written group of 29 intake, resource and parser tests initially exposed seven failures. All pass in the release. A separate review found a desktop origin mismatch, lost older correlation keys and cyclic duplicate dispositions. Regression tests cover the corrections and changes to approval or review revision during export.
- An isolated launcher pointed the real GPUI library at a disposable sample profile. The walkthrough showed seven artifacts and six observations, comprising two potential, one configuration and three informational records. It showed zero verified items and a selected capture with a checklist. This was performed before the final storage and singular-label changes. The final CLI regenerated the [HTML](../benchmarks/review/sample/sample.html) and [JSON](../benchmarks/review/sample/sample.json) samples. Two missing bodies are reported as incomplete coverage.
- Report files, forms and staged output rely on directory permissions. Redaction cannot guarantee removal of all user-supplied text. Protect exported files and underlying records. The optional model and approved loopback header action remain separate from default offline review.
- The principal unmet acceptance gate is independent vulnerability accuracy. No unsupported category, missing label, empty denominator or scanner consensus was counted as a successful vulnerability verification.
