# Fieldglass 0.8.4

- Bound new saved snapshots to project and run. Added historical loading diagnostics and artifact-specific review IDs for grouped evidence.
- Kept the selected artifact in GPUI, moved report rendering off the UI thread and checked current approval and review revision before publication.
- Bounded control file reads, checked observation budgets before cache writes and after enrichment, fixed reused document labels and distinguished empty from absent capture bodies.
- Reduced private metadata in outward text and rejected hidden controls in review text. Added independent regression tests, coverage measurement and replay checks.
- Replaced two obsolete compile-time diagnostics in the local stacksafe macro. See the [patch notes](vendor/stacksafe-macro/PATCH.md) and [release measurements](quality/SCORECARD.md).
- Reduced the persistence cost of larger protected runs with bounded compression. The [performance report](quality/PERFORMANCE.md) records the original regression and paired retest.

## Fieldglass 0.8.3

- Added five evidence classes, a separate closed-record count and manual checklists across GPUI, HTML and JSON.
- Required a scoped, consistent control and repeated evidence for operator verification. Kept earlier attestations visible for re-review without carrying forward their scores.
- Added a blank review form to GPUI and the CLI, JSON export to GPUI and schema v2 for structured reports.
- Aligned grouping with review IDs, retained shared tool provenance, and rejected duplicate chains and cycles in the same transaction as the review update.
- Added [a paired offline benchmark](REVIEW_BENCHMARK.md). The underlying detection rules are unchanged.

## Fieldglass 0.8.2

- Preserved ZAP alert metadata and redacted instance evidence. Added explicit fresh passive execution status alongside capture coverage.

## Fieldglass 0.8.1

- Fixed ZAP import of Chrome HAR files containing h3 protocol labels. Added passive completion checks, redacted failure reasons and native-only results on failed ZAP runs.

## Fieldglass 0.8.0

- Added optional, sandboxed ZAP passive analysis of authorized HAR captures and Gitleaks analysis of authorized local source.
- Recorded tool coverage, capture gaps, redacted evidence, and independent references in the existing workspace and report formats.
- Added a Windows setup script that verifies pinned official tool archives and installed files.

## Fieldglass 0.7.0

- Added streaming capture preflight in the desktop and CLI, separate from passive rule execution.
- Added revalidation for supported Vary selectors, with checks for contradictory strong validators, content codings and captured representations.
- Added HTTP, body, parser, rule and provenance denominators in HTML and JSON reports.
- Added redacted contextual credential classification and a passive detector for a declared unsafe referrer policy.
- Verified the original Run 91 in fresh workspaces. Four transport failures and 37 unmatched cached representations remain visible.

## Fieldglass 0.6.0

- Added CSS inspection, conservative MIME recovery, known anti-XSSI JSON handling and deeper stack-guarded JavaScript traversal in Maximum Quality.
- Added bounded decoding of recorded compressed bodies, chunk validation and declared-charset decoding.
- Added per-entry response diagnostics, original request/response references for deduplicated findings, and a separate ordinal evidence confidence indicator.
- Added contextual passive observations for mixed content, selected CSP wildcard policies, null-origin credential policy and recognized cookie attribute gaps.
- Added protected HAR checkpoints and conservative in-capture recovery of eligible 304 representations.
- Replayed the previously reviewed 37-entry HAR and measured 28 fully analyzed bodies compared with 19 in 0.5.0.

## Fieldglass 0.5.0

- Verified 1 GiB Maximum Quality HAR ingestion, saved coverage, final-entry body analysis and cache replay.
- Added standalone HTML, XHTML, YAML and OpenAPI YAML, TOML, JSON Lines, npm manifests and Cargo.lock intake. Shared structured checks with captured response bodies and separated ordinary XML from Burp histories.
- Added bounded named-module flow analysis in Maximum Quality and offline comparison of operator-supplied session expectations.
- Bound operator decisions to stored runs, labeled operator attestations and exercised corrupted and swapped cache records.
- Added a frozen evaluation corpus with per-category measurements, separately from development regressions and upstream parser controls.
- Added configurable Ollama settings, schema-validated advice and cancellation. Verified the bundled npm advisory digest and exposed provenance and date.
- Added a guided HAR import on the desktop and labeled the live loopback action Quick Header Review.
