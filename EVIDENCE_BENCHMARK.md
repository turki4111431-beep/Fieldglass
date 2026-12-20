# Fieldglass 0.7.0 evidence benchmark

## Run 91 replay

Both release executables imported the original, authorized HAR in fresh local workspaces using Maximum Quality. The source HAR and its endpoint details are excluded from this report.

| Measure | 0.6.0 | 0.7.0 |
|---|---:|---:|
| Imported HTTP entries | 48 | 48 |
| Analyzed HTTP metadata | 44 | 44 |
| Transport failures | 4 | 4 |
| Unavailable cached representations | 37 | 37 |
| Fully analyzed bodies | 6 | 6 |
| Unsupported media bodies | 1 | 1 |
| Distinct executed rules | 13 | 13 |
| Low-priority observations | 3 | 3 |
| Observations with captured entry references | 3/3 | 3/3 |
| Operator-verified observations | 0 | 0 |

Six of 44 body outcomes requiring evidence had supported body content. All six attempted parsers completed. None of the 37 responses with status 304 had an earlier recorded body for the same method and URL. Recovery therefore remained unavailable.

## Labeled controls

The 13 synthetic captures were scored against SEC-001 and HDR-007. The expected labels describe a credential-shaped observation and an explicit referrer policy, with negative controls for context, availability and malformed content.

| Measure | 0.6.0 | 0.7.0 |
|---|---:|---:|
| True-positive capture/rule pairs | 1 | 2 |
| False positives | 2 | 0 |
| False negatives | 1 | 0 |
| True negatives | 22 | 24 |
| Precision | 1/3 | 2/2 |
| Recall | 1/2 | 2/2 |
| False-positive rate | 2/24 | 0/24 |
| Completed body parsers / attempts | 8/9 | 8/9 |
| Analyzed bodies / imported entries | 8/13 | 8/13 |

The fixture suite covers synthetic and documented credential examples, public browser configuration, telemetry, strong and weak validators, variant mismatches, conflicting coding and body identities, absent bodies, unsupported media, transport failure and malformed JSON. These measurements are specific to the labeled controls. Real-world vulnerability detection accuracy remains unmeasured.

The 1 GiB HAR regression took 3.61 seconds with a 9.53 MiB measured peak process working set. Its saved export and cached rescan preserved the bounded body omission and the final analyzed entry. All 68 release tests, strict Clippy and the locked binary build passed.

Run [tools/compare-captures.ps1](tools/compare-captures.ps1) with the two CLI executables and `-EvidenceUpgrade` to reproduce the synthetic comparison. [BENCHMARKS.json](BENCHMARKS.json) records the measured counts and timing.
