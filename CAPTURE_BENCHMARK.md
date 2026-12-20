# Fieldglass capture benchmark

## Same authorized HAR

Both release executables imported the same existing 37-entry HAR in Maximum Quality using fresh local workspaces. The capture and its site details are excluded from this report.

| Measure | 0.5.0 | 0.6.0 |
|---|---:|---:|
| HTTP entries imported | 37 | 37 |
| HTTP metadata analyzed | 36 | 36 |
| Transport failures | 1 | 1 |
| Fully analyzed response bodies | 19 | 28 |
| Partially analyzed response bodies | 3 | 0 |
| Responses rejected for content-type conflict | 1 | 0 |
| Responses rejected for invalid structure | 1 | 0 |
| Unsupported media bodies | 6 | 2 |
| Unavailable cached responses | 4 | 4 |
| Missing response bodies | 2 | 2 |
| Findings | 2 | 2 |
| Cold import wall time, single trial | 3.23 s | 3.17 s |

The nine additional complete bodies were four CSS files, one JavaScript file with an unknown MIME placeholder, one JSON response with a recognized anti-XSSI prefix, and three deeply nested JavaScript files. The remaining nine entries include four unmatched 304s, two font responses without bodies, two unsupported binary responses, and one transport failure.

## Labeled controls

The same nine synthetic captures were scored against four named passive rules. The positive cases are observable policy or resource declarations. The controls do not measure exploitability or general detection accuracy.

| Measure | 0.5.0 | 0.6.0 |
|---|---:|---:|
| True-positive capture/rule pairs | 0 | 4 |
| False negatives | 4 | 0 |
| False positives | 0 | 0 |
| True-negative capture/rule pairs | 32 | 32 |
| Precision | Undefined | 4/4 |
| Recall | 0/4 | 4/4 |
| False-positive rate | 0/32 | 0/32 |
| Bodies parsed / imported | 6/9 | 8/9 |
| Successful body parser attempts | 6/7 | 8/9 |

Tests separately cover gzip, Brotli, zlib-wrapped deflate, Zstandard, chunk framing, encoding, invalid structures, canceled imports and checkpoint replay. The 1 GiB fixture took 3.44 s at 9.98 MiB measured peak process working set. It preserved both metadata records, the budget omission, and the last analyzed body across export and cached rescan. One timing and memory sample describes that fixture only.

Run [tools/compare-captures.ps1](tools/compare-captures.ps1) with the baseline and candidate CLI executables. The labeled inputs ship in [tests/deep-evaluation.json](tests/deep-evaluation.json). [BENCHMARKS.json](BENCHMARKS.json) contains the raw counts and assumptions. See [CAPABILITIES.md](CAPABILITIES.md) for limitations.
