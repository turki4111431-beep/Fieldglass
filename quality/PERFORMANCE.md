# Follow-up on the paired timing regression

The release assurance run triggered a fourth phase. The first 0.8.4 candidate had median full-scan times of 1,441.64 ms cold and 422.50 ms warm in the adjacent 256-file comparison. The 0.8.3 reference gave 1,344.04 ms and 245.82 ms. All five warm passes had all 256 cache hits. Input bytes and the [benchmark test](../tests/benchmark.rs) were unchanged.

The primary task in this phase is to reduce the measured regression while preserving the saved-run protections, analysis outcomes and offline operation. Timing probes in a disposable source copy put approximately 100 ms in prior-snapshot loading and 100 ms in preparing the new protected value during one 408 ms warm pass. Those measurements include serialization and Windows protection. They do not isolate the Windows API or rule out other causes.

## Acceptance

1. Compare both builds back to back again, using five fresh databases per version. Report all timing samples. Aim to bring the warm median within 10% of the adjacent reference without losing cache hits. Keep result bytes for the original regression.
2. Exercise round trips and malformed data, a mismatched project and run, legacy reads, cancellation, normal data and the 1 GiB capture. Preserve the same operating-system account protection on all saved run formats.
3. Repeat the complete release tests, comparison, coverage and lint checks. The earlier 26-form cohort is now a regression set. Retain its first result separately. There must be no change to form interpretation or labels.
4. Confirm the current build on Windows x64 and record unresolved limits. A single machine cannot establish portable performance or comprehensive UI compatibility.

## Outcome

The change compresses serialized snapshots between 64 KiB and 64 MiB using the existing Zstandard library when that reduces their size. Windows DPAPI protects the complete payload including the marker and expected expansion size. The reader checks the size and exact decompressed length, then verifies the project and run. It still accepts uncompressed version-one payloads and explicitly flagged older runs. The limits apply to this compression path. Uncompressed snapshots and rendered reports still occupy memory.

| Release run | Cold median | Warm median | Warm hits per trial |
|---|---:|---:|---:|
| [Original 0.8.3 baseline](performance-0.8.3.json) | 1,346.57 ms | 223.91 ms | 256 |
| [First adjacent reference](performance-paired-0.8.3.json) | 1,344.04 ms | 245.82 ms | 256 |
| [0.8.4 before optimization](performance-initial-0.8.4.json) | 1,441.64 ms | 422.50 ms | 256 |
| [Final adjacent reference](performance-final-0.8.3.json) | 1,413.78 ms | 254.54 ms | 256 |
| [Final 0.8.4 adjacent run](performance-final-0.8.4.json) | 1,345.73 ms | 224.69 ms | 256 |
| [0.8.4 in the full release suite](performance-0.8.4.json) | 1,361.98 ms | 229.80 ms | 256 |

The last paired comparison was 4.81% faster cold and 11.73% faster warm. The final warm median is also close to the first standalone 0.8.3 measurement. This establishes recovery of the observed regression on this dataset. The five-trial protocol does not establish a general speedup.

The separate in-memory test measured [0.8.3](report-0.8.3.json) at 161.247 ms for 8,088,558 bytes and [0.8.4](report-0.8.4.json) at 95.831 ms for 8,888,448 bytes, a 40.57% lower median. This run used the third-phase candidate before the storage follow-up. Its reporting code is unchanged. The harness validated every affected path across 3,000 distinct synthetic observations after each render. Grouping, assessment and JSON construction were timed. Acquisition, database access, output parsing and the desktop were outside the timed interval.

The [1 GiB HAR check](large-har.json) took 3,454.6 ms for a cold import. The process lifetime peak working set reported during polling was 10,596,352 bytes. Both entries were enumerated and their metadata processed. One oversized body was explicitly omitted under the 1 MiB budget and the last body was analyzed. Reopening and cached rescan passed. This workload does not measure all large-file shapes, full retention or total system memory.
