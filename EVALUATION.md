# Fieldglass 0.5.0 evaluation

| Evaluation | Scope | Result |
|---|---|---|
| Release regression suite | Parser, storage, source flow, authorization evidence, reporting, website and local model protocol | 56 passed |
| Development corpus | 78 synthetic artifacts | 78 exact case matches, 41 true-positive rule/file pairs, zero false positives and zero false negatives |
| Separate frozen evaluation | 12 sanitized synthetic artifacts with labels committed before the harness ran | 12 exact case matches, 3 true-positive rule/file pairs, 9 negative cases, zero false positives and zero false negatives |
| Parser outcome and evidence reproducibility | Two fresh evaluations of the 12 frozen cases | 12 correct completeness outcomes and 12 byte-identical serialized results |
| Pinned upstream parser controls | Juice Shop HTML shell, WebGoat Maven XML, and DVWA Composer JSON | Three parsed bodies with matching SHA-256 digests |

The separate fixture corpus measured precision, recall, and F1 of 1.00 on its three labeled positive rule/file pairs. Negative cases and positive pairs use different counting units. Per-category scores and executed rules are in [EVALUATION.json](EVALUATION.json). A null score means the category had no observations in the metric denominator.

The labels were frozen in commit `826d595`. The fixtures share project authorship and version with the engine. The upstream files verify parser applicability and byte preservation only. They do not supply application-level ground truth or support a real-world detection rate.

Run the frozen cases with `cargo test --release --locked --test evaluation`. Set `FIELDGLASS_EVALUATION_OUTPUT` to write the JSON measurements. The pinned parser controls run through `tools/verify-reference-inputs.ps1`. [BENCHMARKS.json](BENCHMARKS.json) records performance and the measured 1 GiB HAR import.
