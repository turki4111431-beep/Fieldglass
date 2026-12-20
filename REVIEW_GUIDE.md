# Reviewing evidence in Fieldglass 0.8.4

The review system works from an existing snapshot. It never follows references, opens transcript paths, evaluates supplied code or contacts a target. The reviewer's responsibility is to establish that the retained records are genuine, independent and relevant to the affected deployment.

## Reading the result

| Class | What placed it here | What remains to establish |
|---|---|---|
| Verified vulnerability | An operator submitted an impact statement, a control and two matching observations bound to the selected project, run, artifact and finding. | The owner retains the evidence. Fieldglass cannot independently authenticate or replay it. |
| Strong evidence requiring confirmation | An operator recorded a difference between expected and observed behavior and described its impact. | A consistent repeat, a control and complete scope binding are still required. |
| Potential vulnerability | An existing rule indicated a possible issue, or the reviewer explicitly marked it suspected. | Confirm applicability and impact. A package match, modeled path or credential shape can have a benign explanation. |
| Security misconfiguration | A recorded configuration or declaration warrants policy review. | Establish whether it applies, whether an exception is intended, and whether it caused any harm. |
| Informational observation | The finding describes metadata, an ambiguous declaration, an external passive alert or another condition with insufficient context. | Seek the owner's policy or a more complete record only if relevant. |

Closed false positives and duplicates remain visible in the audit trail. Their classification is null in JSON. They contribute to the observation count and the closed count, outside the five active class counts. The first three classes appear on the overview. Within a class the ordering is by artifact, line and rule. A scanner's own rating never grants verified status or supplies a vulnerability score.

## Desktop workflow

1. Select an approved project and saved run. Check skipped artifacts and capture coverage, especially when the run is incomplete.
2. Open **Security findings** and use the class filters. Select the observation and read its evidence sources, limitations, artifact digest and checklist.
3. Choose **Save review form…** for a blank verification form. It contains the finding ID, project ID, run ID and one supporting artifact digest. The blank form cannot be accepted as evidence. Historical or header-only observations without a supporting digest cannot be verified in this workflow.
4. Check **Review target**. For a grouped observation, open the intended artifact under **More tools** → **Asset explorer** first. Complete the form locally using redacted records. Choose **Import operator review…** on the evidence page for that same finding. The desktop checks the selected ID against the form.
5. Select **Report generator** to save an HTML or JSON report to a new file. A new scan creates a separate review context.

## Review form contract

Fieldglass reads a local UTF-8 JSON file up to 64 KiB. Evidence fields require visible text. Embedded line breaks and tabs are allowed. Hidden formatting controls are rejected. Rejecting a file leaves the previous decision unchanged. Use the exact state names below.

| State | Fields in addition to `finding` and `state` |
|---|---|
| `Verified` | Full `record` with `reproduction`. An optional top-level `cvss` requires a valid CVSS v4.0 vector. |
| `Strong evidence requiring confirmation` | `record` with the five text fields below. Remove `reproduction` and omit the vector. |
| `False Positive` | The five `record` fields explaining the disposition. |
| `Duplicate` | `duplicate_of` must name a different primary finding in the same run. Chains, cycles and self-links are rejected. |
| `Informational`, `Suspected`, `Needs Manual Verification` | Only `finding` and `state`. The last state requests review and restores the rule's default class. |

The five nonempty text fields in `record` are `method`, `expected`, `observed`, `impact` and `reference`. Verified and strong decisions require different expected and observed outcomes after whitespace normalization.

For verification, complete `record.reproduction` as follows.

- Keep the supplied `project`, `run` and `artifact_sha256`. The digest must belong to an artifact supporting that exact finding.
- Describe `preconditions` and 1–32 nonempty `steps`. Describe the impact in `record.impact` and choose one `impact_area` from `confidentiality`, `integrity` or `availability`.
- Provide a `control`, `initial` and `repeat` object, each with a distinct `reference`, a short `outcome` and a distinct redacted `excerpt`. The control outcome must equal `expected`. Both other outcomes must equal `observed`. The initial reference must match `record.reference`.
- Keep raw secrets, personal data, session tokens and full response bodies out of the form. A separate trusted record should establish the actor, policy, sensitivity, preconditions and actual harm. A matching status code, URL, identifier, body digest or scanner alert alone is insufficient.

The importer checks structure, scope, normalized outcomes and distinct references and excerpts. It cannot detect fabricated evidence or establish that different excerpts came from independent trials. There is no signature or identity proof. The application stores the current decision in the existing protected workspace with the review-file digest and, for verified records, scope, impact category and three excerpt digests. It does not retain the text fields or the form file. Retain your own redacted originals. Replacing a decision updates that run's current disposition, without creating a version history of prior decisions.

## CLI and JSON

For an existing project and run, substitute the actual IDs. With the default Cargo output location the following PowerShell commands export and prepare a blank form.

```powershell
$cli = '.\target\release\fieldglass-cli.exe'
& $cli history 1
& $cli export-json 1 1 .\review.json
$report = Get-Content -Raw -LiteralPath .\review.json | ConvertFrom-Json
$report.findings | Select-Object id,classification,title
```

Use `fieldglass-cli review-template PROJECT RUN FINDING_ID NEW_JSON_FILE` for the chosen ID. Use `fieldglass-cli review PROJECT RUN FILE.json` once the evidence record is complete. For a separate workspace, put `--db PATH` before each command.

JSON schema `fieldglass-evidence-report-v2` replaces the old triage priority with `rule_priority`, the originating rule's metadata. The raw CLI scan and optional analyzer snapshots retain their original fields. Use the versioned report when consuming review status.

| JSON path | Meaning |
|---|---|
| `coverage.evidence` | Total observations, five `by_class` counts including zeroes, `closed`, `in_focus`, `operator_verified` and provenance counts |
| `findings[].classification` | Display class, or null for a closed record |
| `findings[].verification_state` | Existing workflow label, including default states from the underlying guide |
| `findings[].impact_verified` | Whether the current review meets the operator verification requirements |
| `findings[].vulnerability_severity` | Null unless a verified operator supplied a valid score vector. Contains the computed score and supplied vector. |
| `findings[].operator_reproduction` | Retained binding and transcript digests, or null |
| `findings[].manual_checklist` | Guidance for an open unverified record. Empty for verified or closed items. |
| `findings[].evidence_sources` and `tool_evidence` | Source names and the union of existing tool provenance for the grouped observation. Tool counts cannot change its class. |
| `findings[].occurrences[]` | Each source artifact, its SHA-256 if available and its own finding ID. Use the intended ID for a CLI form. |

Opening an older verified review that lacks repeat evidence displays the earlier decision digest and requests a new review where its origin is unambiguous. Its old score stays hidden. Generate a fresh form for a legacy shared finding. The application leaves decisions with ambiguous origins or inconsistent duplicate links unapplied and records a diagnostic. Check **Review target** before importing. Identical copies of shared evidence can use one disposition. Different supporting digests separate into different rows after review. History shows the number of groups at scan time.
