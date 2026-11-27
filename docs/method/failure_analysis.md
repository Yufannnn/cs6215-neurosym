# What changes between the five configurations?

This is a **retrospective analysis of archived decisions**, dated 28 October 2026. It adds case-level explanations and an audit trail. It does not change the frozen evaluation, labels, prompts, extractor, decisions, or generated experimental tables.

Run the checks with:

```bash
python scripts/analyze_failure_modes.py
```

Use `--write` to reproduce only [`results/analysis/post_review_2026_10_28/`](../../results/analysis/post_review_2026_10_28/). The script uses Python's standard library and the pinned BenchmarkPython checkout documented in [reproducing.md](../reproducing.md). It makes no model calls and performs no network fetch. The output contains:

- `audit.json`: named cases, gold labels, decisions, model rationales, evidence-file pointers, source lines, all six real-world mappings, existing statistical results, and canonical text SHA-256 hashes of 350 input files;
- `summary.md`: component changes and gate categories;
- `realworld_source_diffs.patch`: vulnerable-to-fixed differences reconstructed from the tracked snapshots.

The script checks each arm's case-level TP, FP, FN and retained-case IDs against the saved scores, exact equality of all four original and corrected score files, and exact coverage of the archived real-world warnings by the annotation file. These checks audit existing outcomes. They do not supply new statistical evidence.

For portable provenance, each hash covers the input decoded as UTF-8 without an initial BOM and re-encoded as UTF-8 with CRLF/CR line endings normalized to LF. Normalization happens only in memory. Thus, Git's Windows/Linux line-ending conversion does not change the audit hash, while the original archived files remain untouched. The convention is recorded in `audit.json`.

## 1. The ceiling imposed by candidate generation

Semgrep misses 23 of 58 vulnerable OWASP test cases. Fifteen contain a slice on the relevant flow and eight contain a subscript store/read; one slice case also contains a store. The mutually exclusive counts classify that overlapping case under slices. `audit.json` lists every missed case, its pinned source path and the slice/store source locations. These clues support the failure explanation already recorded in [the decision log](../decisions.md); detecting a syntax pattern alone would not prove an engine bug.

On the diagnostics, `container_alias1_vuln` is the sole baseline miss. The alias receives the `append` taint while the sink reads the original container. This case is absent from all downstream decisions. All four filters therefore inherit these misses.

Among the 68 reported OWASP cases, D and E agree on every decision with both models: 35 vulnerable cases retained, 12 safe cases suppressed, and 21 safe cases retained. Their 47 correct agreements and 21 incorrect agreements should be read together. The remaining 21 false positives have the existing adjudicated categories: block-list ambiguity (8), always-rejecting relative prefix (5), `ConfigParser` key separation (4), and route-fixed segment (4). See [adjudications.csv](../../data/adjudications.csv). The agreement establishes no incremental E gain on this set; it also locates the shared unresolved cases.

## 2. What evidence guidance changes relative to ordinary prompting

The primary diagnostic model changes nine decisions between L and E: five vulnerable cases are recovered, two safe cases are newly suppressed, and two other safe cases are newly retained. The audit counts each case once within this comparison.

| Change from L to E, primary diagnostics | Named cases | Interpretation |
|---|---|---|
| Recover four vulnerable cases through valid E replies | `checked_vs_original1_vuln`, `prefix_confusion2_vuln`, `reject_exits2_vuln`, `unreachable_flow2_vuln` | Checked-versus-consumed value, boundary confusion, a logging-only guard, and a reachable `match` default |
| Recover one vulnerable case through a fallback | `checked_vs_original2_vuln` | E has no evidence record and conservatively retains the warning |
| Newly suppress two safe cases | `unreachable_flow1_safe`, `unreachable_flow2_safe` | E recognizes unreachable tainted branches; L's replies are invalid and thus retained |
| Newly retain two safe cases that L suppressed correctly | `absolute_join2_safe`, `alternate_branch1_safe` | Conservative handling of a block-list and multiple reaching definitions |

Thus, unchanged aggregate FP removal (15/19) hides a swap of safe cases. The five recovered vulnerabilities include four model judgments and one fallback. The benefit belongs to the deployed evidence-guided configuration, including its fallback policy; it is not five independent examples of improved neural reasoning.

The malformed-output count is also explicit: primary diagnostic L has three invalid replies, covering one vulnerable case (`canonicalize_only2_vuln`) and the two safe cases above. E has one missing-evidence case. With the smaller model, E's complete observed TP retention includes one missing-evidence fallback and one invalid-reply fallback (`overwrite2_vuln`). See [the original status table](../../results/tables/status.md).

On OWASP, primary E corrects one vulnerable and ten safe L decisions, while regressing on nine other safe cases. The net is one additional FP removal and one recovered TP. Smaller-model E recovers six vulnerable cases, gains four safe suppressions, and loses fifteen other safe suppressions. These case swaps explain why comparing only total removals obscures the decisions responsible for the trade-off.

## 3. The four primary-model semantic extensions beyond D

| Case | D → E/EC | Decisive source behavior | Outcome |
|---|---|---|---|
| [`canonicalize_only2_safe`](../../data/diagnostics/test/canonicalize_only2_safe.py) | retain → suppress | `normpath` followed by a root-plus-separator check | Correct extra removal |
| [`named_sanitizer2_safe`](../../data/diagnostics/test/named_sanitizer2_safe.py) | retain → suppress | `basename` plus rejection of empty, `.` and `..` | Correct extra removal |
| [`prefix_confusion1_vuln`](../../data/diagnostics/test/prefix_confusion1_vuln.py) | retain → suppress | Bare `startswith(ROOT)` also accepts sibling directory prefixes | Wrong dismissal |
| [`alternate_branch2_vuln`](../../data/diagnostics/test/alternate_branch2_vuln.py) | retain → suppress | An attacker-controlled `strict` parameter disables rejection | Wrong dismissal |

These are exactly the four accepted `semantic_judgment_remaining` suppressions. The two benefits and two regressions account for the entire primary diagnostic difference between E and D. The result is a concrete boundary of the recognizers: broader model acceptance helps on two guards and over-trusts two others.

For example, the vulnerable `alternate_branch2` uses:

```python
if request.args.get("strict") and os.path.commonpath([ROOT, target]) != ROOT:
    abort(403)
return os.path.exists(target)
```

Dependencies connect the guard to `target`, but an empty `strict` argument bypasses the rejection. In `checked_vs_original1`, by contrast, E correctly retains because the checked canonical path differs from the subsequently decoded path passed to `open`. The comparison concerns what the executed guard establishes about the consumed path.

## 4. What the gate accepts and rejects

| Corpus/model | Structural: correct / wrong | Matched contract: correct / wrong | Semantic: correct / wrong | Rejected: correct / wrong |
|---|---:|---:|---:|---:|
| OWASP / primary | 11 / 0 | 0 / 0 | 0 / 0 | 1 / 0 |
| OWASP / small | 7 / 0 | 0 / 0 | 0 / 0 | 5 / 0 |
| Diagnostics / primary | 3 / 0 | 10 / 0 | 2 / 2 | 0 / 0 |
| Diagnostics / small | 2 / 0 | 10 / 0 | 0 / 0 | 0 / 0 |

The gate rejects no observed wrongful E suppression. In primary OWASP case `BenchmarkTest00091`, E reaches a correct decision for a constant sink value but also cites a guard that does not dominate the sink. EC blocks the suppression. The smaller model's five correct rejections arise from invalid evidence IDs. Raw gate explanations and E rationales are preserved per warning in `audit.json`.

All observed primary diagnostic errors occur in the semantic category, but the other categories are not thereby proven safe. They depend on the extractor, which has required three post-review correctness corrections, including the latest fix for local-import rebinding. This analysis uses the original archived decisions unchanged; it does not rerun the corrected extractor or replace historical evidence. Sample counts describe these runs; they do not establish universal contracts or future safety.

## 5. Existing uncertainty and label sensitivity

The archived paired intervals show five fewer wrongful suppressions for primary E versus L, with a 95% family-bootstrap interval of [-10, -1]; the smaller model's difference is -8 [-14, -3]. Primary E versus D has two extra wrongful suppressions [0, 5] and FP-removal difference 0.105 [0, 0.250]. These intervals concern the constructed families; they are not deployment-risk estimates. They are reproduced verbatim from [differences.md](../../results/tables/differences.md) in the new audit JSON.

Excluding the eight existing ambiguous OWASP labels changes D/E removal from 0.364 to 0.480 and smaller-model L from 0.697 to 0.640, with TP retention unchanged. The same decisions and official labels remain the primary evaluation. See [sensitivity.md](../../results/tables/sensitivity.md).

## 6. Audit of the six real-world target pairs

The new diff artifact covers every selected file and the mapping covers all eight archived warnings at each revision. It retains the original annotation categories. The cases support the following bounded external observations:

| Target / primary fix source | Source-level change and warning mapping | What it contributes |
|---|---|---|
| [whoogle-search `3a2e0b262e`](https://github.com/benbusby/whoogle-search/commit/3a2e0b262e4a076a20416b45e6b6f23fd265aeda) | Request name reaches three path operations in `config`; fix normalizes and allow-lists the name. Separate `element`/`window` changes concern SSRF; `send_file(BytesIO)` is unrelated to the path defect. | All configurations retain the three confirmed-defect warnings. At the fixed site, the regex still accepts `..`; it reaches the parent directory, whose open fails. No file read is demonstrated, and the fixed site stays neutrally labelled. |
| [opendiamond `398049c187`](https://github.com/cmusatyalab/opendiamond/commit/398049c187ee644beabab44d6fece82251c1ea56) | `_get_obj_absolute_path` and `_get_index_absolute_path` replace `join` with `safe_join`. Data arrives through route parameters and helper calls. | No warning: source-policy and interprocedural boundaries can prevent downstream triage from seeing the defect. |
| [flask-cors `67c4b2cc98`](https://github.com/corydolphin/flask-cors/commit/67c4b2cc98ae87cf1fa7df4f97fd81b40c79b895) | Decode `request.path` before matching resource regexes for CORS headers. | No filesystem operation; excluded from the task. A CWE-linked commit alone does not establish a task-applicable target. |
| [mlflow `ac4b697bb0`](https://github.com/mlflow/mlflow/commit/ac4b697bb0bb8a331944dca63f4235b4bf602ab8) | Adds path validation before artifact-repository operations and `_send_artifact`. | No local warning: the request-to-filesystem flow crosses functions. |
| [mlflow `5044878da0`](https://github.com/mlflow/mlflow/commit/5044878da0c1851ccfdd5c0a867157ed9a502fbc) | Replaces discarded validator calls with assignments of the validated path. Two local temporary-file warnings are fix-related; L drops both and D/E/EC retain them. | An external checked-versus-consumed-value example. Local exploitability is unresolved, so it supplies no confirmed TP-retention comparison. |
| [mlflow `cf83dad4df`](https://github.com/mlflow/mlflow/commit/cf83dad4df26dd4a850622fe8a51ccab1471a5e7) | Rejects drive-letter syntax conditional on `is_windows()`. | Outside the POSIX threat model; excluded. |

For MLflow `5044878da0`, the [pinned parent validator](https://raw.githubusercontent.com/mlflow/mlflow/a98a341a7222f894b7735db575ad9311ecaba4e3/mlflow/utils/uri.py) decodes before checking and the fix returns the validated path for callers to use. This primary source supports the checked/consumed distinction. It does not establish an exploit at the two local temporary-file sinks, which consume a raw path after validation. That distinction is retained in the annotations and this analysis.

**Decision on further validation:** no new run is needed to support this limited discussion. The sample already illustrates candidate coverage, fix-related warnings, an out-of-scope commit, and residual behavior at a fixed site. To make a stronger real-world retention claim, the materially useful next step would be one isolated, pinned end-to-end reproduction of the MLflow `5044878da0` local warning path with a benign file outside a temporary root. It would need to establish whether either specific local sink can escape after the validator; failure to find a witness would remain inconclusive. This step is not performed here and should not be replaced by more LLM calls or by treating every fix-related warning as a true positive.
