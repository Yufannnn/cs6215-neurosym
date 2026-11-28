# Experimental protocol

The original pre-test snapshot is preserved at `protocol-freeze`. This document describes the released protocol and records corrections tagged `review-correction-1` through `review-correction-4`. R4 reproduces the archived benchmark decisions. The reported real-world runs use the R3-compatible archive because R4 changed the Whoogle evidence and prompts. See the [reproduction guide](reproducing.md) for the replay commands and version boundaries.

## Task and scope

Python CWE-22 path traversal, POSIX path semantics. A **warning** is a Semgrep CE taint finding whose sink is a filesystem path argument. The refinement arms may only keep or drop baseline warnings (`R ⊆ A`), so no arm can exceed the baseline's recall.

The threat model covers attacker-controlled Flask request data (`request.args/form/values/headers/cookies/query_string/path/data/files/json`, `get_json()`) and the benchmark helpers declared in the policy. Symlinks, races and Windows paths are out of scope. The analysis is intraprocedural: one function containing the sink.

## Shared policy

The [Semgrep rule](../baseline/rules/cwe22-taint.yaml) and [evidence extractor](../src/neurosym/evidence.py) encode the policy. The [system prompt](../src/neurosym/prompts/system.txt) summarizes it for both LLM configurations, omitting the explicit sanitizer and two benchmark helper sources.

- **Sinks:** builtin/`io`/`codecs`/`os` open; `pathlib.Path` file methods (`open`, `read_text`, `read_bytes`, `write_text`, `write_bytes`, `exists`, `is_file`, `is_dir`, `stat`, `unlink`, `iterdir`, `touch`, `mkdir`, `rmdir`); `os.path.exists/isfile/isdir/getsize/getmtime`; `os.remove/unlink/listdir/stat/scandir/rmdir/mkdir/makedirs`; `shutil` copy/move/rmtree; Flask `send_file` (path) and `send_from_directory` (directory argument only).
- **Sanitizers:** `werkzeug.utils.secure_filename`.
- **Benchmark helper contracts**, derived from helper source and not from tests:
  - `request_wrapper.get_form_parameter`, `get_query_parameter` and `get_cookie` are sources; `get_safe_value` returns a constant.
  - `helpers.utils.get_parameter` and `get_parameter_list` are sources.
  - `ThingFactory...doSomething(x)` propagates `x`.

The Semgrep rule is developed only on the development split and our development fixtures, then frozen with its SHA-256 and the Semgrep version.

## Arms

All arms consume the same frozen baseline warnings.

| ID | Definition |
|---|---|
| S | Semgrep CE 1.182.1, frozen rule `baseline/rules/cwe22-taint.yaml`, `--metrics=off` |
| D | S, then deterministic refinement. A complete record can justify suppression through an unreachable sink, a constant or trusted sink value, or a recognized containment guard on the same normalized definition. |
| L | S, then LLM triage on the raw enclosing-function source (same function text as E), ordinary prompt, JSON verdict |
| E | S, then LLM triage using the same source as L, a fact digest, a view of the evidence record and four obligations (control, flow, confinement, coverage). JSON verdicts include node IDs. |
| EC | Same E responses (replayed, not regenerated), plus the evidence gate: suppress only if E proposes `suppress` and the gate passes |

**EC gate.** Accepting a suppression requires a schema-valid reply, a complete evidence record with a matching file hash and at least one cited ID. All cited IDs must exist. The remaining checks depend on the reason kind.

- **Constant/overwrite or unreachable-flow.** The sink is unreachable or its value is constant or trusted.
- **Guarded confinement.** The confinement obligation must assert `holds` and cite a dominating guard. Its definitions must intersect the sink slice and cover every tainted dependency path. A guard matching D's containment recognizer receives `trusted_contract_matched`. Other accepted guards receive `semantic_judgment_remaining`.
- **Trusted safe API.** This route requires a matched contract. The released extractor emits an empty `safe_api` field.
- **Unresolved.** Retain the warning.

Malformed output, timeouts, or evidence flagged incomplete for the claim all retain the warning.

D and EC share the extractor and its deterministic facts. The [technical contract](method/technical_contract.md) specifies the dependency check and how it differs from D's same-definition containment check. The post-hoc EC+ variant is evaluated separately.

## Subjects

1. **OWASP Benchmark for Python** @ `f1291485`, `pathtraver` category (168 cases; 65 vulnerable, 103 safe).
   - **Families:** hash of the normalized flow segment of the POST handler, from after the last `param` definition to the last `bar` definition, with literals and test IDs abstracted. 68 families.
   - **Split:** seeded (seed 6215) greedy family split. The family of the design-exposed `BenchmarkTest00008` goes to development first; then whole shuffled families are added until there are about 30 development cases. Everything else is test. The split is written to `data/owasp_split.csv` and never changed.
   - Scoring unit: the test case. A case is reported if any warning inside its file remains.
2. **Diagnostic pairs.** Development (12 pairs) and held-out (24 pairs) sets are written separately, from independent reference patterns (Python `os.path` and `pathlib` docs, Flask `send_from_directory` docs, OWASP Path Traversal guidance).
   - A harness runs each handler with stubbed filesystem calls across 195 combinations of traversal inputs, benign inputs and settings. Every vulnerable handler has an escape witness. Every safe handler has a static justification and no witness in the finite runs.
   - Unit: the program. Pair accuracy requires both members correct.
3. **Real-world (PyVul @ `1172bfd1`).** Six CWE-22 vulnerable/fixed target pairs from four projects.
   - Candidates are screened in a deterministic order (commit-level set, CWE-22, Python files changed, accessible revision) on feasibility only, and rejected candidates are recorded with reasons.
   - S runs on the files changed by the fix at the parent and fix revisions. Baseline coverage of every target is reported. Filter retention is evaluated only where S reports the target.
   - Other warnings are unlabeled. A fixed target is a negative only for that defect.

## Metrics

For a unit set with gold positives G, baseline-reported A and retained R:

- precision = |R∩G|/|R|
- recall = |R∩G|/|G|
- F1
- TP retention = |R∩G|/|A∩G|
- FP removal = |(A∖R)∖G|/|A∖G|
- wrongful suppressions = |(A∖R)∩G|
- raw TP/FP/FN/TN, abstention rate, invalid-output rate, coverage and failure counts

A zero denominator gives N/A. The scorer tests `recall = baseline recall × TP retention`.

The 95% cluster bootstrap uses 2,000 resamples and seed 6215. Clusters are OWASP flow-template families and diagnostic semantic families. Paired arm differences are bootstrapped on the same resamples. Real-world results are case counts only.

## Models and budget

Primary model: `qwen3-coder-next`. Small-model check: `qwen3.5:9b` with `reasoning_effort="none"` (non-thinking, verified on 22 Oct to disable reasoning).

Decoding: temperature 0, `response_format=json_object`, a 2,000-token output limit and an estimated 12,000-token limit on the initial prompt. An over-budget prompt causes retention.

Eligible warnings receive one logical call per LLM configuration, plus at most one logged schema-repair retry. E retains warnings without evidence before making any call. The benchmark concurrency is three.

The project caps were 1,500 uncached completion requests and 12M tokens. The stability study sampled 30 held-out warnings with evidence records, stratified by the archived primary-model E decision. L and E each ran three fresh trials per warning. EC checked E's replies without an additional model request.

## Leakage controls

- Model inputs never contain labels, expected-result files, test IDs, advisory text or commit messages. Files are shown as `case.py`.
- OWASP test cases are not opened, run or scored until the protocol, policy, prompts and code are committed and frozen with the tag `protocol-freeze`.

## Freeze record (tag `protocol-freeze`)

Implementation details fixed during development, before any test-split data was opened:

- **Frozen artifacts:**
  - Semgrep rule `baseline/rules/cwe22-taint.yaml`, SHA-256 `9afd5c32…535f`, Semgrep CE 1.182.1.
  - OWASP split `data/owasp_split.csv` `3e28943b…0053`: development 34 cases / 7 families, test 134 / 61.
  - Diagnostic manifest `30c50165…ab41`: development 12 pairs / 12 families, held-out 24 pairs / 12 families, all labels mechanically validated (`data/diagnostics/label_validation.csv`).
  - Prompts version `p2`, concatenated SHA-256 `5d54c4d1…0d00`.
- **Known baseline limitation:** Semgrep CE 1.182.1 does not propagate taint through Python slices (`s[a:b]`). Propagators, rule options and taint labels did not change this. All 3 development false negatives have this cause. It is reported as an engine limitation; the rule is not altered for it.
- **Extractor scope:**
  - Assignments, augmented assignment, `if`/`match` with constant folding.
  - Loops iterated to a fixpoint (≤ 5 rounds, otherwise widened and marked incomplete); `break`/`continue` exits joined.
  - `try`: handler entry is the join of all prefix states.
  - `with`; non-returning calls (`flask.abort`, `sys.exit`).
  - Local lists and dicts with element-level values. Assigning a container to a second name marks the analysis incomplete.
  - Unmodelled functions propagate their inputs, as Semgrep's default does.
- **EC suppression rule** (as above): structural checks plus, for non-standard guards, the model's confinement claim citing the guard. Such cases are reported as `semantic_judgment_remaining`.
- **Bootstrap clusters:** OWASP flow-template family; diagnostics semantic family (both pairs of a family together).
- **Transport:** SoCLaaS rate-limits bursts of long prompts (`RateLimitError` seen at concurrency 3). The client retries transport errors with exponential backoff (honouring `Retry-After`) up to 7 attempts, and logs the retry count. Model answers are never retried except for the single schema-repair retry.

## Versioned corrections

- **R1.** Corrects containment, control-flow and alias handling. The [R1 comparison](../results/corrections/compare_evidence.json) records the impact on archived alerts.
- **R2.** Corrects short-circuit evaluation, conditional expressions, dictionary mutation and shadowed bindings. The [R2 comparison](../results/corrections/compare_evidence_r2.json) audits the resulting records and decisions.
- **R3.** Corrects locally imported names rebound by later assignments. The [R3 audit](../results/corrections/review_correction_3.json) records the comparison with R2. The reported real-world replies use the model inputs valid at R3.
- **R4.** Corrects lexical import scoping. The [R4 audit](../results/corrections/review_correction_4.json) records 16 changed Whoogle prompt slots and zero changed D decisions or gate checks on archived replies. The public benchmark replay uses the R4 implementation.
- **Safe-API route not implemented.** The `trusted_base_safe_api` recognizer in D and EC is an interface only: the frozen extractor always emits `safe_api: []`, so this route never fired in any run.
