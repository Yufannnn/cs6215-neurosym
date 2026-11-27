# Technical contract of the evidence extractor and filters

This document records implementation behavior through the fourth correctness audit (29 October 2026). It specifies which checks run and how the regression suite exercises them. It is not a soundness proof for Python or path traversal. The experiment's frozen prompts, subjects and archived decisions remain separate from post-review correctness fixes.

## Task boundary and abstract state

Analysis is intraprocedural: one enclosing function and the filesystem path expression identified by a baseline warning. The policy covers declared Flask/request-wrapper sources and POSIX paths; symlinks, races and Windows path semantics are outside the evaluated threat model. Imported library behavior is modeled through explicit tables or an input-propagation assumption. Calls into arbitrary Python libraries are not analyzed transitively.

Each variable carries a finite set of abstract values and its reaching-definition IDs. Values include concrete constants and element-sensitive list/dictionary/path encodings, plus `TRUSTED`, `UNKNOWN` and `TAINT`. `worst` descends into containers and selects the highest-ranked abstract element. Joins union values and definition IDs; a variable missing from one incoming state acquires `UNKNOWN`. Sets exceeding 16 values are summarized. Loops iterate at most five rounds, then widen changed values and mark nonconvergence. See [`evidence.py:19–74`](../../src/neurosym/evidence.py#L19), [`loop_stmt:592`](../../src/neurosym/evidence.py#L592), and [`_join:1257`](../../src/neurosym/evidence.py#L1257).

`facts.complete` means there are no recorded `unsupported:*` flags and the sink value's kind is not `unknown`. It records the implementation's analysis status. A record can still be wrong: the successive adversarial corrections supply concrete counterexamples. The extractor can also raise `Unsupported` when an alert cannot be mapped into a supported function/statement/expression; the pipeline retains such warnings in D and EC, and E falls back to retention when its record is missing. See [`extract:1595`](../../src/neurosym/evidence.py#L1595), [`pipeline.py:72`](../../src/neurosym/pipeline.py#L72), and [`triage.py:89`](../../src/neurosym/triage.py#L89).

## Supported and deliberately bounded behavior

| Construct | Current behavior and limit | Code and regression evidence |
|---|---|---|
| Assignment, constants, supported operators | Propagate values and definition dependencies; selected concrete string/path operations and container accesses are evaluated. Unsupported results become unknown. | [`assign:488`](../../src/neurosym/evidence.py#L488), [`_ev:680`](../../src/neurosym/evidence.py#L680); [taint propagation tests](../../tests/test_taint_propagation.py) and [control flow tests](../../tests/test_control_flow.py) |
| Branches and `match` | Known conditions prune branches; uncertain states join. Captures receive the subject or an abstraction of its elements. This is bounded statement interpretation, not arbitrary path solving. | [`if_stmt:534`](../../src/neurosym/evidence.py#L534), [`match_stmt:556`](../../src/neurosym/evidence.py#L556); constant/attacker-match tests; R1 class/sequence-capture regressions |
| `and` / `or`, conditional expressions | Preserve Python operand-returning semantics; skipped operands do not execute. Uncertain alternatives join side effects. | [`boolop:848`](../../src/neurosym/evidence.py#L848), `_ev`; R2 `boolop_*`, `ifexp_skipped_side_effect` |
| Small dictionaries and mutation | Duplicate concrete keys keep the last value. Abstract keys force uncertain lookup. Keyword arguments participate in mutation severity. Supported positional container methods retain element detail. | [`method_on_local:817`](../../src/neurosym/evidence.py#L817), [`_dict_lookup:1106`](../../src/neurosym/evidence.py#L1106); R2 `keyword_mutation`, `duplicate_dict_key`, `duplicate_key_get`, `abstract_key_after_match`, `update_from_unmodelled_call` |
| Loops and loop `else` | Up to five iterations; jump states rejoin and bypass `else`. Break/continue are merged conservatively rather than fully distinguished. Nonconvergence marks incomplete. | [`loop_stmt:592`](../../src/neurosym/evidence.py#L592); R1 `loop_else_break` and `loop_else_without_break`; nonconvergence test |
| `try`, handlers, `finally` | Handler entry joins possible raising states, including nested statements. A sink in `finally` sees abrupt completions. Jump-through-finally marks incomplete. Arbitrary exception type/path correlation is not modeled. | [`try_stmt:629`](../../src/neurosym/evidence.py#L629); R1 return/exception/finally, nested-handler and jump tests |
| Aliases and interprocedural calls | Detected container aliases/escapes mark incomplete. Module-defined callees return unknown or tainted results; nested-function calls mark incomplete. Unmodeled calls may taint mutable arguments. No general heap or call-graph analysis. | [`_escapes:519`](../../src/neurosym/evidence.py#L519), [`call:763`](../../src/neurosym/evidence.py#L763); R1 chained/nested/stored/passed-container and helper-call cases |
| Familiar function names | Trust-granting names must survive binding checks at the expression's lexical position. A local import may override a module binding; local assignment, pattern/exception capture, or class/function binding prevents that name granting trust. Imports inside sibling/nested scopes cannot overwrite module aliases. Branches retain a definite alias when both alternatives agree; conflicting bindings remain unresolved. | [`trusted_name:369`](../../src/neurosym/evidence.py#L369); R2 shadowed API/custom `resolve`; R3 rebinding controls; R4 lexical-scope, branch and ordering cases |
| Containment | Normalized consumed definition, a dominating recognized predicate, and a trusted stable root are required by D. Multiple reaching definitions or unrecognized guards remain unresolved. | [`_containment:1375`](../../src/neurosym/evidence.py#L1375); commonpath direction/root, wrong-value, overwritten-value, bare-prefix and missing-normalization tests |

The explicitly flagged cases include comprehensions, generators, lambdas, assignment expressions, await/yield, set literals, starred expressions, global/nonlocal/delete statements, dynamic/reflection calls in `UNSUPPORTED_CALLS`, detected container aliasing, nested-function calls, `contextlib.suppress`, loop nonconvergence and jumps through `finally`. Unrecognized statement kinds also receive an unsupported flag. See [`stmt:427`](../../src/neurosym/evidence.py#L427), [`_ev:756`](../../src/neurosym/evidence.py#L756) and [`call:763`](../../src/neurosym/evidence.py#L763).

An arbitrary context manager or library method is not modeled in full. The walker handles the body of ordinary `with` and recognizes `contextlib.suppress` specifically; that does not establish the semantics of every user-defined `__enter__`/`__exit__`. Similar limitations apply to Python's dynamic object dispatch and external mutation. The flags therefore delimit implemented fallbacks, not a complete semantic classifier for all unsupported Python behavior.

R4 adds a lexical import-environment prepass. It records bindings at each expression, so an import visited later cannot retroactively change the meaning of an earlier normalizer call. Literal dead `if` branches do not contribute bindings; matching imports in both live alternatives remain precise. Conflicting or unbound import uses mark the record incomplete, retaining any possible declared source's taint qualification. A nested handler using only module imports remains supported; a used enclosing-function binding is conservatively unresolved because closure late binding is not modeled. Imports inside loop, exception, `with`, or `match` control flow are explicitly unsupported. Relative and wildcard imports are also explicitly unsupported: unknown exports can replace otherwise trusted names. These conservative cases force D and EC retention and are not represented as newly proven-safe programs.

The four tests in [the evidence extraction suite](../../tests/test_evidence_extraction.py) use a constant-looking sink after a comprehension, assignment expression, `eval`, or `delete`. Both D and EC must retain because the record is incomplete. This tests that a seemingly safe sink cannot bypass the completeness precondition.

## D: deterministic acceptance

For an existing record `r`, [`deterministic:7`](../../src/neurosym/refine.py#L7) suppresses exactly when

```text
Complete(r) AND (
    SinkUnreachable(r)
    OR SinkKind(r) in {constant, trusted}
    OR SafeAPI(r) is nonempty
    OR ContainmentGuards(r) is nonempty
)
```

The extractor currently emits an empty `safe_api` list, so that branch is inactive. The other branches depend on extracted facts and policy assumptions. Retention in the missing-record case is implemented by the caller.

Containment recognition requires a single reaching definition of the consumed path, normalized by an unshadowed `abspath`/`realpath` or by `.resolve()` on a recognized pathlib expression. The guard must read that same definition. Accepted predicates are a separator-qualified prefix, `is_relative_to(root)`, or `commonpath([root, candidate]) == root`. The root's local definitions must be stable from guard to sink and its abstract value untainted; a concrete root must be an absolute non-root path. See [`_is_normalized:1414`](../../src/neurosym/evidence.py#L1414), [`_is_containment_atom:1465`](../../src/neurosym/evidence.py#L1465), and [`_trusted_root:1510`](../../src/neurosym/evidence.py#L1510).

## EC: structural acceptance and residual model judgment

EC checks E's unchanged verdict; it does not generate an independent answer. The pipeline supplies schema-validated output and the current file hash. The gate rejects absent output, a mismatching supplied hash, missing/unknown cited IDs, or incomplete evidence. A non-suppressing E verdict is retained. The standalone `gate` function assumes schema validation by its caller, and its hash argument is optional; the experiment pipeline supplies it. See [`refine.py:23`](../../src/neurosym/refine.py#L23), [`pipeline.py:105`](../../src/neurosym/pipeline.py#L105), and [`triage.validate:65`](../../src/neurosym/triage.py#L65).

After those common checks, the accepted reason-specific routes are:

| E reason | Required extracted facts | Category |
|---|---|---|
| Constant/overwritten or unreachable flow | Unreachable sink or sink kind constant/trusted | `structural_check_passed` |
| Trusted safe API | Nonempty safe-API fact (currently inactive) | `trusted_contract_matched` |
| Guarded confinement | `confinement.status == holds`; at least one condition cited **for confinement** is recorded at the sink and covers every recorded tainted flow | `trusted_contract_matched` if such a guard also matches D; otherwise `semantic_judgment_remaining` |

For the guard route, let `G` have edges from each definition to its dependencies, `S` be sink-read definitions, `Slice` their backward closure, `R_g` the definitions read by condition `g`, and `O` the tainted definitions that either read a source directly or have no tainted local dependency. The implemented predicate is:

```text
Cover(g) = (R_g intersects Slice)
           AND NOT SinkReadsSourceDirectly
           AND (Reach in G-with-R_g-removed from S-minus-R_g) intersects O is empty
```

This is the cut computed by [`_uncovered_tainted:1550`](../../src/neurosym/evidence.py#L1550) and assembled into `covers_all_tainted_flows` in [`extract:1628`](../../src/neurosym/evidence.py#L1628). It depends on the graph and recorded taint origins being accurate. No reasoning here establishes the truth or filesystem meaning of an unfamiliar guard.

E's prompt asks the model to refute control/flow or establish confinement/coverage. Its schema validator checks required statuses and fields but does not enforce that logical combination. EC enforces the confinement status for the guard route and computes graph coverage; it does not additionally require the model's separate coverage status to be `holds`. These are different checks. See [`prompts/E.txt:17`](../../src/neurosym/prompts/E.txt#L17) and [`triage.py:65`](../../src/neurosym/triage.py#L65).

### Dependency coverage is not consumed-value confinement

```python
target = os.path.abspath(os.path.join(ROOT, request.args['f']))
if not target.startswith(ROOT + '/'):
    abort(403)
name = target + '/../../secret.txt'
return open(name)
```

With `ROOT='/srv/app/files'` and `f='child'`, the checked target is `/srv/app/files/child`, but the consumed path normalizes to `/srv/app/secret.txt`. The backward path from `name` crosses the guarded `target`, so EC can accept a mistaken model judgment. D's containment recognizer retains because the consumed definition is the later transformation. [The path-transformation gate test](../../tests/test_evidence_gate.py) asserts the concrete POSIX predicate/path witness, D retention and EC's `semantic_judgment_remaining` result. These are intentionally preserved limitations, not newly successful verification.

## Correctness-audit coverage

| Audit class | Current regression cases |
|---|---|
| Containment direction/trusted root | R1 `reversed_commonpath`, `attacker_root`, safe commonpath/root controls |
| Loop `else`, try/finally and handler entry | R1 `loop_else_break`, `return_through_finally`, `exception_through_finally`, `handler_sees_nested_state`, `break_through_finally` |
| Container aliases, escapes and hidden mutation | R1 chained/nested/stored/passed-container cases; R2 `keyword_mutation`, `update_from_unmodelled_call` |
| Operand values, short circuit and conditional side effects | R2 `boolop_operand_value`, `boolop_skipped_side_effect`, `boolop_undecided_side_effect`, `ifexp_skipped_side_effect` |
| Duplicate/abstract dictionary keys | R2 `duplicate_dict_key`, `duplicate_key_get`, `abstract_key_after_match`; safe duplicate-key control |
| Shadowed API names and custom `resolve` | R2 `shadowed_normalizer`, `shadowed_abort`, `custom_resolve`; gate category checks and safe pathlib control |
| Local import followed by rebinding | R3 `rebound_local_normalizer`, `rebound_local_abort`; adjacent `rebound_local_sanitizer` control; genuine local import overriding a module binding |
| Lexical/import control flow | R4 sibling/class/nested scope imports, conflicting source/normalizer/abort/sanitizer aliases, dead/post-sink imports, module branches, captures, loop/try imports and enclosing bindings; matching-branch and nested-global controls |

The [control flow](../../tests/test_control_flow.py), [taint propagation](../../tests/test_taint_propagation.py), [path containment](../../tests/test_path_containment.py) and [evidence gate](../../tests/test_evidence_gate.py) suites cover the first two corrections. The [trusted bindings suite](../../tests/test_trusted_bindings.py) covers shadowed calls, rebound local imports and lexical import scope. Its local-rebinding cases cover three unsafe handlers and one safe control. The sanitizer case already retained before the rebinding fix and protects an adjacent trust-granting route.

The same suite covers 17 unsafe import-scope cases with recorded POSIX execution outcomes, seven safe controls, one integration test obtaining the two original warnings from the frozen Semgrep rule, and one wildcard-import fallback test. Synthetic incorrect EC verdicts pass the actual schema validator before gate testing. Successful rejection or removal of a false `trusted_contract_matched` category is distinguished from an accepted `semantic_judgment_remaining` verdict. These verdicts are test inputs, not additional observed LLM responses.

The third audit found that a local import exempted a name from the previous shadowing check even after local reassignment. In the normalizer and exit-call witnesses, the old record was complete and tainted but contained a false containment match, causing D to suppress. The correction removes those matches and D retains. The normalizer example can still pass EC as residual semantic judgment; its regression explicitly records that fact. The correction changes only name-trust qualification, leaving the baseline, prompts and archived experimental inputs intact.

The [version comparison](../../results/corrections/review_correction_3.json), produced by [`scripts/verify_correction.py`](../../scripts/verify_correction.py), covers 814 archived alert slots at 173 unique alert locations. Relative to `review-correction-2`, it finds zero changed evidence records, E prompts, D decisions or EC checks. Its separately reported 66 differences from historical saved records predate this correction; they are not new changes introduced by R3. The check makes no model calls and rewrites no archived run.

R4 has a different impact: recognizing whoogle's module wildcard import as unsupported changes completeness and therefore E's prompt inputs for its affected records. Historical responses to those inputs must not be relabeled as responses to the new prompts. The versioned R4 comparison and correction-run records document that impact separately; the zero-change R3 result above does not apply to R4.

## Platform verification

The static extractor uses POSIX path abstractions on every host. The diagnostic label validator executes native `os.path` and `pathlib` inside subject functions; on Windows those operations use different path semantics. [`test_diagnostic_labels_match_execution_and_justification`](../../tests/test_evaluation_datasets.py) therefore explicitly skips non-POSIX hosts with instructions to run Linux/macOS/WSL. Its witness, no-witness, static-justification and archived-label assertions are unchanged. This skip is not evidence that labels were revalidated on Windows.

After R4 and the public-cache utility tests, the full Windows suite returned **141 passed, 1 skipped** (11.36 s). The four correctness-review suites returned **79 passed** (3.19 s). These checks use no model API and do not rewrite archived labels or scores. A full POSIX run is separately recorded by the artifact reproduction check.
