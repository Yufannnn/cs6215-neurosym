# Archived failure-mode audit

Generated from saved decisions; no model calls or experimental table regeneration.

Counts below are baseline-reported cases, except baseline misses and gate categories (warning-level).

| Run | Baseline misses | D/E agree correct / wrong | E corrects L (vuln / safe) | E regresses L (vuln / safe) | E corrects D (vuln / safe) | E regresses D (vuln / safe) |
|---|---:|---:|---:|---:|---:|---:|
| test-owasp-qcn | 23 | 47 / 21 | 1 / 10 | 0 / 9 | 0 / 0 | 0 / 0 |
| test-owasp-q9b | 23 | 47 / 21 | 6 / 4 | 0 / 15 | 0 / 0 | 0 / 0 |
| test-diag-qcn | 1 | 34 / 4 | 5 / 2 | 0 / 2 | 0 / 2 | 2 / 0 |
| test-diag-q9b | 1 | 35 / 6 | 8 / 1 | 0 / 4 | 0 / 0 | 0 / 1 |

## E suppressions by gate outcome

| Run | Category | Correct | Wrong |
|---|---|---:|---:|
| test-owasp-qcn | rejected | 1 | 0 |
| test-owasp-qcn | structural_check_passed | 11 | 0 |
| test-owasp-q9b | rejected | 5 | 0 |
| test-owasp-q9b | structural_check_passed | 7 | 0 |
| test-diag-qcn | semantic_judgment_remaining | 2 | 2 |
| test-diag-qcn | structural_check_passed | 3 | 0 |
| test-diag-qcn | trusted_contract_matched | 10 | 0 |
| test-diag-q9b | structural_check_passed | 2 | 0 |
| test-diag-q9b | trusted_contract_matched | 10 | 0 |

See audit.json for named cases, raw-decision locations, rationales, evidence references, source clues and input hashes.
The original labels, scores, paired intervals and sensitivity results are retained unchanged.
