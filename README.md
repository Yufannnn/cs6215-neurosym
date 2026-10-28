# What Does an LLM Add? A Controlled Study of Path-Traversal Warning Triage

Yufan (A0238993J), CS6215 Advanced Topics in Program Analysis, NUS, Fall 2026.

NeuroSym studies what LLM reasoning adds to warning refinement when deterministic program evidence is available, and how much protection structural checking provides against wrong dismissals. Its independently implemented workflow compares five ways of handling the same frozen Python CWE-22 warnings:

| Configuration | What it does |
|---|---|
| Semgrep (S) | Reports warnings using Semgrep CE 1.182.1 and our frozen taint rule |
| Deterministic filtering (D) | Checks constant values, infeasible branches and recognized path-containment patterns |
| Plain LLM (L) | Gives the warning and enclosing function to the model |
| LLM with evidence (E) | Adds extracted definitions, values, branch feasibility and guards, plus four questions about the flow |
| With evidence checks (EC) | Checks E's existing replies against the extracted facts before accepting a dismissal |

The gate checks dependencies and cited evidence. Whether an unfamiliar guard actually confines a path can still require model judgment. All configurations filter the baseline's warnings, so baseline misses persist.

## Findings

On 134 held-out OWASP cases, deterministic filtering and evidence-guided LLM triage made identical decisions: both removed 12 of 33 false warnings and retained all 35 detected vulnerabilities. Precision rose from 51.5% to 62.5%, at 60.3% recall.

On 24 author-constructed diagnostic pairs, the evidence-guided prompting configuration reduced the primary model's wrongful dismissals from seven to two at equal false-positive removal (15/19). Deterministic filtering removed 13/19 with zero observed losses: E's two additional removals cost two detected vulnerabilities. The evidence gate caught zero wrongful dismissals and rejected correct dismissals on OWASP. The report also covers a smaller model, fresh generations and a small real-world case study.

The [literature positioning record](docs/related_work_positioning.md) documents the overlap with Semgrep-assisted triage, ZeroFalse and CPG-grounded validation, and the questions isolated by this component comparison.

## Check the saved results

Use Python 3.11 or newer. These commands install the package and regenerate the tables from archived runs:

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -e .
.venv/Scripts/python -m neurosym.cli tables
.venv/Scripts/python scripts/realworld_eval.py
```

On macOS/Linux, use `.venv/bin/python` in place of `.venv/Scripts/python`. This audit reads the stored responses and decisions directly and needs no API access or Semgrep installation.

For end-to-end runs, install Semgrep 1.182.1 and fetch the pinned subjects. LLM experiments use NUS SoCLaaS through the NUS network or VPN; put `SOCLAAS_API_KEY` in a local `.env` using `.env.example` as the template. The [reproduction guide](docs/reproducing.md) contains dependency installation, pinned download commands, offline replay, fresh runs, model settings and platform notes.

## Files

| Path | Contents |
|---|---|
| `baseline/rules/` | Project-authored Semgrep taint rule |
| `src/neurosym/evidence.py` | Intraprocedural program-fact extractor |
| `src/neurosym/refine.py` | Deterministic filtering and the evidence gate |
| `src/neurosym/triage.py`, `src/neurosym/prompts/` | LLM prompts, response validation and schema repair |
| `src/neurosym/llm.py` | Cached SoCLaaS client and call logging |
| `src/neurosym/pipeline.py`, `cli.py` | Experiment runner and protocol checks |
| `src/neurosym/scoring.py`, `tables.py`, `stability.py`, `realworld.py` | Scoring, tables, stability and real-world evaluation |
| `data/owasp_split.csv`, `data/diagnostics/`, `data/realworld/` | Frozen subjects, labels, diagnostic generator and validation |
| `results/runs/`, `results/llm_calls.jsonl`, `results/stability_responses.jsonl` | Raw alerts, evidence, model replies, decisions and logs |
| `results/tables/`, `report/tables/` | Generated experimental tables; `report/tables/positioning.tex` is the manually authored literature comparison |
| `tests/` | Offline regression tests, including review counterexamples |
| `configs/models.json`, `scripts/` | Model settings and evaluation utilities |
| `report/` | ACM report source; build with `latexmk -pdf main.tex` inside this directory |

The [protocol](docs/protocol.md) records the evaluation design. The [decision log](docs/decisions.md) records development attempts and corrections. Two post-experiment reviews found extractor errors, leading to the `review-correction-1` and `review-correction-2` tags. Corrected offline runs reproduce every held-out decision and score. Detailed review responses are in [`docs/review/`](docs/review/).

Third-party subjects are fetched from their original repositories at pinned revisions. Licence and download details are in the reproduction guide.
