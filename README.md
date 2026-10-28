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

The [case-level analysis](docs/failure_analysis.md) identifies the decisions behind these totals. Four of E's five recovered diagnostic vulnerabilities come from valid model replies; one comes from a missing-evidence fallback. The [technical contract](docs/technical_contract.md) specifies the extractor, deterministic recognizers and gate. The [literature positioning record](docs/related_work_positioning.md) documents the closest prior work.

## Check the saved results

Use Python 3.12 (verified with 3.12.10). From a checkout of this repository with its tags, the Windows commands below install pinned tools, fetch the required OWASP labels and regenerate tables from archived runs:

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -c constraints-windows-py312.txt -r requirements-reproduce.txt
git -c core.autocrlf=false clone https://github.com/OWASP-Benchmark/BenchmarkPython.git data/downloads/BenchmarkPython
git -C data/downloads/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
.venv/Scripts/python -X utf8 -m neurosym.cli tables
.venv/Scripts/python -X utf8 scripts/realworld_eval.py
git diff --exit-code -- report/tables results/tables
```

If OWASP is already downloaded, verify the pinned revision instead of cloning it again. Linux instructions use `.venv/bin/python` and `constraints-linux-py312.txt`; macOS uses the direct tool pins without the platform-specific constraints. See the [reproduction guide](docs/reproducing.md). The saved-result audit reads archived responses and decisions and needs no API or response cache. OWASP's pinned label CSV is required even in this mode. UTF-8 mode avoids Windows code-page errors while writing tables.

For end-to-end replay, run `python scripts/restore_public_cache.py` to reconstruct the offline cache from published responses; no private cache or API key is required. The pinned tools include Semgrep 1.182.1. The reproduction guide distinguishes current benchmark replay from historical real-world replay at R3. Fresh LLM experiments use NUS SoCLaaS through the NUS network or VPN; put `SOCLAAS_API_KEY` in a local `.env` using `.env.example` as the template.

## Verified release checks

The isolated-checkout R4 audit ran **142 passing tests on Linux**, and **141 passing tests plus one explicit POSIX-only skip on Windows**. Four Linux benchmark/model replays used only the cache restored from public records, with networking disabled: all **880 refinement decisions** and scores matched, with **444 cached requests and zero uncached calls**. Separately, historical R3 real-world replay matched all **64 refinement decisions**, with **32 cached requests and zero uncached calls**. [The verification manifest](docs/release_verification.json) records the outcomes, environment, commands, source hashes and version boundaries.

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
| `results/tables/`, `report/tables/` | Generated experimental tables; manually authored literature and failure-taxonomy tables |
| `results/analysis/post_review_2026_10_28/` | Case-level audit, input hashes and reconstructed real-world source diffs |
| `tests/` | Offline regression tests, including review counterexamples |
| `configs/models.json`, `scripts/` | Model settings and evaluation utilities |
| `report/` | ACM report source; build with `latexmk -pdf main.tex` inside this directory |

The [protocol](docs/protocol.md) preserves the historical evaluation design. Its initial same-value gate description and pair-level bootstrap wording were superseded by dependency checking and semantic-family resampling; the [technical contract](docs/technical_contract.md) and [decision log](docs/decisions.md) identify the implemented behavior. Four correctness corrections are tagged `review-correction-1` through `review-correction-4`. R4 fixes lexical import scope, branch joins and binding order. Its [814-slot audit](results/corrections/review_correction_4.json) preserves all held-out benchmark evidence and prompts. Sixteen Whoogle slots acquire a wildcard-import incompleteness flag, with no changed D decisions or EC checks of archived replies. Real-world E results retain their recorded version; changed R4 prompts were not regenerated. Detailed reviews and responses are in [`docs/review/`](docs/review/).

Third-party subjects are fetched from their original repositories at pinned revisions. Licence and download details are in the reproduction guide.
