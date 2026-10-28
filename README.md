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

For end-to-end replay, the pinned tools include Semgrep 1.182.1; the archived response cache is shared separately. Fresh LLM experiments use NUS SoCLaaS through the NUS network or VPN; put `SOCLAAS_API_KEY` in a local `.env` using `.env.example` as the template. The reproduction guide separates archived-score auditing, cached replay, fresh calls and report compilation.

## Verified release checks

The isolated-checkout audit ran **108 passing tests on Linux**, and **107 passing tests plus one explicit POSIX-only skip on Windows**. Four Linux benchmark/model replays ran with networking disabled: all **880 refinement decisions** and all scores matched the original archive, with **444 cached requests and zero uncached calls**. Score tables regenerated without differences on both platforms. [The verification manifest](docs/release_verification.json) records the environment, commands, source hashes and limitations.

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

The [protocol](docs/protocol.md) preserves the historical evaluation design. Its initial same-value gate description and pair-level bootstrap wording were superseded by dependency checking and semantic-family resampling; the [technical contract](docs/technical_contract.md) and [decision log](docs/decisions.md) identify the implemented behavior. Three versioned correctness corrections are tagged `review-correction-1`, `review-correction-2` and `review-correction-3`. R3 fixes trust in locally imported names that are later rebound. Comparing R3 with R2 changes none of the 814 archived alert-slot records or decisions. Detailed reviews and responses are in [`docs/review/`](docs/review/).

Third-party subjects are fetched from their original repositories at pinned revisions. Licence and download details are in the reproduction guide.
