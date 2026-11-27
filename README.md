<h1 align="center">What Does an LLM Add?</h1>

<p align="center">
  <strong>A Controlled Study of Path-Traversal Warning Triage</strong><br>
  <sub>CS6215 Advanced Topics in Program Analysis &middot; NUS &middot; Fall 2026</sub>
</p>

<p align="center">
  <img src="docs/assets/neurosym-readme-banner.png" alt="NeuroSym illustration showing five warning triage configurations" width="900">
</p>

<p align="center">
  <a href="https://github.com/Yufannnn/cs6215-neurosym"><img src="https://img.shields.io/badge/GitHub-NeuroSym-24292F?style=flat-square&amp;logo=github" alt="NeuroSym on GitHub"></a>
  <a href="docs/reproducing.md#prerequisites-and-installation"><img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Reproduced with Python 3.12"></a>
  <a href="docs/reproducing.md#mode-2-tests-and-corrected-offline-replay"><img src="https://img.shields.io/badge/Replay-offline-0F766E?style=flat-square" alt="Offline replay is supported"></a>
</p>

<p align="center">
  <a href="#results"><strong>Results</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#method"><strong>Method</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="#reproduce"><strong>Reproduce</strong></a>
  &nbsp;&middot;&nbsp;
  <a href="report/"><strong>Report source</strong></a>
</p>

---

## Results

**NeuroSym** compares five ways of handling the same Python path-traversal warnings.

| Evaluation | Finding |
|:--|:--|
| **OWASP** · 134 held-out cases | Deterministic filtering and evidence-guided LLM triage made identical decisions. Both removed **12 of 33 false warnings** and retained **all 35 detected vulnerabilities**. |
| **OWASP** · precision and recall | Precision rose from **51.5% to 62.5%**. Recall stayed at **60.3%**. |
| **Diagnostics** · primary model | Adding extracted program facts reduced wrongful dismissals from **7 to 2** at the same false-positive removal rate. The evidence gate accepted both remaining wrong dismissals. |

> [!NOTE]
> The study starts from Semgrep warnings. Every refinement inherits the baseline’s misses. The [case-level analysis](docs/method/failure_analysis.md) traces where the methods agree and where their decisions diverge.

## Method

| Arm | What it does |
|:--|:--|
| `S` · Semgrep | Produces the shared warnings using Semgrep CE 1.182.1. |
| `D` · Deterministic | Filters warnings using extracted facts and deterministic rules. |
| `L` · Plain LLM | Prompts the model with the warning and enclosing source. |
| `E` · Evidence-guided LLM | Adds extracted program facts to the prompt. |
| `EC` · Evidence gate | Checks the facts cited in E’s existing replies before accepting a dismissal. |

## Reproduce

Use Git and Python 3.12. The saved-result audit reads archived runs and pinned labels. Run these commands from the repository root.

<details open>
<summary><strong>Windows · PowerShell</strong></summary>

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -c requirements/constraints-windows-py312.txt -r requirements/requirements-reproduce.txt
git -c core.autocrlf=false clone https://github.com/OWASP-Benchmark/BenchmarkPython.git data/downloads/BenchmarkPython
git -C data/downloads/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
.venv/Scripts/python -X utf8 -m neurosym.cli tables
.venv/Scripts/python -X utf8 scripts/realworld_eval.py
git diff --exit-code -- report/tables results/tables
```

</details>

<details>
<summary><strong>Linux · Bash</strong></summary>

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -c requirements/constraints-linux-py312.txt -r requirements/requirements-reproduce.txt
git -c core.autocrlf=false clone https://github.com/OWASP-Benchmark/BenchmarkPython.git data/downloads/BenchmarkPython
git -C data/downloads/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
.venv/bin/python -m neurosym.cli tables
.venv/bin/python scripts/realworld_eval.py
git diff --exit-code -- report/tables results/tables
```

</details>

If the OWASP checkout is already present, verify its pinned revision in place. The full guide covers macOS, regression tests, offline cache restoration, and fresh SoCLaaS runs. [Reproduction guide](docs/reproducing.md)

<details>
<summary><strong>Release verification</strong></summary>

The isolated R4 audit recorded **142 Linux passes**, **141 Windows passes and one POSIX-only skip**, and **880 matching decisions** across four offline benchmark replays. The historical real-world replay uses R3. [Verification record](docs/submission/release_verification.json)

</details>

## Repository layout

| Path | Contents |
|:--|:--|
| [baseline/](baseline/) | Project-authored taint rule for the [Semgrep CE](https://github.com/semgrep/semgrep) baseline |
| [src/neurosym/](src/neurosym/) | Extractor, filters, prompts, SoCLaaS client and experiment runner |
| [configs/](configs/) | Model settings |
| [requirements/](requirements/) | Pinned tools and platform constraints |
| [data/](data/) | Subject manifests, diagnostic fixtures and evaluation labels |
| [scripts/](scripts/) and [tests/](tests/) | Evaluation utilities, cache restoration and regression tests |
| [results/](results/) | Archived warnings, model replies, decisions, tables and correction audits |
| [report/](report/) | LaTeX sources, bibliography and report tables |
| [docs/](docs/) | Course requirements, reproduction guide, method notes and submission records |

Build the English ACM report from `report/` with `latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex`. The checklist identifies the retained upload copy. [Submission checklist](docs/submission/)
