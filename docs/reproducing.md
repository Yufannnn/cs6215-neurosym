# Reproducing the CS6215 results

Run commands from the repository root. The [README](../README.md) introduces the study.

## Prerequisites and installation

Use Git and Python 3.12 (verified with 3.12.10). Linux/macOS provide the POSIX filesystem semantics used by the diagnostic execution validator. Windows supports archived-result auditing and pipeline replay; its suite explicitly skips that POSIX execution check. No GPU, Java, API key or LLM access is needed for the saved-result audit.

Clone with LF line endings and include the protocol/correction tags:

```bash
git clone --config core.autocrlf=false https://github.com/Yufannnn/cs6215-neurosym.git
cd cs6215-neurosym
git fetch --tags
python3 -m venv .venv
.venv/bin/python -m pip install -c requirements/constraints-linux-py312.txt -r requirements/requirements-reproduce.txt
.venv/bin/python -m pip check
```

On Windows, use this installation block instead:

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -c requirements/constraints-windows-py312.txt -r requirements/requirements-reproduce.txt
.venv/Scripts/python -m pip check
```

Subsequent Python commands use `.venv/bin/python`; substitute `.venv/Scripts/python -X utf8` on Windows. The UTF-8 flag is required for table headings containing Unicode and for reading archived text consistently; without it, Python 3.12 on a cp1252 system fails while writing the difference table. `requirements/requirements-reproduce.txt` pins OpenAI SDK 3.37.0, pytest 9.1.1 and Semgrep 1.182.1. The constraint files pin transitive packages resolved and tested on their named platforms with Python 3.12. macOS users can install `-r requirements/requirements-reproduce.txt` without the platform-specific constraints; that environment has not been release-verified here.

**Fetch OWASP before regenerating tables.** Even the saved-result audit reads labels from its pinned CSV. Third-party downloads are omitted from the repository. These commands work in Bash and PowerShell:

```bash
git clone --config core.autocrlf=false https://github.com/OWASP-Benchmark/BenchmarkPython.git data/downloads/BenchmarkPython
git -C data/downloads/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
git -C data/downloads/BenchmarkPython rev-parse HEAD
```

The expected revision is `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. `core.autocrlf=false` matters on Windows: warning identities include byte-level file hashes.

## Mode 1: audit archived results

This reads published alerts, responses, decisions and labels. It requires the package and OWASP download above, but makes no Semgrep or API calls and does not need the private response cache.

```bash
.venv/bin/python -m neurosym.cli tables
.venv/bin/python scripts/realworld_eval.py
git diff --exit-code -- report/tables results/tables
```

The final command should report no differences. It compares regenerated tables with the versioned experimental tables. Manually authored report tables are outside the generator. This mode checks reported scores; it does not rerun the analyzer or LLM.

The post-review failure analysis reads archived decisions and the pinned OWASP source:

```bash
.venv/bin/python scripts/analyze_failure_modes.py
```

The default command prints its findings without writing. Add `--write` to reproduce the derived outputs under `results/analysis/post_review_2026_10_28/`, separate from frozen runs and score tables. See the [failure analysis](method/failure_analysis.md) for interpretation and limits.

## Mode 2: tests and corrected offline replay

```bash
.venv/bin/python -m pytest -q tests
```

Semgrep 1.182.1 and the OWASP checkout are required for the complete suite. The diagnostic execution test requires POSIX and is explicitly skipped on Windows; all its assertions remain active on Linux/macOS. A skipped test is not an executed pass.

**R4 correction audit.** The correction audit compares extracted evidence and deterministic/gate verdicts with R3 using archived replies. Run it from the repository root before creating new replay directories, since it scans all run directories.

```bash
.venv/bin/python scripts/verify_correction.py --reference review-correction-3
```

The expected result is 814 alert slots, 16 changed prompts, and zero changed D decisions or gate checks. The command exits with status 1 because it detects the 16 changes. The [archived audit](../results/corrections/review_correction_4.json) keeps the original reference commit ID. The public `review-correction-3` tag identifies the same analyzer after publication cleanup.

Reconstruct the offline cache directly from published call records; no private cache or API key is needed:

```bash
.venv/bin/python scripts/restore_public_cache.py
```

The utility reads `calls` in `results/runs/*/decisions_*.jsonl`, including schema-repair calls and corrected real-world replies. On a fresh checkout it reconstructs 689 response entries from 1,593 published call records. It restores exactly the content and response metadata consumed by the offline client, marks their reconstructed origin, and leaves unarchived request payloads and API envelope fields absent. Malformed keys and conflicting responses are rejected before writing; matching existing entries are preserved. `--output PATH` selects another directory for inspection, but the existing replay client reads `results/llm_cache/`. Use the restored entries with `--offline`.

The current `--correction` route checks source against `artifact-replay-r4-v2`, which includes the clarified protocol. The analyzer and prompts match the previous `artifact-replay-r4` snapshot. The historical `review-correction-4` tag identifies the original correction. Existing runs are protected from overwriting. These names are fresh in the released archive; change `local` if repeating a replay in the same checkout:

```bash
.venv/bin/python -m neurosym.cli run --correction --offline --subjects diag:test --name corr-local-diag-qcn --model qwen3-coder-next
.venv/bin/python -m neurosym.cli run --correction --offline --subjects diag:test --name corr-local-diag-q9b --model qwen3.5:9b
.venv/bin/python -m neurosym.cli run --correction --offline --subjects owasp:test --name corr-local-owasp-qcn --model qwen3-coder-next
.venv/bin/python -m neurosym.cli run --correction --offline --subjects owasp:test --name corr-local-owasp-q9b --model qwen3.5:9b
```

`--offline` never falls back to a network request: a missing entry raises an error. Each successful run's `manifest.json` records `offline_replay: true` and `uncached_calls: 0`. Compare benchmark scores and per-alert decisions to the corresponding `test-*` archive by decision and alert ID; paths and run metadata can differ by machine. Replay creates local run directories and appends cached-call records to `results/llm_calls.jsonl`. Use a separate checkout to keep the published log clean.

The stability results can be audited directly in [`results/stability.json`](../results/stability.json) and [`results/stability_responses.jsonl`](../results/stability_responses.jsonl). The public cache restoration command reconstructs replies from benchmark and real-world run records. Re-executing the original stability trials in offline mode requires separately cached replicate replies.

**Real-world replay is versioned separately.** R4 changes the extracted Whoogle evidence because module-level wildcard imports now make the analysis incomplete. Its historical E responses do not answer those changed prompts. R4's Whoogle E results have not been regenerated. The published real-world results and the verified public-cache replay use the preceding corrected implementation, `review-correction-3`, whose real-world inputs match the archived corrected responses. To replay them, create a separate worktree and virtual environment at that tag, then use the restoration utility from the current checkout to populate its cache:

```bash
git -c core.autocrlf=false worktree add ../neurosym-r3 review-correction-3
.venv/bin/python scripts/restore_public_cache.py --runs ../neurosym-r3/results/runs --output ../neurosym-r3/results/llm_cache
.venv/bin/python -m venv ../neurosym-r3/.venv
../neurosym-r3/.venv/bin/python -m pip install -c requirements/constraints-linux-py312.txt openai==3.37.0 pytest==9.1.1 semgrep==1.182.1 -e ../neurosym-r3
```

The installation command targets the R3 package explicitly. On Windows, substitute the Windows constraints file and `Scripts/python -X utf8` paths. From the R3 worktree run:

```bash
.venv/bin/python -m neurosym.cli run --correction --offline --subjects realworld:vulnerable --name corr-local-rw-vulnerable --model qwen3-coder-next
.venv/bin/python -m neurosym.cli run --correction --offline --subjects realworld:fixed --name corr-local-rw-fixed --model qwen3-coder-next
```

Compare these runs with `corr-rw-vulnerable` and `corr-rw-fixed`. Do not copy archived E decisions onto R4's changed Whoogle prompts. Current R4 real-world generation requires new SoCLaaS calls when access is available.

## Mode 3: new SoCLaaS generations

This mode incurs new requests. It requires the NUS network or VPN and a SoCLaaS key. Copy `.env.example` to a local `.env` and supply the key there. Never commit that file. Check connectivity with `.venv/bin/python scripts/smoke_llm.py` only when new calls are intended.

Run a new replicate of the corrected implementation with a fresh run name and replicate ID:

```bash
.venv/bin/python -m neurosym.cli run --correction --subjects owasp:test --name corr-fresh-owasp-qcn --model qwen3-coder-next --replicate 1001 --workers 2
```

Use a previously unused replicate ID to distinguish new generation from cached requests. Served models can change; new outputs need not match October 2026. Additional runs must not replace frozen archives. To reproduce the original implementation, create a separate worktree at `protocol-freeze`, install its dependencies and subjects there, and use its CLI without `--correction`.

## Compile the report

Install a LaTeX distribution providing `latexmk`, `pdflatex`, BibTeX and `acmart` (MiKTeX was used on Windows). From the repository root:

```bash
cd report
latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex
```

The output is `report/main.pdf`. On the verified Windows installation, build in place; MiKTeX's BibTeX invocation hangs with `-outdir=build`. Check for undefined citations and overfull boxes, inspect every PDF page, and verify 6–10 main-text pages including the AI Usage Statement plus at most one references page.

## Historical inputs and models

Real-world source snapshots and adjudication CSVs are tracked. Repeating the original candidate screening or inspecting the registry rule also uses these optional downloads:

```bash
git clone --config core.autocrlf=false https://github.com/billquan/PyVul.git data/downloads/PyVul
git -C data/downloads/PyVul checkout 1172bfd1579b4ad2a524549412170d08ca618fb3
git clone --config core.autocrlf=false https://github.com/semgrep/semgrep-rules.git data/downloads/semgrep-rules
git -C data/downloads/semgrep-rules checkout 16b9e6d45f10649f6a531ec4838ed9924372c3bc
```

The primary model was `qwen3-coder-next` (vLLM, fingerprint `vllm-0.26.0-1cf708c9`); the smaller comparison was `qwen3.5:9b` (Ollama, `reasoning_effort="none"`). Both used temperature 0, JSON output, 2,000 output tokens and an estimated 12,000-token limit on the initial prompt. See `configs/models.json` and the served-model/fingerprint fields in `results/llm_calls.jsonl`.

Development runs (`dev-offline-D`, `dev-smoke`, `dev-p2`, `dev-final-owasp`, `dev-final-diag`) precede the freeze and are not test results. The [protocol](protocol.md) identifies the correction tags and explains the reported version boundaries. OWASP Benchmark for Python is GPL-3.0 and is fetched from its original repository; PyVul and real-world projects retain their original licences. The course handout is excluded from the public artifact.
