# NeuroSym: research positioning and source audit

Checked 28 October 2026 against the current report, generated tables and both post-experiment review responses. This revision changes writing and bibliography. Experimental corrections remain in their existing commits and tags.

## Research question and contribution

What does LLM reasoning add to warning refinement when deterministic program evidence is available, and what protection does structural evidence checking provide against wrong decisions?

The contribution is an independently implemented workflow and controlled component study. S fixes the candidate warnings. D measures the deterministic use of extracted facts. L versus E measures a bundle of evidence representation, explicit obligations and supplied analysis conclusions. E versus EC isolates the gate on identical replies. This organization supports conclusions about this implementation and these subjects. It establishes neither priority for the decomposition nor a new general vulnerability-detection algorithm.

The report title is **What Does an LLM Add? A Controlled Study of Path-Traversal Warning Triage**. The abstract, introduction and conclusion lead with the deterministic control, the measured prompting trade-off and the gate's observed effect.

## Closest predecessors

### Munson, Gomez and Cárdenas (LLM4Code 2025)

Amy Munson, Juanita Gomez and Álvaro A. Cárdenas. *With a Little Help from My (LLM) Friends: Enhancing Static Analysis with LLMs to Detect Software Vulnerabilities.* 2025 IEEE/ACM International Workshop on Large Language Models for Code, pp. 25–32. DOI [10.1109/LLM4Code66737.2025.00008](https://doi.org/10.1109/LLM4Code66737.2025.00008).

Sources: [author's university deposit and paper](https://escholarship.org/uc/item/0kj3k9h9), especially Section III; [official workshop list](https://llm4code.github.io/2025/papers/); DOI metadata. The deposited methods describe Java source and Semgrep SARIF supplied to models, reuse of SARIF across runs, and zero-shot, chain-of-thought and tree-of-thought comparisons on OWASP Java.

Overlap: Semgrep-assisted LLM assessment and model/prompt comparison. NeuroSym's focus is Python CWE-22, a deterministic refinement control and the separate effect of a gate. Munson et al. assess the benchmark and can detect vulnerabilities beyond Semgrep; their evaluation is not assumed to be identical to our keep/drop-only warning unit. No numerical ranking is appropriate.

### ZeroFalse (2025 preprint)

Iranmanesh et al. *ZeroFalse: Improving Precision in Static Analysis with LLMs.* [arXiv:2510.02534](https://arxiv.org/abs/2510.02534), submitted 2 October 2025; [original HTML, Sections 3.1–3.5](https://arxiv.org/html/2510.02534v1). Cited as an arXiv preprint; the manuscript's template journal fields are not treated as publication evidence.

ZeroFalse enriches CodeQL SARIF with flow-sensitive context and applies CWE-specific guidance and structured adjudication. This directly overlaps E. NeuroSym examines the increment over D and L and checks E's existing verdicts separately. The report makes no claim that structured evidence or CWE-specific reasoning originated here, or that ZeroFalse lacks deterministic checks.

### Chen et al. (online 2026; January 2027 volume)

Sheng-Shan Chen, Yi-Sheng Hsu, Tien-Chih Lin, Chung-Kuan Chen and Chin-Yu Sun. *Enhancing static vulnerability alert validation using large language models.* Journal of Systems and Software **243**, article **113040**, January 2027; available online in 2026. DOI [10.1016/j.jss.2026.113040](https://doi.org/10.1016/j.jss.2026.113040).

Sources: [publisher abstract, introduction and section previews](https://www.sciencedirect.com/science/article/pii/S0164121226002736), [institutional publication record](https://ntut.elsevierpure.com/en/publications/enhancing-static-vulnerability-alert-validation-using-large-langu/), and DOI metadata. These establish multiple SAST tools, Joern code-property graphs and LLM validation with taint-flow explanations. Full methods were not accessible in this pass; no detailed ablation or feature-absence claim is inferred. An exact online-publication day was not verified.

Overlap: evidence-grounded alert validation. NeuroSym uses a bounded intraprocedural abstraction and studies deterministic versus LLM decisions and structural checking. The distinction concerns the experimental question and abstraction scope; it asserts no advantage in evidence richness.

## Other retained context

| Work and authoritative source | Verified methodological role | Relationship to this study |
|---|---|---|
| [LLMDFA, NeurIPS 2024](https://papers.nips.cc/paper_files/paper/2024/hash/ed9dcde1eb9c597f68c1d375bbecf3fc-Abstract-Conference.html), method in the linked paper | LLM-generated extraction tools, function summaries and solver-invoking code for dataflow and path feasibility | Model reasoning participates in constructing analysis; NeuroSym fixes candidate generation |
| [IRIS, ICLR 2025 manuscript](https://arxiv.org/html/2405.17238v3), Sections 3.2–3.5 | LLM-inferred taint specifications, CodeQL paths and contextual filtering | Covers specification inference and downstream filtering; ours examines refinement of fixed warnings |
| [LLM4PFA, 2025 preprint](https://arxiv.org/html/2506.10322v1), method overview | Iterative interprocedural constraint reasoning and LLM-generated SMT queries | External feasibility checking provides context for distinguishing solver checks from dependency consistency |
| [Sifting the Noise, original manuscript](https://arxiv.org/html/2601.22952v3); [published DOI](https://doi.org/10.1145/3832100) | Agent/framework and model comparisons for filtering, including true-positive loss and cost | Shares the filtering risk question; our control and fixed-response gate comparison define our focus |
| [PySeType](https://arxiv.org/abs/2608.14533) | LLM-augmented semantic type checking | Broader context, retained in one sentence |
| [Memoir](https://arxiv.org/abs/2608.09181) | Learning and verifying reusable false-positive memories | Broader context, retained in one sentence |

Sifting the Noise is cited as Yunpeng Xiong and Ting Zhang, *Proceedings of the ACM on Software Engineering* **3** (ISSTA), pp. **197–220**, 2026, DOI **10.1145/3832100**. Publisher DOI metadata and the current manuscript establish its published status. The bibliography replaces the older arXiv-only entry.

The seven-row report table describes demonstrated methods and research questions. It contains six representative predecessors and NeuroSym, with no cross-paper performance scores or unverified absence claims.

## Result checks and limits

The source of truth is the current generated `report/tables/main.tex`, `gate.tex`, `subjects.tex`, and `results/tables/realworld.md`; this pass does not regenerate them.

| Comparison | Checked counts and interpretation |
|---|---|
| OWASP, 134 held-out cases | S: TP 35, FP 33, FN 23. D and E: TP 35, FP 21, FN 23 with both models. Removes 12/33; precision 51.5% to 62.5%; recall 35/58 = 60.3%. No observed incremental E gain over D. |
| Diagnostic pairs, primary model | S: TP 23, FP 19. D removes 13 FP, loses 0 TP. L removes 15 FP, loses 7 TP. E removes 15 FP, loses 2 TP. The prompting bundle improves retention relative to L and trades two extra removals for two losses relative to D. |
| Gate | Rejects zero wrong suppressions. On OWASP, blocks 1 correct suppression for the primary model and 5 for the smaller model. The two primary-model diagnostic errors pass dependency checks. |
| Real-world cases | Six screened target pairs, four applicable. One confirmed-defect target has three related warnings; a separate fix-related target has two warnings with unresolved local exploitability; two applicable targets are missed. Fixed sites are neutral labels. |

For filters, end-to-end recall equals baseline recall times retention. Zero observed losses give no guarantee about unseen cases. The extractor's soundness remains unproven. EC checks dependencies and cited evidence; later transformations can change a checked path. The report preserves the post-review corrections, 218 records across 220 held-out slots, and the post-hoc status of EC+.

## Rubric and handoff

- **Preliminaries (10%) / setting (10%):** explicit task boundary, source/sink policy, unit of scoring, subject construction and metric denominators.
- **Design (30%):** independently implemented extractor, recognizers, obligations and gate; rationale for each component; concrete checked-versus-consumed-value example; assumptions and correction history.
- **Evaluation (30%):** S → D → L/E → gate comparisons, four RQs, negative results, pattern-level explanations and separated real-world adjudication categories.
- **Writing/disclosure (10%) / artifact (10%):** direct prose, bounded conclusions, verified bibliography, public repository link, reproducibility guide and explicit AI assistance.

The initial positioning pass left three student-contribution confirmations and the historical Windows test limitation. A subsequent engineering pass resolved the disclosure using the student's confirmation, added correction D-R3 and verified 108 Linux passes plus 107 Windows passes with one explicit POSIX-only skip. See [student_confirmation.md](../submission/student_confirmation.md), [technical_contract.md](technical_contract.md) and [R3 verification record](../submission/release_verification_r3.json). Public access to [the artifact repository](https://github.com/Yufannnn/cs6215-neurosym) was verified through an unauthenticated web fetch on 28 October 2026. New revisions remain local pending publication authorization. The literature positioning and original experimental results are preserved.
