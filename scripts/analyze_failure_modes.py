"""Audit archived decisions without calling models or changing experimental artifacts.

Run from any directory with Python 3.11+: python scripts/analyze_failure_modes.py
The default verifies and prints a summary. --write writes only the new, fixed
results/analysis/post_review_2026_10_28/ directory. No metric-table generator,
extractor, model client or third-party analysis package is imported.
Requires the existing pinned BenchmarkPython checkout documented in reproducing.md.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import csv
import difflib
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "results/analysis/post_review_2026_10_28"
BENCH = ROOT / "data/downloads/BenchmarkPython"
PIN = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
ARMS = ("S", "D", "L", "E", "EC")
RUNS = ("test-owasp-qcn", "test-owasp-q9b", "test-diag-qcn", "test-diag-q9b")


class Archive:
    def __init__(self):
        self.inputs = {}

    def text(self, path):
        path = ROOT / path
        # Hash text canonically so Windows CRLF and Git/Linux LF checkouts agree.
        # Normalization is in memory only; archived inputs are never rewritten.
        content = path.read_bytes().decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        self.inputs[path.relative_to(ROOT).as_posix()] = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return content

    def json(self, path):
        return json.loads(self.text(path))

    def jsonl(self, path):
        return [json.loads(line) for line in self.text(path).splitlines() if line.strip()]

    def csv(self, path):
        return list(csv.DictReader(self.text(path).splitlines()))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_path(path):
    """Resolve an archived Mac absolute path to the matching repository-relative path."""
    normalized = path.replace("\\", "/")
    require("/data/" in normalized, f"Unrecognized archived source path: {path}")
    return "data/" + normalized.split("/data/", 1)[1]


def gold_and_sources(archive, corpus):
    if corpus == "owasp":
        label_rows = csv.reader(archive.text(BENCH / "expectedresults-0.1.csv").splitlines())
        labels = {r[0]: r[2].strip() == "true" for r in label_rows
                  if len(r) > 2 and not r[0].startswith("#") and r[1].strip() == "pathtraver"}
        return {r["case"]: {"gold": labels[r["case"]], "family": r["family"],
                           "source": f"data/downloads/BenchmarkPython/testcode/{r['case']}.py"}
                for r in archive.csv("data/owasp_split.csv") if r["split"] == "test"}
    return {r["unit"]: {"gold": r["intended_vulnerable"] == "True", "family": r["family"],
                        "source": "data/diagnostics/" + r["path"]}
            for r in archive.csv("data/diagnostics/manifest.csv") if r["split"] == "test"}


def miss_mechanism(archive, corpus, unit):
    source = archive.text(unit["source"])
    tree = ast.parse(source)
    if corpus == "diag":
        require(unit["family"] == "container_alias", f"Unexpected diagnostic baseline miss: {unit['source']}")
        clues = [(i, line.strip()) for i, line in enumerate(source.splitlines(), 1)
                 if "append(" in line or "alias =" in line]
        require(clues, f"Missing alias-flow source clues: {unit['source']}")
        return "container_alias_propagation", clues
    post = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.endswith("_post"))
    slices = [n for n in ast.walk(post) if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice)]
    stores = [n for n in ast.walk(post) if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store)]
    mechanism = "slice_flow" if slices else "subscript_store_flow" if stores else "unclassified"
    require(mechanism != "unclassified", f"Unexpected baseline miss: {unit['source']}")
    clues = [(n.lineno, ast.get_source_segment(source, n)) for n in slices + stores]
    return mechanism, clues


def analyze_run(archive, run):
    base = f"results/runs/{run}"
    corpus = "owasp" if "owasp" in run else "diag"
    units = gold_and_sources(archive, corpus)
    alerts = archive.jsonl(f"{base}/baseline/alerts.jsonl")
    by_unit = {}
    for a in alerts:
        by_unit.setdefault(a["unit"], []).append(a)
    decisions = {arm: {d["alert_id"]: d for d in archive.jsonl(f"{base}/decisions_{arm}.jsonl")}
                 for arm in ARMS}
    scores = archive.json(f"{base}/scores.json")
    corrected = archive.json(f"results/runs/corr-r2-{run}/scores.json")
    require(scores == corrected, f"Corrected scores differ: {run}")
    expected_ids = {a["alert_id"] for a in alerts}
    for arm in ARMS:
        require(set(decisions[arm]) == expected_ids, f"Incomplete {arm} decisions: {run}")
    counts = Counter()
    categories = Counter()
    cases = []
    retained = {arm: set() for arm in ARMS}
    for name, unit in sorted(units.items()):
        local = by_unit.get(name, [])
        if not local:
            if unit["gold"]:
                mechanism, clues = miss_mechanism(archive, corpus, unit)
                counts["baseline_miss"] += 1
                counts["baseline_miss:" + mechanism] += 1
                cases.append({"unit": name, **unit, "baseline_reported": False,
                              "mechanism": mechanism, "source_clues": clues,
                              "tags": ["baseline_miss_inherited_by_all_filters"]})
            continue
        keep = {arm: any(decisions[arm][a["alert_id"]]["decision"] == "retain" for a in local)
                for arm in ARMS}
        for arm in ARMS:
            if keep[arm]:
                retained[arm].add(name)
        correct = {arm: keep[arm] == unit["gold"] for arm in ARMS}
        tags = []
        if keep["D"] == keep["E"]:
            tags.append("D_E_agree_correct" if correct["D"] else "D_E_agree_wrong")
        for control in ("L", "D"):
            if correct["E"] and not correct[control]:
                tags.append(f"E_corrects_{control}:" + ("vulnerable" if unit["gold"] else "safe"))
            if correct[control] and not correct["E"]:
                tags.append(f"E_regresses_{control}:" + ("vulnerable" if unit["gold"] else "safe"))
        counts.update(tags)
        warning_records = []
        for alert in local:
            aid = alert["alert_id"]
            d = {arm: decisions[arm][aid] for arm in ARMS}
            evidence_path = f"{base}/evidence/{aid}.json"
            record = archive.json(evidence_path) if (ROOT / evidence_path).exists() else None
            gate = d["EC"]["gate"]
            if d["E"]["decision"] == "suppress":
                category = gate.get("category") or "rejected"
                truth = "wrong" if unit["gold"] else "correct"
                categories[f"{category}:{truth}"] += 1
            for arm in ("L", "E"):
                if d[arm].get("status") not in ("ok", "repaired_ok"):
                    counts[f"fallback:{arm}:{'vulnerable' if unit['gold'] else 'safe'}"] += 1
            warning_records.append({
                "alert_id": aid, "line": alert["line"],
                "decisions": {arm: d[arm]["decision"] for arm in ARMS},
                "statuses": {arm: d[arm].get("status") for arm in ("L", "E")},
                "D_recognizer": d["D"].get("recognizer"), "EC_gate": gate,
                "L_rationale": d["L"].get("verdict", {}).get("rationale") if d["L"].get("verdict") else None,
                "E_rationale": d["E"].get("verdict", {}).get("rationale") if d["E"].get("verdict") else None,
                "evidence": evidence_path if record else None,
                "evidence_complete": record["facts"]["complete"] if record else None,
                "sink": record.get("sink") if record else None,
            })
        if corpus == "diag":
            archive.text(unit["source"])
        cases.append({"unit": name, **unit, "baseline_reported": True,
                      "tags": tags, "warnings": warning_records})
    # Verify case aggregation against existing scores; never rewrite those scores.
    gold = {name for name, u in units.items() if u["gold"]}
    for arm in ARMS:
        m = scores["metrics"][arm]
        require((len(retained[arm] & gold), len(retained[arm] - gold), len(gold - retained[arm])) ==
                (m["tp"], m["fp"], m["fn"]), f"Case aggregation differs: {run}/{arm}")
        require(retained[arm] == set(scores["retained_units"][arm]), f"Retained units differ: {run}/{arm}")
    return {"run": run, "archive_directory": base, "units": len(units), "baseline_reported_units": len(by_unit),
            "case_counts": dict(sorted(counts.items())),
            "E_suppression_gate_categories": dict(sorted(categories.items())), "cases": cases}


def analyze_realworld(archive):
    selected = archive.json("data/realworld/selected.json")
    targets = archive.csv("data/realworld/target_adjudication.csv")
    annotations = archive.csv("data/realworld/alert_adjudication.csv")
    decisions, alerts = {}, {}
    for revision in ("vulnerable", "fixed"):
        base = f"results/runs/rw-{revision}"
        decisions[revision] = {arm: {x["alert_id"]: x for x in archive.jsonl(f"{base}/decisions_{arm}.jsonl")}
                               for arm in ARMS}
        alerts[revision] = {a["alert_id"]: a for a in archive.jsonl(f"{base}/baseline/alerts.jsonl")}
        require(set(alerts[revision]) == {x["alert_id"] for x in annotations if x["revision"] == revision},
                f"Real-world annotation coverage differs: {revision}")
    result, diffs = [], []
    for t in selected:
        target = t["repo"] + "@" + t["fix"][:10]
        label = next(x for x in targets if x["target"] == target)
        root = f"data/realworld/snapshots/{t['repo'].replace('/', '__')}/{t['fix'][:10]}"
        files = []
        for filename in t["files"].split(";"):
            before, after = f"{root}/vulnerable/{filename}", f"{root}/fixed/{filename}"
            a, b = archive.text(before).splitlines(), archive.text(after).splitlines()
            delta = list(difflib.unified_diff(a, b, fromfile=before, tofile=after, n=3, lineterm=""))
            diffs.extend(delta + [""])
            files.append({"vulnerable": before, "fixed": after, "changed_lines": sum(
                x.startswith(("+", "-")) and not x.startswith(("+++", "---")) for x in delta)})
        mapped = []
        for row in annotations:
            if row["target"] != target:
                continue
            revision, aid = row["revision"], row["alert_id"]
            a = alerts[revision][aid]
            require(a["line"] == int(row["line"]), f"Annotated line differs: {aid}")
            path = source_path(a["path"])
            text = archive.text(path).splitlines()
            mapped.append({**row, "source": path, "source_line": text[a["line"] - 1].strip(),
                           "decisions": {arm: decisions[revision][arm][aid]["decision"] for arm in ARMS}})
        result.append({**label, "parent": t["parent"], "fix": t["fix"], "commit_url": t["commit"],
                       "files": files, "mapped_warnings": mapped})
    return result, "\n".join(diffs)


def render_summary(runs):
    lines = ["# Archived failure-mode audit", "", "Generated from saved decisions; no model calls or experimental table regeneration.", "",
             "Counts below are baseline-reported cases, except baseline misses and gate categories (warning-level).", "",
             "| Run | Baseline misses | D/E agree correct / wrong | E corrects L (vuln / safe) | E regresses L (vuln / safe) | E corrects D (vuln / safe) | E regresses D (vuln / safe) |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for r in runs:
        c = Counter(r["case_counts"])
        pair = lambda stem: f"{c[stem+':vulnerable']} / {c[stem+':safe']}"
        lines.append(f"| {r['run']} | {c['baseline_miss']} | {c['D_E_agree_correct']} / {c['D_E_agree_wrong']} | "
                     + " | ".join(pair(x) for x in ("E_corrects_L", "E_regresses_L", "E_corrects_D", "E_regresses_D")) + " |")
    lines += ["", "## E suppressions by gate outcome", "", "| Run | Category | Correct | Wrong |", "|---|---|---:|---:|"]
    for r in runs:
        c = Counter(r["E_suppression_gate_categories"])
        for category in sorted({k.rsplit(":", 1)[0] for k in c}):
            lines.append(f"| {r['run']} | {category} | {c[category+':correct']} | {c[category+':wrong']} |")
    lines += ["", "See audit.json for named cases, raw-decision locations, rationales, evidence references, source clues and input hashes.",
              "The original labels, scores, paired intervals and sensitivity results are retained unchanged."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write only the dedicated post-review analysis directory")
    args = parser.parse_args()
    require((BENCH / "expectedresults-0.1.csv").exists(), "Fetch pinned BenchmarkPython as documented in docs/reproducing.md.")
    actual = subprocess.check_output(["git", "-C", str(BENCH), "rev-parse", "HEAD"], text=True).strip()
    require(actual == PIN, f"BenchmarkPython revision differs: expected {PIN}, found {actual}")
    dirty = subprocess.check_output(["git", "-C", str(BENCH), "status", "--porcelain", "--",
                                     "expectedresults-0.1.csv", "testcode"], text=True).strip()
    require(not dirty, "BenchmarkPython labels or test code have local changes; restore the pinned inputs first.")
    archive = Archive()
    runs = [analyze_run(archive, run) for run in RUNS]
    rw, diffs = analyze_realworld(archive)
    # Preserve the existing statistical results verbatim as references, not new tests.
    paired = archive.text("results/tables/differences.md")
    sensitivity = archive.text("results/tables/sensitivity.md")
    report = {"analysis": "post_review_2026_10_28", "status": "retrospective archival analysis",
              "benchmark_revision": PIN, "runs": runs, "realworld": rw,
              "existing_paired_differences_markdown": paired, "existing_label_sensitivity_markdown": sensitivity,
              "input_hash_convention": "SHA-256 of UTF-8 text without an initial BOM, with CRLF and CR normalized to LF; input files are not modified",
              "input_sha256": dict(sorted(archive.inputs.items()))}
    summary = render_summary(runs)
    if args.write:
        # Fixed destination prevents accidentally replacing frozen results/tables or run files.
        OUTPUT.mkdir(parents=True, exist_ok=True)
        (OUTPUT / "audit.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        (OUTPUT / "summary.md").write_text(summary, encoding="utf-8", newline="\n")
        (OUTPUT / "realworld_source_diffs.patch").write_text(diffs, encoding="utf-8", newline="\n")
    print(summary)
    print(f"Verified {len(archive.inputs)} input files; write={args.write}; no model calls.")


if __name__ == "__main__":
    main()
