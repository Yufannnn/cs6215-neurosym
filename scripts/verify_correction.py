"""Compare a versioned extractor with the current implementation on archived alerts.

No model calls or archived writes. Reconstructs both extractors' records, D
decisions and EC checks of the SAME archived E verdict. Historical records can
differ from both implementations; reported archive differences are separate
from changes caused by this correction.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types

from neurosym import evidence, refine, triage
from neurosym.config import ROOT, RESULTS, local_path


def reference_extractor(ref):
    source = subprocess.check_output(
        ["git", "show", f"{ref}:src/neurosym/evidence.py"], cwd=ROOT, text=True
    )
    module = types.ModuleType("_neurosym_reference_extractor")
    sys.modules[module.__name__] = module
    exec(compile(source, f"{ref}:evidence.py", "exec"), module.__dict__)
    return module


def extract(module, alert):
    try:
        record = module.extract(alert["path"], alert["line"], alert["col"], alert["end_line"], alert["end_col"])
        return json.loads(json.dumps(record, default=str))
    except module.Unsupported:
        return None


def run(reference):
    shared = ["src/neurosym/refine.py", "src/neurosym/triage.py", "src/neurosym/prompts"]
    changed = subprocess.check_output(["git", "diff", "--name-only", reference, "--", *shared], cwd=ROOT, text=True)
    if changed.strip():
        raise SystemExit("This extractor-only audit requires unchanged refinement and prompts: " + changed.strip())
    old = reference_extractor(reference)
    records, runs = {}, []
    for directory in sorted((RESULTS / "runs").iterdir()):
        if not (directory / "decisions_D.jsonl").exists():
            continue
        alerts = [json.loads(line) for line in (directory / "baseline/alerts.jsonl").read_text().splitlines()]
        e_path = directory / "decisions_E.jsonl"
        verdicts = {r["alert_id"]: r.get("verdict") for r in
                    (json.loads(line) for line in e_path.read_text().splitlines())} if e_path.exists() else {}
        summary = dict(run=directory.name, alert_slots=len(alerts), unsupported=0,
                       records_changed=0, E_prompts_changed=0, D_changed=0,
                       EC_checks_changed=0, archive_records_different=0, changes=[])
        for alert in alerts:
            alert = {**alert, "path": str(local_path(alert["path"]))}
            key = tuple(alert[k] for k in ("path", "line", "col", "end_line", "end_col"))
            if key not in records:
                records[key] = extract(old, alert), extract(evidence, alert)
            before, after = records[key]
            summary["unsupported"] += after is None
            archive_path = directory / "evidence" / f"{alert['alert_id']}.json"
            archive = json.loads(archive_path.read_text()) if archive_path.exists() else None
            summary["archive_records_different"] += archive != after
            changed = before != after
            prompt_changed = changed and not (
                before is not None and after is not None and
                triage.build_messages("E", alert, before) == triage.build_messages("E", alert, after))
            d_before = refine.deterministic(before) if before else {"decision": "retain", "recognizer": None}
            d_after = refine.deterministic(after) if after else {"decision": "retain", "recognizer": None}
            e = verdicts.get(alert["alert_id"])
            ec_before = refine.gate(before, e, before["file_sha256"]) if before else None
            ec_after = refine.gate(after, e, after["file_sha256"]) if after else None
            summary["records_changed"] += changed
            summary["E_prompts_changed"] += prompt_changed
            summary["D_changed"] += d_before != d_after
            summary["EC_checks_changed"] += ec_before != ec_after
            if changed or d_before != d_after or ec_before != ec_after:
                summary["changes"].append(dict(alert_id=alert["alert_id"], unit=alert["unit"],
                    record_changed=changed, E_prompt_changed=prompt_changed,
                    D_before=d_before, D_after=d_after, EC_before=ec_before, EC_after=ec_after))
        runs.append(summary)
    sources = ["src/neurosym/evidence.py", "src/neurosym/refine.py", "src/neurosym/triage.py"]
    return dict(reference=reference,
        reference_commit=subprocess.check_output(["git", "rev-parse", reference], cwd=ROOT, text=True).strip(),
        current_source_sha256={p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in sources},
        unique_alert_locations=len(records), runs=runs,
        totals={k: sum(r[k] for r in runs) for k in ("alert_slots", "unsupported", "records_changed",
            "E_prompts_changed", "D_changed", "EC_checks_changed", "archive_records_different")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default="review-correction-2")
    parser.add_argument("--out", type=Path, help="New audit result path outside archived runs")
    args = parser.parse_args()
    if args.out:
        target = args.out.resolve()
        if target.is_relative_to((RESULTS / "runs").resolve()):
            parser.error("audit output must be outside the archived run directories")
        if target.exists():
            parser.error("choose a new output path; existing audit files are preserved")
    result = run(args.reference)
    print(json.dumps(result["totals"], indent=2))
    if args.out:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    if any(result["totals"][k] for k in ("records_changed", "E_prompts_changed", "D_changed", "EC_checks_changed")):
        raise SystemExit("Correction changes archived-case behavior; inspect audit before replaying model replies.")
