"""Read alerts, decisions, and evidence from saved experiment runs."""

import json
from pathlib import Path


def load_alerts(run_directory: Path) -> list[dict]:
    path = run_directory / "baseline" / "alerts.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def load_decisions(run_directory: Path, arm: str) -> dict[str, dict]:
    path = run_directory / f"decisions_{arm}.jsonl"
    decisions = (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines())
    return {decision["alert_id"]: decision for decision in decisions}


def load_evidence(run_directory: Path, alert_id: str) -> dict | None:
    path = run_directory / "evidence" / f"{alert_id}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))
