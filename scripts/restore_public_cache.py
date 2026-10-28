"""Restore offline replay entries from published call metadata; no API or private cache needed.

Reconstructs only fields consumed by neurosym.llm.LLM.complete. Request payloads,
API response IDs and other unarchived response fields are deliberately absent.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ("content", "served_model", "fingerprint", "prompt_tokens",
          "completion_tokens", "latency_s", "finish_reason")


def payload(call: dict) -> tuple[str, dict]:
    key = call.get("cache_key")
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("cache_key must be 64 lowercase hexadecimal characters")
    if any(field not in call for field in FIELDS):
        raise ValueError("published call is missing replay metadata")
    if not isinstance(call["content"], str):
        raise ValueError("published content must be a string")
    for field in ("served_model", "fingerprint", "finish_reason"):
        if call[field] is not None and not isinstance(call[field], str):
            raise ValueError(f"invalid {field}")
    for field in ("prompt_tokens", "completion_tokens", "latency_s"):
        value = call[field]
        types = (int, float) if field == "latency_s" else (int,)
        if value is not None and (isinstance(value, bool) or not isinstance(value, types)
                                  or value < 0 or not math.isfinite(value)):
            raise ValueError(f"invalid {field}")
    return key, {
        "_reconstructed_from": "published decisions_*.jsonl calls metadata",
        "_offline_replay_only": True,
        "model": call["served_model"], "system_fingerprint": call["fingerprint"],
        "_latency_s": call["latency_s"],
        "usage": {"prompt_tokens": call["prompt_tokens"], "completion_tokens": call["completion_tokens"]},
        "choices": [{"message": {"role": "assistant", "content": call["content"]},
                     "finish_reason": call["finish_reason"]}],
    }


def replay_fields(response: dict) -> dict:
    """Compare consumed fields while allowing extra fields in original cache files."""
    try:
        choice = response["choices"][0]
        usage = response.get("usage") or {}
        return {"content": choice["message"].get("content") or "",
                "served_model": response.get("model"), "fingerprint": response.get("system_fingerprint"),
                "prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens"),
                "latency_s": response.get("_latency_s"), "finish_reason": choice.get("finish_reason")}
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError("existing cache entry has an invalid response structure") from exc


def collect(run_root: Path) -> tuple[dict[str, dict], int, int]:
    entries: dict[str, dict] = {}
    files = sorted(run_root.glob("*/decisions_*.jsonl"))
    calls = 0
    for path in files:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or not isinstance(row.get("calls", []), list):
                    raise ValueError("decision and calls must be an object and a list")
                for call in row.get("calls", []):
                    if not isinstance(call, dict):
                        raise ValueError("call must be an object")
                    key, response = payload(call)
                    if key in entries and entries[key] != response:
                        raise ValueError(f"conflicting published responses for cache key {key}")
                    entries[key] = response
                    calls += 1
            except (ValueError, TypeError) as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    if not entries:
        raise ValueError("no published calls found under the selected run directory")
    return entries, calls, len(files)


def restore(run_root: Path, output: Path) -> dict:
    entries, calls, files = collect(run_root)
    pending = []
    # Validate every existing entry before writing anything. Never replace a cache file.
    for key, response in sorted(entries.items()):
        path = output / f"{key}.json"
        if path.exists():
            old = json.loads(path.read_text(encoding="utf-8"))
            if replay_fields(old) != replay_fields(response):
                raise ValueError(f"existing cache conflicts with published response: {path}")
        else:
            pending.append((path, response))
    output.mkdir(parents=True, exist_ok=True)
    for path, response in pending:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(response, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    return {"decision_files": files, "published_calls": calls, "unique_entries": len(entries),
            "created": len(pending), "already_present": len(entries) - len(pending), "model_calls": 0}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=ROOT / "results/runs")
    parser.add_argument("--output", type=Path, default=ROOT / "results/llm_cache")
    args = parser.parse_args()
    print(json.dumps(restore(args.runs, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
