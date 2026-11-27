"""Prompt inputs, response validation, and fallback when the model fails."""

import ast
import json

from neurosym import evidence, owasp, triage
from neurosym.llm import Reply

from evidence_fixtures import extract_fixture_evidence


CONSTANT_PATH_HANDLER = """
def handler():
    name = request.args.get("f")
    name = "fixed.txt"
    return open(os.path.join(ROOT, name)).read()
"""


class ScriptedLLM:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def complete(self, messages, replicate=0, **extra):
        self.calls.append(messages)
        content = self.replies.pop(0)
        if isinstance(content, Exception):
            raise content
        return Reply(content, False, "fake", None, 10, 5, 0.0, "stop", f"k{len(self.calls)}")


def _make_alert_and_evidence(tmp_path, body):
    record = extract_fixture_evidence(tmp_path, body)
    line = record["sink"]["line"]
    return {"path": str(tmp_path / "case.py"), "line": line}, record


def test_verdict_validation_rejects_malformed_responses():
    assert triage.validate("L", "not json")[0] is None
    assert triage.validate("L", json.dumps({"decision": "maybe", "reason_kind": "unresolved"}))[0] is None
    assert triage.validate("L", json.dumps({"decision": "retain", "reason_kind": "bogus"}))[0] is None
    assert triage.validate("E", json.dumps({"decision": "retain", "reason_kind": "unresolved"}))[0] is None
    ok = {"decision": "retain", "reason_kind": "unresolved", "evidence_node_ids": [],
          "obligations": {k: "unknown" for k in ("control", "flow", "confinement", "coverage")}}
    assert triage.validate("E", json.dumps(ok))[1] == "ok"


def test_triage_repairs_once_then_retains(tmp_path):
    alert, record = _make_alert_and_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    result = triage.triage("L", alert, record, ScriptedLLM(["nope", "still nope"]))
    assert result["decision"] == "retain" and result["status"].startswith("invalid") and len(result["calls"]) == 2


def test_triage_transport_error_retains(tmp_path):
    alert, record = _make_alert_and_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    result = triage.triage("E", alert, record, ScriptedLLM([RuntimeError("down")]))
    assert result["decision"] == "retain" and result["status"] == "error:RuntimeError"


def test_prompts_never_contain_labels_or_case_ids():
    case = next(c for c in owasp.load("dev") if c.name == "BenchmarkTest00008")
    source = case.path.read_text()
    sink_call = next(candidate for candidate in ast.walk(ast.parse(source)) if isinstance(candidate, ast.Call) and ast.unparse(candidate.func) == "p.exists")
    sink_argument = sink_call.func.value
    record = evidence.extract(case.path, sink_argument.lineno, sink_argument.col_offset + 1, sink_argument.end_lineno, sink_argument.end_col_offset + 1)
    for arm in ("L", "E"):
        text = "".join(message["content"] for message in triage.build_messages(arm, {"path": str(case.path), "line": sink_argument.lineno}, record))
        assert "BenchmarkTest" not in text and "expectedresults" not in text and "pathtraver" not in text
