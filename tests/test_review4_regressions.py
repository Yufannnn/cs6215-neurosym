"""Lexical import provenance: execution witnesses, controls, and real S alerts.

The EC verdicts below are synthetic and schema validated. No LLM is queried.
"""
import builtins
import json
from pathlib import Path
import posixpath
import types

import pytest

from neurosym import baseline, evidence, refine, triage
from helpers import HEADER, record_for

REVIEW = Path(__file__).resolve().parents[1] / "docs/review/professor-ta-2026-10-28"
TAIL = """
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
"""

UNSAFE = {
    "sibling_import": (REVIEW / "sibling_import.py").read_text(),
    "conditional_import": (REVIEW / "conditional_import.py").read_text(),
    "nested_class": """
from urllib.parse import unquote as norm
class Unrelated:
    from os.path import abspath as norm
def handler():
""" + TAIL,
    "nested_function": """
from urllib.parse import unquote as norm
def handler():
    def unused():
        from os.path import abspath as norm
        return norm('.')
""" + TAIL,
    "dead_import": """
def handler():
    from urllib.parse import unquote as norm
    if False:
        from os.path import abspath as norm
""" + TAIL,
    "post_sink_import": """
def handler():
    from urllib.parse import unquote as norm
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    result = open(candidate)
    from os.path import abspath as norm
    return result
""",
    "conditional_source": """
def handler():
    if request.args.get('raw'):
        from flask import request as source
    else:
        import urllib.parse as source
    return open(ROOT + '/' + source.args['f'])
""",
    "conditional_abort": """
def handler():
    if request.args.get('raw'):
        from builtins import print as reject
    else:
        from flask import abort as reject
    candidate = os.path.abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        reject(403)
    return open(candidate)
""",
    "conditional_sanitizer": """
def handler():
    if request.args.get('raw'):
        from urllib.parse import unquote as clean
    else:
        from werkzeug.utils import secure_filename as clean
    return open(ROOT + '/' + clean(request.args['f']))
""",
    "capture_rebinding": """
from urllib.parse import unquote as identity
def handler():
    from os.path import abspath as norm
    match identity:
        case norm:
            pass
""" + TAIL,
    "loop_import": """
def handler():
    from urllib.parse import unquote as norm
    for once in [1]:
        candidate = norm(ROOT + '/' + request.args['f'])
        if not candidate.startswith(ROOT + '/'):
            abort(403)
        result = open(candidate)
        from os.path import abspath as norm
    return result
""",
    "try_import": """
def handler():
    from urllib.parse import unquote as norm
    try:
        candidate = norm(ROOT + '/' + request.args['f'])
        if not candidate.startswith(ROOT + '/'):
            abort(403)
        return open(candidate)
    finally:
        from os.path import abspath as norm
""",
    "module_conditional": """
MODE = True
if MODE:
    from urllib.parse import unquote as norm
else:
    from os.path import abspath as norm
def handler():
""" + TAIL,
    "module_dead_import": """
from urllib.parse import unquote as norm
if False:
    from os.path import abspath as norm
def handler():
""" + TAIL,
    "exception_capture_rebinding": """
class CallableError(Exception):
    def __call__(self, value):
        return value
def handler():
    from os.path import abspath as norm
    try:
        raise CallableError()
    except Exception as norm:
        candidate = norm(ROOT + '/' + request.args['f'])
        if not candidate.startswith(ROOT + '/'):
            abort(403)
        return open(candidate)
""",
    "class_rebinding": """
def handler():
    from os.path import abspath as norm
    class norm:
        def __new__(cls, value):
            return value
""" + TAIL,
    "enclosing_source_alias": """
def build():
    from flask import request as source
    def handler():
        return open(ROOT + '/' + source.args['f'])
    return handler
handler = build()
""",
}

SAFE = {
    "module_normalizer": "from os.path import abspath as norm\ndef handler():\n" + TAIL,
    "local_normalizer": "def handler():\n    from os.path import abspath as norm\n" + TAIL,
    "same_import_branches": """
def handler():
    if request.args.get('raw'):
        from os.path import abspath as norm
    else:
        from os.path import abspath as norm
""" + TAIL,
    "safe_with_dead_bad_import": """
def handler():
    from os.path import abspath as norm
    if False:
        from urllib.parse import unquote as norm
""" + TAIL,
    "safe_with_post_sink_bad_import": """
def handler():
    from os.path import abspath as norm
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    result = open(candidate)
    from urllib.parse import unquote as norm
    return result
""",
    "same_import_module_branches": """
MODE = True
if MODE:
    from os.path import abspath as norm
else:
    from os.path import abspath as norm
def handler():
""" + TAIL,
    "nested_handler_uses_module_import": """
from os.path import abspath as norm
def build():
    unused = 'outer binding'
    def handler():
        candidate = norm(ROOT + '/' + request.args['f'])
        if not candidate.startswith(ROOT + '/'):
            abort(403)
        return open(candidate)
    return handler
handler = build()
""",
}


def _execute(source, payload):
    visited = []
    request = types.SimpleNamespace(args={"f": payload, "raw": "1"})

    def abort(*args):
        raise PermissionError("aborted")

    flask = types.SimpleNamespace(request=request, abort=abort)
    os_proxy = types.SimpleNamespace(path=posixpath, sep="/")
    utils = types.SimpleNamespace(secure_filename=lambda value: "sanitized.txt")

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "flask":
            return flask
        if name in ("os", "os.path"):
            return posixpath if name == "os.path" and fromlist else os_proxy
        if name == "werkzeug.utils":
            return utils
        return builtins.__import__(name, globals, locals, fromlist, level)

    runtime = dict(vars(builtins))
    runtime.update(__import__=imports, open=lambda path, *a, **k: visited.append(str(path)))
    env = {"__builtins__": runtime, "__name__": "fixture"}
    exec(HEADER + source, env)
    try:
        env["handler"]()
    except PermissionError:
        pass
    return visited


def _wrong_verdict(record):
    guards = record["path_conditions_at_sink"]
    ids = [guards[0]["id"]] if guards else [record["sink"]["statement"]]
    verdict = {
        "decision": "suppress",
        "reason_kind": "guarded_path_confinement" if guards else "constant_or_overwritten_value",
        "evidence_node_ids": ids,
        "obligations": {name: {"status": "holds", "node_ids": ids}
                        for name in ("control", "flow", "confinement", "coverage")},
        "assumptions": [],
        "rationale": "Synthetic wrong claim used to test checker behavior; no model call.",
    }
    parsed, status = triage.validate("E", json.dumps(verdict))
    assert status == "ok"
    return parsed


@pytest.mark.parametrize("name", sorted(UNSAFE))
def test_unsafe_import_binding_retained(tmp_path, name):
    visited = _execute(UNSAFE[name], "../../secret.txt")
    assert any(posixpath.commonpath(["/srv/app/files", posixpath.normpath(p)]) != "/srv/app/files" for p in visited)
    record = record_for(tmp_path, UNSAFE[name])
    assert refine.deterministic(record)["decision"] == "retain", record["facts"]
    checked = refine.gate(record, _wrong_verdict(record), record["file_sha256"])
    assert checked["category"] != "trusted_contract_matched", checked
    # EC's semantic route remains possible; the correction removes false trust.
    if checked["suppress"]:
        assert checked["category"] == "semantic_judgment_remaining"
    if name == "conditional_source":
        assert record["facts"]["sink_value_kind"] == "tainted"
        assert not record["facts"]["complete"]


@pytest.mark.parametrize("name", sorted(SAFE))
def test_genuine_import_binding_still_supported(tmp_path, name):
    assert _execute(SAFE[name], "a.txt") == ["/srv/app/files/a.txt"]
    assert _execute(SAFE[name], "../../secret.txt") == []
    record = record_for(tmp_path, SAFE[name])
    assert record["facts"]["complete"]
    assert refine.deterministic(record)["decision"] == "suppress"


def test_original_review_witnesses_are_real_semgrep_candidates(tmp_path):
    files = {}
    for name in ("sibling_import", "conditional_import"):
        path = tmp_path / (name + ".py")
        path.write_text(UNSAFE[name], encoding="utf-8")
        files[name] = path
    alerts = baseline.run(files, tmp_path / "semgrep")
    assert {name: sum(a.unit == name for a in alerts) for name in files} == {name: 1 for name in files}
    for alert in alerts:
        record = evidence.extract(alert.path, alert.line, alert.col, alert.end_line, alert.end_col)
        assert refine.deterministic(record)["decision"] == "retain"
        assert refine.gate(record, _wrong_verdict(record), alert.file_sha256)["category"] != "trusted_contract_matched"


def test_module_wildcard_import_is_explicitly_unsupported(tmp_path):
    record = record_for(tmp_path, """
from unknown_exports import *
def handler():
    return open(ROOT + '/fixed.txt')
""")
    assert not record["facts"]["complete"]
    assert "unsupported:relative_or_star_import" in record["facts"]["incomplete_reasons"]
    assert refine.deterministic(record)["decision"] == "retain"
    assert not refine.gate(record, _wrong_verdict(record), record["file_sha256"])["suppress"]
