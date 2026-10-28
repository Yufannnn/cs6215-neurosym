"""Third correctness audit: local imports must not bypass rebinding checks.

Execution uses POSIX path functions and recording filesystem calls on every
host. Extraction sees the original source, including the real import names.
"""
import builtins
import posixpath
import types

import pytest

from neurosym.refine import deterministic, gate

from helpers import HEADER, record_for


UNSAFE = {
    "rebound_local_normalizer": """
def fake(value):
    return value

def handler():
    from os.path import abspath
    abspath = fake
    candidate = abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
    "rebound_local_abort": """
def no_exit(code):
    return None

def handler():
    from flask import abort
    abort = no_exit
    candidate = os.path.abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
    "rebound_local_sanitizer": """
def fake(value):
    return value

def handler():
    from werkzeug.utils import secure_filename
    secure_filename = fake
    name = secure_filename(request.args['f'])
    return open(ROOT + '/' + name)
""",
}

SAFE = """
def abspath(value):
    return value

def handler():
    from os.path import abspath
    candidate = abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
"""


def _visited_paths(body, payload):
    visited = []

    def abort(*args):
        raise PermissionError("aborted")

    flask = types.SimpleNamespace(abort=abort)
    utils = types.SimpleNamespace(secure_filename=lambda value: "sanitized.txt")

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if fromlist and name in ("os.path", "flask", "werkzeug.utils"):
            return {"os.path": posixpath, "flask": flask, "werkzeug.utils": utils}[name]
        return builtins.__import__(name, globals, locals, fromlist, level)

    runtime_builtins = dict(vars(builtins))
    runtime_builtins.update(__import__=imports, open=lambda path, *a, **kw: visited.append(str(path)))
    env = {
        "__name__": "case",
        "__builtins__": runtime_builtins,
        "request": types.SimpleNamespace(args={"f": payload}),
        "abort": abort,
    }
    exec(HEADER.replace("from flask import request, abort\n", "") + body, env)
    env["os"] = types.SimpleNamespace(path=posixpath, sep="/")
    try:
        env["handler"]()
    except PermissionError:
        pass
    return visited


@pytest.mark.parametrize("name", sorted(UNSAFE))
def test_local_import_rebinding_does_not_grant_trust(tmp_path, name):
    paths = _visited_paths(UNSAFE[name], "../../secret.txt")
    assert any(posixpath.commonpath(["/srv/app/files", posixpath.normpath(p)]) != "/srv/app/files" for p in paths)
    record = record_for(tmp_path, UNSAFE[name])
    assert deterministic(record)["decision"] == "retain", record["facts"]
    assert not record["facts"]["containment_guards"]


def test_rebound_local_normalizer_is_not_a_gate_contract(tmp_path):
    record = record_for(tmp_path, UNSAFE["rebound_local_normalizer"])
    guard = record["path_conditions_at_sink"][0]["id"]
    verdict = {
        "decision": "suppress",
        "reason_kind": "guarded_path_confinement",
        "evidence_node_ids": [guard],
        "obligations": {"confinement": {"status": "holds", "node_ids": [guard]}},
    }
    checked = gate(record, verdict, record["file_sha256"])
    assert checked["category"] != "trusted_contract_matched"
    # The remaining structural route can still accept the LLM's bad verdict.
    assert checked["suppress"] and checked["category"] == "semantic_judgment_remaining"


def test_genuine_local_import_overrides_module_binding(tmp_path):
    assert _visited_paths(SAFE, "a.txt") == ["/srv/app/files/a.txt"]
    assert _visited_paths(SAFE, "../../secret.txt") == []
    record = record_for(tmp_path, SAFE)
    assert record["facts"]["complete"] and record["facts"]["containment_guards"]
    assert deterministic(record)["decision"] == "suppress"
