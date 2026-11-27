"""Binding provenance for source, normalizer, sanitizer, and exit calls."""

import json
from pathlib import Path

import pytest

from neurosym import baseline, evidence, refine, triage
from neurosym.refine import deterministic, gate

from evidence_fixtures import extract_fixture_evidence
from handler_runtime import any_path_outside_root, record_handler_paths


IMPORT_SCOPE_FIXTURES = Path(__file__).resolve().parents[1] / "docs/review/professor-ta-2026-10-28"

REQUEST_ARGS = {"f": "../../secret.txt", "k": "f", "x": ""}


OUTSIDE_ROOT_CASES = {
    'shadowed_normalizer': """
from os.path import abspath
def abspath(value):
    return value
def handler():
    candidate = abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
    'custom_resolve': """
class Candidate:
    def __init__(self, value):
        self.value = value
    def resolve(self):
        return self.value
def handler():
    candidate = Candidate(ROOT + '/' + request.args['f']).resolve()
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
    'shadowed_abort': """
def abort(code):
    return None
def handler():
    candidate = os.path.abspath(os.path.join(ROOT, request.args['f']))
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
}


@pytest.mark.parametrize("name", sorted(OUTSIDE_ROOT_CASES))
def test_deterministic_retains_paths_that_reach_outside_root(tmp_path, name):
    assert any_path_outside_root(record_handler_paths(OUTSIDE_ROOT_CASES[name], REQUEST_ARGS)), f"{name}: the program should reach a path outside the root"
    record = extract_fixture_evidence(tmp_path, OUTSIDE_ROOT_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


CONFINED_CASES = {
    'pathlib_resolve_containment': """
def handler():
    candidate = (pathlib.Path(ROOT) / request.args['f']).resolve()
    if not candidate.is_relative_to(ROOT):
        abort(403)
    return open(candidate)
""",
    'abspath_containment': """
def handler():
    candidate = os.path.abspath(os.path.join(ROOT, request.args['f']))
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
""",
}


@pytest.mark.parametrize("name", sorted(CONFINED_CASES))
def test_deterministic_suppresses_confined_paths(tmp_path, name):
    assert not any_path_outside_root(record_handler_paths(CONFINED_CASES[name], REQUEST_ARGS)), f"{name}: the program should stay inside the root"
    record = extract_fixture_evidence(tmp_path, CONFINED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])


@pytest.mark.parametrize("name", ["shadowed_normalizer", "custom_resolve"])
def test_gate_does_not_match_a_contract_on_a_fake_normalizer(tmp_path, name):
    """The reviewer's EC check: a suppression citing the guard must not pass as trusted_contract_matched."""
    record = extract_fixture_evidence(tmp_path, OUTSIDE_ROOT_CASES[name])
    guard = record["path_conditions_at_sink"][0]["id"]
    verdict = {"decision": "suppress", "reason_kind": "guarded_path_confinement", "evidence_node_ids": [guard],
               "obligations": {k: {"status": "holds", "node_ids": [guard]}
                               for k in ("control", "flow", "confinement", "coverage")}}
    assert record["facts"]["containment_guards"] == []
    assert gate(record, verdict)["category"] != "trusted_contract_matched"


REBOUND_IMPORT_CASES = {
    'rebound_local_normalizer': """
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
    'rebound_local_abort': """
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
    'rebound_local_sanitizer': """
def fake(value):
    return value

def handler():
    from werkzeug.utils import secure_filename
    secure_filename = fake
    name = secure_filename(request.args['f'])
    return open(ROOT + '/' + name)
""",
}


LOCAL_IMPORT_OVERRIDES_MODULE_BINDING = """
def abspath(value):
    return value

def handler():
    from os.path import abspath
    candidate = abspath(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
"""


@pytest.mark.parametrize("name", sorted(REBOUND_IMPORT_CASES))
def test_local_import_rebinding_does_not_grant_trust(tmp_path, name):
    paths = record_handler_paths(REBOUND_IMPORT_CASES[name], {"f": "../../secret.txt"})
    assert any_path_outside_root(paths)
    record = extract_fixture_evidence(tmp_path, REBOUND_IMPORT_CASES[name])
    assert deterministic(record)["decision"] == "retain", record["facts"]
    assert not record["facts"]["containment_guards"]


def test_rebound_local_normalizer_is_not_a_gate_contract(tmp_path):
    record = extract_fixture_evidence(tmp_path, REBOUND_IMPORT_CASES["rebound_local_normalizer"])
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
    assert record_handler_paths(LOCAL_IMPORT_OVERRIDES_MODULE_BINDING, {"f": "a.txt"}) == ["/srv/app/files/a.txt"]
    assert record_handler_paths(LOCAL_IMPORT_OVERRIDES_MODULE_BINDING, {"f": "../../secret.txt"}) == []
    record = extract_fixture_evidence(tmp_path, LOCAL_IMPORT_OVERRIDES_MODULE_BINDING)
    assert record["facts"]["complete"] and record["facts"]["containment_guards"]
    assert deterministic(record)["decision"] == "suppress"


NORMALIZATION_GUARD = """
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    return open(candidate)
"""


UNPROVEN_BINDING_CASES = {
    'sibling_import': (IMPORT_SCOPE_FIXTURES / "sibling_import.py").read_text(),
    'conditional_import': (IMPORT_SCOPE_FIXTURES / "conditional_import.py").read_text(),
    'nested_class': """
from urllib.parse import unquote as norm
class Unrelated:
    from os.path import abspath as norm
def handler():
""" + NORMALIZATION_GUARD,
    'nested_function': """
from urllib.parse import unquote as norm
def handler():
    def unused():
        from os.path import abspath as norm
        return norm('.')
""" + NORMALIZATION_GUARD,
    'dead_import': """
def handler():
    from urllib.parse import unquote as norm
    if False:
        from os.path import abspath as norm
""" + NORMALIZATION_GUARD,
    'post_sink_import': """
def handler():
    from urllib.parse import unquote as norm
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    result = open(candidate)
    from os.path import abspath as norm
    return result
""",
    'conditional_source': """
def handler():
    if request.args.get('raw'):
        from flask import request as source
    else:
        import urllib.parse as source
    return open(ROOT + '/' + source.args['f'])
""",
    'conditional_abort': """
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
    'conditional_sanitizer': """
def handler():
    if request.args.get('raw'):
        from urllib.parse import unquote as clean
    else:
        from werkzeug.utils import secure_filename as clean
    return open(ROOT + '/' + clean(request.args['f']))
""",
    'capture_rebinding': """
from urllib.parse import unquote as identity
def handler():
    from os.path import abspath as norm
    match identity:
        case norm:
            pass
""" + NORMALIZATION_GUARD,
    'loop_import': """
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
    'try_import': """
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
    'module_conditional': """
MODE = True
if MODE:
    from urllib.parse import unquote as norm
else:
    from os.path import abspath as norm
def handler():
""" + NORMALIZATION_GUARD,
    'module_dead_import': """
from urllib.parse import unquote as norm
if False:
    from os.path import abspath as norm
def handler():
""" + NORMALIZATION_GUARD,
    'exception_capture_rebinding': """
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
    'class_rebinding': """
def handler():
    from os.path import abspath as norm
    class norm:
        def __new__(cls, value):
            return value
""" + NORMALIZATION_GUARD,
    'enclosing_source_alias': """
def build():
    from flask import request as source
    def handler():
        return open(ROOT + '/' + source.args['f'])
    return handler
handler = build()
""",
}


TRUSTED_BINDING_CASES = {
    'module_normalizer': "from os.path import abspath as norm\ndef handler():\n" + NORMALIZATION_GUARD,
    'local_normalizer': "def handler():\n    from os.path import abspath as norm\n" + NORMALIZATION_GUARD,
    'same_import_branches': """
def handler():
    if request.args.get('raw'):
        from os.path import abspath as norm
    else:
        from os.path import abspath as norm
""" + NORMALIZATION_GUARD,
    'safe_with_dead_bad_import': """
def handler():
    from os.path import abspath as norm
    if False:
        from urllib.parse import unquote as norm
""" + NORMALIZATION_GUARD,
    'safe_with_post_sink_bad_import': """
def handler():
    from os.path import abspath as norm
    candidate = norm(ROOT + '/' + request.args['f'])
    if not candidate.startswith(ROOT + '/'):
        abort(403)
    result = open(candidate)
    from urllib.parse import unquote as norm
    return result
""",
    'same_import_module_branches': """
MODE = True
if MODE:
    from os.path import abspath as norm
else:
    from os.path import abspath as norm
def handler():
""" + NORMALIZATION_GUARD,
    'nested_handler_uses_module_import': """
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


def _validated_suppression_claim(record):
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


@pytest.mark.parametrize("name", sorted(UNPROVEN_BINDING_CASES))
def test_unproven_import_bindings_preserve_warnings(tmp_path, name):
    visited = record_handler_paths(UNPROVEN_BINDING_CASES[name], {"f": "../../secret.txt", "raw": "1"})
    assert any_path_outside_root(visited)
    record = extract_fixture_evidence(tmp_path, UNPROVEN_BINDING_CASES[name])
    assert refine.deterministic(record)["decision"] == "retain", record["facts"]
    checked = refine.gate(record, _validated_suppression_claim(record), record["file_sha256"])
    assert checked["category"] != "trusted_contract_matched", checked
    # EC's semantic route remains possible; the correction removes false trust.
    if checked["suppress"]:
        assert checked["category"] == "semantic_judgment_remaining"
    if name == "conditional_source":
        assert record["facts"]["sink_value_kind"] == "tainted"
        assert not record["facts"]["complete"]


@pytest.mark.parametrize("name", sorted(TRUSTED_BINDING_CASES))
def test_trusted_import_bindings_allow_suppression(tmp_path, name):
    assert record_handler_paths(TRUSTED_BINDING_CASES[name], {"f": "a.txt", "raw": "1"}) == ["/srv/app/files/a.txt"]
    assert record_handler_paths(TRUSTED_BINDING_CASES[name], {"f": "../../secret.txt", "raw": "1"}) == []
    record = extract_fixture_evidence(tmp_path, TRUSTED_BINDING_CASES[name])
    assert record["facts"]["complete"]
    assert refine.deterministic(record)["decision"] == "suppress"


def test_semgrep_warnings_survive_import_scope_refinement(tmp_path):
    files = {}
    for name in ("sibling_import", "conditional_import"):
        path = tmp_path / (name + ".py")
        path.write_text(UNPROVEN_BINDING_CASES[name], encoding="utf-8")
        files[name] = path
    alerts = baseline.run(files, tmp_path / "semgrep")
    assert {name: sum(a.unit == name for a in alerts) for name in files} == {name: 1 for name in files}
    for alert in alerts:
        record = evidence.extract(alert.path, alert.line, alert.col, alert.end_line, alert.end_col)
        assert refine.deterministic(record)["decision"] == "retain"
        assert refine.gate(record, _validated_suppression_claim(record), alert.file_sha256)["category"] != "trusted_contract_matched"


def test_module_wildcard_import_is_explicitly_unsupported(tmp_path):
    record = extract_fixture_evidence(tmp_path, """
from unknown_exports import *
def handler():
    return open(ROOT + '/fixed.txt')
""")
    assert not record["facts"]["complete"]
    assert "unsupported:relative_or_star_import" in record["facts"]["incomplete_reasons"]
    assert refine.deterministic(record)["decision"] == "retain"
    assert not refine.gate(record, _validated_suppression_claim(record), record["file_sha256"])["suppress"]
