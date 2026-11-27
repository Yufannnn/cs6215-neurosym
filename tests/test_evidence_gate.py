"""Evidence required to accept a model suppression claim."""

import posixpath

from neurosym import refine

from evidence_fixtures import extract_fixture_evidence


GUARDED_HANDLER = """
def handler():
    bar = request.headers.get("f")
    if '../' in bar:
        return "no"
    fileName = f'{ROOT}/{bar}'
    return open(fileName, 'wb')
"""


CONSTANT_PATH_HANDLER = """
def handler():
    name = request.args.get("f")
    name = "fixed.txt"
    return open(os.path.join(ROOT, name)).read()
"""


def _suppression_claim(reason_kind, node_ids, confinement=("unknown", [])):
    return {"decision": "suppress", "reason_kind": reason_kind, "evidence_node_ids": node_ids,
            "obligations": {"control": {"status": "refuted", "node_ids": []}, "flow": {"status": "refuted", "node_ids": []},
                            "confinement": {"status": confinement[0], "node_ids": confinement[1]},
                            "coverage": {"status": "holds", "node_ids": []}}}


def test_gate_accepts_matching_constant_claim(tmp_path):
    record = extract_fixture_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    checked = refine.gate(record, _suppression_claim("constant_or_overwritten_value", [record["definitions"][-1]["id"]]), record["file_sha256"])
    assert checked["suppress"] and checked["category"] == "structural_check_passed"


def test_gate_rejects_wrong_node_ids(tmp_path):
    record = extract_fixture_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    assert not refine.gate(record, _suppression_claim("constant_or_overwritten_value", ["s99"]))["suppress"]


def test_gate_rejects_stale_file_hash(tmp_path):
    record = extract_fixture_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    checked = refine.gate(record, _suppression_claim("constant_or_overwritten_value", [record["nodes"][0]["id"]]), "0" * 64)
    assert not checked["suppress"] and "different file" in checked["reason"]


def test_gate_rejects_constant_claim_on_tainted_value(tmp_path):
    record = extract_fixture_evidence(tmp_path, GUARDED_HANDLER)
    assert not refine.gate(record, _suppression_claim("constant_or_overwritten_value", [record["nodes"][0]["id"]]))["suppress"]


def test_gate_guard_claim_is_semantic_judgment(tmp_path):
    record = extract_fixture_evidence(tmp_path, GUARDED_HANDLER)
    guard = record["path_conditions_at_sink"][0]["id"]
    checked = refine.gate(record, _suppression_claim("guarded_path_confinement", [guard], ("holds", [guard])))
    assert checked["suppress"] and checked["category"] == "semantic_judgment_remaining"


def test_gate_guard_claim_must_cite_dominating_guard(tmp_path):
    record = extract_fixture_evidence(tmp_path, GUARDED_HANDLER)
    other = record["nodes"][0]["id"]
    assert not refine.gate(record, _suppression_claim("guarded_path_confinement", [other], ("holds", [other])))["suppress"]


def test_gate_guard_on_other_value_rejected(tmp_path):
    record = extract_fixture_evidence(tmp_path, """
def handler():
    other = request.args.get("g")
    if '..' in other:
        return "no"
    return open(os.path.join(ROOT, request.args.get("f"))).read()
""")
    guard = record["path_conditions_at_sink"][0]["id"]
    assert not refine.gate(record, _suppression_claim("guarded_path_confinement", [guard], ("holds", [guard])))["suppress"]


def test_gate_incomplete_evidence_retains(tmp_path):
    record = extract_fixture_evidence(tmp_path, """
def handler():
    parts = []
    alias = parts
    alias.append(request.args.get("f"))
    parts.append('x')
    return open(os.path.join(ROOT, parts[0])).read()
""")
    assert not refine.gate(record, _suppression_claim("constant_or_overwritten_value", [record["nodes"][0]["id"]]))["suppress"]


def test_gate_missing_or_unresolved_retains(tmp_path):
    record = extract_fixture_evidence(tmp_path, CONSTANT_PATH_HANDLER)
    assert not refine.gate(record, None)["suppress"]
    claim = _suppression_claim("unresolved", [record["nodes"][0]["id"]])
    assert not refine.gate(record, claim)["suppress"]
    claim["decision"] = "retain"
    assert refine.gate(record, claim)["check"] == "not_applicable"


def test_gate_requires_model_judgment_after_path_transformation(tmp_path):
    """Documents the EC limitation (review finding 4): a guard on an ancestor of the sink value passes the
    structural check even though a later transformation breaks confinement. Such a suppression is accepted
    only as semantic_judgment_remaining, never as a matched trusted contract, and D keeps the warning."""
    root = "/srv/app/files"
    target = posixpath.abspath(posixpath.join(root, "child"))
    assert target.startswith(root + "/")
    consumed = posixpath.normpath(target + "/../../secret.txt")
    assert consumed == "/srv/app/secret.txt"
    assert posixpath.commonpath([root, consumed]) != root
    record = extract_fixture_evidence(tmp_path, """
def handler():
    target = os.path.abspath(os.path.join(ROOT, request.args['f']))
    if not target.startswith(ROOT + '/'):
        abort(403)
    name = target + '/../../secret.txt'
    return open(name)
""")
    guard = record["path_conditions_at_sink"][0]["id"]
    verdict = {"decision": "suppress", "reason_kind": "guarded_path_confinement", "evidence_node_ids": [guard],
               "obligations": {k: {"status": "holds", "node_ids": [guard]}
                               for k in ("control", "flow", "confinement", "coverage")}}
    checked = refine.gate(record, verdict)
    assert refine.deterministic(record)["decision"] == "retain"
    assert checked["suppress"] and checked["category"] == "semantic_judgment_remaining"
