"""Normalization, trusted roots, and guards for the path used at the sink."""

import pytest

from neurosym.refine import deterministic

from evidence_fixtures import analyze_fixture, extract_fixture_evidence


def test_sound_containment_commonpath(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
    if os.path.commonpath([ROOT, target]) != ROOT:
        abort(403)
    return open(target).read()
""")
    assert facts["containment_guards"] and decision == "suppress"


def test_sound_containment_startswith_sep(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
    if not target.startswith(ROOT + os.sep):
        return "no"
    return open(target).read()
""")
    assert facts["containment_guards"] and decision == "suppress"


def test_prefix_without_separator_is_not_containment(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
    if not target.startswith(ROOT):
        abort(403)
    return open(target).read()
""")
    assert not facts["containment_guards"] and decision == "retain"


def test_containment_without_normalization_is_not_sound(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.join(ROOT, request.args.get("f"))
    if os.path.commonpath([ROOT, target]) != ROOT:
        abort(403)
    return open(target).read()
""")
    assert not facts["containment_guards"] and decision == "retain"


def test_resolve_then_is_relative_to(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = (pathlib.Path(ROOT) / request.args.get("f")).resolve()
    if not target.is_relative_to(ROOT):
        abort(403)
    return target.read_text()
""")
    assert facts["containment_guards"] and decision == "suppress"


def test_guard_on_different_value_does_not_cover(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    other = os.path.realpath(os.path.join(ROOT, request.args.get("g")))
    if os.path.commonpath([ROOT, other]) != ROOT:
        abort(403)
    return open(os.path.join(ROOT, request.args.get("f"))).read()
""")
    assert decision == "retain" and not facts["containment_guards"]
    assert all(not c["covers_all_tainted_flows"] for c in record["path_conditions_at_sink"])


def test_non_exiting_reject_branch_is_not_a_guard(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
    if not target.startswith(ROOT + os.sep):
        print("suspicious")
    return open(target).read()
""")
    assert record["path_conditions_at_sink"] == [] and decision == "retain"


def test_later_tainted_overwrite_invalidates_guard(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
    if not target.startswith(ROOT + os.sep):
        abort(403)
    target = os.path.join(ROOT, request.args.get("g"))
    return open(target).read()
""")
    assert decision == "retain" and not facts["containment_guards"]
    assert all(not c["guards_sink_value"] for c in record["path_conditions_at_sink"])


def test_one_guarded_branch_does_not_cover_alternative(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    if request.args.get("mode") == "user":
        target = os.path.realpath(os.path.join(ROOT, request.args.get("f")))
        if not target.startswith(ROOT + os.sep):
            abort(403)
    else:
        target = os.path.join(ROOT, request.args.get("legacy"))
    return open(target).read()
""")
    assert decision == "retain" and not facts["containment_guards"]
    assert all(not c["covers_all_tainted_flows"] for c in record["path_conditions_at_sink"])


def test_blocklist_guard_covers_but_is_not_sound(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    bar = request.headers.get("f")
    if '../' in bar:
        return "no"
    fileName = f'{ROOT}/{bar}'
    return open(fileName, 'wb')
""")
    guard = record["path_conditions_at_sink"][0]
    assert guard["covers_all_tainted_flows"] and not facts["containment_guards"] and decision == "retain"


RETAINED_CASES = {
    'reversed_commonpath': """
def handler():
    candidate = os.path.abspath(request.args['f'])
    if os.path.commonpath([ROOT, candidate]) != candidate:
        abort(403)
    return os.listdir(candidate)
""",
    'attacker_root': """
def handler():
    root = request.args['dir']
    candidate = os.path.abspath(request.args['f'])
    if not candidate.startswith(root + '/'):
        abort(403)
    return open(candidate)
""",
}


@pytest.mark.parametrize("name", sorted(RETAINED_CASES))
def test_deterministic_retains_unproven_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, RETAINED_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


SUPPRESSED_CASES = {
    'commonpath_root_role': """
def handler():
    candidate = os.path.abspath(os.path.join(ROOT, request.args['f']))
    if os.path.commonpath([ROOT, candidate]) != ROOT:
        abort(403)
    return open(candidate)
""",
    'startswith_trusted_root': """
def handler():
    candidate = os.path.realpath(os.path.join(ROOT, request.args['f']))
    if not candidate.startswith(ROOT + os.sep):
        abort(403)
    return open(candidate)
""",
    'startswith_local_constant_root': """
def handler():
    base = '/srv/app/files'
    candidate = os.path.abspath(os.path.join(base, request.args['f']))
    if not candidate.startswith(base + '/'):
        abort(403)
    return open(candidate)
""",
}


@pytest.mark.parametrize("name", sorted(SUPPRESSED_CASES))
def test_deterministic_suppresses_proven_safe_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, SUPPRESSED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])


def test_attacker_root_guard_is_not_sound_containment(tmp_path):
    record = extract_fixture_evidence(tmp_path, RETAINED_CASES["attacker_root"])
    assert record["facts"]["containment_guards"] == []
