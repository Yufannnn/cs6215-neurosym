"""Branch, loop, pattern matching, and exception behavior at warning sinks."""

import pytest

from neurosym.refine import deterministic

from evidence_fixtures import analyze_fixture, extract_fixture_evidence
from handler_runtime import any_path_outside_root, record_handler_paths


REQUEST_ARGS = {"f": "../../secret.txt", "k": "f", "x": ""}


def test_infeasible_branch_pruned(tmp_path):
    record, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.args.get("f")
    flag = 'This should never happen'
    if 'should' not in flag:
        bar = param
    else:
        bar = 'safe'
    return open(os.path.join(ROOT, bar)).read()
""")
    assert facts["sink_value_kind"] in ("constant", "trusted") and facts["pruned_tainted_definitions"] and decision == "suppress"


def test_feasible_branch_kept(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.args.get("f")
    flag = 'This should never happen'
    if 'should' in flag:
        bar = param
    else:
        bar = 'safe'
    return open(os.path.join(ROOT, bar)).read()
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


def test_match_on_constant(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.form.get("f")
    guess = 'ABC'[1]
    match guess:
        case 'A':
            bar = param
        case 'B':
            bar = 'bob'
        case _:
            bar = param
    return os.path.exists(f'{ROOT}/{bar}')
""")
    assert facts["sink_value_kind"] == "trusted" and decision == "suppress"


def test_match_on_attacker_value(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.form.get("f")
    match param:
        case 'A':
            bar = 'a'
        case _:
            bar = param
    return os.path.exists(f'{ROOT}/{bar}')
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


def test_loop_break_carries_taint(tmp_path):
    # regression: states leaving a loop through break must rejoin (BenchmarkTest00618 shape)
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = ''
    for name in request.headers.keys():
        if name.lower() in ('host', 'accept'):
            continue
        param = name
        break
    return open(os.path.join(ROOT, param)).read()
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


def test_loop_over_constants_reaches_fixpoint(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    name = 'index.txt'
    for c in ['a.txt', 'b.txt']:
        if c.startswith('b'):
            name = c
            break
    return open(os.path.join(ROOT, name)).read()
""")
    assert facts["sink_value_kind"] in ("constant", "trusted") and facts["complete"] and decision == "suppress"


def test_non_converging_loop_is_incomplete(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    name = ''
    for c in ['a', 'b', 'c', 'd', 'e', 'f']:
        name = name + c
    return open(os.path.join(ROOT, name)).read()
""")
    assert not facts["complete"] and decision == "retain"


RETAINED_CASES = {
    'loop_else_break': """
def handler():
    name = request.args['f']
    for i in [1]:
        break
    else:
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
    'return_through_finally': """
def handler():
    name = 'ok.txt'
    try:
        if request.args['mode']:
            name = request.args['f']
            return 'done'
    finally:
        open(ROOT + '/' + name)
""",
    'handler_sees_nested_state': """
def handler():
    name = 'ok.txt'
    try:
        if request.args.get('m'):
            name = request.args['f']
            int(request.args['n'])
            name = 'ok.txt'
    except ValueError:
        return open(ROOT + '/' + name)
""",
    'exception_through_finally': """
def handler():
    name = 'ok.txt'
    try:
        name = request.args['f']
        int(name)
        name = 'ok.txt'
    finally:
        open(ROOT + '/' + name)
""",
    'suppressing_with': """
def handler():
    name = 'ok.txt'
    with contextlib.suppress(ValueError):
        name = request.args['f']
        int(name)
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
    'match_class_capture': """
def handler():
    match request.args['f']:
        case str(x):
            return open(ROOT + '/' + x)
""",
    'match_sequence_capture': """
def handler():
    match request.args.getlist('f'):
        case [x, *rest]:
            return open(ROOT + '/' + x)
""",
    'break_through_finally': """
def handler():
    name = 'ok.txt'
    for i in [1, 2]:
        try:
            name = request.args['f']
            break
        finally:
            pass
    else:
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(RETAINED_CASES))
def test_deterministic_retains_unproven_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, RETAINED_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


SUPPRESSED_CASES = {
    'loop_else_without_break': """
def handler():
    name = request.args['f']
    for i in [1]:
        pass
    else:
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
    'try_finally_without_sink': """
def handler():
    name = request.args['f']
    try:
        x = 1
    finally:
        y = 2
    name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(SUPPRESSED_CASES))
def test_deterministic_suppresses_proven_safe_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, SUPPRESSED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])


OUTSIDE_ROOT_CASES = {
    'boolop_operand_value': """
def handler():
    mode = 'upload' or 'fallback'
    name = request.args['f']
    if mode != 'upload':
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
    'boolop_skipped_side_effect': """
def handler():
    names = [request.args['f']]
    False and names.append('ok.txt')
    name = names[-1]
    return open(ROOT + '/' + name)
""",
    'ifexp_skipped_side_effect': """
def handler():
    names = [request.args['f']]
    names.append('ok.txt') if request.args.get('x') else None
    name = names[-1]
    return open(ROOT + '/' + name)
""",
    'boolop_undecided_side_effect': """
def handler():
    names = [request.args['f']]
    request.args.get('x') and names.append('ok.txt')
    name = names[-1]
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(OUTSIDE_ROOT_CASES))
def test_deterministic_retains_paths_that_reach_outside_root(tmp_path, name):
    assert any_path_outside_root(record_handler_paths(OUTSIDE_ROOT_CASES[name], REQUEST_ARGS)), f"{name}: the program should reach a path outside the root"
    record = extract_fixture_evidence(tmp_path, OUTSIDE_ROOT_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


CONFINED_CASES = {
    'boolop_constant_choice': """
def handler():
    mode = 'upload' or 'fallback'
    name = request.args['f']
    if mode == 'upload':
        name = 'ok.txt'
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(CONFINED_CASES))
def test_deterministic_suppresses_confined_paths(tmp_path, name):
    assert not any_path_outside_root(record_handler_paths(CONFINED_CASES[name], REQUEST_ARGS)), f"{name}: the program should stay inside the root"
    record = extract_fixture_evidence(tmp_path, CONFINED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])
