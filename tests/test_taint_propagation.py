"""Taint through assignments, containers, calls, and shared state."""

import pytest

from neurosym.refine import deterministic

from evidence_fixtures import analyze_fixture, extract_fixture_evidence
from handler_runtime import any_path_outside_root, record_handler_paths


REQUEST_ARGS = {"f": "../../secret.txt", "k": "f", "x": ""}


def test_direct_flow_is_tainted(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    name = request.args.get("f")
    return open(os.path.join(ROOT, name)).read()
""")
    assert facts["sink_value_kind"] == "tainted" and facts["complete"] and decision == "retain"


def test_constant_overwrite_suppressed(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    name = request.args.get("f")
    name = "fixed.txt"
    return open(os.path.join(ROOT, name)).read()
""")
    assert facts["sink_value_kind"] in ("constant", "trusted") and decision == "suppress"


def test_tainted_overwrite_after_constant_retained(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    name = "fixed.txt"
    name = request.cookies.get("f", name)
    return open(os.path.join(ROOT, name)).read()
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


def test_list_container_constant_element(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.form.get("f")
    lst = []
    lst.append('safe')
    lst.append(param)
    lst.append('moresafe')
    lst.pop(0)
    bar = lst[1]
    return open(os.path.join(ROOT, bar)).read()
""")
    assert facts["sink_value_kind"] in ("constant", "trusted") and decision == "suppress"


def test_list_container_tainted_element(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    param = request.form.get("f")
    lst = ['safe', param, 'moresafe']
    lst.pop(0)
    bar = lst[0]
    return open(os.path.join(ROOT, bar)).read()
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


def test_container_alias_is_incomplete(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    parts = []
    alias = parts
    alias.append(request.args.get("f"))
    parts.append('x')
    return open(os.path.join(ROOT, parts[0])).read()
""")
    assert not facts["complete"] and decision == "retain"


def test_dict_get_with_attacker_key_is_constant(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def handler():
    files = {'a': 'a.txt', 'b': 'b.txt'}
    return open(os.path.join(ROOT, files.get(request.args.get('k'), 'a.txt'))).read()
""")
    assert facts["sink_value_kind"] in ("constant", "trusted") and decision == "suppress"


def test_unknown_function_is_not_assumed_safe(tmp_path):
    _, facts, decision = analyze_fixture(tmp_path, """
def helper(x):
    return x

def handler():
    return open(helper(request.args.get('f'))).read()
""")
    assert facts["sink_value_kind"] == "tainted" and decision == "retain"


RETAINED_CASES = {
    'chained_alias': """
def handler():
    a = b = ['ok.txt']
    b.append(request.args['f'])
    name = a[-1]
    return open(ROOT + '/' + name)
""",
    'nested_alias': """
def handler():
    inner = ['ok.txt']
    outer = [inner]
    inner.append(request.args['f'])
    name = outer[0][-1]
    return open(ROOT + '/' + name)
""",
    'kwargs_parameter': """
def handler(**kw):
    return open(ROOT + '/' + kw['f'])
""",
    'varargs_parameter': """
def handler(*parts):
    return open(ROOT + '/' + parts[0])
""",
    'global_mutated_elsewhere': """
CFG = {'f': 'ok.txt'}
def setter():
    CFG['f'] = request.args['f']
def handler():
    return open(ROOT + '/' + CFG['f'])
""",
    'global_mutated_locally': """
CFG = ['ok.txt']
def handler():
    CFG.append(request.args['f'])
    return open(ROOT + '/' + CFG[-1])
""",
    'module_helper_reads_request': """
def get_name():
    return request.args['f']
def handler():
    return open(ROOT + '/' + get_name())
""",
    'nested_helper_reads_request': """
def handler():
    def get():
        return request.args['f']
    name = get()
    return open(ROOT + '/' + name)
""",
    'nested_helper_mutates_capture': """
def handler():
    names = ['ok.txt']
    def fill():
        names.append(request.args['f'])
    fill()
    return open(ROOT + '/' + names[-1])
""",
    'container_passed_to_callee': """
def handler():
    store = {'f': 'ok.txt'}
    fill(store, request.args['f'])
    return open(ROOT + '/' + store['f'])
""",
    'object_filled_by_callee': """
def handler():
    conf = configparser.ConfigParser()
    load(conf, request.args['f'])
    return open(ROOT + '/' + conf.get('s', 'k'))
""",
    'container_stored_in_container': """
def handler():
    inner = ['ok.txt']
    holder = {}
    holder['x'] = inner
    holder['x'].append(request.args['f'])
    return open(ROOT + '/' + inner[-1])
""",
}


@pytest.mark.parametrize("name", sorted(RETAINED_CASES))
def test_deterministic_retains_unproven_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, RETAINED_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


SUPPRESSED_CASES = {
    'join_list_of_strings': """
def handler():
    parts = ['a', 'b']
    name = '/'.join(parts)
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(SUPPRESSED_CASES))
def test_deterministic_suppresses_proven_safe_paths(tmp_path, name):
    record = extract_fixture_evidence(tmp_path, SUPPRESSED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])


OUTSIDE_ROOT_CASES = {
    'keyword_mutation': """
def handler():
    cfg = {'f': 'ok.txt'}
    cfg.update(f=request.args['f'])
    name = cfg['f']
    return open(ROOT + '/' + name)
""",
    'duplicate_dict_key': """
def handler():
    cfg = {'f': 'ok.txt', 'f': request.args['f']}
    name = cfg['f']
    return open(ROOT + '/' + name)
""",
    'abstract_key_after_match': """
def handler():
    cfg = {'f': 'ok.txt', request.args['k']: request.args['f']}
    name = cfg['f']
    return open(ROOT + '/' + name)
""",
    'duplicate_key_get': """
def handler():
    cfg = {'f': 'ok.txt', 'f': request.args['f']}
    name = cfg.get('f')
    return open(ROOT + '/' + name)
""",
    'update_from_unmodelled_call': """
def load():
    return {'f': request.args['f']}
def handler():
    cfg = {'f': 'ok.txt'}
    cfg.update(load())
    name = cfg['f']
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(OUTSIDE_ROOT_CASES))
def test_deterministic_retains_paths_that_reach_outside_root(tmp_path, name):
    assert any_path_outside_root(record_handler_paths(OUTSIDE_ROOT_CASES[name], REQUEST_ARGS)), f"{name}: the program should reach a path outside the root"
    record = extract_fixture_evidence(tmp_path, OUTSIDE_ROOT_CASES[name])
    assert deterministic(record)["decision"] == "retain", (name, record["facts"])


CONFINED_CASES = {
    'duplicate_key_safe_last': """
def handler():
    cfg = {'f': request.args['f'], 'f': 'ok.txt'}
    name = cfg['f']
    return open(ROOT + '/' + name)
""",
}


@pytest.mark.parametrize("name", sorted(CONFINED_CASES))
def test_deterministic_suppresses_confined_paths(tmp_path, name):
    assert not any_path_outside_root(record_handler_paths(CONFINED_CASES[name], REQUEST_ARGS)), f"{name}: the program should stay inside the root"
    record = extract_fixture_evidence(tmp_path, CONFINED_CASES[name])
    assert record["facts"]["complete"] and deterministic(record)["decision"] == "suppress", (name, record["facts"])
