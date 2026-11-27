"""Evidence boundaries and input metadata isolation."""

import pytest

from neurosym.refine import deterministic, gate

from evidence_fixtures import analyze_fixture, extract_fixture_evidence


def test_record_has_no_benchmark_ids(tmp_path):
    record = extract_fixture_evidence(tmp_path, """
def BenchmarkTest00123_post():
    name = request.args.get("BenchmarkTest00123")
    return open(name).read()
""")
    import json
    assert "BenchmarkTest" not in json.dumps({k: record[k] for k in record if k != "file_sha256"})


@pytest.mark.parametrize(
    "statement,reason",
    [
        ("discard = [x for x in ['unused']]", "unsupported:ListComp"),
        ("discard = (name := request.args['f'])", "unsupported:NamedExpr"),
        ("eval(request.args['code'])", "unsupported:eval"),
        ("del name", "unsupported:Delete"),
    ],
    ids=["comprehension", "assignment-expression", "dynamic-eval", "delete"],
)
def test_unsupported_construct_blocks_constant_dismissal(tmp_path, statement, reason):
    record = extract_fixture_evidence(tmp_path, f"""
def handler():
    name = 'unused'
    {statement}
    return open(ROOT + '/fixed.txt')
""")
    analyze_fixture = record["facts"]
    assert analyze_fixture["sink_value_kind"] in ("constant", "trusted")
    assert not analyze_fixture["complete"] and reason in analyze_fixture["incomplete_reasons"]
    assert deterministic(record)["decision"] == "retain"

    verdict = {
        "decision": "suppress",
        "reason_kind": "constant_or_overwritten_value",
        "evidence_node_ids": [record["sink"]["statement"]],
    }
    checked = gate(record, verdict, record["file_sha256"])
    assert not checked["suppress"] and "incomplete" in checked["reason"]
