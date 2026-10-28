"""Unsupported constructs must block both deterministic and checked-LLM dismissal.

The sink deliberately looks constant: checking only tainted examples would allow
the completeness guard to disappear without failing these regressions.
"""
import pytest

from neurosym.refine import deterministic, gate

from helpers import record_for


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
    record = record_for(tmp_path, f"""
def handler():
    name = 'unused'
    {statement}
    return open(ROOT + '/fixed.txt')
""")
    facts = record["facts"]
    assert facts["sink_value_kind"] in ("constant", "trusted")
    assert not facts["complete"] and reason in facts["incomplete_reasons"]
    assert deterministic(record)["decision"] == "retain"

    verdict = {
        "decision": "suppress",
        "reason_kind": "constant_or_overwritten_value",
        "evidence_node_ids": [record["sink"]["statement"]],
    }
    checked = gate(record, verdict, record["file_sha256"])
    assert not checked["suppress"] and "incomplete" in checked["reason"]
