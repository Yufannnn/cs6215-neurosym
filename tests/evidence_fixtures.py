"""Create analyzer inputs from small Python handlers."""

import ast
import textwrap
from pathlib import Path

from neurosym import evidence
from neurosym.refine import deterministic

FIXTURE_ROOT = "/srv/app/files"
FIXTURE_HEADER = (
    "import os\nimport os.path\nimport pathlib\nfrom flask import request, abort\n"
    f"ROOT = {FIXTURE_ROOT!r}\n"
)
FUNCTION_SINKS = {"open", "os.path.exists", "os.remove", "os.listdir"}
METHOD_SINKS = {"read_text", "exists"}


def extract_fixture_evidence(tmp_path: Path, body: str) -> dict:
    """Extract evidence from the first supported sink argument in a fixture."""
    source = FIXTURE_HEADER + textwrap.dedent(body)
    path = tmp_path / "case.py"
    path.write_text(source, encoding="utf-8")
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        if ast.unparse(node.func) in FUNCTION_SINKS:
            argument = node.args[0]
        elif isinstance(node.func, ast.Attribute) and node.func.attr in METHOD_SINKS:
            argument = node.func.value
        else:
            continue
        return evidence.extract(
            path, argument.lineno, argument.col_offset + 1,
            argument.end_lineno, argument.end_col_offset + 1,
        )
    raise AssertionError("fixture contains no supported sink")


def analyze_fixture(tmp_path: Path, body: str) -> tuple[dict, dict, str]:
    record = extract_fixture_evidence(tmp_path, body)
    return record, record["facts"], deterministic(record)["decision"]
