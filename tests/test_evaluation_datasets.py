"""Frozen evaluation splits and diagnostic label evidence."""

import csv
import os

import pytest

from neurosym import diagnostics, owasp


def test_owasp_split_is_frozen_and_family_disjoint():
    dev, test = owasp.load("dev"), owasp.load("test")
    assert len(dev) + len(test) == 168
    assert not {c.family for c in dev} & {c.family for c in test}
    assert any(c.name == "BenchmarkTest00008" for c in dev)
    assert {(c.name, c.split) for c in owasp.compute_split()} == {(c.name, c.split) for c in dev + test}


def test_diagnostic_splits_keep_families_disjoint():
    rows = diagnostics.manifest()
    fam = {s: {r["family"] for r in rows if r["split"] == s} for s in ("dev", "test")}
    assert not fam["dev"] & fam["test"]
    assert sum(r["split"] == "dev" for r in rows) == 24 and sum(r["split"] == "test" for r in rows) == 48


@pytest.mark.skipif(
    os.name != "posix",
    reason="Diagnostic handlers execute native os.path/pathlib operations under the POSIX threat model; run this label-evidence check on Linux/macOS or WSL.",
)
def test_diagnostic_labels_match_execution_and_justification():
    """Vulnerable fixtures have an execution witness; safe ones completed runs without one and have a static
    justification (absence of a witness alone is not a proof)."""
    rows = {r["unit"]: r for r in diagnostics.validate_all()}
    just = {r["unit"] for r in csv.DictReader((diagnostics.DIAG / "safe_justification.csv").open())}
    for unit, r in rows.items():
        assert r["outcome"] == ("witness" if r["intended"] else "no_witness"), r
    assert just == {u for u, r in rows.items() if not r["intended"]}
    stored = {r["unit"]: r["outcome"] for r in csv.DictReader((diagnostics.DIAG / "label_validation.csv").open())}
    assert stored == {u: r["outcome"] for u, r in rows.items()}
