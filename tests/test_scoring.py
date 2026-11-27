"""Unit-level counts and retention metrics."""

import random

from neurosym import scoring


def _labeled_units():
    return [{"unit": "a", "gold": True, "family": "f1"}, {"unit": "b", "gold": True, "family": "f2"},
            {"unit": "c", "gold": False, "family": "f3"}, {"unit": "d", "gold": False, "family": "f4"}]


def test_metrics_match_confusion_counts_and_handle_empty_baseline():
    units = _labeled_units()
    metrics = scoring.metrics(units, reported={"a", "c", "d"}, retained={"a", "d"})
    assert (metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]) == (1, 1, 1, 1)
    assert metrics["tp_retention"] == 1.0 and metrics["fp_removal"] == 0.5
    assert abs(metrics["recall"] - metrics["baseline_recall"] * metrics["tp_retention"]) < 1e-12
    empty = scoring.metrics(units, reported=set(), retained=set())
    assert empty["precision"] is None and empty["tp_retention"] is None and empty["fp_removal"] is None


def test_duplicate_alerts_do_not_inflate_units():
    units = _labeled_units()
    alerts = [{"alert_id": "x1", "unit": "a"}, {"alert_id": "x2", "unit": "a"}, {"alert_id": "x3", "unit": "c"}]
    decisions = {"S": {k: {"decision": "retain"} for k in ("x1", "x2", "x3")},
           "D": {"x1": {"decision": "suppress"}, "x2": {"decision": "retain"}, "x3": {"decision": "suppress"}}}
    metrics = scoring.score(units, alerts, decisions)["metrics"]
    assert metrics["S"]["tp"] == 1 and metrics["D"]["tp"] == 1 and metrics["D"]["fp"] == 0


def test_retained_is_always_subset_of_baseline():
    rng = random.Random(0)
    units = _labeled_units()
    for _ in range(200):
        alerts = [{"alert_id": f"x{i}", "unit": rng.choice("abcd")} for i in range(rng.randint(0, 6))]
        decisions = {"S": {a["alert_id"]: {"decision": "retain"} for a in alerts},
               "X": {a["alert_id"]: {"decision": rng.choice(["retain", "suppress"])} for a in alerts}}
        result = scoring.score(units, alerts, decisions)
        assert set(result["retained_units"]["X"]) <= set(result["retained_units"]["S"])
        assert result["metrics"]["X"]["tp"] <= result["metrics"]["S"]["tp"]
