"""Evaluation against ground-truth labels: precision, recall, TTD and noise reduction."""

from __future__ import annotations

from iamshield.evaluation import evaluate


def test_evaluation_reports_perfect_detection_on_labels(analysed):
    session, run = analysed
    metrics = evaluate(session, run.id)
    assert metrics["available"] is True
    assert metrics["alert_level"]["precision"] == 1.0
    assert metrics["alert_level"]["recall"] == 1.0
    assert metrics["alert_level"]["false_positives"] == 0
    assert metrics["alert_level"]["false_negatives"] == 0
    assert metrics["alert_level"]["f1"] == 1.0


def test_benign_traps_are_not_flagged(analysed):
    session, run = analysed
    metrics = evaluate(session, run.id)
    benign = [row for row in metrics["labels"] if row["benign"]]
    assert len(benign) == 2
    assert all(row["detected"] is False for row in benign)


def test_noise_reduction_is_measured(analysed):
    session, run = analysed
    noise = evaluate(session, run.id)["noise_reduction"]
    assert noise["events_total"] > 1000
    assert noise["events_scored"] > 0
    assert noise["behavior_alerts"] > 0
    assert noise["suppression_ratio"] > 0.9
    assert noise["events_per_alert"] > 10


def test_detection_time_is_non_negative(analysed):
    session, run = analysed
    timing = evaluate(session, run.id)["detection_time"]
    assert timing["per_incident"]
    assert all(row["ttd_minutes"] >= 0 for row in timing["per_incident"])
    assert timing["median_minutes"] <= timing["max_minutes"]
