"""Replay evaluation: how well the detectors do against labelled incidents.

Metrics are computed against the fixture's ground-truth labels: which labelled
incidents were detected (recall), how many alerts were spurious (precision), how
long detection took, and how much the correlation stage compressed the alert
stream. Both benign labels are reported explicitly, so a false positive on the
on-call or bulk-export scenario cannot hide in an aggregate.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Alert, AnalysisRun, GroundTruth, Incident
from .pipeline import latest_run


def _match_window(start, end, ts, grace_minutes: int) -> bool:
    grace = timedelta(minutes=grace_minutes)
    return start - grace <= ts <= end + grace


def _f1(precision: float, recall: float) -> float:
    if precision + recall == 0:
        return 0.0
    return round(2 * precision * recall / (precision + recall), 4)


def evaluate(session: Session, run_id: int | None = None, grace_minutes: int = 15) -> dict:
    run = session.get(AnalysisRun, run_id) if run_id else latest_run(session)
    if run is None:
        return {"available": False, "reason": "no analysis run has been executed yet"}

    labels = list(session.scalars(select(GroundTruth).order_by(GroundTruth.start_ts)))
    alerts = list(
        session.scalars(
            select(Alert).where(Alert.run_id == run.id, Alert.kind == "behavior").order_by(Alert.ts)
        )
    )
    incidents = list(
        session.scalars(
            select(Incident).where(Incident.run_id == run.id).order_by(Incident.opened_at)
        )
    )
    malicious = [label for label in labels if not label.benign]
    benign = [label for label in labels if label.benign]

    alert_matches: dict[int, list[Alert]] = {label.id: [] for label in labels}
    incident_matches: dict[int, list[Incident]] = {label.id: [] for label in labels}
    for alert in alerts:
        for label in labels:
            if alert.principal_arn == label.principal_arn and _match_window(
                label.start_ts, label.end_ts, alert.ts, grace_minutes
            ):
                alert_matches[label.id].append(alert)
    for incident in incidents:
        for label in labels:
            if incident.principal_arn == label.principal_arn and _match_window(
                label.start_ts, label.end_ts, incident.opened_at, grace_minutes
            ):
                incident_matches[label.id].append(incident)

    matched_alert_ids = {a.id for label in malicious for a in alert_matches[label.id]}
    matched_incident_ids = {i.id for label in malicious for i in incident_matches[label.id]}
    tp_alerts = len(matched_alert_ids)
    fp_alerts = len([a for a in alerts if a.id not in matched_alert_ids])
    detected_labels = [label for label in malicious if alert_matches[label.id]]
    missed_labels = [label for label in malicious if not alert_matches[label.id]]
    incident_tp = len([i for i in incidents if i.id in matched_incident_ids])
    incident_fp = len([i for i in incidents if i.id not in matched_incident_ids])

    alert_precision = round(tp_alerts / (tp_alerts + fp_alerts), 4) if (tp_alerts + fp_alerts) else 1.0
    alert_recall = round(len(detected_labels) / len(malicious), 4) if malicious else 0.0
    incident_precision = (
        round(incident_tp / (incident_tp + incident_fp), 4) if (incident_tp + incident_fp) else 1.0
    )
    incident_recall = (
        round(len([label for label in malicious if incident_matches[label.id]]) / len(malicious), 4)
        if malicious
        else 0.0
    )

    per_incident = []
    tt_detect = []
    for label in labels:
        matched = alert_matches[label.id]
        first_alert = min(matched, key=lambda a: a.ts) if matched else None
        ttd = None
        if first_alert is not None:
            ttd = round((first_alert.ts - label.start_ts).total_seconds() / 60.0, 1)
            if not label.benign:
                tt_detect.append(ttd)
        per_incident.append(
            {
                "label": label.label,
                "benign": label.benign,
                "principal": label.principal_arn.split("/")[-1],
                "technique": label.technique,
                "description": label.description,
                "alert_count": len(matched),
                "incident_count": len(incident_matches[label.id]),
                "detected": bool(matched),
                "first_alert": first_alert.title if first_alert else None,
                "first_alert_score": round(first_alert.score, 3) if first_alert else None,
                "ttd_minutes": ttd,
                "incident_severity": (
                    incident_matches[label.id][0].severity if incident_matches[label.id] else None
                ),
                "incident_risk": (
                    round(incident_matches[label.id][0].risk_score, 1)
                    if incident_matches[label.id]
                    else None
                ),
            }
        )

    stats = run.stats or {}
    candidate_events = stats.get("candidate_events", 0)
    events_total = stats.get("events_total", 0)
    alert_count = len(alerts)
    noise = {
        "events_total": events_total,
        "events_scored": stats.get("events_scored", 0),
        "candidate_events": candidate_events,
        "behavior_alerts": alert_count,
        "incidents": len(incidents),
        "suppression_ratio": round(1 - (alert_count / candidate_events), 4) if candidate_events else 0.0,
        "events_per_alert": round(events_total / alert_count, 1) if alert_count else None,
        "alerts_per_incident": round(alert_count / len(incidents), 2) if incidents else None,
        "standing_findings": stats.get("escalation_paths", 0)
        + stats.get("over_grants", 0)
        + stats.get("conflicts", 0),
    }

    return {
        "available": True,
        "run_id": run.id,
        "run_started": run.started_at.isoformat(),
        "parameters": run.parameters,
        "counts": {
            "labels": len(labels),
            "malicious": len(malicious),
            "benign": len(benign),
            "alerts": len(alerts),
            "incidents": len(incidents),
        },
        "alert_level": {
            "true_positives": tp_alerts,
            "false_positives": fp_alerts,
            "false_negatives": len(missed_labels),
            "precision": alert_precision,
            "recall": alert_recall,
            "f1": _f1(alert_precision, alert_recall),
            "false_positive_labels": [
                label.label
                for label in benign
                if alert_matches[label.id]
            ],
            "missed_labels": [label.label for label in missed_labels],
        },
        "incident_level": {
            "true_positives": incident_tp,
            "false_positives": incident_fp,
            "precision": incident_precision,
            "recall": incident_recall,
            "f1": _f1(incident_precision, incident_recall),
        },
        "detection_time": {
            "median_minutes": round(sorted(tt_detect)[len(tt_detect) // 2], 1) if tt_detect else None,
            "max_minutes": max(tt_detect) if tt_detect else None,
            "per_incident": [
                {"label": row["label"], "ttd_minutes": row["ttd_minutes"]}
                for row in per_incident
                if not row["benign"]
            ],
        },
        "noise_reduction": noise,
        "labels": per_incident,
        "duration_ms": stats.get("duration_ms"),
    }
