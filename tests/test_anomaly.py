"""Behavioural detection: replay scoring, benign traps and change-point detection."""

from __future__ import annotations

from datetime import datetime, timedelta

from iamshield.analysis.anomaly import BehaviourModel, robust_z
from iamshield.pipeline import baseline_end_for, load_deploys, load_events

MALICIOUS = {
    "arn:aws:iam::111122223333:user/mallory.contractor",
    "arn:aws:iam::111122223333:user/AnalystService",
    "arn:aws:iam::111122223333:role/CIDeployRole",
}
BENIGN = {
    "arn:aws:iam::111122223333:user/sre.oncall",
    "arn:aws:iam::111122223333:role/DataEngRole",
}


def test_robust_z_is_stable_on_degenerate_baseline():
    assert robust_z(10.0, 10.0, 0.0) < 1.0
    assert robust_z(30.0, 10.0, 0.5) > 3.0


def test_replay_alerts_hit_every_labelled_campaign(session):
    events = load_events(session)
    model = BehaviourModel(events, baseline_end_for(events), load_deploys(session))
    alerts = model.detect_alerts(threshold=0.62)
    hit = {alert.principal_arn for alert in alerts}
    assert MALICIOUS <= hit


def test_replay_alerts_leave_benign_traps_quiet(session):
    events = load_events(session)
    model = BehaviourModel(events, baseline_end_for(events), load_deploys(session))
    alerts = model.detect_alerts(threshold=0.62)
    hit = {alert.principal_arn for alert in alerts}
    assert not (BENIGN & hit)


def test_alert_carries_explainable_signals(session):
    events = load_events(session)
    model = BehaviourModel(events, baseline_end_for(events), load_deploys(session))
    for alert in model.detect_alerts(threshold=0.62):
        assert alert.signals
        assert 0.0 <= alert.score <= 1.0
        assert alert.event_ids


def test_change_point_detects_deploy_linked_step():
    start = datetime(2026, 11, 2)
    baseline_end = start + timedelta(days=7)
    arn = "arn:aws:iam::111122223333:user/step.subject"
    events = []

    def add(ts: datetime, n: int) -> None:
        for _ in range(n):
            events.append(
                {
                    "id": len(events) + 1,
                    "ts": ts,
                    "principal_arn": arn,
                    "action": "s3:GetObject",
                    "resource_arn": "arn:aws:s3:::reports/daily.csv",
                    "source_ip": "10.0.0.10",
                    "country": "US",
                    "asn": "AS1",
                    "user_agent": "aws-cli/2",
                    "region": "us-east-1",
                    "success": True,
                    "error_code": None,
                    "mfa_used": True,
                    "sensitivity": 3,
                    "crown_jewel": False,
                }
            )

    cursor = start
    while cursor < baseline_end:
        add(cursor, 6)
        cursor += timedelta(hours=6)
    cursor = baseline_end
    while cursor < baseline_end + timedelta(days=5):
        add(cursor, 40)
        cursor += timedelta(hours=6)

    model = BehaviourModel(
        events,
        baseline_end,
        [
            {
                "ts": baseline_end,
                "service": "report-api",
                "version": "v2.4.1",
                "change_type": "deploy",
                "description": "batch export worker moved to spot fleet",
                "account": "prod",
            }
        ],
    )
    findings = model.detect_change_points()
    assert findings
    assert findings[0].principal_arn == arn
    assert findings[0].after > findings[0].before
    assert "report-api" in findings[0].detail
