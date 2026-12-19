"""Analysis pipeline: load telemetry, run detectors, correlate and persist.

One call produces one immutable AnalysisRun with its alerts, incidents and risk
snapshots. Runs accumulate so history stays auditable; the dashboard always
shows the latest run. Remediation proposals are created for each incident but
never executed here.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .analysis.anomaly import BehaviourModel
from .analysis.correlation import (
    AlertDraft,
    behaviour_alert_drafts,
    change_point_drafts,
    correlate,
    static_finding_drafts,
)
from .analysis.graph import analyse_static
from .analysis.risk import composite_risk
from .config import settings
from .models import (
    Alert,
    AnalysisRun,
    AuditEvent,
    DeployEvent,
    Incident,
    Principal,
    RemediationAction,
    Resource,
    RiskSnapshot,
)
from .permissions import load_snapshot, used_actions
from .remediation import propose_for_incident


def load_events(session: Session) -> list[dict]:
    sensitivities = {r.arn: r.sensitivity for r in session.scalars(select(Resource))}
    rows = session.scalars(select(AuditEvent).order_by(AuditEvent.ts))
    return [
        {
            "id": event.id,
            "ts": event.ts,
            "principal_arn": event.principal_arn,
            "action": event.action,
            "resource_arn": event.resource_arn,
            "source_ip": event.source_ip,
            "country": event.country,
            "asn": event.asn,
            "user_agent": event.user_agent,
            "region": event.region,
            "success": event.success,
            "error_code": event.error_code,
            "mfa_used": event.mfa_used,
            "session_name": event.session_name,
            "bytes_out": event.bytes_out,
            "resource_sensitivity": sensitivities.get(event.resource_arn, 0),
        }
        for event in rows
    ]


def load_deploys(session: Session) -> list[dict]:
    return [
        {
            "ts": deploy.ts,
            "service": deploy.service,
            "version": deploy.version,
            "change_type": deploy.change_type,
            "description": deploy.description,
            "account": deploy.account_name,
        }
        for deploy in session.scalars(select(DeployEvent).order_by(DeployEvent.ts))
    ]


def baseline_end_for(events: list[dict], days: int | None = None) -> datetime:
    days = settings.baseline_days if days is None else days
    earliest = min(event["ts"] for event in events)
    return earliest + timedelta(days=days)


def latest_run(session: Session) -> AnalysisRun | None:
    return session.scalar(select(AnalysisRun).order_by(AnalysisRun.id.desc()).limit(1))


def run_analysis(
    session: Session,
    baseline_days: int | None = None,
    anomaly_threshold: float | None = None,
    correlation_window_minutes: int | None = None,
) -> AnalysisRun:
    """Score the telemetry. None for a knob falls back to the environment setting."""
    baseline_days = settings.baseline_days if baseline_days is None else baseline_days
    anomaly_threshold = (
        settings.anomaly_threshold if anomaly_threshold is None else anomaly_threshold
    )
    correlation_window_minutes = (
        settings.correlation_window_minutes
        if correlation_window_minutes is None
        else correlation_window_minutes
    )
    started = datetime.utcnow()
    events = load_events(session)
    if len(events) < 20:
        raise RuntimeError(
            "not enough telemetry to analyse: load the replay fixture or point the "
            "collector at a real audit-log source first"
        )
    deploy_events = load_deploys(session)
    baseline_end = baseline_end_for(events, baseline_days)
    snapshot = load_snapshot(session)

    used_baseline = {
        arn: used_actions(session, arn, until=baseline_end) for arn in snapshot.principals
    }
    static = analyse_static(snapshot, used_baseline)

    model = BehaviourModel(events, baseline_end, deploy_events)
    behaviour_alerts = model.detect_alerts(threshold=anomaly_threshold)
    change_points = model.detect_change_points()
    event_scores = model.score_events()
    candidate_events = sum(1 for score in event_scores if score.score >= 0.35)

    best_admin_path = {}
    best_jewel_path = {}
    for path in static.escalation_paths:
        if path.target_kind == "admin_principal":
            best_admin_path.setdefault(path.source_arn, path)
        else:
            best_jewel_path.setdefault(path.source_arn, path)
    over_grants = {finding.principal_arn: finding for finding in static.over_grants}
    conflicts_by_principal: dict[str, list] = {}
    for conflict in static.conflicts:
        if conflict.subject in snapshot.principals:
            conflicts_by_principal.setdefault(conflict.subject, []).append(conflict)

    behaviour_drafts = behaviour_alert_drafts(behaviour_alerts)
    static_drafts = static_finding_drafts(
        static, best_admin_path, best_jewel_path, over_grants, conflicts_by_principal
    )
    change_drafts = change_point_drafts(change_points)
    incidents, _standing = correlate(
        behaviour_drafts, static_drafts, correlation_window_minutes
    )

    run = AnalysisRun(
        started_at=started,
        parameters={
            "baseline_days": baseline_days,
            "baseline_end": baseline_end.isoformat(),
            "anomaly_threshold": anomaly_threshold,
            "over_grant_threshold": settings.over_grant_threshold,
            "correlation_window_minutes": correlation_window_minutes,
            "change_point_threshold": 4.0,
            "aws_backend": settings.aws_backend,
            "events": len(events),
        },
        stats={},
    )
    session.add(run)
    session.flush()

    persisted: dict[str, Alert] = {}

    def persist_alert(draft: AlertDraft, incident_id: int | None) -> Alert:
        existing = persisted.get(draft.dedupe_key)
        if existing is not None:
            if incident_id is not None and existing.incident_id is None:
                existing.incident_id = incident_id
                existing.status = "correlated"
            return existing
        status = "correlated" if incident_id else ("informational" if draft.informational else "finding")
        row = Alert(
            run_id=run.id,
            ts=draft.ts,
            kind=draft.kind,
            principal_arn=draft.principal_arn,
            principal_name=draft.principal_name,
            severity=draft.severity,
            score=draft.score,
            title=draft.title,
            summary=draft.summary,
            explanation=draft.explanation,
            evidence=draft.evidence,
            event_ids=draft.event_ids,
            dedupe_key=draft.dedupe_key,
            incident_id=incident_id,
            status=status,
        )
        session.add(row)
        session.flush()
        persisted[draft.dedupe_key] = row
        return row

    proposal_count = 0
    for draft in incidents:
        incident = Incident(
            run_id=run.id,
            correlation_key=draft.correlation_key,
            title=draft.title,
            summary=draft.summary,
            probable_cause=draft.probable_cause,
            technique=draft.technique,
            severity=draft.severity,
            risk_score=draft.risk_score,
            principal_arn=draft.principal_arn,
            principal_name=draft.principal_name,
            opened_at=draft.opened_at,
            closed_at=draft.closed_at,
            status="open",
            evidence=draft.evidence,
            timeline=draft.timeline,
        )
        session.add(incident)
        session.flush()
        for alert_draft in draft.alerts:
            persist_alert(alert_draft, incident.id)
        incident.evidence = {**draft.evidence, "risk": draft.risk}
        proposals = propose_for_incident(session, incident, run.id)
        proposal_count += len(proposals)
        incident.evidence = {
            **incident.evidence,
            "remediation_actions": [p.id for p in proposals],
        }
        session.flush()

    for draft in behaviour_drafts:
        persist_alert(draft, None)
    for draft in static_drafts:
        persist_alert(draft, None)
    for draft in change_drafts:
        persist_alert(draft, None)

    behaviour_by_principal: dict[str, float] = {}
    for alert in behaviour_alerts:
        behaviour_by_principal[alert.principal_arn] = max(
            behaviour_by_principal.get(alert.principal_arn, 0.0), alert.score
        )
    for principal in snapshot.principals.values():
        graph_risk = static.graph_risk.get(principal.arn, 0.0)
        over_grant_risk = static.over_grant_risk.get(principal.arn, 0.0)
        behavior_risk = behaviour_by_principal.get(principal.arn, 0.0)
        breakdown = composite_risk(
            graph_risk=graph_risk,
            behavior_risk=behavior_risk,
            over_grant_risk=over_grant_risk,
            escalation_to_admin=principal.arn in best_admin_path,
            crown_jewel_access=principal.arn in best_jewel_path,
        )
        session.add(
            RiskSnapshot(
                run_id=run.id,
                principal_arn=principal.arn,
                computed_at=started,
                graph_risk=graph_risk,
                over_grant_risk=over_grant_risk,
                behavior_risk=behavior_risk,
                composite=breakdown.score,
                breakdown=breakdown.to_dict(),
            )
        )

    finished = datetime.utcnow()
    run.finished_at = finished
    run.stats = {
        "events_total": len(events),
        "events_scored": len(event_scores),
        "candidate_events": candidate_events,
        "behavior_alerts": len(behaviour_alerts),
        "change_points": len(change_points),
        "incidents": len(incidents),
        "escalation_paths": len(static.escalation_paths),
        "over_grants": len(static.over_grants),
        "conflicts": len(static.conflicts),
        "alerts_persisted": len(persisted),
        "remediation_proposals": proposal_count,
        "ml_dl": model.ml_dl_summary(),
        "duration_ms": round((finished - started).total_seconds() * 1000, 1),
    }
    session.flush()
    return run


def ensure_analysis(session: Session) -> AnalysisRun:
    run = latest_run(session)
    if run is None:
        run = run_analysis(session)
    return run


def run_alerts(session: Session, run_id: int, kinds: list[str] | None = None) -> list[Alert]:
    stmt = select(Alert).where(Alert.run_id == run_id)
    if kinds:
        stmt = stmt.where(Alert.kind.in_(kinds))
    return list(session.scalars(stmt.order_by(Alert.ts.desc())))


def run_incidents(session: Session, run_id: int) -> list[Incident]:
    return list(
        session.scalars(
            select(Incident).where(Incident.run_id == run_id).order_by(Incident.opened_at.desc())
        )
    )


def principal_names(session: Session) -> dict[str, str]:
    return {p.arn: p.name for p in session.scalars(select(Principal))}


def count_events(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(AuditEvent)) or 0


def seed_if_empty(session: Session) -> dict:
    """Load the replay fixture the first time the app starts."""
    from .seed import seed_database

    return seed_database(session)


def open_actions(session: Session) -> list[RemediationAction]:
    return list(
        session.scalars(
            select(RemediationAction)
            .where(RemediationAction.status.in_(["proposed", "approved"]))
            .order_by(RemediationAction.created_at.desc())
        )
    )
