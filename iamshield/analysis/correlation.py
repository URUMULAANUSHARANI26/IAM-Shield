"""Alert correlation: group time-bound behavioural alerts into one incident per
attack, attach topology-linked static findings, and explain the probable cause.

Correlation keys, in order: same principal and overlapping time window (the
normal case), then a shared source IP or shared crown-jewel target, which
catches a single actor moving across identities. Static findings (escalation
paths, residual over-grants, access conflicts) are attached by principal and
topology, not by time, because they describe standing risk rather than an event.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .anomaly import BehaviourAlert
from .graph import ConflictFinding, EscalationPath, OverGrantFinding, StaticAnalysis
from .risk import composite_risk, severity_for


@dataclass
class AlertDraft:
    kind: str
    ts: datetime
    principal_arn: str
    principal_name: str
    severity: str
    score: float
    title: str
    summary: str
    explanation: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)
    event_ids: list[int] = field(default_factory=list)
    dedupe_key: str = ""
    informational: bool = False
    standing_finding: bool = False
    incident_key: str | None = None


@dataclass
class IncidentDraft:
    correlation_key: str
    title: str
    summary: str
    probable_cause: str
    technique: str
    severity: str
    risk_score: float
    principal_arn: str
    principal_name: str
    opened_at: datetime
    closed_at: datetime
    evidence: dict
    timeline: list[dict]
    alerts: list[AlertDraft]
    risk: dict


def _source_facts(alert: BehaviourAlert) -> tuple[set[str], set[str], set[str]]:
    ips = {event.get("source_ip") for event in alert.events if event.get("source_ip")}
    countries = {event.get("country") for event in alert.events if event.get("country")}
    agents = {event.get("user_agent") for event in alert.events if event.get("user_agent")}
    return ips, countries, agents


def behaviour_alert_drafts(alerts: list[BehaviourAlert]) -> list[AlertDraft]:
    drafts: list[AlertDraft] = []
    for alert in alerts:
        ips, countries, agents = _source_facts(alert)
        drafts.append(
            AlertDraft(
                kind="behavior",
                ts=alert.start_ts,
                principal_arn=alert.principal_arn,
                principal_name=alert.principal_name,
                severity=alert.severity,
                score=alert.score,
                title=alert.title,
                summary=alert.summary,
                explanation={
                    "signals": alert.signals,
                    "sensitivity": alert.score,
                    "window": [alert.start_ts.isoformat(), alert.end_ts.isoformat()],
                },
                evidence={
                    "source_ips": sorted(ips),
                    "countries": sorted(countries),
                    "user_agents": sorted(agents),
                    "events": alert.events,
                },
                event_ids=alert.event_ids,
                dedupe_key=f"behavior:{alert.principal_arn}:{alert.start_ts:%Y%m%d%H%M}",
            )
        )
    return drafts


def static_finding_drafts(
    static: StaticAnalysis,
    escalate_to_admin: dict[str, EscalationPath],
    crown_jewel_reach: dict[str, EscalationPath],
    over_grants: dict[str, OverGrantFinding],
    conflict_counts: dict[str, list[ConflictFinding]],
) -> list[AlertDraft]:
    drafts: list[AlertDraft] = []
    for principal_arn, path in escalate_to_admin.items():
        drafts.append(
            AlertDraft(
                kind="escalation_path",
                ts=datetime.utcnow(),
                principal_arn=principal_arn,
                principal_name=path.source_name,
                severity="high" if path.score >= 0.8 else "medium",
                score=path.score,
                title=f"Privilege-escalation path: {path.source_name} -> {path.target_name}",
                summary=path.explanation,
                explanation={"path": path.to_dict()},
                evidence={"steps": [step.to_dict() for step in path.steps]},
                dedupe_key=f"escalation:{principal_arn}:{path.target_arn}",
                standing_finding=True,
            )
        )
    for principal_arn, path in crown_jewel_reach.items():
        if principal_arn in escalate_to_admin:
            continue
        drafts.append(
            AlertDraft(
                kind="crown_jewel_access",
                ts=datetime.utcnow(),
                principal_arn=principal_arn,
                principal_name=path.source_name,
                severity="medium",
                score=path.score,
                title=f"Direct reach to crown-jewel resource {path.target_name}",
                summary=path.explanation,
                explanation={"path": path.to_dict()},
                evidence={"steps": [step.to_dict() for step in path.steps]},
                dedupe_key=f"crown-jewel:{principal_arn}:{path.target_arn}",
                standing_finding=True,
            )
        )
    for principal_arn, finding in over_grants.items():
        drafts.append(
            AlertDraft(
                kind="over_grant",
                ts=datetime.utcnow(),
                principal_arn=principal_arn,
                principal_name=finding.principal_name,
                severity="medium" if finding.score >= 0.7 else "low",
                score=finding.score,
                title=f"Residual over-granted permissions for {finding.principal_name}",
                summary=finding.detail,
                explanation={
                    "residual_ratio": finding.residual_ratio,
                    "unused": finding.unused,
                    "applied": finding.applied,
                },
                evidence={"unused_count": finding.unused_sensitive},
                dedupe_key=f"over-grant:{principal_arn}",
                standing_finding=True,
            )
        )
    for principal_arn, conflicts in conflict_counts.items():
        for conflict in conflicts:
            drafts.append(
                AlertDraft(
                    kind="access_conflict",
                    ts=datetime.utcnow(),
                    principal_arn=principal_arn,
                    principal_name=conflict.subject_name,
                    severity=conflict.severity,
                    score=0.6 if conflict.severity == "high" else 0.45,
                    title=f"Conflicting access control ({conflict.kind.replace('_', ' ')})",
                    summary=conflict.detail,
                    explanation={"conflict": conflict.to_dict()},
                    evidence=conflict.evidence,
                    dedupe_key=f"conflict:{principal_arn}:{conflict.kind}:{conflict.detail[:60]}",
                    standing_finding=True,
                )
            )
    return drafts


def change_point_drafts(change_points: list) -> list[AlertDraft]:
    drafts = []
    for point in change_points:
        drafts.append(
            AlertDraft(
                kind="change_point",
                ts=point.ts,
                principal_arn=point.principal_arn,
                principal_name=point.principal_name,
                severity="info",
                score=min(1.0, point.statistic / 10.0),
                title=f"Deploy-correlated behaviour shift for {point.principal_name}",
                summary=point.detail,
                explanation={
                    "statistic": point.statistic,
                    "before": point.before,
                    "after": point.after,
                    "deploy": point.deploy,
                    "informational": True,
                },
                evidence={"deploy": point.deploy},
                dedupe_key=f"change-point:{point.principal_arn}:{point.ts:%Y%m%d%H%M}",
                informational=True,
            )
        )
    return drafts


def correlate(
    behaviour: list[AlertDraft],
    static_drafts: list[AlertDraft],
    window_minutes: int = 25,
) -> tuple[list[IncidentDraft], dict[str, list[AlertDraft]]]:
    """Group behavioural alerts into incidents and attach static findings.

    Returns the incidents plus the standing findings keyed by principal, so the
    caller can persist unmatched findings on their own.
    """
    window = timedelta(minutes=window_minutes)
    groups: list[dict] = []
    for alert in sorted(behaviour, key=lambda a: a.ts):
        ips = set(alert.evidence.get("source_ips", []))
        placed = False
        for group in groups:
            same_principal = group["principal_arn"] == alert.principal_arn
            shares_ip = bool(ips & group["ips"])
            close_in_time = alert.ts - group["last_ts"] <= window
            if close_in_time and (same_principal or shares_ip):
                group["alerts"].append(alert)
                group["last_ts"] = max(group["last_ts"], alert.ts)
                group["ips"] |= ips
                placed = True
                break
        if not placed:
            groups.append(
                {
                    "principal_arn": alert.principal_arn,
                    "alerts": [alert],
                    "last_ts": alert.ts,
                    "ips": ips,
                }
            )

    standing_by_principal: dict[str, list[AlertDraft]] = {}
    for draft in static_drafts:
        standing_by_principal.setdefault(draft.principal_arn, []).append(draft)

    incidents: list[IncidentDraft] = []
    for index, group in enumerate(sorted(groups, key=lambda g: g["alerts"][0].ts)):
        alerts: list[AlertDraft] = sorted(group["alerts"], key=lambda a: a.ts)
        principal_arn = group["principal_arn"]
        principal_name = alerts[0].principal_name
        opened_at = alerts[0].ts
        closed_at = max(a.ts for a in alerts) + timedelta(minutes=10)
        top = max(alerts, key=lambda a: a.score)

        attached = standing_by_principal.get(principal_arn, [])
        admin_path = next((d for d in attached if d.kind == "escalation_path"), None)
        jewel_path = next((d for d in attached if d.kind == "crown_jewel_access"), None)
        over_grant = next((d for d in attached if d.kind == "over_grant"), None)
        conflicts = [d for d in attached if d.kind == "access_conflict"]

        graph_risk = admin_path.score if admin_path else (jewel_path.score if jewel_path else 0.0)
        over_grant_risk = over_grant.score if over_grant else 0.0
        risk = composite_risk(
            graph_risk=graph_risk,
            behavior_risk=top.score,
            over_grant_risk=over_grant_risk,
            escalation_to_admin=admin_path is not None,
            crown_jewel_access=jewel_path is not None,
        )
        severity = max(
            [top.severity, risk.severity, "high" if admin_path else "info"],
            key=lambda s: ["info", "low", "medium", "high", "critical"].index(s),
        )

        signals = []
        for alert in alerts:
            for signal in alert.explanation.get("signals", []):
                signals.append(signal)
        signal_names = sorted({s["signal"] for s in signals}, key=lambda n: -max(
            s["contribution"] for s in signals if s["signal"] == n
        ))
        source_ips = sorted({ip for a in alerts for ip in a.evidence.get("source_ips", [])})
        countries = sorted({c for a in alerts for c in a.evidence.get("countries", [])})

        cause_parts = []
        if admin_path:
            target = (admin_path.explanation.get("path") or {}).get("target_name", "an administrator")
            cause_parts.append(f"identity has an escalation path to administrator {target}")
        if jewel_path:
            target = (jewel_path.explanation.get("path") or {}).get("target_name", "a crown-jewel resource")
            cause_parts.append(f"the identity can reach crown-jewel resource {target}")
        if "source_novelty" in signal_names:
            cause_parts.append(f"new source location ({', '.join(countries) or 'unknown country'}; {', '.join(source_ips)})")
        if "privilege_attempt" in signal_names:
            cause_parts.append("repeated denied privileged API calls (credential probing)")
        if "action_novelty" in signal_names:
            cause_parts.append("first-time sensitive actions for this principal")
        if "crown_jewel_access" in signal_names:
            cause_parts.append("first access to crown-jewel data")
        if "mfa_drop" in signal_names:
            cause_parts.append("privileged calls without MFA")
        if over_grant:
            cause_parts.append(f"residual over-granted permissions ({over_grant.explanation.get('residual_ratio', 0):.0%} unused)")

        probable_cause = (
            f"Most likely: compromised or misused credentials for {principal_name}. "
            + ("Evidence: " + "; ".join(cause_parts) + "." if cause_parts else "Behavioural deviation from baseline.")
        )
        technique = _technique(top, admin_path, jewel_path)

        timeline = [
            {
                "ts": a.ts.isoformat(),
                "kind": a.kind,
                "title": a.title,
                "detail": ", ".join(s["signal"] for s in a.explanation.get("signals", []))[:160],
                "severity": a.severity,
            }
            for a in alerts
        ]
        if admin_path:
            timeline.append(
                {
                    "ts": opened_at.isoformat(),
                    "kind": "escalation_path",
                    "title": admin_path.title,
                    "detail": admin_path.summary[:200],
                    "severity": admin_path.severity,
                }
            )
        timeline.sort(key=lambda item: str(item["ts"]))

        evidence = {
            "alert_ids": [],
            "event_ids": [eid for a in alerts for eid in a.event_ids],
            "source_ips": source_ips,
            "countries": countries,
            "user_agents": sorted({ua for a in alerts for ua in a.evidence.get("user_agents", [])}),
            "signals": signal_names,
            "escalation_path": admin_path.explanation.get("path") if admin_path else None,
            "crown_jewel_path": jewel_path.explanation.get("path") if jewel_path else None,
            "over_grant": over_grant.explanation if over_grant else None,
            "conflicts": [c.explanation for c in conflicts],
        }
        incident = IncidentDraft(
            correlation_key=f"{principal_arn}:{opened_at:%Y%m%d%H%M}",
            title=f"{principal_name}: {top.title.split(' for ')[0]}",
            summary=top.summary,
            probable_cause=probable_cause,
            technique=technique,
            severity=severity,
            risk_score=risk.score,
            principal_arn=principal_arn,
            principal_name=principal_name,
            opened_at=opened_at,
            closed_at=closed_at,
            evidence=evidence,
            timeline=timeline,
            alerts=alerts + attached,
            risk=risk.to_dict(),
        )
        incidents.append(incident)
        for alert in alerts:
            alert.incident_key = incident.correlation_key
        for draft in attached:
            draft.incident_key = incident.correlation_key
    return incidents, standing_by_principal


def _technique(top: AlertDraft, admin_path: AlertDraft | None, jewel_path: AlertDraft | None) -> str:
    names = [s["signal"] for s in top.explanation.get("signals", [])]
    parts = []
    if "source_novelty" in names:
        parts.append("anomalous source")
    if "privilege_attempt" in names:
        parts.append("privileged API probing")
    if "action_novelty" in names:
        parts.append("novel sensitive actions")
    if "crown_jewel_access" in names:
        parts.append("crown-jewel data access")
    if admin_path:
        steps = admin_path.evidence.get("steps", [])
        actions = [s.get("action") for s in steps if s.get("action")]
        parts.append("escalation via " + (", ".join(actions) or "policy modification"))
    elif jewel_path:
        parts.append("direct sensitive resource access")
    return "; ".join(parts) or "behavioural deviation"
