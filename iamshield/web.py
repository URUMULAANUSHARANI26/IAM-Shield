"""FastAPI routes and Jinja2 view models for the IAM Shield dashboard."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select

from .analysis.graph import detect_escalation_paths
from .config import settings
from .db import session_scope
from .evaluation import evaluate
from .models import (
    Account,
    Alert,
    AnalysisRun,
    AuditEvent,
    Incident,
    Principal,
    RemediationAction,
    RemediationAudit,
    RiskSnapshot,
)
from .permissions import load_snapshot, used_actions
from .pipeline import (
    ensure_analysis,
    latest_run,
    load_events,
    run_analysis,
    run_incidents,
)
from .remediation import (
    RUNBOOKS,
    approve,
    audit_trail,
    dry_run,
    execute,
    reject,
    rollback,
)
from .web_graph import render_graph

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _ts(value: datetime | str | None, fmt: str = "%d %b %H:%M") -> str:
    if value in (None, ""):
        return "—"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    return value.strftime(fmt)


templates.env.filters["ts"] = _ts
templates.env.filters["tsfull"] = lambda v: _ts(v, "%Y-%m-%d %H:%M:%S")
templates.env.filters["pct"] = lambda v: f"{float(v):.0%}" if v is not None else "—"
templates.env.filters["round1"] = lambda v: f"{float(v):.1f}" if v is not None else "—"
templates.env.filters["ton"] = lambda v: "yes" if v else "no"
templates.env.globals["severity_order"] = ["critical", "high", "medium", "low", "info"]

NAV = [
    ("/overview", "Overview", "dashboard"),
    ("/identities", "Identities", "identities"),
    ("/graph", "Privilege graph", "graph"),
    ("/incidents", "Incidents", "incidents"),
    ("/alerts", "Alerts & findings", "alerts"),
    ("/remediation", "Remediation", "remediation"),
    ("/evaluation", "Replay evaluation", "evaluation"),
]

router = APIRouter()


def _context(request: Request, session, active: str, **extra) -> dict:
    run = latest_run(session) or ensure_analysis(session)
    context = {
        "request": request,
        "run": run,
        "nav": NAV,
        "active": active,
        "actor": settings.default_actor,
        "auto_approve": settings.auto_approve_low_risk,
        "max_blast_radius": settings.max_blast_radius,
        "aws_backend": settings.aws_backend,
        "msg": request.query_params.get("msg"),
        "err": request.query_params.get("err"),
        "params": run.parameters if run else {},
    }
    context.update(extra)
    return context


def _risk_rows(session, run, limit: int | None = None) -> list[dict]:
    principals = {p.arn: p for p in session.scalars(select(Principal))}
    accounts = {a.id: a.name for a in session.scalars(select(Account))}
    snapshots = list(
        session.scalars(
            select(RiskSnapshot)
            .where(RiskSnapshot.run_id == run.id)
            .order_by(RiskSnapshot.composite.desc())
        )
    )
    rows = []
    for snapshot in snapshots:
        principal = principals.get(snapshot.principal_arn)
        if principal is None:
            continue
        rows.append(
            {
                "id": principal.id,
                "arn": principal.arn,
                "name": principal.name,
                "kind": principal.kind,
                "account": accounts.get(principal.account_id, ""),
                "mfa": principal.mfa_enabled,
                "admin": principal.is_admin,
                "score": snapshot.composite,
                "severity": (snapshot.breakdown or {}).get("severity", "info"),
                "graph": snapshot.graph_risk,
                "over_grant": snapshot.over_grant_risk,
                "behavior": snapshot.behavior_risk,
                "breakdown": snapshot.breakdown or {},
            }
        )
    return rows[:limit] if limit else rows


def _risk_for(session, run, arn: str) -> dict | None:
    snapshot = session.scalar(
        select(RiskSnapshot).where(
            RiskSnapshot.run_id == run.id, RiskSnapshot.principal_arn == arn
        )
    )
    if snapshot is None:
        return None
    return {
        "score": snapshot.composite,
        "graph": snapshot.graph_risk,
        "over_grant": snapshot.over_grant_risk,
        "behavior": snapshot.behavior_risk,
        "breakdown": snapshot.breakdown or {},
    }


def _escalation_paths_from_alerts(session, run_id: int) -> list[dict]:
    alerts = session.scalars(
        select(Alert).where(
            Alert.run_id == run_id,
            Alert.kind.in_(["escalation_path", "crown_jewel_access"]),
        )
    )
    paths = []
    for alert in alerts:
        path = (alert.explanation or {}).get("path")
        if path:
            paths.append(path)
    paths.sort(key=lambda p: -p.get("score", 0))
    return paths


def _alert_row(alert: Alert) -> dict:
    return {
        "id": alert.id,
        "kind": alert.kind,
        "ts": alert.ts,
        "severity": alert.severity,
        "score": alert.score,
        "title": alert.title,
        "summary": alert.summary,
        "principal_arn": alert.principal_arn,
        "principal_name": alert.principal_name,
        "incident_id": alert.incident_id,
        "explanation": alert.explanation or {},
        "evidence": alert.evidence or {},
        "status": alert.status,
    }


# ---------------------------------------------------------------------------
# HTML pages
# ---------------------------------------------------------------------------


@router.get("/")
def landing(request: Request):
    """Public front door: the escalation story, then the console."""
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        names = {p.arn: p.name for p in session.scalars(select(Principal))}
        incidents = sorted(
            (
                {
                    "id": i.id,
                    "title": i.title,
                    "severity": i.severity,
                    "risk_score": i.risk_score,
                    "principal_name": i.principal_name,
                    "opened_at": i.opened_at,
                    "technique": i.technique,
                    "probable_cause": i.probable_cause,
                    "summary": i.summary,
                    "timeline": (i.timeline or [])[:4],
                }
                for i in run_incidents(session, run.id)
            ),
            key=lambda row: -row["risk_score"],
        )
        paths = _escalation_paths_from_alerts(session, run.id)
        alerts = list(session.scalars(select(Alert).where(Alert.run_id == run.id)))
        evaluation = evaluate(session, run.id)
        tape = [
            {
                "ts": event.ts,
                "action": event.action,
                "principal": names.get(event.principal_arn, event.principal_arn),
                "ok": event.success,
            }
            for event in session.scalars(
                select(AuditEvent).order_by(AuditEvent.ts.desc()).limit(12)
            )
        ]
        context = _context(
            request,
            session,
            "landing",
            incidents=incidents[:3],
            top_incident=incidents[0] if incidents else None,
            paths=paths[:3],
            lead_path=paths[0] if paths else None,
            alert_count=len(alerts),
            path_count=len(paths),
            principal_count=len(names),
            evaluation=evaluation,
            stats=run.stats or {},
            tape=tape,
        )
        return templates.TemplateResponse(request=request, name="landing.html", context=context)


@router.get("/overview")
def dashboard(request: Request):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        incidents = [
            {
                "id": i.id,
                "title": i.title,
                "severity": i.severity,
                "risk_score": i.risk_score,
                "principal_name": i.principal_name,
                "opened_at": i.opened_at,
                "technique": i.technique,
            }
            for i in run_incidents(session, run.id)
        ]
        risks = _risk_rows(session, run)
        recent_alerts = [
            _alert_row(a)
            for a in session.scalars(
                select(Alert)
                .where(Alert.run_id == run.id, Alert.kind == "behavior")
                .order_by(Alert.ts.desc())
                .limit(6)
            )
        ]
        severity_counts = Counter(item["severity"] for item in risks)
        evaluation = evaluate(session, run.id)
        open_actions = session.scalars(
            select(RemediationAction).where(
                RemediationAction.status.in_(["proposed", "approved"])
            )
        ).all()
        stats = run.stats or {}
        context = _context(
            request,
            session,
            "dashboard",
            incidents=incidents,
            risks=risks[:10],
            risk_count=len([r for r in risks if r["score"] >= 40]),
            critical_count=severity_counts.get("critical", 0) + severity_counts.get("high", 0),
            recent_alerts=recent_alerts,
            severity_counts=dict(severity_counts),
            evaluation=evaluation,
            open_action_count=len(open_actions),
            stats=stats,
            event_rows=session.scalars(
                select(AuditEvent).order_by(AuditEvent.ts.desc()).limit(8)
            ).all(),
            principals=[
                {"arn": p.arn, "name": p.name, "kind": p.kind}
                for p in session.scalars(select(Principal).order_by(Principal.name))
            ],
            known_actions=[
                row
                for (row,) in session.execute(
                    select(AuditEvent.action).distinct().order_by(AuditEvent.action)
                )
            ],
        )
        return templates.TemplateResponse(request=request, name="dashboard.html", context=context)


@router.get("/identities")
def identities(request: Request):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        snapshot = load_snapshot(session)
        rows = _risk_rows(session, run)
        for row in rows:
            row["granted"] = len(snapshot.effective_actions(row["arn"]))
            row["used"] = len(used_actions(session, row["arn"]))
        context = _context(
            request,
            session,
            "identities",
            rows=rows,
            total=len(rows),
            admin_count=len([r for r in rows if r["admin"]]),
            no_mfa=len([r for r in rows if not r["mfa"]]),
        )
        return templates.TemplateResponse(request=request, name="identities.html", context=context)


@router.get("/identities/{principal_id}")
def identity_detail(request: Request, principal_id: int):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        principal = session.get(Principal, principal_id)
        if principal is None:
            raise HTTPException(status_code=404, detail="principal not found")
        snapshot = load_snapshot(session)
        account = session.get(Account, principal.account_id)
        effective = snapshot.effective_actions(principal.arn)
        baseline_end = datetime.fromisoformat(run.parameters["baseline_end"])
        used = used_actions(session, principal.arn, until=baseline_end)
        unused_sensitive = sorted(
            [
                {"action": action, "tier": tier}
                for action, tier in effective.items()
                if action not in used
                and tier in ("critical", "high", "medium")
            ],
            key=lambda item: ["critical", "high", "medium", "low"].index(item["tier"]),
        )
        alerts = [
            _alert_row(a)
            for a in session.scalars(
                select(Alert)
                .where(Alert.run_id == run.id, Alert.principal_arn == principal.arn)
                .order_by(Alert.severity, Alert.ts.desc())
            )
        ]
        paths = [
            path
            for path in _escalation_paths_from_alerts(session, run.id)
            if path.get("source_arn") == principal.arn
        ]
        over_grant = next(
            (a for a in alerts if a["kind"] == "over_grant"), None
        )
        conflicts = [a for a in alerts if a["kind"] == "access_conflict"]
        actions = list(
            session.scalars(
                select(RemediationAction)
                .where(RemediationAction.principal_arn == principal.arn)
                .order_by(RemediationAction.created_at.desc())
            )
        )
        events = list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.principal_arn == principal.arn)
                .order_by(AuditEvent.ts.desc())
                .limit(25)
            )
        )
        context = _context(
            request,
            session,
            "identities",
            principal={
                "id": principal.id,
                "arn": principal.arn,
                "name": principal.name,
                "kind": principal.kind,
                "account": account.name if account else "",
                "description": principal.description,
                "mfa": principal.mfa_enabled,
                "admin": principal.is_admin,
                "created_at": principal.created_at,
                "tags": principal.tags or {},
            },
            risk=_risk_for(session, run, principal.arn),
            alerts=alerts,
            paths=paths,
            over_grant=over_grant,
            conflicts=conflicts,
            actions=actions,
            events=events,
            effective=sorted(effective.items(), key=lambda item: item[1]),
            used=used,
            unused_sensitive=unused_sensitive[:30],
            grant_count=len(effective),
            used_count=len(used),
            identity_policies=snapshot.principals[principal.arn].identity_policies,
            boundary_policies=snapshot.principals[principal.arn].boundary_policies,
        )
        return templates.TemplateResponse(request=request, name="identity.html", context=context)


@router.get("/graph")
def graph(request: Request, principal: str | None = Query(default=None)):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        snapshot = load_snapshot(session)
        focus_arn = None
        focus = None
        focus_id = int(principal) if principal and principal.isdigit() else None
        if focus_id:
            row = session.get(Principal, focus_id)
            if row:
                focus_arn = row.arn
                focus = {"id": row.id, "name": row.name, "arn": row.arn}
        risk_map = {
            snapshot_row.principal_arn: snapshot_row.composite
            for snapshot_row in session.scalars(
                select(RiskSnapshot).where(RiskSnapshot.run_id == run.id)
            )
        }
        paths = _escalation_paths_from_alerts(session, run.id)
        view = render_graph(snapshot, paths, risk_map, focus_arn)
        principals = list(session.scalars(select(Principal).order_by(Principal.name)))
        context = _context(
            request,
            session,
            "graph",
            graph_svg=view.svg,
            graph_nodes=view.node_count,
            graph_edges=view.edge_count,
            focus=focus,
            principals=[{"id": p.id, "name": p.name, "kind": p.kind} for p in principals],
            paths=paths[:12],
            path_count=len(paths),
        )
        return templates.TemplateResponse(request=request, name="graph.html", context=context)


@router.get("/incidents")
def incidents(request: Request):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        rows = []
        for incident in run_incidents(session, run.id):
            rows.append(
                {
                    "id": incident.id,
                    "title": incident.title,
                    "severity": incident.severity,
                    "risk_score": incident.risk_score,
                    "principal_name": incident.principal_name,
                    "principal_arn": incident.principal_arn,
                    "opened_at": incident.opened_at,
                    "closed_at": incident.closed_at,
                    "status": incident.status,
                    "technique": incident.technique,
                    "probable_cause": incident.probable_cause,
                    "alert_count": session.scalar(
                        select(Alert.id).where(Alert.incident_id == incident.id).limit(1)
                    )
                    and len(
                        session.scalars(
                            select(Alert.id).where(Alert.incident_id == incident.id)
                        ).all()
                    ),
                }
            )
        context = _context(request, session, "incidents", incidents=rows)
        return templates.TemplateResponse(request=request, name="incidents.html", context=context)


@router.get("/incidents/{incident_id}")
def incident_detail(request: Request, incident_id: int):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        incident = session.get(Incident, incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        alerts = [
            _alert_row(a)
            for a in session.scalars(
                select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.ts)
            )
        ]
        actions = list(
            session.scalars(
                select(RemediationAction)
                .where(RemediationAction.incident_id == incident.id)
                .order_by(RemediationAction.created_at)
            )
        )
        audits = {action.id: audit_trail(session, action.id) for action in actions}
        context = _context(
            request,
            session,
            "incidents",
            incident=incident,
            alerts=alerts,
            actions=actions,
            audits=audits,
            evidence=incident.evidence or {},
            risk=(incident.evidence or {}).get("risk") or {},
            timeline=incident.timeline or [],
        )
        return templates.TemplateResponse(request=request, name="incident.html", context=context)


@router.get("/alerts")
def alerts(request: Request, kind: str | None = None, severity: str | None = None, q: str | None = None):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        stmt = select(Alert).where(Alert.run_id == run.id)
        if kind:
            stmt = stmt.where(Alert.kind == kind)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        if q:
            stmt = stmt.where(Alert.principal_name.ilike(f"%{q}%"))
        rows = [_alert_row(a) for a in session.scalars(stmt.order_by(Alert.ts.desc()))]
        kinds = sorted({a.kind for a in session.scalars(select(Alert).where(Alert.run_id == run.id))})
        context = _context(
            request,
            session,
            "alerts",
            alerts=rows,
            kinds=kinds,
            kind=kind or "",
            severity=severity or "",
            q=q or "",
        )
        return templates.TemplateResponse(request=request, name="alerts.html", context=context)


@router.get("/remediation")
def remediation_page(request: Request):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        actions = list(
            session.scalars(
                select(RemediationAction).order_by(RemediationAction.created_at.desc())
            )
        )
        incidents = {i.id: i for i in session.scalars(select(Incident))}
        audits = {action.id: audit_trail(session, action.id) for action in actions}
        counts = Counter(action.status for action in actions)
        context = _context(
            request,
            session,
            "remediation",
            actions=actions,
            incidents=incidents,
            audits=audits,
            counts=dict(counts),
            runbooks=RUNBOOKS,
            total=len(actions),
        )
        return templates.TemplateResponse(request=request, name="remediation.html", context=context)


@router.get("/evaluation")
def evaluation_page(request: Request):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        metrics = evaluate(session, run.id)
        context = _context(
            request,
            session,
            "evaluation",
            metrics=metrics,
            stats=run.stats or {},
        )
        return templates.TemplateResponse(request=request, name="evaluation.html", context=context)


# ---------------------------------------------------------------------------
# Form actions
# ---------------------------------------------------------------------------


@router.post("/api/analysis/run")
def trigger_analysis():
    with session_scope() as session:
        run = run_analysis(session)
        message = (
            f"Analysis run #{run.id} complete: "
            f"{(run.stats or {}).get('incidents', 0)} incidents from "
            f"{(run.stats or {}).get('events_scored', 0)} scored events."
        )
    return RedirectResponse(url=f"/overview?msg={quote(message)}", status_code=303)


@router.post("/analysis/run")
def run_with_inputs(
    baseline_days: int = Form(default=0),
    anomaly_threshold: float = Form(default=0.0),
    correlation_window_minutes: int = Form(default=0),
):
    """Re-run the replay with the operator's own knobs, validated before use."""
    error = ""
    if not 1 <= baseline_days <= 14:
        error = "Baseline window must be between 1 and 14 days."
    elif not 0.30 <= anomaly_threshold <= 0.95:
        error = "Anomaly threshold must be between 0.30 and 0.95."
    elif not 5 <= correlation_window_minutes <= 120:
        error = "Correlation window must be between 5 and 120 minutes."
    if error:
        return RedirectResponse(url=f"/overview?err={quote(error)}#inputs", status_code=303)
    with session_scope() as session:
        run = run_analysis(
            session,
            baseline_days=baseline_days,
            anomaly_threshold=anomaly_threshold,
            correlation_window_minutes=correlation_window_minutes,
        )
        stats = run.stats or {}
        message = (
            f"Run #{run.id} scored {stats.get('events_scored', 0):,} events in "
            f"{stats.get('duration_ms', 0)} ms with threshold {anomaly_threshold:.2f}: "
            f"{stats.get('incidents', 0)} incidents, {stats.get('escalation_paths', 0)} paths."
        )
    return RedirectResponse(url=f"/overview?msg={quote(message)}#inputs", status_code=303)


@router.post("/telemetry/events")
def add_telemetry_event(
    principal_arn: str = Form(default=""),
    action: str = Form(default=""),
    resource_arn: str = Form(default=""),
    outcome: str = Form(default="success"),
    mfa_used: str = Form(default=""),
):
    """Intake one audited API call into the replayable telemetry stream."""
    principal_arn = principal_arn.strip()
    action = action.strip()
    service = action.split(":", 1)[0].lower() if ":" in action else ""
    ok = outcome != "denied"
    error = ""
    with session_scope() as session:
        principal = session.scalar(select(Principal).where(Principal.arn == principal_arn))
        account = (
            session.get(Account, principal.account_id) if principal is not None else None
        )
        if principal is None:
            error = "Pick a principal that exists in the inventory."
        elif not service or len(action) > 96:
            error = "The action must look like service:Operation, for example s3:ListBucket."
        elif resource_arn and len(resource_arn) > 255:
            error = "That resource ARN is longer than 255 characters."
        else:
            event = AuditEvent(
                ts=datetime.utcnow(),
                principal_arn=principal.arn,
                action=action,
                service=service,
                resource_arn=resource_arn.strip() or None,
                source_ip="198.51.100.24",
                country="ZZ",
                asn="AS64500",
                user_agent="IAM-Shield/intake",
                region="us-east-1",
                success=ok,
                error_code=None if ok else "AccessDenied",
                mfa_used=bool(mfa_used),
                session_name=(principal.name or "")[:64],
                account_name=(account.name if account else "")[:64],
            )
            session.add(event)
            session.commit()
            message = (
                f"{action} by {principal.name} stored as event #{event.id}. "
                "Run the replay to fold it into scoring."
            )
    if error:
        return RedirectResponse(url=f"/overview?err={quote(error)}#inputs", status_code=303)
    return RedirectResponse(url=f"/overview?msg={quote(message)}#inputs", status_code=303)


@router.post("/remediation/{action_id}/{verb}")
def remediation_action(
    action_id: int,
    verb: str,
    actor: str = Form(default=""),
    note: str = Form(default=""),
    next_url: str = Form(default="/remediation"),
):
    actor = actor.strip() or settings.default_actor
    target = next_url if next_url.startswith("/") else "/remediation"
    message = ""
    error = ""
    with session_scope() as session:
        try:
            if verb == "dry-run":
                result = dry_run(session, action_id, actor)
                message = f"Dry run complete: {result['predicted_effect']}"
            elif verb == "approve":
                approve(session, action_id, actor, note)
                message = f"Action #{action_id} approved by {actor}."
            elif verb == "reject":
                reject(session, action_id, actor, note)
                message = f"Action #{action_id} rejected by {actor}."
            elif verb == "execute":
                action = execute(session, action_id, actor)
                message = (
                    f"Action #{action_id} executed against the {settings.aws_backend} backend. "
                    f"Escalation paths now: {((action.result or {}).get('post_state') or {}).get('escalation_paths', 'n/a')}."
                )
            elif verb == "rollback":
                rollback(session, action_id, actor)
                message = f"Action #{action_id} rolled back; the shadow change was reverted."
            else:
                raise HTTPException(status_code=400, detail="unknown verb")
        except HTTPException:
            raise
        except Exception as exc:  # surfaced to the operator, not swallowed
            error = f"{verb} failed: {exc}"
    suffix = f"msg={quote(message)}" if message else f"err={quote(error)}"
    joiner = "&" if "?" in target else "?"
    return RedirectResponse(url=f"{target}{joiner}{suffix}", status_code=303)


# ---------------------------------------------------------------------------
# JSON API
# ---------------------------------------------------------------------------


@router.get("/api/health")
def api_health():
    with session_scope() as session:
        run = latest_run(session)
        return {
            "status": "ok",
            "run_id": run.id if run else None,
            "events": session.scalar(select(AuditEvent.id).limit(1)) and "present",
            "backend": settings.aws_backend,
        }


@router.get("/api/principals")
def api_principals():
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        return JSONResponse(
            [
                {
                    "id": row["id"],
                    "arn": row["arn"],
                    "name": row["name"],
                    "kind": row["kind"],
                    "account": row["account"],
                    "risk": round(row["score"], 1),
                    "severity": row["severity"],
                    "components": {
                        "graph": round(row["graph"], 4),
                        "behavior": round(row["behavior"], 4),
                        "over_grant": round(row["over_grant"], 4),
                    },
                }
                for row in _risk_rows(session, run)
            ]
        )


@router.get("/api/principals/{principal_id}")
def api_principal(principal_id: int):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        principal = session.get(Principal, principal_id)
        if principal is None:
            raise HTTPException(status_code=404, detail="principal not found")
        snapshot = load_snapshot(session)
        alerts = [
            _alert_row(a)
            for a in session.scalars(
                select(Alert).where(
                    Alert.run_id == run.id, Alert.principal_arn == principal.arn
                )
            )
        ]
        paths = [
            p
            for p in _escalation_paths_from_alerts(session, run.id)
            if p.get("source_arn") == principal.arn
        ]
        return {
            "arn": principal.arn,
            "name": principal.name,
            "kind": principal.kind,
            "risk": _risk_for(session, run, principal.arn),
            "effective_actions": sorted(snapshot.effective_actions(principal.arn)),
            "escalation_paths": paths,
            "alerts": [
                {
                    "id": a["id"],
                    "kind": a["kind"],
                    "severity": a["severity"],
                    "score": a["score"],
                    "title": a["title"],
                }
                for a in alerts
            ],
        }


@router.get("/api/alerts")
def api_alerts(
    kind: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        stmt = select(Alert).where(Alert.run_id == run.id)
        if kind:
            stmt = stmt.where(Alert.kind == kind)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        rows = session.scalars(stmt.order_by(Alert.ts.desc()).limit(limit)).all()
        return JSONResponse(
            [
                {
                    "id": a.id,
                    "kind": a.kind,
                    "ts": a.ts.isoformat(),
                    "principal": a.principal_name,
                    "principal_arn": a.principal_arn,
                    "severity": a.severity,
                    "score": a.score,
                    "title": a.title,
                    "summary": a.summary,
                    "incident_id": a.incident_id,
                    "status": a.status,
                }
                for a in rows
            ]
        )


@router.get("/api/incidents")
def api_incidents():
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        return JSONResponse(
            [
                {
                    "id": i.id,
                    "title": i.title,
                    "severity": i.severity,
                    "risk_score": i.risk_score,
                    "principal": i.principal_name,
                    "opened_at": i.opened_at.isoformat(),
                    "probable_cause": i.probable_cause,
                    "technique": i.technique,
                }
                for i in run_incidents(session, run.id)
            ]
        )


@router.get("/api/incidents/{incident_id}")
def api_incident(incident_id: int):
    with session_scope() as session:
        incident = session.get(Incident, incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        alerts = session.scalars(
            select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.ts)
        ).all()
        actions = session.scalars(
            select(RemediationAction).where(RemediationAction.incident_id == incident.id)
        ).all()
        return {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "principal": incident.principal_name,
            "principal_arn": incident.principal_arn,
            "opened_at": incident.opened_at.isoformat(),
            "probable_cause": incident.probable_cause,
            "technique": incident.technique,
            "evidence": incident.evidence,
            "timeline": incident.timeline,
            "alerts": [
                {
                    "id": a.id,
                    "kind": a.kind,
                    "ts": a.ts.isoformat(),
                    "severity": a.severity,
                    "title": a.title,
                    "explanation": a.explanation,
                }
                for a in alerts
            ],
            "remediation": [
                {
                    "id": a.id,
                    "runbook": a.runbook,
                    "action": a.action_type,
                    "status": a.status,
                    "risk_class": a.risk_class,
                    "blast_radius": a.blast_radius,
                    "requires_approval": a.requires_approval,
                }
                for a in actions
            ],
        }


@router.get("/api/graph")
def api_graph(principal: int | None = None):
    with session_scope() as session:
        run = latest_run(session) or ensure_analysis(session)
        snapshot = load_snapshot(session)
        risk_map = {
            snapshot_row.principal_arn: snapshot_row.composite
            for snapshot_row in session.scalars(
                select(RiskSnapshot).where(RiskSnapshot.run_id == run.id)
            )
        }
        focus_arn = None
        if principal:
            row = session.get(Principal, principal)
            focus_arn = row.arn if row else None
        view = render_graph(
            snapshot, _escalation_paths_from_alerts(session, run.id), risk_map, focus_arn
        )
        return {
            "nodes": view.node_count,
            "edges": view.edge_count,
            "svg": view.svg,
            "escalation_paths": _escalation_paths_from_alerts(session, run.id),
        }


@router.get("/api/evaluation")
def api_evaluation(run_id: int | None = None):
    with session_scope() as session:
        return JSONResponse(evaluate(session, run_id))


@router.get("/api/remediation")
def api_remediation():
    with session_scope() as session:
        actions = session.scalars(
            select(RemediationAction).order_by(RemediationAction.created_at.desc())
        ).all()
        return JSONResponse(
            [
                {
                    "id": a.id,
                    "incident_id": a.incident_id,
                    "principal": a.principal_arn.split("/")[-1],
                    "runbook": a.runbook,
                    "action": a.action_type,
                    "title": a.title,
                    "status": a.status,
                    "risk_class": a.risk_class,
                    "requires_approval": a.requires_approval,
                    "blast_radius": a.blast_radius,
                    "params": a.params,
                    "dry_run": a.dry_run_result,
                    "result": a.result,
                    "approver": a.approver,
                }
                for a in actions
            ]
        )


@router.post("/api/remediation/{action_id}/{verb}")
def api_remediation_action(
    action_id: int, verb: str, actor: str = Form(default=""), note: str = Form(default="")
):
    actor = actor.strip() or settings.default_actor
    try:
        with session_scope() as session:
            if verb == "dry-run":
                result = dry_run(session, action_id, actor)
                return {"action_id": action_id, "dry_run": result}
            if verb == "approve":
                action = approve(session, action_id, actor, note)
            elif verb == "reject":
                action = reject(session, action_id, actor, note)
            elif verb == "execute":
                action = execute(session, action_id, actor)
            elif verb == "rollback":
                action = rollback(session, action_id, actor)
            else:
                raise HTTPException(status_code=400, detail="unknown verb")
            return {
                "action_id": action.id,
                "status": action.status,
                "approver": action.approver,
                "result": action.result,
                "dry_run": action.dry_run_result,
            }
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (ValueError, LookupError, RuntimeError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get("/api/runs")
def api_runs():
    with session_scope() as session:
        runs = session.scalars(select(AnalysisRun).order_by(AnalysisRun.id.desc()).limit(20)).all()
        return [
            {
                "id": run.id,
                "started_at": run.started_at.isoformat(),
                "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                "stats": run.stats,
                "parameters": run.parameters,
            }
            for run in runs
        ]
