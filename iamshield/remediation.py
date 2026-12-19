"""Runbook-driven remediation with dry-run, blast-radius limits and approval.

Every proposed action is a runbook step with typed parameters. Nothing is
applied by the analysis pipeline: proposals are created, a dry-run predicts the
effect on effective permissions and escalation paths by re-running the graph on
a simulated snapshot, and execution requires an explicit approval (or the
low-risk auto-approval policy, which is off by default). Every transition writes
an append-only audit row.

Execution targets the local shadow inventory. A production deployment would
swap ``apply_change`` for scoped AWS API calls behind the same interface; the
approval, blast-radius and audit controls do not change.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .analysis.graph import detect_escalation_paths
from .config import settings
from .models import (
    Attachment,
    Incident,
    Policy,
    Principal,
    RemediationAction,
    RemediationAudit,
    ShadowChange,
)
from .permissions import Snapshot, apply_change, load_snapshot


@dataclass(frozen=True)
class Runbook:
    id: str
    title: str
    description: str
    risk_class: str  # low | medium | high
    params: tuple[str, ...] = ()
    destructive: bool = False


RUNBOOKS: dict[str, Runbook] = {
    "narrow_policy": Runbook(
        id="narrow_policy",
        title="Remove unused permissions from a policy",
        description=(
            "Delete the listed actions from a customer-managed policy. Reversible: "
            "the removed statement actions are recorded and the change can be rolled back."
        ),
        risk_class="medium",
        params=("policy_arn", "remove_actions"),
    ),
    "detach_policy": Runbook(
        id="detach_policy",
        title="Detach a policy from a principal",
        description="Remove a policy attachment from a single identity.",
        risk_class="medium",
        params=("principal_arn", "policy_arn"),
    ),
    "add_boundary": Runbook(
        id="add_boundary",
        title="Attach a permissions boundary",
        description="Attach a permissions boundary to cap the maximum effective permissions.",
        risk_class="medium",
        params=("principal_arn", "policy_arn"),
    ),
    "narrow_trust": Runbook(
        id="narrow_trust",
        title="Narrow a role trust policy",
        description="Remove a principal from a role's assume-role trust policy, breaking a chain.",
        risk_class="high",
        params=("role_arn", "remove_principal"),
    ),
    "quarantine_principal": Runbook(
        id="quarantine_principal",
        title="Quarantine a compromised identity",
        description=(
            "Disable the identity in the shadow inventory: its permissions no longer "
            "evaluate. Destructive and high blast radius; requires approval."
        ),
        risk_class="high",
        params=("principal_arn",),
        destructive=True,
    ),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _audit(session: Session, action: RemediationAction, event: str, actor: str, detail: dict) -> None:
    session.add(
        RemediationAudit(
            action_id=action.id,
            event=event,
            actor=actor,
            detail=detail,
            ts=datetime.utcnow(),
        )
    )


def _snapshot(session: Session) -> Snapshot:
    return load_snapshot(session)


def policies_granting(snapshot: Snapshot, principal_arn: str, action: str, resource: str | None) -> list[str]:
    principal = snapshot.principals.get(principal_arn)
    if principal is None:
        return []
    matches = []
    for policy_arn in principal.identity_policies:
        policy = snapshot.policies.get(policy_arn)
        if policy and policy.allows(action, resource):
            matches.append(policy_arn)
    return matches


def _blast_radius(session: Session, action_type: str, params: dict) -> tuple[int, dict]:
    snapshot = _snapshot(session)
    if action_type == "narrow_policy":
        policy_arn = params.get("policy_arn")
        principals = [
            p for p in snapshot.principals.values() if policy_arn in p.identity_policies
        ]
        return len(principals), {
            "principals": [p.name for p in principals],
            "actions_removed": len(params.get("remove_actions", [])),
        }
    if action_type == "detach_policy":
        return 1, {"principals": [params.get("principal_arn", "").split("/")[-1]]}
    if action_type == "add_boundary":
        return 1, {"principals": [params.get("principal_arn", "").split("/")[-1]]}
    if action_type == "narrow_trust":
        return 1, {"roles": [params.get("role_arn", "").split("/")[-1]]}
    if action_type == "quarantine_principal":
        principal = snapshot.principals.get(params.get("principal_arn", ""))
        reachable = 0
        if principal:
            reachable = len(
                [
                    edge
                    for edge in detect_escalation_paths(snapshot)
                    if edge.source_arn == principal.arn
                ]
            )
        return 1, {
            "principals": [principal.name if principal else params.get("principal_arn")],
            "known_escalation_paths": reachable,
        }
    return 0, {}


def _change_for(action_type: str, params: dict) -> dict:
    if action_type == "narrow_policy":
        return {
            "type": "narrow_policy",
            "policy_arn": params["policy_arn"],
            "remove_actions": list(params.get("remove_actions", [])),
        }
    if action_type == "detach_policy":
        return {
            "type": "detach_policy",
            "principal_arn": params["principal_arn"],
            "policy_arn": params["policy_arn"],
        }
    if action_type == "add_boundary":
        return {
            "type": "add_boundary",
            "principal_arn": params["principal_arn"],
            "policy_arn": params["policy_arn"],
        }
    if action_type == "narrow_trust":
        return {
            "type": "narrow_trust",
            "role_arn": params["role_arn"],
            "remove_principal": params["remove_principal"],
        }
    if action_type == "quarantine_principal":
        return {"type": "disable_principal", "principal_arn": params["principal_arn"]}
    raise ValueError(f"unsupported action type: {action_type}")


def _principal_state(snapshot: Snapshot, principal_arn: str) -> dict:
    paths = [p for p in detect_escalation_paths(snapshot) if p.source_arn == principal_arn]
    admin = [p for p in paths if p.target_kind == "admin_principal"]
    jewels = [p for p in paths if p.target_kind == "crown_jewel"]
    return {
        "escalation_paths": len(paths),
        "admin_paths": len(admin),
        "crown_jewel_paths": len(jewels),
        "max_path_score": round(max((p.score for p in paths), default=0.0), 4),
        "paths": [p.to_dict() for p in paths],
        "effective_actions": len(snapshot.effective_actions(principal_arn)),
    }


# ---------------------------------------------------------------------------
# Proposals
# ---------------------------------------------------------------------------


def propose_for_incident(
    session: Session,
    incident: Incident,
    run_id: int | None,
) -> list[RemediationAction]:
    """Create runbook proposals from an incident's evidence. Idempotent."""
    snapshot = _snapshot(session)
    evidence = incident.evidence or {}
    path = evidence.get("escalation_path")
    over_grant = evidence.get("over_grant")
    principal_arn = incident.principal_arn
    candidates: list[tuple[str, str, dict, str, str]] = []  # type, title, params, rationale, risk

    if path:
        steps = path.get("steps", [])
        for step in steps:
            kind = step.get("kind")
            action = (step.get("action") or "").lower()
            if kind in ("modify", "update_trust") and action:
                policy_arn = step.get("policy_arn")
                if not policy_arn:
                    granting = policies_granting(
                        snapshot, principal_arn, action, step.get("target")
                    )
                    policy_arn = granting[0] if granting else None
                if policy_arn:
                    policy_name = snapshot.policies[policy_arn].name if policy_arn in snapshot.policies else policy_arn
                    candidates.append(
                        (
                            "narrow_policy",
                            f"Remove {step.get('action')} from {policy_name}",
                            {"policy_arn": policy_arn, "remove_actions": [step.get("action")]},
                            (
                                f"Breaks the escalation step {step.get('detail', action)}. "
                                f"The action is the primitive that lets {incident.principal_name} "
                                f"raise its own or a role's privileges."
                            ),
                            "high" if step.get("kind") == "modify" else "medium",
                        )
                    )
                    break
            if kind == "passrole":
                granting = policies_granting(snapshot, principal_arn, "iam:PassRole", step.get("target"))
                if granting:
                    policy_arn = granting[0]
                    policy_name = snapshot.policies[policy_arn].name if policy_arn in snapshot.policies else policy_arn
                    candidates.append(
                        (
                            "narrow_policy",
                            f"Remove iam:PassRole from {policy_name}",
                            {"policy_arn": policy_arn, "remove_actions": ["iam:PassRole"]},
                            (
                                f"{incident.principal_name} can pass the administrator role "
                                f"{step.get('target', '').split('/')[-1]} to compute it controls. "
                                f"Removing PassRole breaks that path; use a scoped deploy role instead."
                            ),
                            "high",
                        )
                    )
                    break
            if kind == "assume" and step.get("target"):
                candidates.append(
                    (
                        "narrow_trust",
                        f"Remove {incident.principal_name} from {step.get('target', '').split('/')[-1]} trust policy",
                        {"role_arn": step["target"], "remove_principal": principal_arn},
                        (
                            f"The chain {incident.principal_name} -> {step['target'].split('/')[-1]} "
                            f"is allowed by the role trust policy. Removing the principal breaks the chain."
                        ),
                        "high",
                    )
                )
                break

    if not path and "source_novelty" in evidence.get("signals", []):
        candidates.append(
            (
                "quarantine_principal",
                f"Quarantine {incident.principal_name}",
                {"principal_arn": principal_arn},
                (
                    "Behavioural evidence (new source, novel privileged actions) indicates the "
                    "credentials are compromised. Disabling the identity stops further use while "
                    "the owner re-establishes credentials. Destructive: requires approval."
                ),
                "high",
            )
        )

    if over_grant:
        unused = [
            item["action"]
            for item in over_grant.get("unused", [])
            if item.get("tier") in ("critical", "high")
        ][:10]
        if unused:
            principal = snapshot.principals.get(principal_arn)
            policy_arns = principal.identity_policies if principal else []
            candidates.append(
                (
                    "narrow_policy",
                    f"Reclaim {len(unused)} unused permission(s) from {incident.principal_name}",
                    (
                        {"policy_arn": policy_arns[0], "remove_actions": unused}
                        if policy_arns
                        else {}
                    ),
                    (
                        "Residual over-granted permissions (granted, never exercised in the "
                        "baseline window): " + ", ".join(unused[:5])
                    ),
                    "medium",
                )
            )

    created: list[RemediationAction] = []
    for action_type, title, params, rationale, risk in candidates:
        runbook = RUNBOOKS[action_type]
        if not params:
            continue
        existing = session.scalar(
            select(func.count())
            .select_from(RemediationAction)
            .where(
                RemediationAction.incident_id == incident.id,
                RemediationAction.action_type == action_type,
                RemediationAction.title == title,
            )
        )
        if existing:
            continue
        blast, blast_detail = _blast_radius(session, action_type, params)
        action = RemediationAction(
            run_id=run_id,
            incident_id=incident.id,
            principal_arn=principal_arn,
            runbook=runbook.id,
            action_type=action_type,
            title=title,
            rationale=rationale,
            params=params,
            risk_class=risk if risk in ("low", "medium", "high") else runbook.risk_class,
            requires_approval=True,
            blast_radius=blast,
            blast_radius_detail=blast_detail,
            status="proposed",
            created_at=datetime.utcnow(),
        )
        session.add(action)
        session.flush()
        _audit(
            session,
            action,
            "proposed",
            "system",
            {
                "runbook": runbook.id,
                "params": params,
                "blast_radius": blast,
                "blast_radius_detail": blast_detail,
                "requires_approval": True,
            },
        )
        created.append(action)
    return created


# ---------------------------------------------------------------------------
# Dry run, approval, execution, rollback
# ---------------------------------------------------------------------------


def _load_action(session: Session, action_id: int) -> RemediationAction:
    action = session.get(RemediationAction, action_id)
    if action is None:
        raise LookupError(f"remediation action {action_id} not found")
    return action


def dry_run(session: Session, action_id: int, actor: str | None = None) -> dict:
    action = _load_action(session, action_id)
    actor = actor or settings.default_actor
    snapshot = _snapshot(session)
    before = _principal_state(snapshot, action.principal_arn)
    change = _change_for(action.action_type, action.params)
    apply_change(snapshot, change)
    after = _principal_state(snapshot, action.principal_arn)

    removed_actions = sorted(
        set()
        if action.action_type != "narrow_policy"
        else {a.lower() for a in action.params.get("remove_actions", [])}
    )
    blast, blast_detail = _blast_radius(session, action.action_type, action.params)
    result = {
        "dry_run": True,
        "action_id": action.id,
        "action_type": action.action_type,
        "change": change,
        "before": {k: v for k, v in before.items() if k != "paths"},
        "after": {k: v for k, v in after.items() if k != "paths"},
        "escalation_paths_removed": max(0, before["escalation_paths"] - after["escalation_paths"]),
        "admin_paths_removed": max(0, before["admin_paths"] - after["admin_paths"]),
        "crown_jewel_paths_removed": max(0, before["crown_jewel_paths"] - after["crown_jewel_paths"]),
        "effective_actions_removed": max(0, before["effective_actions"] - after["effective_actions"]),
        "remove_actions": removed_actions,
        "blast_radius": blast,
        "blast_radius_detail": blast_detail,
        "within_blast_radius_limit": blast <= settings.max_blast_radius,
        "predicted_effect": (
            f"Removes {max(0, before['effective_actions'] - after['effective_actions'])} effective "
            f"action(s) and {max(0, before['escalation_paths'] - after['escalation_paths'])} "
            f"escalation path(s); {blast} principal(s) affected."
        ),
        "executed_at": None,
    }
    action.dry_run_result = result
    action.dry_run_at = datetime.utcnow()
    action.blast_radius = blast
    action.blast_radius_detail = blast_detail
    _audit(session, action, "dry_run", actor, result)
    session.flush()
    return result


def approve(session: Session, action_id: int, actor: str, note: str = "") -> RemediationAction:
    action = _load_action(session, action_id)
    if action.status not in ("proposed", "dry_run"):
        raise ValueError(f"cannot approve an action in status '{action.status}'")
    action.status = "approved"
    action.approver = actor
    action.approved_at = datetime.utcnow()
    _audit(session, action, "approved", actor, {"note": note})
    session.flush()
    return action


def reject(session: Session, action_id: int, actor: str, reason: str = "") -> RemediationAction:
    action = _load_action(session, action_id)
    if action.status in ("executed", "rolled_back"):
        raise ValueError(f"cannot reject an executed action ({action.status})")
    action.status = "rejected"
    _audit(session, action, "rejected", actor, {"reason": reason})
    session.flush()
    return action


def execute(session: Session, action_id: int, actor: str | None = None) -> RemediationAction:
    action = _load_action(session, action_id)
    actor = actor or settings.default_actor
    if action.status == "executed":
        raise ValueError("action already executed")
    if action.status not in ("approved", "proposed"):
        raise ValueError(f"action must be approved before execution (status '{action.status}')")
    if action.status == "proposed":
        auto = (
            settings.auto_approve_low_risk
            and action.risk_class == "low"
            and action.blast_radius <= 3
        )
        if not auto:
            raise PermissionError(
                "approval required: destructive or high-impact remediation cannot auto-execute"
            )
        action.approver = "auto-policy"
        action.approved_at = datetime.utcnow()
        _audit(session, action, "auto_approved", "auto-policy", {})
    if action.blast_radius > settings.max_blast_radius:
        raise PermissionError(
            f"blast radius {action.blast_radius} exceeds the configured limit "
            f"{settings.max_blast_radius}"
        )
    hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent = session.scalar(
        select(func.count())
        .select_from(RemediationAction)
        .where(
            RemediationAction.status == "executed",
            RemediationAction.executed_at >= hour_ago,
        )
    )
    if (recent or 0) >= settings.max_actions_per_hour:
        raise RuntimeError(
            f"rate limit hit: {recent} remediation actions executed in the last hour "
            f"(limit {settings.max_actions_per_hour})"
        )

    change = _change_for(action.action_type, action.params)
    shadow = ShadowChange(
        action_id=action.id, change=change, applied_at=datetime.utcnow()
    )
    session.add(shadow)
    session.flush()

    snapshot = _snapshot(session)
    after = _principal_state(snapshot, action.principal_arn)
    action.status = "executed"
    action.executed_at = datetime.utcnow()
    action.result = {
        "shadow_change_id": shadow.id,
        "change": change,
        "post_state": {k: v for k, v in after.items() if k != "paths"},
        "executed_against": settings.aws_backend,
        "rollback_available": True,
    }
    action.rollback = {"shadow_change_id": shadow.id, "revert": "reverted_at"}
    _audit(session, action, "executed", actor, action.result)
    session.flush()
    return action


def rollback(session: Session, action_id: int, actor: str | None = None) -> RemediationAction:
    action = _load_action(session, action_id)
    actor = actor or settings.default_actor
    if action.status != "executed":
        raise ValueError(f"only executed actions can be rolled back (status '{action.status}')")
    shadow = session.scalar(
        select(ShadowChange).where(
            ShadowChange.action_id == action.id, ShadowChange.reverted_at.is_(None)
        )
    )
    if shadow is None:
        raise LookupError("no active shadow change found for this action")
    shadow.reverted_at = datetime.utcnow()
    action.status = "rolled_back"
    action.result = {**(action.result or {}), "rolled_back": True}
    _audit(
        session,
        action,
        "rolled_back",
        actor,
        {"shadow_change_id": shadow.id, "change": shadow.change},
    )
    session.flush()
    return action


def audit_trail(session: Session, action_id: int) -> list[RemediationAudit]:
    return list(
        session.scalars(
            select(RemediationAudit)
            .where(RemediationAudit.action_id == action_id)
            .order_by(RemediationAudit.ts)
        )
    )
