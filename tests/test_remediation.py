"""Remediation runbooks: approval gate, blast radius, execution, rollback, audit."""

from __future__ import annotations

import pytest

from iamshield import remediation
from iamshield.models import RemediationAction
from iamshield.remediation import approve, audit_trail, dry_run, execute, reject, rollback


def test_proposals_carry_blast_radius_and_risk_class(session, proposals):
    assert proposals
    for action in proposals:
        assert action.runbook
        assert action.action_type
        assert action.risk_class in ("low", "medium", "high", "critical")
        assert action.blast_radius >= 0


def test_dry_run_reports_effect_without_mutating(session, proposals):
    action = proposals[0]
    status_before = action.status
    result = dry_run(session, action.id, actor="pytest@acme.example")
    session.refresh(action)
    assert result["dry_run"] is True
    assert result["predicted_effect"]
    assert action.status == status_before
    assert any(row.event == "dry_run" for row in audit_trail(session, action.id))


def test_execute_without_approval_is_refused(session, proposals):
    target = next(a for a in proposals if a.status == "proposed")
    with pytest.raises(PermissionError):
        execute(session, target.id, actor="pytest@acme.example")
    session.rollback()
    session.refresh(target)
    assert target.status == "proposed"


def test_approved_action_executes_and_rolls_back(session, proposals):
    target = next(a for a in proposals if a.status == "proposed")
    approve(session, target.id, actor="ciso@acme.example", note="approved by test")
    session.commit()
    executed = execute(session, target.id, actor="pytest@acme.example")
    session.commit()
    assert executed.status == "executed"
    assert executed.result
    events = [row.event for row in audit_trail(session, target.id)]
    assert events[0] == "proposed"
    assert events.index("approved") < events.index("executed")

    rolled = rollback(session, target.id, actor="pytest@acme.example")
    session.commit()
    assert rolled.status == "rolled_back"
    assert [row.event for row in audit_trail(session, target.id)][-1] == "rolled_back"


def test_rejected_action_cannot_execute(session, proposals):
    target = next(a for a in proposals if a.status == "proposed")
    reject(session, target.id, actor="ciso@acme.example", reason="not this window")
    session.commit()
    with pytest.raises(ValueError):
        execute(session, target.id, actor="pytest@acme.example")
    session.rollback()


def test_blast_radius_limit_blocks_large_change(session, proposals):
    target = next(a for a in proposals if a.status == "proposed")
    original = target.blast_radius
    target.blast_radius = 999
    session.commit()
    approve(session, target.id, actor="ciso@acme.example")
    session.commit()
    with pytest.raises((PermissionError, RuntimeError)):
        execute(session, target.id, actor="pytest@acme.example")
    session.rollback()
    target = session.get(RemediationAction, target.id)
    target.blast_radius = original
    session.commit()


def test_runbook_registry_is_bounded():
    assert set(remediation.RUNBOOKS) == {
        "narrow_policy",
        "detach_policy",
        "add_boundary",
        "narrow_trust",
        "quarantine_principal",
    }


def test_audit_trail_is_append_only_and_ordered(session, proposals):
    rows = audit_trail(session, proposals[0].id)
    stamps = [row.ts for row in rows]
    assert stamps == sorted(stamps)
    assert rows
