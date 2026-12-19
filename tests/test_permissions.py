"""Policy model: action catalog, effective permissions, boundaries and change application."""

from __future__ import annotations

from iamshield.permissions import ACTION_CATALOG, apply_change, load_snapshot, used_actions


def test_action_catalog_keys_are_lowercase():
    assert ACTION_CATALOG
    assert all(key == key.lower() for key in ACTION_CATALOG)


def test_contractor_effective_actions_include_escalation_primitive(session):
    snapshot = load_snapshot(session, include_shadow=False)
    arn = "arn:aws:iam::111122223333:user/mallory.contractor"
    actions = snapshot.effective_actions(arn)
    assert "iam:attachuserpolicy" in actions
    assert actions["iam:attachuserpolicy"] == "critical"


def test_boundary_limits_effective_permissions(session):
    snapshot = load_snapshot(session, include_shadow=False)
    blocked = {
        principal.arn: snapshot.boundary_conflicts(principal)
        for principal in snapshot.principals.values()
    }
    blocked = {arn: rows for arn, rows in blocked.items() if rows}
    assert blocked, "fixture has a principal whose boundary blocks a sensitive grant"
    arn, rows = next(iter(blocked.items()))
    assert all(row["tier"] in ("critical", "high") for row in rows)
    assert snapshot.principals[arn].boundary_policies


def test_used_actions_only_returns_observed_events(session):
    arn = "arn:aws:iam::111122223333:user/mallory.contractor"
    used = used_actions(session, arn)
    assert used
    assert all(action == action.lower() for action in used)
    assert "iam:attachuserpolicy" in used


def test_apply_change_removes_granted_action(session):
    snapshot = load_snapshot(session, include_shadow=False)
    arn = "arn:aws:iam::111122223333:user/mallory.contractor"
    before = snapshot.effective_actions(arn)
    assert "iam:attachuserpolicy" in before
    policy_arn = snapshot.principals[arn].identity_policies[0]
    apply_change(
        snapshot,
        {
            "type": "narrow_policy",
            "policy_arn": policy_arn,
            "principal_arn": arn,
            "remove_actions": ["iam:AttachUserPolicy"],
        },
    )
    after = snapshot.effective_actions(arn)
    assert "iam:attachuserpolicy" not in after
