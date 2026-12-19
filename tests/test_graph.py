"""Graph analysis: escalation paths, over-grants and conflicting controls on the fixture."""

from __future__ import annotations

from iamshield.analysis.graph import (
    analyse_static,
    detect_conflicts,
    detect_escalation_paths,
    detect_over_grants,
)
from iamshield.permissions import load_snapshot, used_actions


def test_escalation_paths_reach_admin(session):
    snapshot = load_snapshot(session, include_shadow=False)
    paths = detect_escalation_paths(snapshot)
    assert paths
    assert any(path.target_kind == "admin_principal" for path in paths)
    for path in paths:
        assert path.source_arn != path.target_arn or path.steps
        assert 0 <= path.score <= 1
        assert path.steps


def test_contractor_has_self_escalation_to_admin(session):
    snapshot = load_snapshot(session, include_shadow=False)
    paths = detect_escalation_paths(snapshot)
    source = "arn:aws:iam::111122223333:user/mallory.contractor"
    mine = [path for path in paths if path.source_arn == source]
    assert mine
    assert any(path.target_kind == "admin_principal" for path in mine)
    assert any(
        "attachuserpolicy" in step.action.lower()
        for path in mine
        for step in path.steps
    )


def test_over_grants_compare_granted_against_used(session):
    snapshot = load_snapshot(session, include_shadow=False)
    used = {arn: used_actions(session, arn) for arn in snapshot.principals}
    findings = detect_over_grants(snapshot, used)
    assert findings
    for finding in findings:
        assert finding.principal_arn in snapshot.principals
        assert finding.unused
        assert 0 <= finding.residual_ratio <= 1


def test_conflicts_surface_shadowed_grants(session):
    snapshot = load_snapshot(session, include_shadow=False)
    conflicts = detect_conflicts(snapshot)
    assert conflicts
    assert all(conflict.subject for conflict in conflicts)


def test_static_analysis_bundle_is_consistent(session):
    snapshot = load_snapshot(session, include_shadow=False)
    used = {arn: used_actions(session, arn) for arn in snapshot.principals}
    static = analyse_static(snapshot, used)
    assert static.escalation_paths
    assert static.over_grants
    payload = static.graph_payload()
    assert payload["nodes"]
    assert payload["edges"]
