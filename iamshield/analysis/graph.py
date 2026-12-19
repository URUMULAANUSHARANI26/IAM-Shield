"""Graph-based IAM analysis: privilege-escalation paths, residual over-grants
and conflicting access controls.

The graph is built from effective permissions, not from raw policy text, so
permissions boundaries, explicit denies and role trust policies are respected.
Escalation paths are searched over the privilege-escalation primitives that
matter in AWS IAM (policy attachment, policy versioning, role chaining,
PassRole + compute, access-key creation) rather than over every possible
permission edge.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Iterable

import networkx as nx

from ..permissions import (
    ACTION_CATALOG,
    SENSITIVITY_WEIGHT,
    PolicyView,
    PrincipalView,
    Snapshot,
    action_sensitivity,
)

# Actions a caller can use to take over a user identity.
USER_TAKEOVER_ACTIONS = [
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
]

# Actions a caller can use to take over a role (or widen its trust).
ROLE_TAKEOVER_ACTIONS = [
    "iam:attachrolepolicy",
    "iam:putrolepolicy",
    "iam:updaterolepolicy",
    "iam:updateassumerolepolicy",
]

POLICY_VERSION_ACTIONS = ["iam:createpolicyversion", "iam:setdefaultpolicyversion"]

COMPUTE_ACTIONS = ["lambda:createfunction", "ec2:runinstances", "glue:createdevendpoint"]

ACCESS_PROBES: dict[str, list[str]] = {
    "s3": ["s3:getobject", "s3:putobject", "s3:putbucketpolicy"],
    "dynamodb": ["dynamodb:query", "dynamodb:scan"],
    "secretsmanager": ["secretsmanager:getsecretvalue"],
    "kms": ["kms:decrypt"],
    "rds": ["rds:modifydbinstance"],
    "ec2": ["ec2:rebootinstance"],
}

EDGE_WEIGHTS = {"modify": 0.95, "passrole": 0.9, "update_trust": 0.85, "assume": 0.7}


@dataclass
class EscalationStep:
    kind: str  # assume | passrole | modify | update_trust | access
    action: str
    source: str
    target: str
    detail: str
    policy_arn: str | None = None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "action": self.action,
            "source": self.source,
            "target": self.target,
            "detail": self.detail,
            "policy_arn": self.policy_arn,
        }


@dataclass
class EscalationPath:
    source_arn: str
    source_name: str
    target_arn: str
    target_name: str
    target_kind: str  # admin_principal | crown_jewel
    steps: list[EscalationStep]
    score: float
    explanation: str

    @property
    def depth(self) -> int:
        return len(self.steps)

    def to_dict(self) -> dict:
        return {
            "source_arn": self.source_arn,
            "source_name": self.source_name,
            "target_arn": self.target_arn,
            "target_name": self.target_name,
            "target_kind": self.target_kind,
            "score": round(self.score, 4),
            "explanation": self.explanation,
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass
class OverGrantFinding:
    principal_arn: str
    principal_name: str
    score: float
    residual_ratio: float
    granted_sensitive: int
    unused_sensitive: int
    unused: list[dict] = field(default_factory=list)
    applied: list[dict] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "principal_arn": self.principal_arn,
            "principal_name": self.principal_name,
            "score": round(self.score, 4),
            "residual_ratio": round(self.residual_ratio, 4),
            "granted_sensitive": self.granted_sensitive,
            "unused_sensitive": self.unused_sensitive,
            "unused": self.unused,
            "applied": self.applied,
            "detail": self.detail,
        }


@dataclass
class ConflictFinding:
    kind: str
    subject: str
    subject_name: str
    severity: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "subject_name": self.subject_name,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
        }


# ---------------------------------------------------------------------------
# Snapshot helpers
# ---------------------------------------------------------------------------


def is_admin_policy(policy: PolicyView) -> bool:
    for statement in policy.statements:
        if not statement.is_allow or statement.conditional:
            continue
        actions = {a.lower() for a in statement.actions}
        resources = {r.lower() for r in statement.resources}
        if "*" in actions and "*" in resources:
            return True
    return False


def trust_allows(snapshot: Snapshot, role_arn: str, principal_arn: str) -> tuple[bool, str]:
    role = snapshot.principals.get(role_arn)
    if role is None or not role.trust_policy:
        return False, "no trust policy"
    policy = snapshot.policies.get(role.trust_policy)
    if policy is None:
        return False, "trust policy missing from inventory"
    caller = snapshot.principals.get(principal_arn)
    account_arn = caller.account_arn if caller else ""
    for statement in policy.statements:
        if (
            statement.is_allow
            and statement.matches_action("sts:AssumeRole")
            and statement.matches_principal(principal_arn, account_arn)
        ):
            return True, policy.arn
    return False, "trust policy does not list this principal"


def can(snapshot: Snapshot, principal_arn: str, action: str, resource: str | None = None) -> bool:
    return snapshot.is_allowed(principal_arn, action, resource)


def _first_allowed(snapshot: Snapshot, principal_arn: str, actions: Iterable[str], resource: str) -> str | None:
    for action in actions:
        if can(snapshot, principal_arn, action, resource):
            return action
    return None


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------


def build_iam_graph(snapshot: Snapshot, include_access_edges: bool = True) -> nx.DiGraph:
    graph = nx.DiGraph()
    for principal in snapshot.principals.values():
        graph.add_node(
            principal.arn,
            label=principal.name,
            node_type="principal",
            kind=principal.kind,
            account=principal.account_name,
            is_admin=principal.is_admin,
            disabled=principal.disabled,
        )
    for resource in snapshot.resources.values():
        if not include_access_edges and resource.sensitivity < 4:
            continue
        graph.add_node(
            resource.arn,
            label=resource.name,
            node_type="resource",
            kind=resource.resource_type,
            account=resource.account_name,
            sensitivity=resource.sensitivity,
            crown_jewel=resource.crown_jewel,
        )
    for edge in escalation_edges(snapshot):
        graph.add_edge(
            edge.source,
            edge.target,
            kind=edge.kind,
            action=edge.action,
            label=f"{edge.kind}: {edge.action}",
        )
    if include_access_edges:
        for edge in access_edges(snapshot):
            graph.add_edge(
                edge.source,
                edge.target,
                kind="access",
                action=edge.action,
                label=f"access: {edge.action}",
            )
    return graph


def access_edges(snapshot: Snapshot) -> list[EscalationStep]:
    """Permission edges from principals to sensitive resources."""
    edges: list[EscalationStep] = []
    sensitive_resources = [
        r for r in snapshot.resources.values() if r.sensitivity >= 3
    ]
    for principal in snapshot.principals.values():
        if principal.disabled:
            continue
        for resource in sorted(sensitive_resources, key=lambda r: r.arn):
            probes = ACCESS_PROBES.get(resource.resource_type, [])
            action = _first_allowed(snapshot, principal.arn, probes, resource.arn)
            if action:
                edges.append(
                    EscalationStep(
                        kind="access",
                        action=action,
                        source=principal.arn,
                        target=resource.arn,
                        detail=f"{principal.name} can {action} on {resource.name} (sensitivity {resource.sensitivity})",
                    )
                )
    return edges


def escalation_edges(snapshot: Snapshot) -> list[EscalationStep]:
    """Every primitive edge that moves a caller to a more privileged identity."""
    edges: dict[tuple[str, str, str], EscalationStep] = {}
    principals = list(snapshot.principals.values())
    admin_policies = {
        arn: policy for arn, policy in snapshot.policies.items() if is_admin_policy(policy)
    }

    def add(edge: EscalationStep) -> None:
        key = (edge.source, edge.target, edge.kind)
        if key not in edges or edges[key].detail < edge.detail:
            edges[key] = edge

    for caller in principals:
        if caller.disabled:
            continue
        # 1. Attach/modify policies on another (or the same) identity.
        for target in principals:
            if target.disabled:
                continue
            if target.kind == "user":
                action = _first_allowed(snapshot, caller.arn, USER_TAKEOVER_ACTIONS, target.arn)
                if action:
                    self_grant = caller.arn == target.arn
                    add(
                        EscalationStep(
                            kind="modify",
                            action=action,
                            source=caller.arn,
                            target=target.arn,
                            detail=(
                                f"can {action} on {target.name}: grant any managed policy "
                                f"(including an AdministratorAccess equivalent)"
                                + (" to itself" if self_grant else "")
                            ),
                        )
                    )
            elif target.kind == "role":
                action = _first_allowed(snapshot, caller.arn, ROLE_TAKEOVER_ACTIONS, target.arn)
                if action:
                    add(
                        EscalationStep(
                            kind="update_trust" if "trust" in action else "modify",
                            action=action,
                            source=caller.arn,
                            target=target.arn,
                            detail=f"can {action} on role {target.name}: widen or replace its permissions",
                        )
                    )

        # 2. Rewrite a policy that an administrator relies on.
        for policy_arn, policy in admin_policies.items():
            action = _first_allowed(snapshot, caller.arn, POLICY_VERSION_ACTIONS, policy_arn)
            if not action:
                continue
            holders = [
                p for p in principals if policy_arn in p.identity_policies and p.arn != caller.arn
            ]
            for holder in holders:
                add(
                    EscalationStep(
                        kind="modify",
                        action=action,
                        source=caller.arn,
                        target=holder.arn,
                        detail=(
                            f"can {action} on shared policy {policy.name} that is attached to "
                            f"{holder.name}"
                        ),
                        policy_arn=policy_arn,
                    )
                )

        # 3. PassRole + compute: run code with a more privileged role.
        compute_action = _compute_action(snapshot, caller.arn)
        if compute_action:
            for role in principals:
                if role.kind != "role" or role.arn == caller.arn:
                    continue
                if not can(snapshot, caller.arn, "iam:passrole", role.arn):
                    continue
                add(
                    EscalationStep(
                        kind="passrole",
                        action="iam:PassRole",
                        source=caller.arn,
                        target=role.arn,
                        detail=(
                            f"can iam:PassRole {role.name} together with {compute_action}: "
                            f"run attacker code with {role.name}'s permissions"
                        ),
                    )
                )

        # 4. Assume-role chaining where the trust policy allows the caller.
        for role in principals:
            if role.kind != "role" or role.arn == caller.arn:
                continue
            allowed, _ = trust_allows(snapshot, role.arn, caller.arn)
            if allowed and can(snapshot, caller.arn, "sts:assumerole", role.arn):
                add(
                    EscalationStep(
                        kind="assume",
                        action="sts:AssumeRole",
                        source=caller.arn,
                        target=role.arn,
                        detail=f"can assume {role.name}; its trust policy lists {caller.name}",
                    )
                )

    return sorted(edges.values(), key=lambda e: (e.source, e.target, e.kind))


def _adjacency(edges: list[EscalationStep]) -> dict[str, list[EscalationStep]]:
    adjacency: dict[str, list[EscalationStep]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source, []).append(edge)
    for value in adjacency.values():
        value.sort(key=lambda e: (-EDGE_WEIGHTS.get(e.kind, 0.5), e.target))
    return adjacency


def _bfs(
    adjacency: dict[str, list[EscalationStep]], start: str, max_depth: int
) -> tuple[dict[str, list[EscalationStep]], dict[str, int]]:
    parents: dict[str, list[EscalationStep]] = {}
    depth = {start: 0}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if depth[node] >= max_depth:
            continue
        for edge in adjacency.get(node, []):
            if edge.target in depth:
                continue
            depth[edge.target] = depth[node] + 1
            parents[edge.target] = [edge]
            queue.append(edge.target)
    return parents, depth


def _score_path(steps: list[EscalationStep], target_weight: float) -> float:
    escalation_weights = [EDGE_WEIGHTS.get(s.kind, 0.5) for s in steps if s.kind != "access"]
    depth_penalty = 0.94 ** max(len(steps) - 1, 0)
    if not escalation_weights:
        # Direct access to a sensitive resource is a data-exposure risk, but it
        # is not privilege escalation: score it lower than any escalation path.
        return round(min(0.75, (0.3 + 0.2 * target_weight) * depth_penalty), 4)
    base = 1.0
    for weight in escalation_weights:
        base *= weight
    terminal = 0.85 if steps[-1].kind == "access" else 1.0
    return round(min(0.99, base * depth_penalty * terminal * (0.7 + 0.3 * target_weight)), 4)


def _compute_action(snapshot: Snapshot, principal_arn: str) -> str | None:
    probes = [
        "*",
        "arn:aws:lambda:us-east-1:111122223333:function:probe",
        "arn:aws:ec2:us-east-1:111122223333:instance/i-probe",
    ]
    for action in COMPUTE_ACTIONS:
        for resource in probes:
            if can(snapshot, principal_arn, action, resource):
                return action
    return None


def detect_escalation_paths(snapshot: Snapshot, max_depth: int = 4) -> list[EscalationPath]:
    edges = escalation_edges(snapshot)
    adjacency = _adjacency(edges)
    access = {(e.source, e.target): e for e in access_edges(snapshot)}
    crown_jewels = {r.arn: r for r in snapshot.resources.values() if r.crown_jewel}

    findings: list[EscalationPath] = []
    seen: set[tuple[str, str]] = set()
    for principal in sorted(snapshot.principals.values(), key=lambda p: p.arn):
        if principal.disabled or principal.is_admin:
            continue
        parents, depth = _bfs(adjacency, principal.arn, max_depth)
        self_granted = any(
            edge.target == principal.arn and edge.kind == "modify"
            for edge in adjacency.get(principal.arn, [])
        )
        candidates: list[tuple[str, str, list[EscalationStep]]] = []

        # A self-granted administrator is itself the target.
        if self_granted:
            edge = next(
                e for e in adjacency[principal.arn] if e.target == principal.arn and e.kind == "modify"
            )
            candidates.append((principal.arn, "admin_principal", [edge]))

        for node, node_depth in depth.items():
            if node_depth == 0:
                continue
            target = snapshot.principals.get(node)
            if target and target.is_admin:
                steps: list[EscalationStep] = []
                cursor = node
                while cursor != principal.arn:
                    parent = parents.get(cursor)
                    if not parent:
                        steps = []
                        break
                    steps.insert(0, parent[0])
                    cursor = parent[0].source
                if steps:
                    candidates.append((node, "admin_principal", steps))

        # The caller (or an admin they can become) can read a crown-jewel resource.
        reachable = [principal.arn] + [n for n in depth if n in snapshot.principals]
        for resource_arn, resource in crown_jewels.items():
            for node in reachable:
                access_edge = access.get((node, resource_arn))
                if not access_edge:
                    continue
                prefix: list[EscalationStep] = []
                if node != principal.arn:
                    cursor = node
                    while cursor != principal.arn:
                        parent = parents.get(cursor)
                        if not parent:
                            prefix = []
                            break
                        prefix.insert(0, parent[0])
                        cursor = parent[0].source
                    if not prefix:
                        continue
                steps = prefix + [access_edge]
                candidates.append((resource_arn, "crown_jewel", steps))
                break

        best_per_target: dict[str, tuple[list[EscalationStep], float]] = {}
        for target_arn, target_kind, steps in candidates:
            if not steps:
                continue
            if target_kind == "crown_jewel":
                resource = snapshot.resources.get(target_arn)
                target_weight = (resource.sensitivity / 5) if resource else 0.6
            else:
                target_weight = 1.0
            score = _score_path(steps, target_weight)
            key = target_arn
            if key not in best_per_target or score > best_per_target[key][1]:
                best_per_target[key] = (steps, score)

        for target_arn, (steps, score) in sorted(
            best_per_target.items(), key=lambda item: -item[1][1]
        ):
            dedupe = (principal.arn, target_arn)
            if dedupe in seen:
                continue
            seen.add(dedupe)
            target_kind = (
                "crown_jewel"
                if target_arn in snapshot.resources
                else "admin_principal"
            )
            target_name = node_name(snapshot, target_arn)
            explanation = _explain_path(snapshot, principal, steps, target_name, target_kind)
            findings.append(
                EscalationPath(
                    source_arn=principal.arn,
                    source_name=principal.name,
                    target_arn=target_arn,
                    target_name=target_name,
                    target_kind=target_kind,
                    steps=steps,
                    score=score,
                    explanation=explanation,
                )
            )
    findings.sort(key=lambda f: (-f.score, f.source_arn))
    # Keep one administrator path and the two most valuable crown-jewel paths
    # per source: more than that is repetition, not new information.
    by_source: dict[str, list[EscalationPath]] = {}
    for finding in findings:
        by_source.setdefault(finding.source_arn, []).append(finding)
    trimmed: list[EscalationPath] = []
    for source_findings in by_source.values():
        admins = [f for f in source_findings if f.target_kind == "admin_principal"][:1]
        jewels = [f for f in source_findings if f.target_kind == "crown_jewel"][:2]
        trimmed.extend(admins + jewels)
    trimmed.sort(key=lambda f: (-f.score, f.source_arn, f.target_arn))
    return trimmed


def node_name(snapshot: Snapshot, arn: str) -> str:
    principal = snapshot.principals.get(arn)
    if principal:
        return principal.name
    resource = snapshot.resources.get(arn)
    if resource:
        return resource.name
    return arn


def _explain_path(
    snapshot: Snapshot,
    source: PrincipalView,
    steps: list[EscalationStep],
    target_name: str,
    target_kind: str,
) -> str:
    if len(steps) == 1 and steps[0].source == steps[0].target:
        return (
            f"{source.name} can grant itself administrator-equivalent permissions: "
            f"{steps[0].action} on its own identity ({steps[0].detail})."
        )
    parts = " -> ".join([node_name(snapshot, step.target) for step in steps])
    if target_kind == "admin_principal":
        return (
            f"{source.name} can reach administrator {target_name} in {len(steps)} step(s): "
            f"{source.name} -> {parts}."
        )
    return (
        f"{source.name} can reach crown-jewel resource {target_name} in {len(steps)} step(s): "
        f"{source.name} -> {parts}."
    )


# ---------------------------------------------------------------------------
# Residual over-granted permissions (OPMonitor-style)
# ---------------------------------------------------------------------------


def detect_over_grants(
    snapshot: Snapshot,
    used_by_principal: dict[str, set[str]],
    min_unused: int = 3,
) -> list[OverGrantFinding]:
    findings: list[OverGrantFinding] = []
    for principal in sorted(snapshot.principals.values(), key=lambda p: p.arn):
        if principal.disabled or principal.is_admin:
            continue
        granted = snapshot.effective_actions(principal.arn)
        used = used_by_principal.get(principal.arn, set())
        sensitive = {
            action: tier
            for action, tier in granted.items()
            if SENSITIVITY_WEIGHT.get(tier, 0) >= SENSITIVITY_WEIGHT["medium"]
        }
        if not sensitive:
            continue
        unused = [
            {
                "action": action,
                "tier": tier,
                "weight": SENSITIVITY_WEIGHT[tier],
                "used": False,
            }
            for action, tier in sorted(sensitive.items())
            if action not in used
        ]
        applied = [
            {"action": action, "tier": tier, "used": True}
            for action, tier in sorted(sensitive.items())
            if action in used
        ]
        unused_weight = sum(item["weight"] for item in unused)
        total_weight = sum(SENSITIVITY_WEIGHT[tier] for tier in sensitive.values())
        residual = unused_weight / total_weight if total_weight else 0.0
        critical_unused = any(item["tier"] == "critical" for item in unused)
        if len(unused) < min_unused and not critical_unused:
            continue
        if residual < 0.35:
            continue
        score = min(0.98, 0.55 * residual + 0.15 + (0.15 if critical_unused else 0.0))
        findings.append(
            OverGrantFinding(
                principal_arn=principal.arn,
                principal_name=principal.name,
                score=round(score, 4),
                residual_ratio=residual,
                granted_sensitive=len(sensitive),
                unused_sensitive=len(unused),
                unused=unused[:25],
                applied=applied[:10],
                detail=(
                    f"{len(unused)} of {len(sensitive)} sensitive permissions granted to "
                    f"{principal.name} were never exercised in the baseline window "
                    f"({residual:.0%} of sensitive permission weight is residual)."
                ),
            )
        )
    findings.sort(key=lambda f: -f.score)
    return findings


# ---------------------------------------------------------------------------
# Conflicting access controls
# ---------------------------------------------------------------------------


def detect_conflicts(snapshot: Snapshot) -> list[ConflictFinding]:
    findings: list[ConflictFinding] = []
    account_of = {
        p.arn: p.account_name for p in snapshot.principals.values()
    }
    for resource in sorted(snapshot.resources.values(), key=lambda r: r.arn):
        for policy_arn in resource.policy_arns:
            policy = snapshot.policies.get(policy_arn)
            if policy is None:
                continue
            for statement in policy.statements:
                if not statement.is_allow:
                    continue
                principals = statement.principals
                if "*" in principals:
                    findings.append(
                        ConflictFinding(
                            kind="public_resource_policy",
                            subject=resource.arn,
                            subject_name=resource.name,
                            severity="high" if resource.sensitivity >= 4 else "medium",
                            detail=(
                                f"Bucket policy {policy.name} grants {', '.join(statement.actions)} "
                                f"on {resource.name} to every principal (Principal '*')"
                                + (" with no condition" if not statement.conditional else "")
                            ),
                            evidence={
                                "policy_arn": policy_arn,
                                "statement": statement.to_dict(),
                                "sensitivity": resource.sensitivity,
                            },
                        )
                    )
                for principal_arn in principals:
                    if principal_arn == "*":
                        continue
                    owner = snapshot.principals.get(principal_arn)
                    if (
                        owner
                        and owner.account_name != resource.account_name
                        and not statement.conditional
                    ):
                        findings.append(
                            ConflictFinding(
                                kind="cross_account_grant",
                                subject=principal_arn,
                                subject_name=owner.name,
                                severity="high" if resource.sensitivity >= 4 else "medium",
                                detail=(
                                    f"{owner.name} ({owner.account_name}) can "
                                    f"{', '.join(statement.actions)} on {resource.name} "
                                    f"({resource.account_name}) through {policy.name} with no conditions"
                                ),
                                evidence={
                                    "resource_arn": resource.arn,
                                    "policy_arn": policy_arn,
                                    "sensitivity": resource.sensitivity,
                                },
                            )
                        )
            denies = [s for s in policy.statements if not s.is_allow and not s.conditional]
            if denies:
                for principal in snapshot.principals.values():
                    if principal.is_admin or principal.disabled:
                        continue
                    for statement in policy.statements:
                        if not statement.is_allow:
                            continue
                        probe = next(iter(statement.actions), None)
                        if probe is None:
                            continue
                        if snapshot.is_allowed(principal.arn, probe, resource.arn) and any(
                            d.matches_action(probe) for d in denies
                        ):
                            findings.append(
                                ConflictFinding(
                                    kind="deny_shadowed_grant",
                                    subject=principal.arn,
                                    subject_name=principal.name,
                                    severity="medium",
                                    detail=(
                                        f"{principal.name} is granted {probe} on {resource.name} by an "
                                        f"identity policy but denied by resource policy {policy.name}; "
                                        f"the grant is dead and masks drift"
                                    ),
                                    evidence={
                                        "resource_arn": resource.arn,
                                        "policy_arn": policy_arn,
                                    },
                                )
                            )
                            break

    # Permissions-boundary conflicts: grants the boundary silently removes.
    for principal in sorted(snapshot.principals.values(), key=lambda p: p.arn):
        if principal.disabled or principal.is_admin:
            continue
        for conflict in snapshot.boundary_conflicts(principal):
            findings.append(
                ConflictFinding(
                    kind="boundary_blocked_grant",
                    subject=principal.arn,
                    subject_name=principal.name,
                    severity="medium" if conflict["tier"] == "critical" else "low",
                    detail=(
                        f"{principal.name}: {conflict['action']} is granted by an identity policy "
                        f"but removed by permissions boundary "
                        f"{', '.join(principal.boundary_policies)}"
                    ),
                    evidence={"action": conflict["action"], "tier": conflict["tier"]},
                )
            )
    findings.sort(key=lambda f: (f.severity != "high", f.kind, f.subject))
    return findings


# ---------------------------------------------------------------------------
# Full static analysis
# ---------------------------------------------------------------------------


@dataclass
class StaticAnalysis:
    escalation_paths: list[EscalationPath]
    over_grants: list[OverGrantFinding]
    conflicts: list[ConflictFinding]
    graph: nx.DiGraph
    graph_risk: dict[str, float]
    over_grant_risk: dict[str, float]

    def graph_payload(self) -> dict:
        nodes = [
            {
                "id": node_id,
                "label": attrs.get("label", node_id),
                "type": attrs.get("node_type"),
                "kind": attrs.get("kind"),
                "account": attrs.get("account"),
                "is_admin": attrs.get("is_admin", False),
                "sensitivity": attrs.get("sensitivity"),
                "crown_jewel": attrs.get("crown_jewel", False),
            }
            for node_id, attrs in sorted(self.graph.nodes(data=True), key=lambda n: n[0])
        ]
        edges = [
            {
                "source": source,
                "target": target,
                "kind": attrs.get("kind"),
                "action": attrs.get("action"),
            }
            for source, target, attrs in sorted(self.graph.edges(data=True), key=lambda e: (e[0], e[1]))
        ]
        return {"nodes": nodes, "edges": edges}


def analyse_static(
    snapshot: Snapshot,
    used_by_principal: dict[str, set[str]],
) -> StaticAnalysis:
    paths = detect_escalation_paths(snapshot)
    over_grants = detect_over_grants(snapshot, used_by_principal)
    conflicts = detect_conflicts(snapshot)
    graph = build_iam_graph(snapshot)

    graph_risk: dict[str, float] = {}
    for path in paths:
        graph_risk[path.source_arn] = max(graph_risk.get(path.source_arn, 0.0), path.score)
    for conflict in conflicts:
        if conflict.kind in ("public_resource_policy",):
            continue
        if conflict.subject in snapshot.principals:
            graph_risk[conflict.subject] = min(
                1.0, graph_risk.get(conflict.subject, 0.0) + 0.12
            )
    over_grant_risk = {f.principal_arn: f.score for f in over_grants}
    return StaticAnalysis(
        escalation_paths=paths,
        over_grants=over_grants,
        conflicts=conflicts,
        graph=graph,
        graph_risk=graph_risk,
        over_grant_risk=over_grant_risk,
    )
