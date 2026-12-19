"""IAM policy parsing, effective permissions and action sensitivity.

This is the shared substrate for graph analysis, over-grant detection and
remediation planning. It implements the parts of the IAM evaluation logic the
detectors rely on: Allow/Deny precedence, permissions boundaries, trust-policy
principals and wildcard expansion over a bounded action catalogue.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    Account,
    Attachment,
    AuditEvent,
    Policy,
    Principal,
    Resource,
    ResourcePolicy,
    ShadowChange,
)

# ---------------------------------------------------------------------------
# Action catalogue
#
# Wildcards in policies have to be evaluated against a finite list of actions.
# The catalogue covers every action that appears in the telemetry plus the
# security-sensitive actions an escalation path can abuse. It is deliberately
# explicit: adding a service means adding its actions here, which keeps the
# analyser explainable and bounded.
# ---------------------------------------------------------------------------

# action -> sensitivity tier
_ACTIONS_RAW: dict[str, str] = {
    # IAM / STS - the escalation surface
    "iam:CreatePolicyVersion": "critical",
    "iam:SetDefaultPolicyVersion": "critical",
    "iam:CreatePolicy": "critical",
    "iam:AttachUserPolicy": "critical",
    "iam:AttachRolePolicy": "critical",
    "iam:AttachGroupPolicy": "critical",
    "iam:PutUserPolicy": "critical",
    "iam:PutRolePolicy": "critical",
    "iam:PutGroupPolicy": "critical",
    "iam:UpdateAssumeRolePolicy": "critical",
    "iam:CreateAccessKey": "critical",
    "iam:CreateLoginProfile": "critical",
    "iam:UpdateLoginProfile": "critical",
    "iam:PassRole": "critical",
    "iam:AddUserToGroup": "high",
    "iam:CreateUser": "high",
    "iam:CreateRole": "high",
    "iam:DeleteUser": "high",
    "iam:GetUser": "low",
    "iam:GetPolicy": "low",
    "iam:GetPolicyVersion": "medium",
    "iam:ListUsers": "low",
    "iam:ListRoles": "low",
    "iam:ListPolicies": "low",
    "iam:ListAttachedUserPolicies": "low",
    "iam:ListAttachedRolePolicies": "low",
    "iam:ListAccessKeys": "medium",
    "iam:SimulatePrincipalPolicy": "low",
    "iam:GetAccountAuthorizationDetails": "medium",
    "sts:AssumeRole": "high",
    "sts:AssumeRoleWithSAML": "high",
    "sts:GetCallerIdentity": "low",
    "sts:GetSessionToken": "low",
    # S3
    "s3:GetObject": "medium",
    "s3:PutObject": "medium",
    "s3:DeleteObject": "high",
    "s3:ListBucket": "low",
    "s3:ListAllMyBuckets": "low",
    "s3:GetBucketPolicy": "medium",
    "s3:PutBucketPolicy": "critical",
    "s3:PutBucketAcl": "critical",
    "s3:GetBucketAcl": "medium",
    "s3:GetBucketLocation": "low",
    "s3:PutObjectAcl": "high",
    "s3:GetObjectVersion": "medium",
    # DynamoDB
    "dynamodb:GetItem": "medium",
    "dynamodb:PutItem": "medium",
    "dynamodb:Query": "medium",
    "dynamodb:Scan": "high",
    "dynamodb:DeleteItem": "high",
    "dynamodb:DescribeTable": "low",
    "dynamodb:UpdateTable": "high",
    # Secrets / KMS
    "secretsmanager:GetSecretValue": "critical",
    "secretsmanager:ListSecrets": "medium",
    "secretsmanager:PutSecretValue": "critical",
    "secretsmanager:DescribeSecret": "low",
    "kms:Decrypt": "high",
    "kms:Encrypt": "medium",
    "kms:CreateGrant": "critical",
    "kms:ScheduleKeyDeletion": "critical",
    "kms:DescribeKey": "low",
    # Compute - code execution surface
    "ec2:RunInstances": "high",
    "ec2:StartInstances": "medium",
    "ec2:StopInstances": "medium",
    "ec2:RebootInstance": "medium",
    "ec2:TerminateInstances": "high",
    "ec2:DescribeInstances": "low",
    "ec2:CreateSecurityGroup": "high",
    "ec2:AuthorizeSecurityGroupIngress": "high",
    "lambda:CreateFunction": "high",
    "lambda:InvokeFunction": "high",
    "lambda:UpdateFunctionCode": "critical",
    "lambda:GetFunction": "low",
    "lambda:ListFunctions": "low",
    "lambda:AddPermission": "high",
    "glue:CreateDevEndpoint": "critical",
    "glue:GetDevEndpoint": "low",
    "glue:StartJobRun": "medium",
    # Data platforms
    "athena:StartQueryExecution": "medium",
    "athena:GetQueryResults": "medium",
    "redshift:GetClusterCredentials": "high",
    "rds:CreateDBSnapshot": "high",
    "rds:ModifyDBInstance": "high",
    "rds:DescribeDBInstances": "low",
    "ssm:StartSession": "critical",
    "ssm:SendCommand": "critical",
    "ssm:GetParameter": "high",
    "ssm:GetParameters": "high",
    "ssm:PutParameter": "medium",
    # Observability / misc
    "cloudwatch:GetMetricData": "low",
    "cloudwatch:PutMetricAlarm": "low",
    "logs:DescribeLogGroups": "low",
    "logs:GetLogEvents": "medium",
    "logs:FilterLogEvents": "medium",
    "logs:CreateLogGroup": "low",
    "logs:PutLogEvents": "low",
    "cloudtrail:StopLogging": "critical",
    "cloudtrail:LookupEvents": "low",
    "organizations:ListAccounts": "low",
    "organizations:CreateAccount": "critical",
    "budgets:ViewBudget": "low",
    "sns:Publish": "low",
    "sqs:SendMessage": "low",
}

ACTION_CATALOG: dict[str, str] = {action.lower(): tier for action, tier in _ACTIONS_RAW.items()}

SENSITIVITY_WEIGHT = {"critical": 1.0, "high": 0.75, "medium": 0.4, "low": 0.1}


def action_sensitivity(action: str) -> float:
    tier = ACTION_CATALOG.get(action.lower())
    if tier:
        return SENSITIVITY_WEIGHT[tier]
    prefix, _, suffix = action.lower().partition(":")
    if prefix == "iam":
        return 0.9
    if suffix.startswith(("delete", "put", "create", "attach", "update")):
        return 0.5
    if suffix.startswith(("get", "list", "describe")):
        return 0.15
    return 0.3


def expand_actions(patterns: Iterable[str]) -> set[str]:
    """Expand action patterns (with * and ?) against the action catalogue."""
    expanded: set[str] = set()
    for pattern in patterns:
        p = pattern.lower()
        if "*" in p or "?" in p:
            expanded.update(a for a in ACTION_CATALOG if fnmatch(a, p))
        else:
            expanded.add(p)
    return expanded


# ---------------------------------------------------------------------------
# Policy documents
# ---------------------------------------------------------------------------


@dataclass
class Statement:
    sid: str
    effect: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    conditions: dict = field(default_factory=dict)
    principals: tuple[str, ...] = ()
    not_principals: tuple[str, ...] = ()

    @property
    def conditional(self) -> bool:
        return bool(self.conditions)

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    def matches_action(self, action: str) -> bool:
        action = action.lower()
        if self.not_actions and any(fnmatch(action, p.lower()) for p in self.not_actions):
            return False
        if not self.actions:
            return bool(self.not_actions)
        return any(fnmatch(action, p.lower()) for p in self.actions)

    def matches_resource(self, resource_arn: str | None) -> bool:
        if resource_arn is None:
            # A statement that names explicit resources cannot be evaluated
            # without one; "*" still matches.
            return any(r == "*" for r in self.resources) or not self.resources
        if self.not_resources and any(fnmatch(resource_arn, p) for p in self.not_resources):
            return False
        if not self.resources:
            return True
        return any(fnmatch(resource_arn, p) for p in self.resources)

    def matches_principal(self, principal_arn: str, account_arn: str) -> bool:
        if self.not_principals and any(
            fnmatch(principal_arn, p) or p == account_arn for p in self.not_principals
        ):
            return False
        if not self.principals:
            return False
        for p in self.principals:
            if p == "*" or p == principal_arn or p == account_arn:
                return True
        return False

    def to_dict(self) -> dict:
        return {
            "sid": self.sid,
            "effect": self.effect,
            "actions": list(self.actions),
            "resources": list(self.resources),
            "conditional": self.conditional,
        }


def _as_tuple(value) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def parse_document(document: dict | None) -> list[Statement]:
    if not document:
        return []
    raw = document.get("Statement", [])
    if isinstance(raw, dict):
        raw = [raw]
    statements: list[Statement] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        principal = item.get("Principal")
        principals: tuple[str, ...] = ()
        if isinstance(principal, str):
            principals = (principal,)
        elif isinstance(principal, dict):
            values = principal.get("AWS", [])
            principals = _as_tuple(values)
        statements.append(
            Statement(
                sid=item.get("Sid", f"stmt-{index}"),
                effect=item.get("Effect", "Deny"),
                actions=_as_tuple(item.get("Action")),
                not_actions=_as_tuple(item.get("NotAction")),
                resources=_as_tuple(item.get("Resource")),
                not_resources=_as_tuple(item.get("NotResource")),
                conditions=item.get("Condition", {}) or {},
                principals=principals,
                not_principals=(),
            )
        )
    return statements


# ---------------------------------------------------------------------------
# Snapshot: inventory plus active shadow changes
# ---------------------------------------------------------------------------


@dataclass
class PolicyView:
    arn: str
    name: str
    is_boundary: bool
    statements: list[Statement]
    document: dict

    def allows(self, action: str, resource_arn: str | None = None) -> bool:
        allow = any(
            s.is_allow and not s.conditional and s.matches_action(action) and s.matches_resource(resource_arn)
            for s in self.statements
        )
        deny = any(
            not s.is_allow and s.matches_action(action) and s.matches_resource(resource_arn)
            for s in self.statements
        )
        return allow and not deny


@dataclass
class PrincipalView:
    arn: str
    name: str
    kind: str
    account_name: str
    account_arn: str
    is_admin: bool
    mfa_enabled: bool
    identity_policies: list[str] = field(default_factory=list)
    boundary_policies: list[str] = field(default_factory=list)
    trust_policy: str | None = None
    disabled: bool = False
    tags: dict = field(default_factory=dict)


@dataclass
class ResourceView:
    arn: str
    name: str
    resource_type: str
    account_name: str
    sensitivity: int
    crown_jewel: bool
    policy_arns: list[str] = field(default_factory=list)


@dataclass
class Snapshot:
    principals: dict[str, PrincipalView] = field(default_factory=dict)
    policies: dict[str, PolicyView] = field(default_factory=dict)
    resources: dict[str, ResourceView] = field(default_factory=dict)
    shadow_changes: list[dict] = field(default_factory=list)

    def principal(self, arn: str) -> PrincipalView | None:
        return self.principals.get(arn)

    def resource(self, arn: str | None) -> ResourceView | None:
        if not arn:
            return None
        return self.resources.get(arn)

    def identity_policy_views(self, principal: PrincipalView) -> list[PolicyView]:
        return [self.policies[a] for a in principal.identity_policies if a in self.policies]

    def boundary_views(self, principal: PrincipalView) -> list[PolicyView]:
        return [self.policies[a] for a in principal.boundary_policies if a in self.policies]

    def is_allowed(self, principal_arn: str, action: str, resource_arn: str | None = None) -> bool:
        principal = self.principals.get(principal_arn)
        if principal is None or principal.disabled:
            return False
        policies = self.identity_policy_views(principal)
        if not policies:
            return False
        allowed = any(p.allows(action, resource_arn) for p in policies)
        if not allowed:
            return False
        # Explicit deny in any identity policy wins.
        for policy in policies:
            for st in policy.statements:
                if (
                    not st.is_allow
                    and st.matches_action(action)
                    and st.matches_resource(resource_arn)
                ):
                    return False
        boundaries = self.boundary_views(principal)
        if boundaries:
            if not any(b.allows(action, resource_arn) for b in boundaries):
                return False
        return True

    def effective_actions(self, principal_arn: str) -> dict[str, str]:
        """Expand the principal's grants to catalogue actions that are allowed
        against at least one catalogue-wide resource pattern.

        Returns action -> tier.
        """
        principal = self.principals.get(principal_arn)
        if principal is None or principal.disabled:
            return {}
        granted: set[str] = set()
        for policy in self.identity_policy_views(principal):
            for st in policy.statements:
                if not st.is_allow:
                    continue
                if st.actions:
                    granted |= expand_actions(st.actions)
                elif st.not_actions:
                    granted |= expand_actions(["*"]) - expand_actions(st.not_actions)
        boundaries = self.boundary_views(principal)
        if boundaries:
            boundary_allowed: set[str] = set()
            for policy in boundaries:
                for st in policy.statements:
                    if st.is_allow and st.actions:
                        boundary_allowed |= expand_actions(st.actions)
                    elif st.is_allow and st.not_actions:
                        boundary_allowed |= expand_actions(["*"]) - expand_actions(st.not_actions)
            granted &= boundary_allowed
        return {
            action: ACTION_CATALOG.get(action, "medium")
            for action in granted
            if action in ACTION_CATALOG
        }

    def boundary_conflicts(self, principal: PrincipalView) -> list[dict]:
        """Actions granted by identity policy that the permissions boundary
        silently removes: dead grants that mask intent and drift.
        """
        boundaries = self.boundary_views(principal)
        if not boundaries:
            return []
        conflicts = []
        identity_actions: set[str] = set()
        for policy in self.identity_policy_views(principal):
            for st in policy.statements:
                if st.is_allow and st.actions:
                    identity_actions |= expand_actions(st.actions)
                elif st.is_allow and st.not_actions:
                    identity_actions |= expand_actions(["*"]) - expand_actions(st.not_actions)
        boundary_actions: set[str] = set()
        for policy in boundaries:
            for st in policy.statements:
                if st.is_allow and st.actions:
                    boundary_actions |= expand_actions(st.actions)
                elif st.is_allow and st.not_actions:
                    boundary_actions |= expand_actions(["*"]) - expand_actions(st.not_actions)
        for action in sorted(identity_actions - boundary_actions):
            tier = ACTION_CATALOG.get(action, "medium")
            if tier in ("critical", "high"):
                conflicts.append(
                    {
                        "type": "boundary_blocked_grant",
                        "action": action,
                        "tier": tier,
                        "detail": "Granted by an identity policy but excluded by the permissions boundary",
                    }
                )
        return conflicts


def load_snapshot(session: Session, include_shadow: bool = True) -> Snapshot:
    snapshot = Snapshot()
    accounts = {a.id: a for a in session.scalars(select(Account))}
    policies = {
        p.arn: PolicyView(
            arn=p.arn,
            name=p.name,
            is_boundary=p.is_boundary,
            statements=parse_document(p.document),
            document=p.document,
        )
        for p in session.scalars(select(Policy))
    }
    snapshot.policies = policies

    principal_arn_by_id: dict[int, str] = {}
    for principal in session.scalars(select(Principal)):
        account = accounts.get(principal.account_id)
        account_name = account.name if account else ""
        account_arn = f"arn:aws:iam::{account.account_number}:root" if account else ""
        principal_arn_by_id[principal.id] = principal.arn
        snapshot.principals[principal.arn] = PrincipalView(
            arn=principal.arn,
            name=principal.name,
            kind=principal.kind,
            account_name=account_name,
            account_arn=account_arn,
            is_admin=principal.is_admin,
            mfa_enabled=principal.mfa_enabled,
            tags=principal.tags or {},
        )

    for attachment in session.scalars(select(Attachment)):
        p = snapshot.principals.get(principal_arn_by_id.get(attachment.principal_id, ""))
        if p is None:
            continue
        policy = session.get(Policy, attachment.policy_id)
        if policy is None:
            continue
        if attachment.kind == "boundary":
            p.boundary_policies.append(policy.arn)
        elif attachment.kind == "trust":
            p.trust_policy = policy.arn
        else:
            p.identity_policies.append(policy.arn)

    for resource in session.scalars(select(Resource)):
        account = accounts.get(resource.account_id)
        snapshot.resources[resource.arn] = ResourceView(
            arn=resource.arn,
            name=resource.name,
            resource_type=resource.resource_type,
            account_name=account.name if account else "",
            sensitivity=resource.sensitivity,
            crown_jewel=resource.crown_jewel,
        )

    for link in session.scalars(select(ResourcePolicy)):
        resource = session.get(Resource, link.resource_id)
        policy = session.get(Policy, link.policy_id)
        if resource and policy and resource.arn in snapshot.resources:
            snapshot.resources[resource.arn].policy_arns.append(policy.arn)

    if include_shadow:
        for change in session.scalars(select(ShadowChange).where(ShadowChange.reverted_at.is_(None))):
            snapshot.shadow_changes.append(change.change)
            apply_change(snapshot, change.change)

    return snapshot


def _principal_arn_for_id(session: Session, principal_id: int) -> str | None:
    principal = session.get(Principal, principal_id)
    return principal.arn if principal else None


def apply_change(snapshot: Snapshot, change: dict) -> None:
    kind = change.get("type")
    if kind == "detach_policy":
        principal = snapshot.principals.get(change["principal_arn"])
        if principal and change["policy_arn"] in principal.identity_policies:
            principal.identity_policies.remove(change["policy_arn"])
    elif kind == "narrow_policy":
        policy = snapshot.policies.get(change["policy_arn"])
        if policy:
            removed = {a.lower() for a in change.get("remove_actions", [])}
            new_statements = []
            for st in policy.statements:
                if st.is_allow:
                    kept = tuple(a for a in st.actions if a.lower() not in removed)
                    if st.actions and not kept:
                        continue
                    st.actions = kept
                new_statements.append(st)
            policy.statements = new_statements
    elif kind == "add_boundary":
        principal = snapshot.principals.get(change["principal_arn"])
        if principal and change["policy_arn"] not in principal.boundary_policies:
            principal.boundary_policies.append(change["policy_arn"])
    elif kind == "disable_principal":
        principal = snapshot.principals.get(change["principal_arn"])
        if principal:
            principal.disabled = True
    elif kind == "narrow_trust":
        role = snapshot.principals.get(change["role_arn"])
        policy = snapshot.policies.get(role.trust_policy) if role and role.trust_policy else None
        if policy:
            remove = {change["remove_principal"]}
            for statement in policy.statements:
                statement.principals = tuple(
                    p for p in statement.principals if p not in remove
                )


def used_actions(session: Session, principal_arn: str, since=None, until=None) -> set[str]:
    """Actions actually exercised by a principal in the replayed telemetry."""
    stmt = select(AuditEvent.action).where(
        AuditEvent.principal_arn == principal_arn, AuditEvent.success.is_(True)
    )
    if since is not None:
        stmt = stmt.where(AuditEvent.ts >= since)
    if until is not None:
        stmt = stmt.where(AuditEvent.ts <= until)
    return {a.lower() for a in session.scalars(stmt)}
