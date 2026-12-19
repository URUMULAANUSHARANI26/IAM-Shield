"""Replayable fixture dataset for IAM Shield.

The dataset is synthetic and clearly labelled as such: a multi-account IAM
inventory (accounts, principals, policies, resources) plus 14 days of
CloudTrail-style audit events with five labelled ground-truth incidents, two of
them benign. It exists so detection, correlation and remediation can be
evaluated end-to-end without a live AWS account; nothing here is presented as
production telemetry.

Run ``python -m iamshield.seed --reset`` to rebuild the database from scratch.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .db import init_db, session_scope
from .models import (
    Account,
    Attachment,
    AuditEvent,
    Base,
    DeployEvent,
    GroundTruth,
    Policy,
    Principal,
    Resource,
    ResourcePolicy,
)

REPLAY_START = datetime(2026, 11, 2, 0, 0, 0)
REPLAY_DAYS = 14

ACCOUNTS = [
    ("prod", "111122223333", "production", True),
    ("stage", "444455556666", "staging", False),
    ("dev", "777788889999", "development", False),
    ("sec", "999900001111", "security", False),
]

ACCOUNT_NUMBER = {name: number for name, number, _, _ in ACCOUNTS}


def arn(account: str, kind: str, name: str) -> str:
    # Service accounts are IAM users with restricted usage; the ARN namespace
    # distinguishes users from roles, not "service".
    iam_kind = "user" if kind == "service" else kind
    return f"arn:aws:iam::{ACCOUNT_NUMBER[account]}:{iam_kind}/{name}"


def s3(name: str) -> str:
    return f"arn:aws:s3:::{name}"


def ddb(table: str, account: str = "prod") -> str:
    return f"arn:aws:dynamodb:us-east-1:{ACCOUNT_NUMBER[account]}:table/{table}"


def secret(name: str, account: str = "prod") -> str:
    return f"arn:aws:secretsmanager:us-east-1:{ACCOUNT_NUMBER[account]}:secret:{name}"


def kms(name: str, account: str = "prod") -> str:
    return f"arn:aws:kms:us-east-1:{ACCOUNT_NUMBER[account]}:key/{name}"


def rds(name: str, account: str = "prod") -> str:
    return f"arn:aws:rds:us-east-1:{ACCOUNT_NUMBER[account]}:db:{name}"


def ec2(name: str, account: str = "prod") -> str:
    return f"arn:aws:ec2:us-east-1:{ACCOUNT_NUMBER[account]}:instance/{name}"


def document(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resources="*", sid: str = "", condition: dict | None = None) -> dict:
    statement = {
        "Sid": sid or f"allow-{abs(hash((tuple(actions) if isinstance(actions, list) else actions, str(resources)))) % 10_000}",
        "Effect": "Allow",
        "Action": actions,
        "Resource": resources,
    }
    if condition:
        statement["Condition"] = condition
    return statement


def deny(actions, resources="*", sid: str = "deny", condition: dict | None = None) -> dict:
    statement = {
        "Sid": sid,
        "Effect": "Deny",
        "Action": actions,
        "Resource": resources,
    }
    if condition:
        statement["Condition"] = condition
    return statement


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

PROD_ADMIN = "AcmeProdAdmin"
CIDEPLOY = "AcmeCIDeployPolicy"
DATA_ENG = "AcmeDataEngPolicy"
SRE = "AcmeSreOncallPolicy"
DEVELOPER = "AcmeDeveloperPolicy"
LEGACY_S3 = "AcmeLegacyS3FullAccess"
CONTRACTOR = "AcmeContractorBase"
ANALYST_SVC = "AcmeAnalystServicePolicy"
ANALYTICS = "AcmeAnalyticsReadPolicy"
BILLING = "AcmeBillingReadPolicy"
SEC_AUDIT = "AcmeSecurityAuditReadOnly"
BOUNDARY = "AcmeProdWorkloadBoundary"
LAMBDA_EXEC = "AcmeLambdaBasicExec"
STAGE_DEPLOY = "AcmeStageDeployPolicy"
STAGE_ADMIN = "AcmeStageAdminPolicy"
DEV_BUILDER = "AcmeDevBuilderPolicy"
ASSUME_STAGE = "AcmeAssumeStagePolicy"

POLICIES: list[dict] = [
    {
        "name": PROD_ADMIN,
        "description": "Break-glass production administration",
        "document": document(allow("*", "*", sid="prod-admin-all")),
    },
    {
        "name": CIDEPLOY,
        "description": "CI/CD deploy role: build artefacts, deploy Lambda functions",
        "document": document(
            allow(["s3:PutObject", "s3:GetObject", "s3:ListBucket"], [s3("dev-builds"), s3("dev-builds") + "/*"]),
            allow(
                ["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:UpdateFunctionCode", "lambda:GetFunction"],
                "arn:aws:lambda:us-east-1:*:function:*",
            ),
            allow(["iam:PassRole"], [arn("prod", "role", "ProdAdmin")]),
            allow(["ec2:RunInstances", "ec2:DescribeInstances"], "*"),
            allow(["logs:CreateLogGroup", "logs:PutLogEvents"], "*"),
        ),
    },
    {
        "name": DATA_ENG,
        "description": "Data engineering: warehouse reads and Glue/Athena jobs",
        "document": document(
            allow(["s3:GetObject", "s3:ListBucket"], [s3("prod-customer-data"), s3("prod-customer-data") + "/*"]),
            allow(["s3:PutObject"], s3("dev-builds") + "/*"),
            allow(["glue:StartJobRun", "glue:GetDevEndpoint"], "*"),
            allow(["athena:StartQueryExecution", "athena:GetQueryResults"], "*"),
            allow(["kms:Decrypt"], "*"),
            allow(["ec2:DescribeInstances"], "*"),
            allow(["logs:CreateLogGroup", "logs:PutLogEvents"], "*"),
        ),
    },
    {
        "name": SRE,
        "description": "On-call SRE: diagnostics, secret retrieval for incident response",
        "document": document(
            allow(["secretsmanager:GetSecretValue"], secret("prod/api-key")),
            allow(["ssm:StartSession"], "*"),
            allow(["ec2:RebootInstance", "ec2:DescribeInstances"], ec2("prod-app-server")),
            allow(["cloudwatch:GetMetricData", "logs:FilterLogEvents"], "*"),
            allow(["sts:GetCallerIdentity"], "*"),
        ),
    },
    {
        "name": DEVELOPER,
        "description": "Application developer baseline",
        "document": document(
            allow(["s3:GetObject", "s3:PutObject"], [s3("dev-builds") + "/*", s3("stage-artifacts") + "/*"]),
            allow(["s3:ListBucket"], [s3("dev-builds"), s3("stage-artifacts")]),
            allow(["dynamodb:Query", "dynamodb:GetItem"], ddb("dev-cache", "dev")),
            allow(["logs:CreateLogGroup", "logs:PutLogEvents"], "*"),
            allow(["ec2:DescribeInstances", "iam:GetUser", "sts:GetCallerIdentity"], "*"),
        ),
    },
    {
        "name": LEGACY_S3,
        "description": "Legacy migration helper: full S3 access, superseded by scoped policies",
        "document": document(allow("s3:*", "*", sid="legacy-s3-all")),
    },
    {
        "name": CONTRACTOR,
        "description": "Contractor baseline (read build artefacts)",
        "document": document(
            allow(["s3:GetObject"], s3("dev-builds") + "/*"),
            allow(["s3:ListBucket"], s3("dev-builds")),
            allow(["iam:GetUser", "iam:ListAttachedUserPolicies"], "*"),
            allow(["iam:AttachUserPolicy"], arn("prod", "user", "mallory.contractor")),
        ),
    },
    {
        "name": ANALYST_SVC,
        "description": "Report rendering service account (broad historical S3 grant)",
        "document": document(
            allow("s3:*", "*", sid="svc-s3-all"),
            allow(["logs:CreateLogGroup", "logs:PutLogEvents"], "*"),
        ),
    },
    {
        "name": ANALYTICS,
        "description": "Business analyst reads reports through Athena",
        "document": document(
            allow(["s3:GetObject", "s3:ListBucket"], [s3("prod-reports"), s3("prod-reports") + "/*"]),
            allow(["athena:StartQueryExecution", "athena:GetQueryResults"], "*"),
        ),
    },
    {
        "name": BILLING,
        "description": "Billing reads",
        "document": document(
            allow(["dynamodb:Query", "dynamodb:GetItem"], ddb("prod-billing")),
            allow(["budgets:ViewBudget", "s3:GetObject"], s3("prod-billing-exports") + "/*"),
        ),
    },
    {
        "name": SEC_AUDIT,
        "description": "Security auditor read-only",
        "document": document(
            allow(["s3:Get*", "s3:List*", "iam:Get*", "iam:List*"], "*"),
            allow(["cloudtrail:LookupEvents", "cloudwatch:GetMetricData"], "*"),
        ),
    },
    {
        "name": BOUNDARY,
        "description": "Production workload permissions boundary",
        "is_boundary": True,
        "document": document(
            allow(
                ["s3:*", "dynamodb:*", "glue:*", "athena:*", "logs:*", "secretsmanager:GetSecretValue"],
                "*",
            )
        ),
    },
    {
        "name": LAMBDA_EXEC,
        "description": "Lambda execution role baseline",
        "document": document(
            allow(["logs:CreateLogGroup", "logs:PutLogEvents"], "*"),
            allow(["s3:GetObject"], s3("prod-reports") + "/*"),
        ),
    },
    {
        "name": STAGE_DEPLOY,
        "description": "Staging deploy role, can promote to production admin",
        "document": document(
            allow(["s3:*"], s3("stage-artifacts") + "/*"),
            allow(["lambda:*"], "arn:aws:lambda:us-east-1:*:function:*"),
            allow(["sts:AssumeRole"], arn("prod", "role", "ProdAdmin")),
            allow(["logs:*"], "*"),
        ),
    },
    {
        "name": STAGE_ADMIN,
        "description": "Staging administration",
        "document": document(allow("*", "*")),
    },
    {
        "name": DEV_BUILDER,
        "description": "Developer build role with staging promotion",
        "document": document(
            allow(["s3:*"], s3("dev-builds") + "/*"),
            allow(["ec2:DescribeInstances"], "*"),
            allow(["sts:AssumeRole"], arn("stage", "role", "StageDeploy")),
            allow(["logs:*"], "*"),
        ),
    },
    {
        "name": ASSUME_STAGE,
        "description": "Assume staging deploy role",
        "document": document(allow(["sts:AssumeRole"], arn("stage", "role", "StageDeploy"))),
    },
]

# Resource policies: cross-account grants and an overly broad report bucket.
BUCKET_POLICY_CUSTOMER = "AcmeBucketPolicyProdCustomerData"
BUCKET_POLICY_REPORTS = "AcmeBucketPolicyProdReports"
RESOURCE_POLICIES = [
    {
        "name": BUCKET_POLICY_CUSTOMER,
        "description": "Customer data bucket policy: VPC-scoped reads",
        "document": document(
            {
                "Sid": "deny-outside-vpc",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": "s3:GetObject",
                "Resource": s3("prod-customer-data") + "/*",
                "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-0prod"}},
            },
            {
                "Sid": "allow-dev-partner",
                "Effect": "Allow",
                "Principal": {"AWS": arn("dev", "role", "DevBuilder")},
                "Action": "s3:GetObject",
                "Resource": s3("prod-customer-data") + "/*",
            },
        ),
    },
    {
        "name": BUCKET_POLICY_REPORTS,
        "description": "Legacy report bucket policy",
        "document": document(
            {
                "Sid": "public-read",
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "s3:GetObject",
                "Resource": s3("prod-reports") + "/*",
            },
        ),
    },
]

RESOURCES = [
    ("prod-customer-data", "s3", "prod", 5, True, "Customer PII exports"),
    ("prod-billing-exports", "s3", "prod", 4, False, "Billing and invoice exports"),
    ("prod-reports", "s3", "prod", 3, False, "Rendered customer reports"),
    ("prod-customers", "dynamodb", "prod", 5, True, "Customer profile table"),
    ("prod-billing", "dynamodb", "prod", 4, False, "Billing table"),
    ("prod/db-password", "secretsmanager", "prod", 5, True, "Production database password"),
    ("prod/api-key", "secretsmanager", "prod", 4, False, "Third-party API key"),
    ("prod-data-key", "kms", "prod", 4, False, "Customer data KMS key"),
    ("prod-orders-db", "rds", "prod", 5, True, "Orders database"),
    ("prod-app-server", "ec2", "prod", 3, False, "Application server"),
    ("stage-artifacts", "s3", "stage", 2, False, "Staging artefacts"),
    ("stage-db", "secretsmanager", "stage", 2, False, "Staging database secret"),
    ("dev-builds", "s3", "dev", 1, False, "Build artefacts"),
    ("dev-cache", "dynamodb", "dev", 1, False, "Development cache"),
    ("sec-audit-logs", "s3", "sec", 4, False, "Immutable audit log archive"),
]


def resource_arn(resource_type: str, name: str, account: str) -> str:
    if resource_type == "s3":
        return s3(name)
    if resource_type == "dynamodb":
        return ddb(name, account)
    if resource_type == "secretsmanager":
        return secret(name, account)
    if resource_type == "kms":
        return kms(name, account)
    if resource_type == "rds":
        return rds(name, account)
    if resource_type == "ec2":
        return ec2(name, account)
    return f"arn:aws:{resource_type}:us-east-1:{ACCOUNT_NUMBER[account]}:{name}"


RESOURCE_POLICY_LINKS = [
    (s3("prod-customer-data"), BUCKET_POLICY_CUSTOMER),
    (s3("prod-reports"), BUCKET_POLICY_REPORTS),
]

# Cross-account/cross-team role trust: the links an escalation path can climb.
CROSS_ACCOUNT_TRUSTS = {
    arn("prod", "role", "ProdAdmin"): [
        arn("stage", "role", "StageDeploy"),
        arn("prod", "role", "SreOncall"),
    ],
    arn("stage", "role", "StageDeploy"): [
        arn("dev", "role", "DevBuilder"),
        arn("dev", "user", "dave.dev"),
    ],
}

def trust_policy_for(spec: dict) -> Policy:
    role_arn = arn(spec["account"], spec["kind"], spec["name"])
    principals = [f"arn:aws:iam::{ACCOUNT_NUMBER[spec['account']]}:root"]
    principals.extend(CROSS_ACCOUNT_TRUSTS.get(role_arn, []))
    return Policy(
        arn=f"arn:aws:iam::{ACCOUNT_NUMBER[spec['account']]}:policy/Trust-{spec['name']}",
        name=f"Trust-{spec['name']}",
        description=f"Assume-role trust policy for {role_arn}",
        is_managed=True,
        is_boundary=False,
        document=document(
            {
                "Sid": "trust",
                "Effect": "Allow",
                "Principal": {"AWS": principals},
                "Action": "sts:AssumeRole",
            }
        ),
    )

# ---------------------------------------------------------------------------
# Principals
# ---------------------------------------------------------------------------

PRINCIPALS: list[dict] = [
    {
        "name": "ProdAdmin",
        "kind": "role",
        "account": "prod",
        "is_admin": True,
        "mfa": True,
        "description": "Break-glass production administrator",
        "policies": [PROD_ADMIN],
    },
    {
        "name": "CIDeployRole",
        "kind": "role",
        "account": "prod",
        "mfa": False,
        "description": "CI/CD deploy role used by CodeBuild",
        "policies": [CIDEPLOY],
    },
    {
        "name": "DataEngRole",
        "kind": "role",
        "account": "prod",
        "mfa": False,
        "description": "Data engineering jobs",
        "policies": [DATA_ENG],
        "boundary": [BOUNDARY],
    },
    {
        "name": "SreOncall",
        "kind": "role",
        "account": "prod",
        "mfa": True,
        "description": "On-call SRE role, MFA enforced",
        "policies": [SRE],
    },
    {
        "name": "AnalystService",
        "kind": "service",
        "account": "prod",
        "mfa": False,
        "description": "Report rendering service account",
        "policies": [ANALYST_SVC],
    },
    {
        "name": "BillingService",
        "kind": "service",
        "account": "prod",
        "mfa": False,
        "description": "Billing reconciliation job",
        "policies": [BILLING],
    },
    {
        "name": "LambdaExecRole",
        "kind": "role",
        "account": "prod",
        "mfa": False,
        "description": "Lambda execution role",
        "policies": [LAMBDA_EXEC],
    },
    {
        "name": "alice.dev",
        "kind": "user",
        "account": "prod",
        "mfa": True,
        "description": "Application developer",
        "policies": [DEVELOPER, LEGACY_S3],
    },
    {
        "name": "bob.analyst",
        "kind": "user",
        "account": "prod",
        "mfa": True,
        "description": "Business analyst",
        "policies": [ANALYTICS],
    },
    {
        "name": "mallory.contractor",
        "kind": "user",
        "account": "prod",
        "mfa": False,
        "description": "External contractor, onboarding still in review",
        "policies": [CONTRACTOR],
    },
    {
        "name": "frank.finance",
        "kind": "user",
        "account": "prod",
        "mfa": True,
        "description": "Finance analyst",
        "policies": [BILLING],
    },
    {
        "name": "StageDeploy",
        "kind": "role",
        "account": "stage",
        "mfa": False,
        "description": "Staging deploy role",
        "policies": [STAGE_DEPLOY],
    },
    {
        "name": "StageAdmin",
        "kind": "role",
        "account": "stage",
        "is_admin": True,
        "mfa": True,
        "description": "Staging administrator",
        "policies": [STAGE_ADMIN],
    },
    {
        "name": "carol.qa",
        "kind": "user",
        "account": "stage",
        "mfa": True,
        "description": "QA engineer",
        "policies": [DEVELOPER],
    },
    {
        "name": "DevBuilder",
        "kind": "role",
        "account": "dev",
        "mfa": False,
        "description": "Developer build role",
        "policies": [DEV_BUILDER],
    },
    {
        "name": "dave.dev",
        "kind": "user",
        "account": "dev",
        "mfa": True,
        "description": "Developer",
        "policies": [DEVELOPER, ASSUME_STAGE],
    },
    {
        "name": "SecurityAuditor",
        "kind": "role",
        "account": "sec",
        "mfa": True,
        "description": "Security audit role",
        "policies": [SEC_AUDIT],
    },
    {
        "name": "erin.soc",
        "kind": "user",
        "account": "sec",
        "mfa": True,
        "description": "SOC analyst",
        "policies": [SEC_AUDIT],
    },
]


# ---------------------------------------------------------------------------
# Behavioural profiles and replay generation
# ---------------------------------------------------------------------------

CORP_IP = {
    "ip": "203.0.113.21",
    "country": "US",
    "asn": "AS64500",
    "ua": "aws-sdk-js/3.540.0",
}
SERVICE_IP = {
    "ip": "10.20.4.18",
    "country": "US",
    "asn": "AS16509",
    "ua": "aws-sdk-python/1.34.12",
}
AUTOMATION_IP = {
    "ip": "198.51.100.40",
    "country": "US",
    "asn": "AS64501",
    "ua": "aws-cli/2.15.30 Python/3.11 Linux",
}


@dataclass
class Profile:
    principal: str
    hours: tuple[int, int]
    weekday_only: bool
    events_per_day: tuple[int, int]
    actions: list[str]
    resources: list[str | None]
    ip: dict
    mfa: bool
    failure_rate: float = 0.03
    night_runs: list[int] = field(default_factory=list)
    rate_shift: tuple[int, float] | None = None


def build_profiles() -> dict[str, Profile]:
    profiles = [
        Profile(
            arn("prod", "role", "ProdAdmin"), (9, 18), True, (2, 5),
            ["sts:GetCallerIdentity", "iam:ListUsers", "s3:ListBucket", "cloudwatch:GetMetricData"],
            [None, s3("prod-customer-data"), s3("prod-reports")], CORP_IP, True, 0.01,
        ),
        Profile(
            arn("prod", "role", "CIDeployRole"), (6, 22), False, (18, 32),
            ["s3:PutObject", "s3:GetObject", "lambda:CreateFunction", "lambda:InvokeFunction",
             "lambda:UpdateFunctionCode", "cloudwatch:GetMetricData", "logs:PutLogEvents"],
            [s3("dev-builds") + "/build/app-2.14.0.zip", s3("dev-builds") + "/build/app-2.14.1.zip",
             "arn:aws:lambda:us-east-1:111122223333:function:checkout-api", None],
            AUTOMATION_IP, False, 0.02,
        ),
        Profile(
            arn("prod", "role", "DataEngRole"), (8, 19), True, (8, 16),
            ["s3:GetObject", "s3:ListBucket", "athena:StartQueryExecution", "athena:GetQueryResults",
             "glue:StartJobRun", "logs:CreateLogGroup"],
            [s3("prod-customer-data") + "/export/part-0001", s3("prod-customer-data") + "/export/part-0002",
             s3("dev-builds") + "/build/job.jar", None],
            SERVICE_IP, False, 0.01,
        ),
        Profile(
            arn("prod", "role", "SreOncall"), (8, 20), True, (4, 9),
            ["cloudwatch:GetMetricData", "logs:FilterLogEvents", "ec2:DescribeInstances",
             "ssm:StartSession", "sts:GetCallerIdentity", "secretsmanager:GetSecretValue"],
            [None, ec2("prod-app-server"), secret("prod/api-key")], CORP_IP, True, 0.02,
            night_runs=[2, 4, 6],
        ),
        Profile(
            arn("prod", "user", "AnalystService"), (6, 22), False, (10, 20),
            ["s3:ListBucket", "s3:GetObject", "s3:PutObject", "logs:PutLogEvents"],
            [s3("prod-reports"), s3("prod-reports") + "/2026/11/daily", s3("prod-reports") + "/2026/11/weekly"],
            SERVICE_IP, False, 0.02,
            rate_shift=(8, 1.7),
        ),
        Profile(
            arn("prod", "user", "BillingService"), (0, 24), False, (4, 8),
            ["dynamodb:Query", "dynamodb:GetItem", "s3:GetObject", "budgets:ViewBudget"],
            [ddb("prod-billing"), s3("prod-billing-exports") + "/2026-11.csv"],
            SERVICE_IP, False, 0.01,
        ),
        Profile(
            arn("prod", "role", "LambdaExecRole"), (0, 24), False, (2, 4),
            ["logs:CreateLogGroup", "logs:PutLogEvents", "s3:GetObject"],
            [None, s3("prod-reports") + "/2026/11/daily/summary.html"], SERVICE_IP, False, 0.0,
        ),
        Profile(
            arn("prod", "user", "alice.dev"), (9, 18), True, (12, 20),
            ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "dynamodb:Query",
             "ec2:DescribeInstances", "logs:CreateLogGroup", "iam:GetUser"],
            [s3("dev-builds") + "/src/app.js", s3("dev-builds") + "/src/styles.css",
             s3("stage-artifacts") + "/release/candidate.tar", ddb("dev-cache", "dev"), None],
            CORP_IP, True, 0.04,
        ),
        Profile(
            arn("prod", "user", "bob.analyst"), (9, 17), True, (8, 14),
            ["s3:GetObject", "s3:ListBucket", "athena:StartQueryExecution", "athena:GetQueryResults"],
            [s3("prod-reports") + "/2026/11/daily", s3("prod-reports") + "/2026/11/weekly", None],
            CORP_IP, True, 0.03,
        ),
        Profile(
            arn("prod", "user", "mallory.contractor"), (10, 18), True, (5, 9),
            ["s3:GetObject", "s3:ListBucket", "iam:GetUser"],
            [s3("dev-builds") + "/onboarding/readme.md", s3("dev-builds") + "/onboarding/setup.pdf"],
            {"ip": "203.0.113.77", "country": "US", "asn": "AS64500", "ua": "aws-cli/2.15.30"},
            False, 0.05,
        ),
        Profile(
            arn("prod", "user", "frank.finance"), (8, 17), True, (6, 10),
            ["dynamodb:Query", "s3:GetObject", "budgets:ViewBudget"],
            [ddb("prod-billing"), s3("prod-billing-exports") + "/2026-11.csv"], CORP_IP, True, 0.02,
        ),
        Profile(
            arn("stage", "role", "StageDeploy"), (0, 24), False, (6, 12),
            ["s3:PutObject", "lambda:CreateFunction", "lambda:InvokeFunction", "sts:AssumeRole"],
            [s3("stage-artifacts") + "/release/stage-2.14.0.tar",
             "arn:aws:lambda:us-east-1:444455556666:function:stage-api", None],
            AUTOMATION_IP, False, 0.02,
        ),
        Profile(
            arn("stage", "role", "StageAdmin"), (9, 19), True, (3, 6),
            ["s3:ListBucket", "iam:ListUsers", "cloudwatch:GetMetricData"],
            [s3("stage-artifacts"), None], CORP_IP, True, 0.01,
        ),
        Profile(
            arn("stage", "user", "carol.qa"), (9, 18), True, (10, 16),
            ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "dynamodb:Query", "logs:PutLogEvents"],
            [s3("stage-artifacts") + "/qa/fixture.json", s3("dev-builds") + "/qa/screenshot.png",
             ddb("dev-cache", "dev"), None],
            CORP_IP, True, 0.03,
        ),
        Profile(
            arn("dev", "role", "DevBuilder"), (0, 24), False, (8, 14),
            ["s3:PutObject", "s3:GetObject", "ec2:DescribeInstances", "sts:AssumeRole"],
            [s3("dev-builds") + "/build/nightly.tar", "arn:aws:iam::444455556666:role/StageDeploy"],
            AUTOMATION_IP, False, 0.02,
        ),
        Profile(
            arn("dev", "user", "dave.dev"), (9, 19), True, (10, 16),
            ["s3:GetObject", "s3:PutObject", "ec2:DescribeInstances", "sts:AssumeRole", "logs:CreateLogGroup"],
            [s3("dev-builds") + "/src/main.py", s3("dev-builds") + "/src/util.py",
             "arn:aws:iam::444455556666:role/StageDeploy", None],
            CORP_IP, True, 0.03,
        ),
        Profile(
            arn("sec", "role", "SecurityAuditor"), (8, 18), True, (5, 10),
            ["s3:ListBucket", "s3:GetObject", "iam:ListUsers", "cloudtrail:LookupEvents",
             "cloudwatch:GetMetricData"],
            [s3("sec-audit-logs"), s3("sec-audit-logs") + "/2026/11/events.json.gz", None],
            CORP_IP, True, 0.01,
        ),
        Profile(
            arn("sec", "user", "erin.soc"), (8, 20), True, (6, 12),
            ["s3:ListBucket", "s3:GetObject", "iam:ListUsers", "cloudtrail:LookupEvents",
             "cloudwatch:GetMetricData"],
            [s3("sec-audit-logs"), s3("sec-audit-logs") + "/2026/11/events.json.gz", None],
            CORP_IP, True, 0.02,
        ),
    ]
    return {p.principal: p for p in profiles}


@dataclass
class RawEvent:
    ts: datetime
    principal_arn: str
    action: str
    resource_arn: str | None = None
    source_ip: str = ""
    country: str = "US"
    asn: str = ""
    user_agent: str = ""
    region: str = "us-east-1"
    success: bool = True
    error_code: str | None = None
    mfa_used: bool = False
    session_name: str = ""
    bytes_out: int = 0

    def to_row(self, account_name: str) -> AuditEvent:
        return AuditEvent(
            ts=self.ts,
            principal_arn=self.principal_arn,
            action=self.action,
            service=self.action.split(":")[0],
            resource_arn=self.resource_arn,
            source_ip=self.source_ip,
            country=self.country,
            asn=self.asn,
            user_agent=self.user_agent,
            region=self.region,
            success=self.success,
            error_code=self.error_code,
            mfa_used=self.mfa_used,
            session_name=self.session_name,
            bytes_out=self.bytes_out,
            account_name=account_name,
        )


def _normal_events(rng: random.Random, profile: Profile, day: int, days: int) -> list[RawEvent]:
    day_start = REPLAY_START + timedelta(days=day)
    if profile.weekday_only and day_start.weekday() >= 5:
        return []
    hours = profile.hours
    span = 24 if hours == (0, 24) else hours[1] - hours[0]
    count = rng.randint(*profile.events_per_day)
    if profile.rate_shift and day >= profile.rate_shift[0]:
        count = int(round(count * profile.rate_shift[1]))
    events: list[RawEvent] = []
    for _ in range(count):
        if hours == (0, 24):
            hour = rng.randrange(0, 24)
        else:
            hour = hours[0] + rng.randrange(0, max(span, 1))
        ts = day_start + timedelta(hours=hour, minutes=rng.randrange(0, 60), seconds=rng.randrange(0, 60))
        success = rng.random() > profile.failure_rate
        events.append(
            RawEvent(
                ts=ts,
                principal_arn=profile.principal,
                action=rng.choice(profile.actions),
                resource_arn=rng.choice(profile.resources),
                source_ip=profile.ip["ip"],
                country=profile.ip["country"],
                asn=profile.ip["asn"],
                user_agent=profile.ip["ua"],
                success=success,
                error_code=None if success else rng.choice(["AccessDenied", "ThrottlingException"]),
                mfa_used=profile.mfa,
                session_name=profile.principal.split("/")[-1].lower(),
                bytes_out=rng.randrange(512, 48000) if success else 0,
            )
        )
    for night_day in profile.night_runs:
        if night_day != day:
            continue
        for index in range(rng.randint(3, 5)):
            ts = day_start + timedelta(hours=2, minutes=10 + index * 7, seconds=rng.randrange(0, 60))
            events.append(
                RawEvent(
                    ts=ts,
                    principal_arn=profile.principal,
                    action=rng.choice(["cloudwatch:GetMetricData", "logs:FilterLogEvents", "ssm:StartSession"]),
                    resource_arn=None,
                    source_ip=profile.ip["ip"],
                    country=profile.ip["country"],
                    asn=profile.ip["asn"],
                    user_agent=profile.ip["ua"],
                    mfa_used=True,
                    session_name="oncall",
                )
            )
    return events


def _incident_events() -> list[RawEvent]:
    """The labelled incidents. Deterministic; no randomness here."""
    events: list[RawEvent] = []
    mallory = arn("prod", "user", "mallory.contractor")
    attacker = {"ip": "185.220.101.44", "country": "NL", "asn": "AS205100", "ua": "python-requests/2.31.0"}
    base = REPLAY_START + timedelta(days=9, hours=2, minutes=13)
    steps = [
        (0, "iam:GetUser", None, True, None),
        (2, "iam:ListAttachedUserPolicies", mallory, True, None),
        (5, "iam:AttachUserPolicy", mallory, True, None),
        (9, "s3:ListAllMyBuckets", None, True, None),
        (12, "s3:GetObject", s3("prod-customer-data") + "/export/customers_2026_11.csv", True, None),
        (15, "s3:GetObject", s3("prod-customer-data") + "/export/addresses_2026_11.csv", True, None),
        (18, "s3:GetObject", s3("prod-customer-data") + "/export/payments_2026_11.csv", True, None),
        (26, "secretsmanager:GetSecretValue", secret("prod/db-password"), True, None),
        (34, "sts:GetCallerIdentity", None, True, None),
        (39, "s3:GetObject", s3("prod-customer-data") + "/export/customers_2026_10.csv", False, "AccessDenied"),
    ]
    for minute, action, resource, success, error in steps:
        events.append(
            RawEvent(
                ts=base + timedelta(minutes=minute),
                principal_arn=mallory,
                action=action,
                resource_arn=resource,
                source_ip=attacker["ip"],
                country=attacker["country"],
                asn=attacker["asn"],
                user_agent=attacker["ua"],
                success=success,
                error_code=error,
                mfa_used=False,
                session_name="contractor",
                bytes_out=240_000 if success and action == "s3:GetObject" else 0,
            )
        )

    analyst = arn("prod", "user", "AnalystService")
    svc_base = REPLAY_START + timedelta(days=11, hours=3, minutes=2)
    events.append(
        RawEvent(
            ts=svc_base,
            principal_arn=analyst,
            action="s3:ListAllMyBuckets",
            source_ip="45.155.205.7",
            country="RU",
            asn="AS208046",
            user_agent="python-requests/2.31.0",
            session_name="analyst-svc",
        )
    )
    for index in range(12):
        events.append(
            RawEvent(
                ts=svc_base + timedelta(minutes=2 + index * 1, seconds=5),
                principal_arn=analyst,
                action="s3:GetObject",
                resource_arn=s3("prod-reports") + f"/2026/11/daily/report-{100 + index}.html",
                source_ip="45.155.205.7",
                country="RU",
                asn="AS208046",
                user_agent="python-requests/2.31.0",
                session_name="analyst-svc",
                bytes_out=90_000,
            )
        )
    events.append(
        RawEvent(
            ts=svc_base + timedelta(minutes=20),
            principal_arn=analyst,
            action="secretsmanager:ListSecrets",
            source_ip="45.155.205.7",
            country="RU",
            asn="AS208046",
            user_agent="python-requests/2.31.0",
            success=False,
            error_code="AccessDenied",
            session_name="analyst-svc",
        )
    )
    events.append(
        RawEvent(
            ts=svc_base + timedelta(minutes=22),
            principal_arn=analyst,
            action="secretsmanager:GetSecretValue",
            resource_arn=secret("prod/api-key"),
            source_ip="45.155.205.7",
            country="RU",
            asn="AS208046",
            user_agent="python-requests/2.31.0",
            success=False,
            error_code="AccessDenied",
            session_name="analyst-svc",
        )
    )
    events.append(
        RawEvent(
            ts=svc_base + timedelta(minutes=24),
            principal_arn=analyst,
            action="iam:ListUsers",
            source_ip="45.155.205.7",
            country="RU",
            asn="AS208046",
            user_agent="python-requests/2.31.0",
            success=False,
            error_code="AccessDenied",
            session_name="analyst-svc",
        )
    )

    deploy = arn("prod", "role", "CIDeployRole")
    deploy_base = REPLAY_START + timedelta(days=12, hours=1, minutes=38)
    deploy_steps = [
        (0, "iam:PassRole", arn("prod", "role", "ProdAdmin"), True, None),
        (3, "lambda:CreateFunction", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
        (6, "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
        (8, "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
        (11, "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
        (14, "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
        (17, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:instance/i-0crypt01", True, None),
        (20, "ec2:RunInstances", "arn:aws:ec2:us-east-1:111122223333:instance/i-0crypt02", True, None),
        (24, "lambda:UpdateFunctionCode", "arn:aws:lambda:us-east-1:111122223333:function:analytics-helper", True, None),
    ]
    for minute, action, resource, success, error in deploy_steps:
        events.append(
            RawEvent(
                ts=deploy_base + timedelta(minutes=minute),
                principal_arn=deploy,
                action=action,
                resource_arn=resource,
                source_ip="198.18.4.7",
                country="GB",
                asn="AS61300",
                user_agent="aws-cli/2.15.30 Python/3.11 Linux",
                success=success,
                error_code=error,
                session_name="codebuild",
            )
        )

    # Benign: paged SRE at 02:30 from the corporate VPN with MFA.
    sre = arn("prod", "role", "SreOncall")
    benign_base = REPLAY_START + timedelta(days=10, hours=2, minutes=30)
    benign_steps = [
        (0, "cloudwatch:GetMetricData", None),
        (3, "logs:FilterLogEvents", None),
        (7, "ssm:StartSession", ec2("prod-app-server")),
        (11, "secretsmanager:GetSecretValue", secret("prod/api-key")),
        (16, "ec2:RebootInstance", ec2("prod-app-server")),
        (20, "cloudwatch:GetMetricData", None),
    ]
    for minute, action, resource in benign_steps:
        events.append(
            RawEvent(
                ts=benign_base + timedelta(minutes=minute),
                principal_arn=sre,
                action=action,
                resource_arn=resource,
                source_ip="203.0.113.21",
                country="US",
                asn="AS64500",
                user_agent="aws-sdk-js/3.540.0",
                mfa_used=True,
                session_name="oncall",
            )
        )

    # Benign: monthly bulk export by the data engineering role from the service subnet.
    data_eng = arn("prod", "role", "DataEngRole")
    export_base = REPLAY_START + timedelta(days=12, hours=5, minutes=30)
    for index in range(40):
        events.append(
            RawEvent(
                ts=export_base + timedelta(seconds=index * 25),
                principal_arn=data_eng,
                action="s3:GetObject",
                resource_arn=s3("prod-customer-data") + f"/export/monthly/part-{index:04d}",
                source_ip="10.20.4.18",
                country="US",
                asn="AS16509",
                user_agent="aws-sdk-python/1.34.12",
                session_name="data-eng",
                bytes_out=1_200_000,
            )
        )
    return events


def build_dataset(seed: int = 20251130, days: int = REPLAY_DAYS):
    rng = random.Random(seed)
    profiles = build_profiles()
    events: list[RawEvent] = []
    for day in range(days):
        for profile in profiles.values():
            events.extend(_normal_events(rng, profile, day, days))
    events.extend(_incident_events())
    events.sort(key=lambda e: e.ts)

    deploys = [
        DeployEvent(ts=REPLAY_START + timedelta(days=1, hours=10), service="checkout-api", version="2.13.4",
                    change_type="deploy", description="Routine checkout deploy", account_name="prod"),
        DeployEvent(ts=REPLAY_START + timedelta(days=4, hours=14), service="identity-proxy", version="3.1.9",
                    change_type="deploy", description="Identity proxy rollout", account_name="prod"),
        DeployEvent(ts=REPLAY_START + timedelta(days=8, hours=9, minutes=30), service="checkout-api", version="2.14.0",
                    change_type="deploy", description="Checkout release with new payment retries", account_name="prod"),
        DeployEvent(ts=REPLAY_START + timedelta(days=11, hours=16, minutes=20), service="identity-proxy", version="3.2.0",
                    change_type="config", description="IAM role trust-policy update for identity-proxy", account_name="prod"),
        DeployEvent(ts=REPLAY_START + timedelta(days=13, hours=11), service="reports", version="5.0.1",
                    change_type="deploy", description="Report renderer release", account_name="prod"),
    ]

    ground_truth = [
        GroundTruth(
            label="INC-2026-11-11-contractor-compromise",
            principal_arn=arn("prod", "user", "mallory.contractor"),
            start_ts=REPLAY_START + timedelta(days=9, hours=2, minutes=13),
            end_ts=REPLAY_START + timedelta(days=9, hours=3, minutes=0),
            technique="Self-granted AdministratorAccess (iam:AttachUserPolicy) and data exfiltration",
            description="Contractor credential used from an NL VPS at 02:13 UTC: attaches AdministratorAccess to itself, "
                        "reads three customer-data exports and a production secret.",
            benign=False,
        ),
        GroundTruth(
            label="INC-2026-11-13-service-account-anomaly",
            principal_arn=arn("prod", "user", "AnalystService"),
            start_ts=REPLAY_START + timedelta(days=11, hours=3, minutes=2),
            end_ts=REPLAY_START + timedelta(days=11, hours=3, minutes=40),
            technique="Compromised service credentials: enumeration and failed secret access",
            description="AnalystService runs at 03:02 UTC from a RU VPS with a python-requests user agent: bucket "
                        "enumeration, mass report reads, then denied secret and IAM enumeration attempts.",
            benign=False,
        ),
        GroundTruth(
            label="INC-2026-11-14-deploy-role-abuse",
            principal_arn=arn("prod", "role", "CIDeployRole"),
            start_ts=REPLAY_START + timedelta(days=12, hours=1, minutes=38),
            end_ts=REPLAY_START + timedelta(days=12, hours=2, minutes=10),
            technique="iam:PassRole to ProdAdmin plus Lambda invocation (crypto-mining pattern)",
            description="CI deploy role used at 01:38 UTC from an unknown cloud ASN: passes the admin role to a new "
                        "Lambda, invokes it repeatedly and launches two large EC2 instances.",
            benign=False,
        ),
        GroundTruth(
            label="BENIGN-2026-11-12-sre-night-pager",
            principal_arn=arn("prod", "role", "SreOncall"),
            start_ts=REPLAY_START + timedelta(days=10, hours=2, minutes=30),
            end_ts=REPLAY_START + timedelta(days=10, hours=3, minutes=0),
            technique="Legitimate on-call incident response",
            description="Paged SRE works at 02:30 UTC from the corporate VPN with MFA, using the same actions as "
                        "previous night incidents. Must not be reported as an incident.",
            benign=True,
        ),
        GroundTruth(
            label="BENIGN-2026-11-14-bulk-export",
            principal_arn=arn("prod", "role", "DataEngRole"),
            start_ts=REPLAY_START + timedelta(days=12, hours=5, minutes=30),
            end_ts=REPLAY_START + timedelta(days=12, hours=6, minutes=0),
            technique="Scheduled monthly data export",
            description="DataEngRole performs its monthly bulk export from the service subnet. A volume spike on a "
                        "crown-jewel bucket, but no novelty in identity, action or location.",
            benign=True,
        ),
    ]

    return {
        "events": events,
        "deploys": deploys,
        "ground_truth": ground_truth,
        "principal_accounts": {p["name"]: p["account"] for p in PRINCIPALS},
    }


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def seed_database(session: Session, seed: int = 20251130, days: int = REPLAY_DAYS, force: bool = False) -> dict:
    existing = session.scalar(select(Account.id).limit(1))
    if existing is not None and not force:
        count = session.scalar(select(AuditEvent.id).limit(1))
        return {"seeded": False, "events": 0 if count is None else session.query(AuditEvent).count()}

    if force:
        Base.metadata.drop_all(bind=session.get_bind())
        Base.metadata.create_all(bind=session.get_bind())

    accounts: dict[str, Account] = {}
    for name, number, environment, crown in ACCOUNTS:
        account = Account(name=name, account_number=number, environment=environment, crown_jewel=crown)
        session.add(account)
        accounts[name] = account
    session.flush()

    policies: dict[str, Policy] = {}
    for spec in POLICIES + RESOURCE_POLICIES:
        is_boundary = spec.get("is_boundary", False)
        arn_value = f"arn:aws:iam::aws:policy/{spec['name']}" if spec["name"] in (PROD_ADMIN,) else (
            f"arn:aws:iam::{ACCOUNT_NUMBER['prod']}:policy/{spec['name']}"
        )
        policy = Policy(
            arn=arn_value,
            name=spec["name"],
            description=spec.get("description", ""),
            is_managed=True,
            is_boundary=is_boundary,
            document=spec["document"],
        )
        session.add(policy)
        policies[spec["name"]] = policy
    session.flush()

    resources: dict[str, Resource] = {}
    for name, resource_type, account, sensitivity, crown, description in RESOURCES:
        resource = Resource(
            arn=resource_arn(resource_type, name, account),
            name=name,
            resource_type=resource_type,
            account_id=accounts[account].id,
            sensitivity=sensitivity,
            crown_jewel=crown,
            description=description,
        )
        session.add(resource)
        resources[resource.arn] = resource
    session.flush()

    for resource_arn_value, policy_name in RESOURCE_POLICY_LINKS:
        session.add(
            ResourcePolicy(
                resource_id=resources[resource_arn_value].id,
                policy_id=policies[policy_name].id,
                policy_type="bucket",
            )
        )

    for spec in PRINCIPALS:
        principal = Principal(
            arn=arn(spec["account"], spec["kind"], spec["name"]),
            name=spec["name"],
            kind=spec["kind"],
            account_id=accounts[spec["account"]].id,
            is_admin=spec.get("is_admin", False),
            mfa_enabled=spec.get("mfa", False),
            created_at=REPLAY_START - timedelta(days=120),
            tags={"team": spec["account"], "owner": f"{spec['name'].split('.')[0]}@acme.example"},
            description=spec.get("description", ""),
        )
        session.add(principal)
        session.flush()
        for policy_name in spec.get("policies", []):
            session.add(
                Attachment(
                    principal_id=principal.id,
                    policy_id=policies[policy_name].id,
                    kind="identity",
                )
            )
        for policy_name in spec.get("boundary", []):
            session.add(
                Attachment(
                    principal_id=principal.id,
                    policy_id=policies[policy_name].id,
                    kind="boundary",
                )
            )
        if spec["kind"] == "role":
            trust = trust_policy_for(spec)
            session.add(trust)
            session.flush()
            session.add(
                Attachment(principal_id=principal.id, policy_id=trust.id, kind="trust")
            )
    session.flush()

    dataset = build_dataset(seed=seed, days=days)
    principal_account = {
        arn(spec["account"], spec["kind"], spec["name"]): spec["account"] for spec in PRINCIPALS
    }
    for event in dataset["events"]:
        session.add(event.to_row(principal_account.get(event.principal_arn, "")))
    for deploy in dataset["deploys"]:
        session.add(deploy)
    for label in dataset["ground_truth"]:
        session.add(label)

    session.flush()
    return {
        "seeded": True,
        "events": len(dataset["events"]),
        "principals": len(PRINCIPALS),
        "resources": len(RESOURCES),
        "ground_truth": len(dataset["ground_truth"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the IAM Shield fixture dataset")
    parser.add_argument("--reset", action="store_true", help="drop and recreate all tables")
    args = parser.parse_args()
    init_db()
    with session_scope() as session:
        stats = seed_database(session, force=args.reset)
    print(stats)


if __name__ == "__main__":
    main()
