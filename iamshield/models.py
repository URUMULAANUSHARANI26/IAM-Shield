"""SQLAlchemy models for the IAM inventory, replayed telemetry, findings and actions."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    account_number: Mapped[str] = mapped_column(String(16))
    environment: Mapped[str] = mapped_column(String(32))
    crown_jewel: Mapped[bool] = mapped_column(Boolean, default=False)

    principals: Mapped[list["Principal"]] = relationship(back_populates="account")


class Principal(Base):
    """An IAM identity: user, role or service account."""

    __tablename__ = "principals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    arn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(16))  # user | role | service
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tags: Mapped[dict] = mapped_column(JSON, default=dict)
    description: Mapped[str] = mapped_column(Text, default="")

    account: Mapped[Account] = relationship(back_populates="principals")
    attachments: Mapped[list["Attachment"]] = relationship(
        back_populates="principal", cascade="all, delete-orphan"
    )


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    arn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    is_managed: Mapped[bool] = mapped_column(Boolean, default=True)
    is_boundary: Mapped[bool] = mapped_column(Boolean, default=False)
    document: Mapped[dict] = mapped_column(JSON, default=dict)


class Attachment(Base):
    """Binds a policy to a principal. kind: identity | boundary | trust."""

    __tablename__ = "attachments"
    __table_args__ = (UniqueConstraint("principal_id", "policy_id", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    principal_id: Mapped[int] = mapped_column(ForeignKey("principals.id"))
    policy_id: Mapped[int] = mapped_column(ForeignKey("policies.id"))
    kind: Mapped[str] = mapped_column(String(16), default="identity")

    principal: Mapped[Principal] = relationship(back_populates="attachments")
    policy: Mapped[Policy] = relationship()


class Resource(Base):
    __tablename__ = "resources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    arn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128))
    resource_type: Mapped[str] = mapped_column(String(32))
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"))
    sensitivity: Mapped[int] = mapped_column(Integer, default=1)  # 1..5
    crown_jewel: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str] = mapped_column(Text, default="")


class ResourcePolicy(Base):
    __tablename__ = "resource_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    resource_id: Mapped[int] = mapped_column(ForeignKey("resources.id"))
    policy_id: Mapped[int] = mapped_column(ForeignKey("policies.id"))
    policy_type: Mapped[str] = mapped_column(String(32), default="bucket")


class AuditEvent(Base):
    """A CloudTrail-style event from the replayed telemetry."""

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_ts", "ts"),
        Index("ix_audit_events_principal_ts", "principal_arn", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    principal_arn: Mapped[str] = mapped_column(String(255), index=True)
    action: Mapped[str] = mapped_column(String(96), index=True)
    service: Mapped[str] = mapped_column(String(32), default="")
    resource_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    country: Mapped[str] = mapped_column(String(8), default="")
    asn: Mapped[str] = mapped_column(String(32), default="")
    user_agent: Mapped[str] = mapped_column(String(128), default="")
    region: Mapped[str] = mapped_column(String(32), default="")
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_used: Mapped[bool] = mapped_column(Boolean, default=False)
    session_name: Mapped[str] = mapped_column(String(64), default="")
    bytes_out: Mapped[int] = mapped_column(Integer, default=0)
    account_name: Mapped[str] = mapped_column(String(64), default="")


class DeployEvent(Base):
    __tablename__ = "deploy_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    service: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(32))
    change_type: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text, default="")
    account_name: Mapped[str] = mapped_column(String(64), default="")


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)


class Alert(Base):
    """A single explainable detection finding."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("analysis_runs.id"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    principal_arn: Mapped[str] = mapped_column(String(255), index=True)
    principal_name: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    score: Mapped[float] = mapped_column(Float, default=0.0)
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text, default="")
    explanation: Mapped[dict] = mapped_column(JSON, default=dict)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    event_ids: Mapped[list] = mapped_column(JSON, default=list)
    dedupe_key: Mapped[str] = mapped_column(String(255), index=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="open")

    incident: Mapped["Incident | None"] = relationship(back_populates="alerts")


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("analysis_runs.id"), index=True)
    correlation_key: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text, default="")
    probable_cause: Mapped[str] = mapped_column(Text, default="")
    technique: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    principal_arn: Mapped[str] = mapped_column(String(255), index=True)
    principal_name: Mapped[str] = mapped_column(String(128), default="")
    opened_at: Mapped[datetime] = mapped_column(DateTime)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="open")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    timeline: Mapped[list] = mapped_column(JSON, default=list)

    alerts: Mapped[list[Alert]] = relationship(back_populates="incident")


class RiskSnapshot(Base):
    __tablename__ = "risk_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("analysis_runs.id"), index=True)
    principal_arn: Mapped[str] = mapped_column(String(255), index=True)
    computed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    graph_risk: Mapped[float] = mapped_column(Float, default=0.0)
    over_grant_risk: Mapped[float] = mapped_column(Float, default=0.0)
    behavior_risk: Mapped[float] = mapped_column(Float, default=0.0)
    composite: Mapped[float] = mapped_column(Float, default=0.0)
    breakdown: Mapped[dict] = mapped_column(JSON, default=dict)


class RemediationAction(Base):
    """A runbook step: proposed, dry-run, approved/rejected, executed, rolled back."""

    __tablename__ = "remediation_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("analysis_runs.id"), nullable=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), nullable=True)
    principal_arn: Mapped[str] = mapped_column(String(255), index=True)
    runbook: Mapped[str] = mapped_column(String(64))
    action_type: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(255))
    rationale: Mapped[str] = mapped_column(Text, default="")
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    risk_class: Mapped[str] = mapped_column(String(16), default="medium")
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True)
    blast_radius: Mapped[int] = mapped_column(Integer, default=0)
    blast_radius_detail: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="proposed", index=True)
    dry_run_result: Mapped[dict] = mapped_column(JSON, default=dict)
    dry_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    actor: Mapped[str] = mapped_column(String(128), default="")
    approver: Mapped[str] = mapped_column(String(128), default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    rollback: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class RemediationAudit(Base):
    """Append-only audit trail for every remediation transition."""

    __tablename__ = "remediation_audit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    action_id: Mapped[int] = mapped_column(ForeignKey("remediation_actions.id"), index=True)
    event: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(128), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class ShadowChange(Base):
    """An applied remediation change in the local shadow inventory.

    The graph analyser overlays these changes so a fixed escalation path
    disappears from the next analysis run; rollback deactivates the row.
    """

    __tablename__ = "shadow_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action_id: Mapped[int | None] = mapped_column(ForeignKey("remediation_actions.id"), nullable=True)
    change: Mapped[dict] = mapped_column(JSON, default=dict)
    applied_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    reverted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class GroundTruth(Base):
    """Labelled incident used by the replay evaluation. Fixture metadata only."""

    __tablename__ = "ground_truth"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    label: Mapped[str] = mapped_column(String(64), unique=True)
    principal_arn: Mapped[str] = mapped_column(String(255))
    start_ts: Mapped[datetime] = mapped_column(DateTime)
    end_ts: Mapped[datetime] = mapped_column(DateTime)
    technique: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    benign: Mapped[bool] = mapped_column(Boolean, default=False)
