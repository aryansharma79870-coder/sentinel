import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from app.core.db import Base

# NOTE: incident_type and risk_level are plain strings, not strict Postgres
# Enum types. This was a deliberate fix: a strict Enum requires a database
# migration every time a new category is added (e.g. "process_anomaly" was
# missing and would have caused every process-monitor alert to fail on
# insert). Plain strings trade a little DB-level validation for zero
# migration friction -- validation still happens in application code.

VALID_INCIDENT_TYPES = {"phishing_url", "malicious_file", "deepfake_media",
                         "credential_leak", "network_anomaly", "process_anomaly"}
VALID_RISK_LEVELS = {"low", "moderate", "high", "critical"}

# Lifecycle states. "open" and "acknowledged" are considered active, which is
# what deduplication uses to avoid re-alerting on the same target repeatedly.
VALID_INCIDENT_STATUSES = {"open", "acknowledged", "resolved", "false_positive"}
ACTIVE_INCIDENT_STATUSES = ("open", "acknowledged")

# JSONB on PostgreSQL (indexable, compact) and plain JSON on SQLite so the API
# can be exercised without a Postgres instance.
JsonType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp used for every persisted row."""
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incidents = relationship("Incident", back_populates="owner")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Nullable on purpose: alerts from background monitors (network/process)
    # and agent-authenticated scans have no logged-in user to attach to.
    owner_id = Column(Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)

    incident_type = Column(String, nullable=False)
    target = Column(String, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String, nullable=False)

    reasoning = Column(Text, nullable=True)
    mitre_technique = Column(String, nullable=True)
    ai_report = Column(Text, nullable=True)

    # --- Case-management fields -------------------------------------------
    # `status` replaces the old `resolved` string. See core/migrations.py,
    # which renames the legacy column in place on existing databases.
    status = Column(String, nullable=False, default="open", index=True)
    assigned_to = Column(String, nullable=True, index=True)
    # Append-only audit log: [{"at": iso8601, "by": email, "note": "..."}]
    notes = Column(JsonType, nullable=False, default=list)
    # The raw signals that produced the verdict, so a decision is defensible
    # even after the analysis code changes.
    evidence = Column(JsonType, nullable=True)
    # Stable fingerprint (for example "file:<sha256>") used to collapse repeat
    # detections into one active incident.
    dedupe_key = Column(String(128), nullable=True, index=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    owner = relationship("User", back_populates="incidents")
    actions = relationship("ResponseAction", back_populates="incident", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_incidents_status_created_at", "status", "created_at"),
        Index("ix_incidents_owner_created_at", "owner_id", "created_at"),
        Index("ix_incidents_dedupe_key_status", "dedupe_key", "status"),
    )


# ── Response: trust rules and actions ─────────────────────────────────────────

TRUST_KINDS = {"file_hash", "domain", "program", "connection"}
ACTION_KINDS = {"quarantine", "kill", "block_domain", "block_ip"}


class TrustRule(Base):
    """"This is fine": future detections matching the rule are closed automatically.

    ``owner_id`` NULL means the rule covers host-level (agent) detections, which
    every user of this computer sees. A user's own rule covers their own scans.
    """

    __tablename__ = "trust_rules"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = Column(Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True, index=True)
    kind = Column(String(32), nullable=False)
    value = Column(String(512), nullable=False, index=True)
    label = Column(String(300), nullable=True)          # what the user saw when trusting it
    note = Column(Text, nullable=True)
    created_by = Column(String, nullable=True)
    source_incident_id = Column(Uuid(as_uuid=True), nullable=True)
    hits = Column(Float, nullable=False, default=0)     # detections closed by this rule
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_trust_kind_value", "kind", "value"),)


class ResponseAction(Base):
    """Something Sentinel did on this computer in response to an incident."""

    __tablename__ = "response_actions"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(Uuid(as_uuid=True), ForeignKey("incidents.id"), nullable=False, index=True)
    kind = Column(String(32), nullable=False)
    status = Column(String(16), nullable=False, default="done")   # done | undone | failed
    reversible = Column(String(5), nullable=False, default="yes")
    summary = Column(Text, nullable=True)
    details = Column(JsonType, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    undone_at = Column(DateTime(timezone=True), nullable=True)

    incident = relationship("Incident", back_populates="actions")
