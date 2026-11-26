"""Persist scan verdicts as incidents, with deduplication.

Every scan endpoint shares this function so that ownership, evidence
structure, dedupe behaviour, and real-time notification are identical no
matter which detector produced the verdict.
"""

from datetime import timedelta

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.models import (
    ACTIVE_INCIDENT_STATUSES,
    Incident,
    User,
    utcnow,
)
from app.core.redis_utils import cache_clear
from app.services.alerting import INCIDENTS_CACHE_PREFIX, notify_alert
from app.services.serialization import serialize_incident, utc_iso

_RISK_ORDER = {"low": 0, "moderate": 1, "high": 2, "critical": 3}


def _wrap_evidence(evidence: dict | None) -> dict:
    """Normalise detector output into an auditable envelope."""
    now = utc_iso(utcnow())
    return {
        "first_seen_at": now,
        "last_seen_at": now,
        "occurrences": 1,
        "latest_scan": evidence or {},
    }


def _owner_scope(query, principal: User | None):
    """Restrict deduplication to the exact visibility scope.

    Agent scans (``principal is None``) only collapse against host-level rows.
    A logged-in user's repeat scans only collapse against that user's own rows,
    so one user's scan can never rewrite a shared or another user's incident.
    """
    if principal is None:
        return query.filter(Incident.owner_id.is_(None))
    return query.filter(Incident.owner_id == principal.id)


def record_incident(
    db: Session,
    *,
    principal: User | None,
    incident_type: str,
    target: str,
    risk_score: float,
    risk_level: str,
    reasoning: str | None,
    ai_report: str | None = None,
    evidence: dict | None = None,
    dedupe_key: str | None = None,
) -> tuple[Incident, bool]:
    """Save an incident or update a recent duplicate.

    Returns ``(incident, created)``. When ``dedupe_key`` matches an active
    incident from the configured window, that row is updated in place: the
    highest risk score wins, the occurrence counter increments, and the latest
    raw evidence is retained. Otherwise a new row is inserted.

    The function commits before triggering the live alert, so every consumer
    sees a stable incident ID.
    """
    # ── Trusted? Close it automatically and do not alert. ─────────────────
    from app.services.response import match_trust

    rule = match_trust(db, principal, incident_type, evidence)
    if rule is not None:
        rule.hits = (rule.hits or 0) + 1
        prior = None
        if dedupe_key:
            cutoff = utcnow() - timedelta(minutes=settings.DEDUPE_WINDOW_MINUTES)
            prior = (
                _owner_scope(db.query(Incident).filter(
                    Incident.dedupe_key == dedupe_key,
                    Incident.incident_type == incident_type,
                    Incident.status == "false_positive",
                    Incident.created_at >= cutoff,
                ), principal)
                .order_by(desc(Incident.created_at))
                .first()
            )
        if prior is not None:
            envelope = dict(prior.evidence or {})
            envelope["last_seen_at"] = utc_iso(utcnow())
            envelope["occurrences"] = int(envelope.get("occurrences", 1)) + 1
            envelope["latest_scan"] = evidence or envelope.get("latest_scan") or {}
            # Mark it, so the scan response says "trusted" and the agent stays quiet
            # (this may be the very case the user trusted, which had no marker yet).
            envelope["trusted_by"] = str(rule.id)
            prior.evidence = envelope
            prior.updated_at = utcnow()
            db.commit()
            db.refresh(prior)
            cache_clear(INCIDENTS_CACHE_PREFIX)
            return prior, False

        envelope = _wrap_evidence(evidence)
        envelope["trusted_by"] = str(rule.id)
        incident = Incident(
            owner_id=principal.id if principal else None,
            incident_type=incident_type,
            target=target,
            risk_score=risk_score,
            risk_level=risk_level,
            reasoning=reasoning,
            ai_report=None,
            status="false_positive",
            notes=[{"at": utc_iso(utcnow()), "by": "Sentinel",
                    "note": f"Closed automatically: matches your trust list ({rule.label or rule.value})."}],
            evidence=envelope,
            dedupe_key=dedupe_key,
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)
        cache_clear(INCIDENTS_CACHE_PREFIX)   # no live alert for trusted items
        return incident, True

    existing = None
    if dedupe_key:
        cutoff = utcnow() - timedelta(minutes=settings.DEDUPE_WINDOW_MINUTES)
        query = db.query(Incident).filter(
            Incident.dedupe_key == dedupe_key,
            Incident.incident_type == incident_type,
            Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            Incident.created_at >= cutoff,
        )
        existing = (
            _owner_scope(query, principal)
            .order_by(desc(Incident.created_at))
            .first()
        )

    if existing is not None:
        now_iso = utc_iso(utcnow())
        envelope = dict(existing.evidence or {})
        envelope["first_seen_at"] = envelope.get("first_seen_at") or now_iso
        envelope["last_seen_at"] = now_iso
        envelope["occurrences"] = int(envelope.get("occurrences", 1)) + 1
        envelope["latest_scan"] = evidence or envelope.get("latest_scan") or {}
        existing.evidence = envelope

        if risk_score >= (existing.risk_score or 0):
            existing.risk_score = risk_score
            existing.risk_level = risk_level
            existing.reasoning = reasoning or existing.reasoning
            if ai_report:
                existing.ai_report = ai_report

        existing.updated_at = utcnow()
        db.commit()
        db.refresh(existing)
        notify_alert(serialize_incident(existing))
        return existing, False

    incident = Incident(
        owner_id=principal.id if principal else None,
        incident_type=incident_type,
        target=target,
        risk_score=risk_score,
        risk_level=risk_level,
        reasoning=reasoning,
        ai_report=ai_report,
        status="open",
        notes=[],
        evidence=_wrap_evidence(evidence),
        dedupe_key=dedupe_key,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    notify_alert(serialize_incident(incident))
    return incident, True
