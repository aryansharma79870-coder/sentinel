"""Incident history and case-lifecycle API.

PostgreSQL is the source of truth. Redis is used only as a short-lived cache
for list responses; every write invalidates it, and a Redis outage simply
falls back to the database.
"""

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.redis_utils import cache_clear, cache_get, cache_set
from app.core.security import get_current_user
from app.models.models import (
    VALID_INCIDENT_STATUSES,
    Incident,
    User,
    utcnow,
)
from app.realtime import broadcast_event
from app.services.serialization import serialize_incident, utc_iso

router = APIRouter(prefix="/incidents", tags=["incidents"])

CACHE_PREFIX = "sentinel:incidents:list:"
CACHE_TTL_SECONDS = 30
EXPORT_MAX_ROWS = 10_000


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _visible_query(db: Session, user: User):
    """Incidents this user may see: their own plus host-level agent events."""
    return db.query(Incident).filter(
        or_(Incident.owner_id == user.id, Incident.owner_id.is_(None))
    )


def _apply_filters(
    query,
    status: str | None,
    risk_level: str | None,
    incident_type: str | None,
    assigned_to: str | None,
    search: str | None,
):
    if status:
        query = query.filter(Incident.status == status)
    if risk_level:
        query = query.filter(Incident.risk_level == risk_level)
    if incident_type:
        query = query.filter(Incident.incident_type == incident_type)
    if assigned_to:
        query = query.filter(Incident.assigned_to == assigned_to)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Incident.target.ilike(pattern),
                Incident.reasoning.ilike(pattern),
                Incident.assigned_to.ilike(pattern),
            )
        )
    return query


def _cache_key(user_id, params: dict) -> str:
    fingerprint = json.dumps(params, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:20]
    return f"{CACHE_PREFIX}{user_id}:{digest}"


def _invalidate_cache() -> None:
    # Derived data only; if Redis is down the TTL will clear stale entries.
    cache_clear(CACHE_PREFIX)


def _get_visible_incident(db: Session, user: User, incident_id: uuid.UUID) -> Incident:
    incident = (
        _visible_query(db, user)
        .filter(Incident.id == incident_id)
        .first()
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in exported text fields."""
    if value is None:
        return ""
    text = str(value)
    if text[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


# ---------------------------------------------------------------------------
# List / search / paginate
# ---------------------------------------------------------------------------

@router.get("")
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    status: str | None = Query(default=None, pattern="^(open|acknowledged|resolved|false_positive)$"),
    risk_level: str | None = Query(default=None, pattern="^(low|moderate|high|critical)$"),
    incident_type: str | None = Query(default=None, max_length=64),
    assigned_to: str | None = Query(default=None, max_length=320),
    search: str | None = Query(default=None, max_length=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return a filtered page of incidents visible to the current user.

    Response shape: ``{"items": [...], "total": N, "limit": N, "offset": N}``.
    """
    cache_params = {
        "limit": limit,
        "offset": offset,
        "status": status,
        "risk_level": risk_level,
        "incident_type": incident_type,
        "assigned_to": assigned_to,
        "search": search,
    }
    cache_key = _cache_key(current_user.id, cache_params)
    cached = cache_get(cache_key)
    if cached:
        try:
            return json.loads(cached)
        except json.JSONDecodeError:
            # A malformed entry must never break the endpoint.
            pass

    base = _apply_filters(
        _visible_query(db, current_user),
        status,
        risk_level,
        incident_type,
        assigned_to,
        search,
    )
    total = base.count()
    incidents = (
        base.order_by(desc(Incident.created_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    result = {
        "items": [serialize_incident(i) for i in incidents],
        "total": total,
        "limit": limit,
        "offset": offset,
    }

    cache_set(cache_key, CACHE_TTL_SECONDS, json.dumps(result))

    return result


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

@router.get("/export.csv")
def export_incidents(
    status: str | None = Query(default=None, pattern="^(open|acknowledged|resolved|false_positive)$"),
    risk_level: str | None = Query(default=None, pattern="^(low|moderate|high|critical)$"),
    incident_type: str | None = Query(default=None, max_length=64),
    assigned_to: str | None = Query(default=None, max_length=320),
    search: str | None = Query(default=None, max_length=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Download up to 10,000 visible incidents as CSV (same filters as list)."""
    query = _apply_filters(
        _visible_query(db, current_user),
        status,
        risk_level,
        incident_type,
        assigned_to,
        search,
    )
    incidents = (
        query.order_by(desc(Incident.created_at))
        .limit(EXPORT_MAX_ROWS)
        .all()
    )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "id", "created_at", "updated_at", "status", "risk_level", "risk_score",
        "incident_type", "target", "assigned_to", "owner_id", "reasoning",
        "notes", "evidence", "dedupe_key",
    ])
    for i in incidents:
        writer.writerow([
            str(i.id),
            utc_iso(i.created_at),
            utc_iso(i.updated_at),
            _csv_safe(i.status),
            _csv_safe(i.risk_level),
            i.risk_score,
            _csv_safe(i.incident_type),
            _csv_safe(i.target),
            _csv_safe(i.assigned_to),
            _csv_safe(i.owner_id),
            _csv_safe(i.reasoning),
            _csv_safe(json.dumps(i.notes or [], ensure_ascii=False)),
            _csv_safe(json.dumps(i.evidence or {}, ensure_ascii=False)),
            _csv_safe(i.dedupe_key),
        ])

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"sentinel-incidents-{stamp}.csv"
    # utf-8-sig keeps Excel from mangling non-ASCII targets.
    content = buffer.getvalue().encode("utf-8-sig")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Summary counts for the dashboard header
# ---------------------------------------------------------------------------

@router.get("/stats/summary")
def incident_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Counts the dashboard needs to answer "do I have a problem right now?".

    ``needs_attention`` is the number of active (open or acknowledged) high or
    critical incidents. It is computed in SQL so it is correct regardless of how
    many incidents the list view has loaded.
    """
    from sqlalchemy import func

    from app.models.models import ACTIVE_INCIDENT_STATUSES

    visible = _visible_query(db, current_user).subquery()

    def _count(*conditions):
        query = db.query(func.count()).select_from(visible)
        for cond in conditions:
            query = query.filter(cond)
        return query.scalar() or 0

    active = visible.c.status.in_(ACTIVE_INCIDENT_STATUSES)
    by_level = {
        level: _count(active, visible.c.risk_level == level)
        for level in ("critical", "high", "moderate", "low")
    }
    by_status = {
        status: _count(visible.c.status == status)
        for status in sorted(VALID_INCIDENT_STATUSES)
    }
    # Activity over the last 14 days and the mix of incident types, aggregated
    # in Python so it behaves identically on PostgreSQL and SQLite.
    from datetime import timedelta

    days = 14
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    timeline = {
        (start + timedelta(days=i)).isoformat(): {
            "critical": 0, "high": 0, "moderate": 0, "low": 0,
        }
        for i in range(days)
    }
    cutoff = datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)
    recent_rows = (
        _visible_query(db, current_user)
        .filter(Incident.created_at >= cutoff)
        .with_entities(Incident.created_at, Incident.risk_level)
        .limit(20_000)
        .all()
    )
    for created_at, level in recent_rows:
        if created_at is None:
            continue
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        bucket = timeline.get(created_at.astimezone(timezone.utc).date().isoformat())
        if bucket is not None and level in bucket:
            bucket[level] += 1

    by_type: dict[str, int] = {}
    type_rows = (
        _visible_query(db, current_user)
        .with_entities(Incident.incident_type, func.count())
        .group_by(Incident.incident_type)
        .all()
    )
    for incident_type, count in type_rows:
        by_type[incident_type] = count

    return {
        "needs_attention": by_level["critical"] + by_level["high"],
        "active_by_level": by_level,
        "by_status": by_status,
        "by_type": by_type,
        "timeline": [{"date": d, **counts} for d, counts in timeline.items()],
        "total": _count(),
    }


# ---------------------------------------------------------------------------
# Read one incident
# ---------------------------------------------------------------------------

@router.get("/{incident_id}")
def get_incident(
    incident_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incident = _get_visible_incident(db, current_user, incident_id)
    return serialize_incident(incident)


# ---------------------------------------------------------------------------
# Lifecycle: acknowledge / assign / note / resolve / false-positive
# ---------------------------------------------------------------------------

class IncidentUpdate(BaseModel):
    status: str | None = None
    assigned_to: str | None = None
    note: str | None = Field(default=None, max_length=4000)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update lifecycle state, assignment, or append an audit note.

    All changes are recorded against the requesting user. Status transitions
    are intentionally unconstrained (any valid state may follow any other) so
    an analyst can correct a mistaken closure; the note log provides the audit
    trail.
    """
    incident = _get_visible_incident(db, current_user, incident_id)
    updates = payload.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(status_code=400, detail="No changes supplied")

    if "status" in updates:
        new_status = updates["status"]
        if new_status not in VALID_INCIDENT_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status. Allowed: {', '.join(sorted(VALID_INCIDENT_STATUSES))}",
            )
        incident.status = new_status

    if "assigned_to" in updates:
        assignee = (updates["assigned_to"] or "").strip()
        if not assignee:
            incident.assigned_to = None
        else:
            user = db.query(User).filter(User.email == assignee).first()
            if user is None:
                raise HTTPException(status_code=400, detail="No registered user with that email")
            incident.assigned_to = user.email

    note_text = (updates.get("note") or "").strip()
    if note_text:
        # Reassign (rather than mutate in place) so SQLAlchemy detects the
        # change to the JSON column.
        notes = list(incident.notes or [])
        notes.append({
            "at": utc_iso(utcnow()),
            "by": current_user.email,
            "note": note_text,
        })
        incident.notes = notes

    incident.updated_at = utcnow()
    db.commit()
    db.refresh(incident)

    serialized = serialize_incident(incident)
    _invalidate_cache()
    broadcast_event("incident_updated", serialized)
    return serialized
