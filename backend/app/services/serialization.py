"""Single source of truth for the incident JSON shape.

Both the REST API and the real-time Socket.IO payload must serialize an
incident identically, otherwise the dashboard renders a row differently
depending on whether it arrived by polling or by live push. Keep that logic
here.
"""

from datetime import datetime, timezone

from app.models.models import Incident
from app.services.explainer import explain_incident


def utc_iso(value: datetime | None) -> str | None:
    """Serialize a datetime as an explicit UTC ISO-8601 string.

    Rows written before the timezone-aware migration may still be naive; they
    were produced by ``datetime.utcnow()``, so UTC is the correct assumption.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def serialize_incident(incident: Incident) -> dict:
    """Convert a persisted incident into JSON-safe API data."""
    return {
        "id": str(incident.id),
        "owner_id": str(incident.owner_id) if incident.owner_id else None,
        "incident_type": incident.incident_type,
        "target": incident.target,
        "risk_score": incident.risk_score,
        "risk_level": incident.risk_level,
        "reasoning": incident.reasoning,
        "mitre_technique": incident.mitre_technique,
        "ai_report": incident.ai_report,
        "status": incident.status or "open",
        "assigned_to": incident.assigned_to,
        "notes": incident.notes or [],
        "evidence": incident.evidence,
        "dedupe_key": incident.dedupe_key,
        "explanation": explain_incident(
            incident.incident_type,
            incident.risk_level,
            incident.risk_score,
            incident.target,
            incident.reasoning,
            incident.evidence,
        ),
        "created_at": utc_iso(incident.created_at),
        "updated_at": utc_iso(incident.updated_at),
    }
