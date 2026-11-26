"""Create durable Sentinel incidents, then publish them for live delivery.

PostgreSQL is the source of truth. Redis Pub/Sub is a best-effort live
notification path; a Redis outage must not erase an incident already saved.
"""

import hashlib
import json
import logging

from app.core.db import SessionLocal
from app.core.redis_utils import cache_clear, publish
from app.services.serialization import serialize_incident

logger = logging.getLogger(__name__)
INCIDENTS_CACHE_PREFIX = "sentinel:incidents:list:"
ALERT_CHANNEL = "sentinel:alerts"


def notify_alert(alert: dict) -> dict:
    """Invalidate the incident cache and broadcast an already-saved alert.

    Call this only after the incident exists in PostgreSQL. Redis is
    best-effort: losing a live event never loses the durable incident.
    """
    # Cache is derived data; TTL expiry is the fallback when Redis is down.
    cache_clear(INCIDENTS_CACHE_PREFIX)

    # Pub/Sub is not a queue: a disconnected client reloads history instead.
    published = publish(ALERT_CHANNEL, json.dumps(alert))

    # When Redis is up, the redis_alert_listener delivers the alert to
    # dashboards; emitting here too would deliver it twice. Fall back to a
    # direct Socket.IO emit only when Redis could not carry it.
    if not published:
        try:
            from app.realtime import broadcast_direct
            broadcast_direct(alert)
        except Exception:
            pass

    return alert


def _monitor_dedupe_key(incident_type: str, target: str) -> str:
    """Stable fingerprint for background-monitor alerts (fits VARCHAR(128))."""
    digest = hashlib.sha256(f"{incident_type}:{target}".encode("utf-8")).hexdigest()
    return f"monitor:{digest}"


def publish_alert(incident_type: str, target: str, risk_score: float,
                  risk_level: str, reasoning: str):
    """Persist a host-level incident from a background monitor, then broadcast.

    Delegates to ``record_incident`` so monitor alerts get the same evidence
    envelope, deduplication, and live notification as HTTP scans. These
    incidents are host-level (``owner_id = NULL``) because no user initiated
    them.
    """
    from app.services.incident_store import record_incident

    db = SessionLocal()
    try:
        incident, _created = record_incident(
            db,
            principal=None,
            incident_type=incident_type,
            target=target,
            risk_score=risk_score,
            risk_level=risk_level.lower(),
            reasoning=reasoning,
            evidence={"source": "background_monitor"},
            dedupe_key=_monitor_dedupe_key(incident_type, target),
        )
        return serialize_incident(incident)
    except Exception:
        db.rollback()
        logger.exception("Could not persist Sentinel incident; alert not published")
        raise
    finally:
        db.close()
