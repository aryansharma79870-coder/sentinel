"""API-level tests for the incident list, export, and lifecycle endpoints.

These run against an in-memory SQLite database with FastAPI dependency
overrides, so they exercise the real router code (visibility scoping, filters,
pagination, serialization, validation, and CSV escaping) without PostgreSQL,
Redis, or network access.
"""

import csv
import io
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import incidents as incidents_api
from app.core.db import Base, get_db
from app.core.security import get_current_user
from app.models.models import Incident, User
from app.services import incident_store


@pytest.fixture()
def api(monkeypatch):
    # Neither Redis nor Socket.IO is part of these tests. Stub the cache
    # helpers so the suite does not wait on connection timeouts, and stub live
    # fan-out to keep persistence assertions deterministic.
    monkeypatch.setattr(incidents_api, "cache_get", lambda key: None)
    monkeypatch.setattr(incidents_api, "cache_set", lambda *args, **kwargs: None)
    monkeypatch.setattr(incidents_api, "cache_clear", lambda *args, **kwargs: None)
    monkeypatch.setattr(incidents_api, "broadcast_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(incident_store, "notify_alert", lambda alert: alert)

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    setup = TestSession()
    user1 = User(email="analyst1@example.com", hashed_password="x", full_name="Analyst One")
    user2 = User(email="analyst2@example.com", hashed_password="x", full_name="Analyst Two")
    setup.add_all([user1, user2])
    setup.commit()
    user_ids = {"user1": user1.id, "user2": user2.id}
    setup.close()

    app = FastAPI()
    app.include_router(incidents_api.router)

    def override_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    def override_current_user():
        db = TestSession()
        try:
            return db.query(User).filter(User.id == user_ids["user1"]).one()
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = override_current_user

    def seed(**overrides):
        values = {
            "incident_type": "phishing_url",
            "target": "http://example.test/login",
            "risk_score": 55.0,
            "risk_level": "moderate",
            "reasoning": "seeded for tests",
            "owner_id": None,
            "status": "open",
        }
        values.update(overrides)

        db = TestSession()
        incident = Incident(**values)
        db.add(incident)
        db.commit()
        db.refresh(incident)
        incident_id = str(incident.id)
        db.close()
        return incident_id

    with TestClient(app) as client:
        yield {
            "client": client,
            "session": TestSession,
            "ids": user_ids,
            "seed": seed,
        }


# ---------------------------------------------------------------------------
# Dashboard summary and explanation
# ---------------------------------------------------------------------------

def test_stats_summary_counts_only_active_visible_incidents(api):
    seed, ids = api["seed"], api["ids"]
    seed(risk_level="critical", owner_id=ids["user1"])
    seed(risk_level="high", owner_id=None)
    seed(risk_level="critical", owner_id=ids["user1"], status="resolved")
    seed(risk_level="high", owner_id=ids["user1"], status="false_positive")
    seed(risk_level="critical", owner_id=ids["user2"])  # not visible to user1

    body = api["client"].get("/incidents/stats/summary").json()
    assert body["needs_attention"] == 2
    assert body["active_by_level"]["critical"] == 1
    assert body["active_by_level"]["high"] == 1
    assert body["by_status"]["resolved"] == 1
    assert body["total"] == 4


def test_stats_summary_has_timeline_and_type_breakdown(api):
    seed, ids = api["seed"], api["ids"]
    seed(risk_level="high", incident_type="malicious_file", owner_id=ids["user1"])
    seed(risk_level="low", incident_type="phishing_url", owner_id=None)

    body = api["client"].get("/incidents/stats/summary").json()
    assert len(body["timeline"]) == 14
    assert set(body["timeline"][0]) == {"date", "critical", "high", "moderate", "low"}
    today = body["timeline"][-1]
    assert today["high"] == 1 and today["low"] == 1
    assert body["by_type"] == {"malicious_file": 1, "phishing_url": 1}


def test_incident_payload_includes_explanation(api):
    incident_id = api["seed"](risk_level="high", owner_id=api["ids"]["user1"])
    body = api["client"].get(f"/incidents/{incident_id}").json()
    exp = body["explanation"]
    assert exp["needs_attention"] is True
    assert exp["what_to_do"] and exp["what_happened"]


# ---------------------------------------------------------------------------
# Visibility and list shape
# ---------------------------------------------------------------------------

def test_list_returns_own_and_host_level_incidents_only(api):
    api["seed"](target="own-target", owner_id=api["ids"]["user1"])
    api["seed"](target="host-target", owner_id=None)
    api["seed"](target="other-user-target", owner_id=api["ids"]["user2"])

    r = api["client"].get("/incidents")
    assert r.status_code == 200

    body = r.json()
    assert set(body) == {"items", "total", "limit", "offset"}
    assert body["total"] == 2
    assert {item["target"] for item in body["items"]} == {"own-target", "host-target"}
    assert body["items"][0]["status"] == "open"


def test_incident_payload_includes_lifecycle_fields(api):
    incident_id = api["seed"](owner_id=api["ids"]["user1"])

    r = api["client"].get(f"/incidents/{incident_id}")
    assert r.status_code == 200

    body = r.json()
    for field in (
        "id", "owner_id", "incident_type", "target", "risk_score", "risk_level",
        "status", "assigned_to", "notes", "evidence", "dedupe_key",
        "created_at", "updated_at",
    ):
        assert field in body, f"missing field {field}"
    assert body["notes"] == []


# ---------------------------------------------------------------------------
# Filtering, search, pagination
# ---------------------------------------------------------------------------

def test_status_and_search_filters(api):
    api["seed"](target="open-phish", status="open", owner_id=api["ids"]["user1"])
    api["seed"](target="acked-phish", status="acknowledged", owner_id=api["ids"]["user1"])
    api["seed"](target="resolved-phish", status="resolved", owner_id=api["ids"]["user1"])

    r = api["client"].get("/incidents", params={"status": "acknowledged"})
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["target"] == "acked-phish"

    r = api["client"].get("/incidents", params={"search": "resolved"})
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["target"] == "resolved-phish"


def test_pagination_reports_total_and_slices_items(api):
    for index in range(3):
        api["seed"](target=f"page-target-{index}", owner_id=api["ids"]["user1"])

    r = api["client"].get("/incidents", params={"limit": 1, "offset": 2})
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 3
    assert body["limit"] == 1
    assert body["offset"] == 2
    assert len(body["items"]) == 1


# ---------------------------------------------------------------------------
# Lifecycle updates
# ---------------------------------------------------------------------------

def test_patch_updates_status_assignment_and_appends_notes(api):
    incident_id = api["seed"](owner_id=api["ids"]["user1"])

    r = api["client"].patch(
        f"/incidents/{incident_id}",
        json={
            "status": "acknowledged",
            "assigned_to": "analyst2@example.com",
            "note": "Investigating on host-01",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "acknowledged"
    assert body["assigned_to"] == "analyst2@example.com"
    assert len(body["notes"]) == 1
    assert body["notes"][0]["by"] == "analyst1@example.com"
    assert body["notes"][0]["note"] == "Investigating on host-01"

    r = api["client"].patch(f"/incidents/{incident_id}", json={"note": "Second note"})
    assert r.status_code == 200
    assert len(r.json()["notes"]) == 2

    r = api["client"].patch(f"/incidents/{incident_id}", json={"assigned_to": None})
    assert r.status_code == 200
    assert r.json()["assigned_to"] is None


def test_patch_rejects_invalid_updates(api):
    incident_id = api["seed"](owner_id=api["ids"]["user1"])

    r = api["client"].patch(f"/incidents/{incident_id}", json={"status": "bogus"})
    assert r.status_code == 400

    r = api["client"].patch(
        f"/incidents/{incident_id}", json={"assigned_to": "nobody@example.com"}
    )
    assert r.status_code == 400

    r = api["client"].patch(f"/incidents/{incident_id}", json={})
    assert r.status_code == 400

    r = api["client"].patch(f"/incidents/{incident_id}", json={"note": "x" * 4001})
    assert r.status_code == 422


def test_cannot_read_or_update_another_users_private_incident(api):
    other_id = api["seed"](target="private", owner_id=api["ids"]["user2"])

    assert api["client"].get(f"/incidents/{other_id}").status_code == 404
    assert api["client"].patch(
        f"/incidents/{other_id}", json={"status": "resolved"}
    ).status_code == 404


def test_unknown_incident_id_returns_404(api):
    assert api["client"].get(f"/incidents/{uuid.uuid4()}").status_code == 404


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

def test_csv_export_is_scoped_and_neutralises_formulas(api):
    api["seed"](
        target='=HYPERLINK("http://evil.test")',
        owner_id=api["ids"]["user1"],
        reasoning="formula target",
    )
    api["seed"](target="other-user-secret", owner_id=api["ids"]["user2"])

    r = api["client"].get("/incidents/export.csv")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["content-type"].startswith("text/csv")

    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0][:5] == ["id", "created_at", "updated_at", "status", "risk_level"]

    exported_targets = [row[7] for row in rows[1:]]
    assert "other-user-secret" not in exported_targets
    assert len(exported_targets) == 1
    assert exported_targets[0].startswith("'="), "spreadsheet formula must be escaped"


# ---------------------------------------------------------------------------
# Deduplication (service level)
# ---------------------------------------------------------------------------

def test_record_incident_deduplicates_within_the_owner_scope(api):
    db = api["session"]()
    try:
        user = db.query(User).filter(User.id == api["ids"]["user1"]).one()

        first, created = incident_store.record_incident(
            db,
            principal=user,
            incident_type="process_anomaly",
            target="cmd.exe",
            risk_score=60.0,
            risk_level="moderate",
            reasoning="first sighting",
            evidence={"pid": 1},
            dedupe_key="process:a:b",
        )
        assert created is True

        second, created = incident_store.record_incident(
            db,
            principal=user,
            incident_type="process_anomaly",
            target="cmd.exe",
            risk_score=80.0,
            risk_level="high",
            reasoning="repeat sighting",
            evidence={"pid": 2},
            dedupe_key="process:a:b",
        )
        assert created is False
        assert second.id == first.id
        assert second.evidence["occurrences"] == 2
        assert second.evidence["latest_scan"] == {"pid": 2}
        # Escalation: the highest observed score is retained.
        assert second.risk_score == 80.0
        assert second.risk_level == "high"
    finally:
        db.close()
