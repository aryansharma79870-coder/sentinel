"""Tests for the startup migration that upgrades a legacy database in place."""

from sqlalchemy import create_engine, inspect, text

from app.core.migrations import run_startup_migrations


LEGACY_SCHEMA = [
    """
    CREATE TABLE users (
        id CHAR(32) PRIMARY KEY,
        email VARCHAR,
        hashed_password VARCHAR,
        full_name VARCHAR,
        created_at DATETIME
    )
    """,
    """
    CREATE TABLE incidents (
        id CHAR(32) PRIMARY KEY,
        owner_id CHAR(32),
        incident_type VARCHAR NOT NULL,
        target VARCHAR NOT NULL,
        risk_score FLOAT NOT NULL,
        risk_level VARCHAR NOT NULL,
        reasoning TEXT,
        mitre_technique VARCHAR,
        ai_report TEXT,
        created_at DATETIME,
        resolved VARCHAR
    )
    """,
]


def _make_legacy_db(tmp_path):
    db_path = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with engine.begin() as conn:
        for statement in LEGACY_SCHEMA:
            conn.execute(text(statement))
        conn.execute(
            text(
                "INSERT INTO incidents (id, incident_type, target, risk_score, "
                "risk_level, reasoning, created_at, resolved) VALUES "
                "('i1', 'phishing_url', 'http://legacy.example', 80, 'high', "
                "'legacy row', '2024-01-01 00:00:00', 'resolved')"
            )
        )
    return engine


def test_legacy_resolved_column_is_renamed_and_preserved(tmp_path):
    engine = _make_legacy_db(tmp_path)

    applied = run_startup_migrations(engine)
    assert applied, "migration should report the changes it made"

    columns = {c["name"] for c in inspect(engine).get_columns("incidents")}
    assert "resolved" not in columns
    assert {
        "status", "assigned_to", "notes", "evidence", "dedupe_key", "updated_at",
    } <= columns

    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT status, notes, evidence, dedupe_key FROM incidents")
        ).one()
    assert row.status == "resolved", "legacy resolved value must survive the rename"
    assert row.notes == "[]"
    assert row.evidence is None
    assert row.dedupe_key is None


def test_migration_creates_lifecycle_indexes(tmp_path):
    engine = _make_legacy_db(tmp_path)
    run_startup_migrations(engine)

    indexes = {i["name"] for i in inspect(engine).get_indexes("incidents")}
    assert "ix_incidents_status_created_at" in indexes
    assert "ix_incidents_dedupe_key_status" in indexes
    assert "ix_incidents_owner_created_at" in indexes


def test_migration_is_idempotent(tmp_path):
    engine = _make_legacy_db(tmp_path)
    run_startup_migrations(engine)

    # A second startup on an already-migrated database must be a no-op.
    assert run_startup_migrations(engine) == []
