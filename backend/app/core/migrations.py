"""Idempotent startup migrations for the Sentinel database.

Alembic is not a dependency of this project yet, so this module upgrades an
existing database in place to the schema the models expect. It is written to be
safe on every process start:

* a fresh database is created by ``Base.metadata.create_all`` first, so these
  migrations simply find nothing to do;
* every operation is guarded by schema introspection;
* the SQL is dialect-aware (PostgreSQL in normal use, SQLite for tests).

The important upgrade is the legacy ``incidents.resolved`` string column, which
is renamed to ``status`` so the incident lifecycle can use real states.
"""

import logging

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)


# Column definitions used when adding a column to an existing table.
_INCIDENT_COLUMNS = {
    "postgresql": {
        "status": "VARCHAR NOT NULL DEFAULT 'open'",
        "assigned_to": "VARCHAR",
        "notes": "JSONB NOT NULL DEFAULT '[]'::jsonb",
        "evidence": "JSONB",
        "dedupe_key": "VARCHAR(128)",
    },
    "sqlite": {
        "status": "TEXT NOT NULL DEFAULT 'open'",
        "assigned_to": "TEXT",
        "notes": "TEXT NOT NULL DEFAULT '[]'",
        "evidence": "TEXT",
        "dedupe_key": "TEXT",
    },
}

_INCIDENT_INDEXES = {
    "ix_incidents_status": "status",
    "ix_incidents_assigned_to": "assigned_to",
    "ix_incidents_dedupe_key": "dedupe_key",
    "ix_incidents_created_at": "created_at",
    "ix_incidents_updated_at": "updated_at",
    "ix_incidents_status_created_at": "status, created_at",
    "ix_incidents_owner_created_at": "owner_id, created_at",
    "ix_incidents_dedupe_key_status": "dedupe_key, status",
}


def _dialect_key(engine: Engine) -> str:
    return "postgresql" if engine.dialect.name == "postgresql" else "sqlite"


def _run(engine: Engine, sql: str, applied: list[str]) -> None:
    """Execute one DDL/DML statement in its own transaction.

    Data-only statements are only recorded when they actually changed rows, so
    a second startup is reported as a true no-op.
    """
    try:
        with engine.begin() as conn:
            result = conn.execute(text(sql))
            changed = result.rowcount
        if not sql.strip().upper().startswith("UPDATE") or (changed and changed > 0):
            applied.append(sql.strip())
    except Exception as exc:  # pragma: no cover - defensive, logged for operators
        logger.warning("Startup migration skipped (%s): %s", sql.strip(), exc)


def _widen_timestamps(engine: Engine, table: str, applied: list[str]) -> None:
    """Add missing timestamp columns and make PostgreSQL store them as UTC."""
    dialect = _dialect_key(engine)
    columns = {c["name"]: c for c in inspect(engine).get_columns(table)}

    for name in ("created_at", "updated_at"):
        if name not in columns:
            if dialect == "postgresql":
                ddl = f"TIMESTAMPTZ NOT NULL DEFAULT now()"
            else:
                ddl = "DATETIME"
            _run(engine, f"ALTER TABLE {table} ADD COLUMN {name} {ddl}", applied)
            continue

        # PostgreSQL: convert legacy naive timestamps to timestamptz. The
        # values were written by datetime.utcnow(), so UTC is the correct
        # interpretation.
        if dialect == "postgresql" and not getattr(columns[name]["type"], "timezone", False):
            _run(
                engine,
                f"ALTER TABLE {table} ALTER COLUMN {name} TYPE TIMESTAMPTZ "
                f"USING {name} AT TIME ZONE 'UTC'",
                applied,
            )


def run_startup_migrations(engine: Engine) -> list[str]:
    """Bring an existing database up to date. Returns the statements applied.

    Call this *after* ``Base.metadata.create_all``. A database that is
    unreachable will raise from ``inspect()``; the caller decides whether that
    is fatal (at startup it is logged, not fatal).
    """
    applied: list[str] = []
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())

    if "incidents" not in tables:
        return applied

    dialect = _dialect_key(engine)

    # --- 1. Legacy `resolved` -> `status` --------------------------------
    columns = {c["name"]: c for c in inspector.get_columns("incidents")}
    if "resolved" in columns and "status" not in columns:
        if dialect == "postgresql" or engine.dialect.name == "sqlite":
            _run(
                engine,
                "ALTER TABLE incidents RENAME COLUMN resolved TO status",
                applied,
            )
    elif "resolved" in columns and "status" in columns:
        # Both columns exist (a partially applied upgrade). Preserve the old
        # values before the legacy column falls out of use.
        _run(
            engine,
            "UPDATE incidents SET status = resolved "
            "WHERE status IS NULL OR status = 'open'",
            applied,
        )

    # --- 2. Missing lifecycle columns ------------------------------------
    columns = {c["name"] for c in inspect(engine).get_columns("incidents")}
    for name, ddl in _INCIDENT_COLUMNS[dialect].items():
        if name not in columns:
            _run(engine, f"ALTER TABLE incidents ADD COLUMN {name} {ddl}", applied)

    # Normalise any rows that predate the default.
    _run(engine, "UPDATE incidents SET status = 'open' WHERE status IS NULL", applied)

    # --- 3. Timestamp types ----------------------------------------------
    _widen_timestamps(engine, "incidents", applied)
    if "users" in tables:
        _widen_timestamps(engine, "users", applied)

    # --- 4. Indexes -------------------------------------------------------
    existing_indexes = {i["name"] for i in inspect(engine).get_indexes("incidents")}
    for name, cols in _INCIDENT_INDEXES.items():
        if name not in existing_indexes:
            _run(engine, f"CREATE INDEX IF NOT EXISTS {name} ON incidents ({cols})", applied)

    if applied:
        logger.info("Applied %d startup migration statement(s)", len(applied))
    return applied
