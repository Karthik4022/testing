"""Lightweight, idempotent schema migrations plus Alembic bootstrap.

The project supports Alembic for versioned production migrations
(``alembic upgrade head``) and additionally runs these additive migrations at
startup so an existing SQLite database from an older build keeps working.
"""

from __future__ import annotations

import logging

from sqlalchemy import inspect, text

from backend.app.database.session import get_engine

logger = logging.getLogger(__name__)

# (table, column, ddl type) - additive only, applied when missing.
ADDITIVE_COLUMNS: list[tuple[str, str, str]] = [
    ("scan_jobs", "risk_level", "VARCHAR(16) DEFAULT 'unknown'"),
    ("vulnerabilities", "ml_prediction", "VARCHAR(40)"),
    ("vulnerabilities", "ml_confidence", "FLOAT"),
]

# Indexes created after columns exist; safe to re-run.
ADDITIVE_INDEXES: list[str] = [
    "CREATE INDEX IF NOT EXISTS ix_vuln_scan_severity ON vulnerabilities (scan_id, severity)",
    "CREATE INDEX IF NOT EXISTS ix_test_results_scan_status ON test_results (scan_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_audit_created ON audit_logs (created_at)",
]


async def _existing_columns(conn, table: str) -> set[str]:  # noqa: ANN001
    def _inspect(sync_conn):  # noqa: ANN001
        inspector = inspect(sync_conn)
        if table not in inspector.get_table_names():
            return set()
        return {col["name"] for col in inspector.get_columns(table)}

    return await conn.run_sync(_inspect)


async def run_migrations() -> None:
    engine = get_engine()
    async with engine.begin() as conn:
        for table, column, ddl in ADDITIVE_COLUMNS:
            cols = await _existing_columns(conn, table)
            if not cols:
                continue
            if column not in cols:
                logger.info("migration: adding %s.%s", table, column)
                await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
        for stmt in ADDITIVE_INDEXES:
            try:
                await conn.execute(text(stmt))
            except Exception as exc:  # noqa: BLE001 - index creation is best-effort on old schemas
                logger.debug("index migration skipped: %s", exc)
