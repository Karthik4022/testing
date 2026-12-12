"""Audit logging service (persisted, append-only)."""

from __future__ import annotations

from typing import Any

from backend.app.database.models import AuditLog
from backend.app.database.session import session_scope
from backend.app.core.logging_config import get_logger

logger = get_logger(__name__)


async def record(
    action: str,
    *,
    actor: str = "system",
    actor_id: int | None = None,
    target: str | None = None,
    scan_uuid: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    try:
        async with session_scope() as session:
            session.add(
                AuditLog(
                    action=action,
                    actor=actor,
                    actor_id=actor_id,
                    target=(target or "")[:255] or None,
                    scan_uuid=scan_uuid,
                    ip_address=ip_address,
                    user_agent=(user_agent or "")[:512] or None,
                    outcome=outcome,
                    details=details or {},
                )
            )
    except Exception as exc:  # noqa: BLE001 - auditing must never break the request path
        logger.error("audit write failed for %s: %s", action, exc)
