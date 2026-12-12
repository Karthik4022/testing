"""Runtime settings, engine availability, users and audit endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_current_user, require_csrf, require_role
from backend.app.core.config import get_settings
from backend.app.core.exceptions import NotFoundError, ValidationError
from backend.app.core.security import utcnow
from backend.app.database.models import ScanConfiguration, User, UserRole
from backend.app.database.session import get_db
from backend.app.schemas.auth import UserOut, UserUpdate
from backend.app.services.audit import record as audit_record
from engines.common.tools import tool_availability

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/settings")
async def read_settings(user: User = Depends(get_current_user)):
    settings = get_settings()
    return {
        "settings": settings.public_dict(),
        "tools": [tool.__dict__ for tool in tool_availability(refresh=True)],
        "security_limits": {
            "block_private_networks": settings.block_private_networks,
            "allow_private_targets": settings.allow_private_targets,
            "private_target_allowlist": settings.private_target_allowlist,
            "domain_allowlist": settings.domain_allowlist,
            "domain_denylist": settings.domain_denylist,
            "outbound_ports": settings.outbound_allow_ports,
            "max_total_requests": settings.max_total_requests,
            "scan_timeout_seconds": settings.scan_timeout_seconds,
        },
    }


@router.get("/users", response_model=list[UserOut])
async def list_users(user: User = Depends(require_role(UserRole.ADMIN)), db: AsyncSession = Depends(get_db)):
    users = (await db.execute(select(User).order_by(User.id))).scalars().all()
    return [UserOut.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(
    user_id: int,
    payload: UserUpdate,
    actor: User = Depends(require_csrf),
    db: AsyncSession = Depends(get_db),
):
    if actor.role != UserRole.ADMIN:
        from backend.app.core.exceptions import PermissionError_

        raise PermissionError_("Administrator role required")
    target = await db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found")
    if payload.role:
        target.role = payload.role
    if payload.is_active is not None:
        if target.id == actor.id and not payload.is_active:
            raise ValidationError("You cannot deactivate your own account")
        target.is_active = payload.is_active
    await db.commit()
    await db.refresh(target)
    await audit_record("user.update", actor=actor.username, actor_id=actor.id, target=target.username,
                       details=payload.model_dump(exclude_none=True))
    return UserOut.model_validate(target)


@router.get("/configurations")
async def list_configurations(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    configs = (await db.execute(select(ScanConfiguration).order_by(ScanConfiguration.id.desc()).limit(50))).scalars().all()
    return [
        {"id": c.id, "name": c.name, "description": c.description, "options": c.options, "created_at": c.created_at}
        for c in configs
    ]


@router.get("/health")
async def health():
    from backend.app.database.session import healthcheck

    db_ok = await healthcheck()
    return {"status": "ok" if db_ok else "degraded", "database": db_ok, "version": get_settings().app_version}
