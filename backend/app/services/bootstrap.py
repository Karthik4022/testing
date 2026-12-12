"""First-run bootstrap: optional default admin from environment."""

from __future__ import annotations

from sqlalchemy import func, select

from backend.app.core.config import get_settings
from backend.app.core.logging_config import get_logger
from backend.app.core.security import hash_password
from backend.app.database.models import User, UserRole
from backend.app.database.session import session_scope

logger = get_logger(__name__)


async def ensure_default_admin() -> None:
    settings = get_settings()
    async with session_scope() as session:
        count = (await session.execute(select(func.count(User.id)))).scalar() or 0
        if count > 0:
            return
        username = settings.default_admin_username
        password = settings.default_admin_password
        if not username or not password:
            logger.info(
                "no users yet: the first account created through the UI becomes the administrator "
                "(or set DEFAULT_ADMIN_USERNAME/PASSWORD in .env)"
            )
            return
        if len(password) < settings.password_min_length:
            logger.warning("default admin password is too short (<%s chars); skipping auto-creation", settings.password_min_length)
            return
        session.add(
            User(
                username=username,
                password_hash=hash_password(password),
                role=UserRole.ADMIN,
                is_active=True,
            )
        )
        logger.info("created default administrator '%s'", username)
