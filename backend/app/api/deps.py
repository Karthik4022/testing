"""Auth/session/CSRF dependencies for the API and the dashboard shell."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Cookie, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import get_settings
from backend.app.core.exceptions import AuthenticationError, CsrfError, PermissionError_, RateLimitError
from backend.app.core.logging_config import get_logger
from backend.app.core.security import csrf_valid, verify_session_token
from backend.app.database.models import User, UserRole
from backend.app.database.session import get_db

logger = get_logger(__name__)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
_role_rank = {UserRole.VIEWER: 1, UserRole.ANALYST: 2, UserRole.ADMIN: 3}


class RateLimiter:
    """In-memory sliding-window limiter (per process)."""

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._hits[key]
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return False
        bucket.append(now)
        return True


api_limiter = RateLimiter(get_settings().api_rate_limit_per_minute)
login_limiter = RateLimiter(get_settings().login_rate_limit_per_minute)


def client_ip(request: Request) -> str:
    settings = get_settings()
    forwarded = request.headers.get("x-forwarded-for")
    if settings.trusted_proxy_headers and forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def get_current_user(
    request: Request,
    session_token: Annotated[str | None, Cookie(alias="sentinel_session")] = None,
    db: AsyncSession = Depends(get_db),
) -> User:
    token = session_token or request.headers.get("x-session-token")
    if not token:
        raise AuthenticationError("Authentication required")
    data = verify_session_token(token)
    if data is None:
        raise AuthenticationError("Session expired or invalid")
    user = await db.get(User, int(data.get("uid", 0)))
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive")
    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > datetime.now(tz=timezone.utc):
            raise PermissionError_("Account temporarily locked after failed logins")
    request.state.user = user
    return user


def require_role(minimum: str):
    async def dependency(user: User = Depends(get_current_user)) -> User:
        if _role_rank.get(user.role, 0) < _role_rank.get(minimum, 99):
            raise PermissionError_(f"Requires {minimum} role")
        return user

    return dependency


async def require_csrf(
    request: Request,
    user: User = Depends(get_current_user),
    x_csrf_token: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> User:
    """Double-submit CSRF: token is delivered in the session cookie and echoed in a header."""
    if request.method in SAFE_METHODS:
        return user
    cookie_token = request.cookies.get("sentinel_csrf")
    if not csrf_valid(cookie_token, x_csrf_token):
        raise CsrfError("Invalid or missing CSRF token")
    return user


async def rate_limit(request: Request) -> None:
    key = f"{client_ip(request)}:{request.url.path}"
    if not api_limiter.allow(key):
        raise RateLimitError("Rate limit exceeded")


def set_session_cookies(response: Response, token: str, csrf_token: str) -> None:
    settings = get_settings()
    max_age = settings.session_max_age_seconds
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=settings.secure_cookies or settings.is_production,
        path="/",
    )
    # CSRF cookie is readable by JS by design (double-submit pattern)
    response.set_cookie(
        "sentinel_csrf",
        csrf_token,
        max_age=max_age,
        httponly=False,
        samesite="lax",
        secure=settings.secure_cookies or settings.is_production,
        path="/",
    )


def clear_session_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie("sentinel_csrf", path="/")
