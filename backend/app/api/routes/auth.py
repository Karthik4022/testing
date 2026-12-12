from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import (
    clear_session_cookies,
    client_ip,
    get_current_user,
    login_limiter,
    require_csrf,
    set_session_cookies,
)
from backend.app.core.config import get_settings
from backend.app.core.exceptions import AuthenticationError, ConflictError, PermissionError_, ValidationError
from backend.app.core.security import (
    create_session_token,
    hash_password,
    new_csrf_token,
    utcnow,
    verify_password,
)
from backend.app.database.models import User, UserRole
from backend.app.database.session import get_db
from backend.app.schemas.auth import LoginRequest, PasswordChange, RegisterRequest, TokenResponse, UserOut
from backend.app.services.audit import record as audit_record

router = APIRouter(prefix="/api/auth", tags=["auth"])

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


@router.post("/register", response_model=TokenResponse, status_code=201)
async def register(payload: RegisterRequest, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    settings = get_settings()
    if not settings.allow_registration and not settings.environment == "test":
        raise PermissionError_("Registration is disabled; ask an administrator for an account")
    existing = await db.execute(select(func.count(User.id)))
    first_user = (existing.scalar() or 0) == 0
    conflict = await db.execute(
        select(User).where((User.username == payload.username) | (User.email == payload.email if payload.email else False))
    )
    if conflict.scalar_one_or_none() is not None:
        raise ConflictError("Username or email already registered")
    role = UserRole.ADMIN if first_user else (payload.role or UserRole.ANALYST)
    if first_user and settings.default_admin_username and payload.username != settings.default_admin_username:
        role = UserRole.ANALYST
    user = User(
        username=payload.username,
        email=str(payload.email) if payload.email else None,
        password_hash=hash_password(payload.password),
        role=role,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    await audit_record(
        "auth.register", actor=user.username, actor_id=user.id, ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"), details={"role": role},
    )
    token = create_session_token(user.id, user.role, user.username)
    csrf = new_csrf_token()
    set_session_cookies(response, token, csrf)
    return TokenResponse(user=UserOut.model_validate(user), csrf_token=csrf, expires_in=settings.session_max_age_seconds)


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    settings = get_settings()
    ip = client_ip(request)
    username = payload.username.strip()
    if not login_limiter.allow(f"{ip}:{username}"):
        await audit_record("auth.login", actor=username, outcome="rate_limited", ip_address=ip)
        raise PermissionError_("Too many login attempts. Try again in a minute.")
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None:
        await audit_record("auth.login", actor=username, outcome="failed", ip_address=ip, details={"reason": "unknown_user"})
        raise AuthenticationError("Invalid username or password")
    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=utcnow().tzinfo)
        if locked_until > utcnow():
            raise PermissionError_("Account locked after repeated failed logins. Try again later.")
    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= MAX_FAILED_LOGINS:
            user.locked_until = utcnow() + timedelta(minutes=LOCKOUT_MINUTES)
            user.failed_login_count = 0
        await db.commit()
        await audit_record("auth.login", actor=username, outcome="failed", ip_address=ip)
        raise AuthenticationError("Invalid username or password")
    if not user.is_active:
        raise PermissionError_("Account is disabled")
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    await db.commit()
    await db.refresh(user)
    await audit_record("auth.login", actor=username, actor_id=user.id, outcome="success", ip_address=ip)
    token = create_session_token(user.id, user.role, user.username)
    csrf = new_csrf_token()
    set_session_cookies(response, token, csrf)
    return TokenResponse(user=UserOut.model_validate(user), csrf_token=csrf, expires_in=settings.session_max_age_seconds)


@router.post("/logout", status_code=204)
async def logout(
    request: Request,
    user: User = Depends(get_current_user),
):
    await audit_record("auth.logout", actor=user.username, actor_id=user.id, ip_address=client_ip(request))
    # Build the response *first* so delete_cookie headers are actually sent: returning a
    # fresh Response would silently drop the cookie invalidation.
    response = Response(status_code=204)
    clear_session_cookies(response)
    return response


@router.get("/me", response_model=UserOut)
async def me(user: User = Depends(get_current_user)):
    return UserOut.model_validate(user)


@router.post("/password", status_code=204)
async def change_password(
    payload: PasswordChange,
    user: User = Depends(require_csrf),
    db: AsyncSession = Depends(get_db),
):
    if not verify_password(payload.current_password, user.password_hash):
        raise AuthenticationError("Current password is incorrect")
    if verify_password(payload.new_password, user.password_hash):
        raise ValidationError("New password must differ from the current password")
    user.password_hash = hash_password(payload.new_password)
    await db.commit()
    await audit_record("auth.password_change", actor=user.username, actor_id=user.id)
    return Response(status_code=204)
