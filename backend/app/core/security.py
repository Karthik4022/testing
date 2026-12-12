"""Password hashing, session tokens and CSRF helpers for the platform itself."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from itsdangerous import BadSignature, URLSafeTimedSerializer

from backend.app.core.config import get_settings

try:  # pragma: no cover - bcrypt is a hard dependency but degrade safely
    import bcrypt as _bcrypt
except Exception:  # pragma: no cover
    _bcrypt = None

_ALGO_FALLBACK = "pbkdf2_sha256"


def hash_password(password: str) -> str:
    """Hash a password with bcrypt (iterations handled by bcrypt itself)."""
    if not password:
        raise ValueError("password must not be empty")
    if _bcrypt is not None:
        return _bcrypt.hashpw(password.encode("utf-8"), _bcrypt.gensalt(rounds=12)).decode("utf-8")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 390_000).hex()
    return f"{_ALGO_FALLBACK}${salt}${digest}"


def verify_password(password: str, hashed: str) -> bool:
    if not password or not hashed:
        return False
    try:
        if hashed.startswith("$2"):
            if _bcrypt is None:  # pragma: no cover
                return False
            return _bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
        if hashed.startswith(f"{_ALGO_FALLBACK}$"):
            _, salt, digest = hashed.split("$", 2)
            candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 390_000).hex()
            return hmac.compare_digest(candidate, digest)
    except (ValueError, TypeError):
        return False
    return False


def _serializer() -> URLSafeTimedSerializer:
    settings = get_settings()
    return URLSafeTimedSerializer(settings.secret_key, salt="sentinel-session")


def create_session_token(user_id: int, role: str, username: str) -> str:
    settings = get_settings()
    payload = {
        "uid": user_id,
        "role": role,
        "username": username,
        "issued": datetime.now(tz=timezone.utc).isoformat(),
        "nonce": secrets.token_hex(8),
    }
    return _serializer().dumps(payload)


def verify_session_token(token: str) -> dict[str, Any] | None:
    settings = get_settings()
    try:
        data = _serializer().loads(token, max_age=settings.session_max_age_seconds)
    except (BadSignature, Exception):  # noqa: BLE001 - any tampering/invalidity is a failure
        return None
    if not isinstance(data, dict) or "uid" not in data:
        return None
    return data


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_valid(expected: str | None, provided: str | None) -> bool:
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def session_expiry() -> datetime:
    return utcnow() + timedelta(seconds=get_settings().session_max_age_seconds)
