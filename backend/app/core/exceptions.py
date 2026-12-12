"""Typed application exceptions mapped to HTTP responses in main.py."""

from __future__ import annotations


class SentinelError(Exception):
    """Base class for all application errors."""

    status_code = 500
    code = "internal_error"

    def __init__(self, message: str = "Internal server error", *, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class ValidationError(SentinelError):
    status_code = 422
    code = "validation_error"


class AuthenticationError(SentinelError):
    status_code = 401
    code = "authentication_required"


class PermissionError_(SentinelError):
    status_code = 403
    code = "permission_denied"


class CsrfError(SentinelError):
    """Double-submit CSRF validation failed (distinct code for client handling)."""

    status_code = 403
    code = "csrf_failed"


class NotFoundError(SentinelError):
    status_code = 404
    code = "not_found"


class ConflictError(SentinelError):
    status_code = 409
    code = "conflict"


class RateLimitError(SentinelError):
    status_code = 429
    code = "rate_limited"


class TargetNotAllowedError(SentinelError):
    status_code = 400
    code = "target_not_allowed"


class AuthorizationRequiredError(SentinelError):
    status_code = 403
    code = "authorization_required"


class EngineError(SentinelError):
    status_code = 500
    code = "engine_error"


class EngineUnavailableError(SentinelError):
    """Raised when an optional engine/tool is not installed or configured."""

    status_code = 503
    code = "engine_unavailable"


class ScanStateError(SentinelError):
    status_code = 409
    code = "invalid_scan_state"
