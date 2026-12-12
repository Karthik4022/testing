"""SENTINEL AI FastAPI application."""

from __future__ import annotations

import time
from typing import Any
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware

from backend.app.api.deps import api_limiter, client_ip
from backend.app.api.routes import ai as ai_routes
from backend.app.api.routes import auth as auth_routes
from backend.app.api.routes import dashboard as dashboard_routes
from backend.app.api.routes import scans as scan_routes
from backend.app.api.routes import settings_api
from backend.app.core.config import PROJECT_ROOT, get_settings
from backend.app.core.exceptions import SentinelError
from backend.app.core.logging_config import configure_logging, get_logger, new_request_id, request_id_var
from backend.app.database.session import dispose_engine, init_db
from backend.app.services.bootstrap import ensure_default_admin

logger = get_logger(__name__)
settings = get_settings()
configure_logging(settings.log_level, settings.log_json)

FRONTEND_DIR = PROJECT_ROOT / "frontend"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """The scanner's own dashboard must itself follow good practice."""

    CSP = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'; object-src 'none'"
    )

    async def dispatch(self, request: Request, call_next):  # noqa: ANN001
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith("/api") or request.url.path in {"/", "/index.html"}:
            response.headers.setdefault("Content-Security-Policy", self.CSP)
        if settings.secure_cookies or settings.is_production:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # noqa: ANN001
        request_id = new_request_id()
        request_id_var.set(request_id)
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time-Ms"] = f"{(time.perf_counter() - started) * 1000:.1f}"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # noqa: ANN001
        if request.url.path.startswith("/api/") and request.method != "OPTIONS":
            if not api_limiter.allow(f"{client_ip(request)}:{request.url.path}"):
                return JSONResponse(
                    status_code=429,
                    content={"error": {"code": "rate_limited", "message": "Too many requests"}},
                )
        return await call_next(request)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("starting %s v%s (%s)", settings.app_name, settings.app_version, settings.environment)
    await init_db()
    from backend.app.orchestrator.orchestrator import orchestrator

    await orchestrator.recover_stale_scans()
    await ensure_default_admin()
    if settings.ai_enabled:
        try:
            from ai.inference.engine import get_inference_engine

            status = get_inference_engine().status(refresh=True)
            logger.info("AI models available: %s/%s", status["available_count"], status["total_count"])
        except Exception as exc:  # noqa: BLE001
            logger.warning("AI model preload failed (platform continues): %s", exc)
    yield
    logger.info("shutting down")
    await dispose_engine()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Autonomous website testing, deep learning and security intelligence platform. "
            "Only test websites you are authorized to test."
        ),
        lifespan=lifespan,
        root_path=settings.root_path,
        docs_url="/api/docs" if not settings.is_production else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if not settings.is_production else None,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    if settings.cors_origins:
        from fastapi.middleware.cors import CORSMiddleware

        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "PUT"],
            allow_headers=["Content-Type", "X-CSRF-Token", "X-Session-Token"],
        )

    @app.exception_handler(SentinelError)
    async def sentinel_error_handler(request: Request, exc: SentinelError):  # noqa: ANN001
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):  # noqa: ANN001
        # exc.errors() carries raw exception objects in "ctx" (e.g. the ValueError a
        # field validator raised), which are not JSON serialisable - coerce everything.
        safe_errors = []
        for error in exc.errors()[:10]:
            safe_errors.append(
                {
                    "type": str(error.get("type", "")),
                    "loc": [str(part) for part in error.get("loc", ())],
                    "msg": str(error.get("msg", "")),
                    "input": _json_safe(error.get("input")),
                }
            )
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": safe_errors[0]["msg"] if safe_errors else "Invalid request payload",
                    "details": safe_errors,
                }
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):  # noqa: ANN001
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "internal_error", "message": "Unexpected server error"}},
        )

    app.include_router(auth_routes.router)
    app.include_router(scan_routes.router)
    app.include_router(dashboard_routes.router)
    app.include_router(ai_routes.router)
    app.include_router(settings_api.router)

    # ------------------------------------------------------------------ static/artifacts
    artifacts_root = settings.artifacts_root
    artifacts_root.mkdir(parents=True, exist_ok=True)
    app.mount("/artifacts", StaticFiles(directory=str(artifacts_root)), name="artifacts")

    @app.get("/api/artifacts/{scan_uuid}/{rest:path}")
    async def serve_artifact(scan_uuid: str, rest: str, request: Request):
        """Screenshot/artifact downloads are authenticated and path-confined."""
        from backend.app.core.security import verify_session_token

        token = request.cookies.get(settings.session_cookie_name)
        if not token or verify_session_token(token) is None:
            return JSONResponse(status_code=401, content={"error": {"code": "authentication_required"}})
        root = settings.artifacts_root.resolve()
        candidate = (root / scan_uuid / rest).resolve()
        if root not in candidate.parents or not candidate.is_file():
            return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
        return FileResponse(candidate)

    # ------------------------------------------------------------------ dashboard shell
    if FRONTEND_DIR.exists():
        @app.get("/", include_in_schema=False)
        async def index():
            return FileResponse(FRONTEND_DIR / "index.html")

        @app.get("/favicon.ico", include_in_schema=False)
        async def favicon():
            icon = FRONTEND_DIR / "assets" / "favicon.svg"
            if icon.exists():
                return FileResponse(icon, media_type="image/svg+xml")
            return Response(status_code=204)

        app.mount("/css", StaticFiles(directory=str(FRONTEND_DIR / "css")), name="css")
        app.mount("/js", StaticFiles(directory=str(FRONTEND_DIR / "js")), name="js")
        app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR / "assets")), name="assets")

    return app



def _json_safe(value: Any, depth: int = 0) -> Any:
    """Best-effort conversion of arbitrary validator input into JSON-safe data."""
    if depth > 3:
        return "<truncated>"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_safe(item, depth + 1) for item in value[:10]]
    if isinstance(value, dict):
        return {str(key): _json_safe(item, depth + 1) for key, item in list(value.items())[:10]}
    return str(value)


app = create_app()
