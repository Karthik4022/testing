"""Shared fixtures: isolated temp database, real ASGI app, authenticated clients.

Design notes
------------
* Every test module gets its own SQLite file under ``tmp_path`` so the developer's
  real ``instance/sentinel.db`` is never touched.
* The app is exercised over its real ASGI stack (middleware, cookies, CSRF),
  not by calling route functions directly.
* No network access is required for the unit/API suites; the demo-server fixture
  binds to an ephemeral port on 127.0.0.1 only when a test asks for it.
"""

from __future__ import annotations

import importlib
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --------------------------------------------------------------------------- env
# This MUST run at import time (conftest is imported before any test module), because
# test modules import ``backend.app.*`` at collection and the settings object is cached.
_TEST_ROOT = Path(tempfile.mkdtemp(prefix="sentinel-pytest-"))
os.environ.update(
    ENVIRONMENT="test",
    DATABASE_URL=f"sqlite+aiosqlite:///{_TEST_ROOT / 'test.db'}",
    INSTANCE_DIR=str(_TEST_ROOT),
    ARTIFACTS_DIR=str(_TEST_ROOT / "artifacts"),
    REPORTS_DIR=str(_TEST_ROOT / "reports"),
    JWT_SECRET_KEY="test-secret-key-not-for-production-use-0001",
    SESSION_SECRET="test-session-secret-value-0002",
    ALLOW_REGISTRATION="true",
    ALLOW_PRIVATE_TARGETS="true",
    PRIVATE_TARGET_ALLOWLIST='["127.0.0.1"]',
    BLOCK_PRIVATE_NETWORKS="true",
    BLOCK_METADATA_ENDPOINTS="true",
    OUTBOUND_ALLOW_PORTS="[80,443]",
    MAX_TOTAL_REQUESTS="400",
    SCAN_TIMEOUT_SECONDS="600",
    AI_ENABLED="true",
    RATE_LIMIT_ENABLED="false",
    LOGIN_MAX_ATTEMPTS="5",
    TRUSTED_PROXY_HEADERS="false",
    CORS_ORIGINS='["http://testserver"]',
)


@pytest.fixture(scope="session", autouse=True)
def _isolated_environment():
    """Expose the throwaway root; environment variables were set at import time."""
    yield _TEST_ROOT


@pytest.fixture(autouse=True)
async def _reset_db_engine():
    """Each async test gets a fresh engine bound to its own event loop.

    SQLAlchemy async engines cache connection pools bound to the loop that created
    them; reusing one across pytest-asyncio's per-test loops causes aiosqlite
    "Event loop is closed" errors and hangs.
    """
    from backend.app.database.session import dispose_engine, init_db

    await dispose_engine()
    await init_db()
    yield
    await dispose_engine()


@pytest.fixture(scope="session")
def app(_isolated_environment):
    from backend.app.main import create_app

    application = create_app()
    return application


@pytest.fixture()
async def client(app):
    """Unauthenticated ASGI client bound to the real app."""
    from asgi_lifespan import LifespanManager
    from httpx import ASGITransport, AsyncClient

    async with LifespanManager(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            yield async_client


@pytest.fixture()
async def auth_client(app):
    """Client with a real registered session + CSRF token (admin, first user)."""
    from asgi_lifespan import LifespanManager
    from httpx import ASGITransport, AsyncClient

    async with LifespanManager(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            username = f"pytest{os.urandom(3).hex()}"
            response = await async_client.post(
                "/api/auth/register",
                json={"username": username, "password": "Str0ngPass!2026"},
                headers={"X-CSRF-Token": "bootstrap"},
            )
            assert response.status_code in {201, 200}, response.text
            token = response.json()["csrf_token"]
            async_client.headers["X-CSRF-Token"] = token
            async_client.user = response.json()["user"]
            yield async_client


@pytest.fixture(scope="session")
def demo_server():
    """Run the intentionally vulnerable demo app on an ephemeral localhost port."""
    demo_path = PROJECT_ROOT / "demo" / "demo_server.py"
    spec = importlib.util.spec_from_file_location("sentinel_demo_server", demo_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    port = _free_port()
    server = module.ThreadingHTTPServer(("127.0.0.1", port), module.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
async def demo_scan(auth_client, demo_server):
    """Create (but do not wait for) an authorized scan of the demo server."""
    response = await auth_client.post(
        "/api/scans",
        json={
            "url": demo_server + "/",
            "authorization_confirmed": True,
            "authorization_name": "pytest",
            "active_testing": False,
            "options": {"crawl_max_pages": 3, "crawl_max_depth": 1, "performance_samples": 1},
        },
    )
    assert response.status_code == 202, response.text
    return response.json()
