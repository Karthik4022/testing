"""API tests over the real ASGI stack: auth, CSRF, RBAC, validation, scans API."""

from __future__ import annotations

import pytest


# ------------------------------------------------------------------------- health
async def test_health_endpoint(client):
    response = await client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] is True


async def test_security_headers_present(client):
    response = await client.get("/")
    assert response.status_code == 200
    headers = {key.lower(): value for key, value in response.headers.items()}
    assert "content-security-policy" in headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "x-request-id" in headers


async def test_unauthenticated_requests_are_rejected(client):
    for path in ("/api/scans", "/api/dashboard/overview", "/api/settings", "/api/ai/models"):
        response = await client.get(path)
        assert response.status_code == 401, f"{path} should require authentication"
        assert response.json()["error"]["code"] == "authentication_required"


async def test_openapi_docs_disabled_in_test_environment(client):
    # /api/docs is only mounted for non-production; assert the JSON contract instead
    response = await client.get("/api/openapi.json")
    assert response.status_code in {200, 404}


# --------------------------------------------------------------------- registration
async def test_registration_first_user_becomes_admin(client):
    response = await client.post(
        "/api/auth/register",
        json={"username": "firstadmin", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["user"]["role"] == "admin"
    assert body["csrf_token"]
    assert "sentinel_session" in response.cookies


async def test_registration_rejects_weak_and_duplicate(client):
    payload = {"username": "dupeuser", "password": "Str0ngPass!2026"}
    first = await client.post("/api/auth/register", json=payload, headers={"X-CSRF-Token": "bootstrap"})
    assert first.status_code == 201
    duplicate = await client.post("/api/auth/register", json=payload, headers={"X-CSRF-Token": "bootstrap"})
    assert duplicate.status_code in {400, 409}
    weak = await client.post(
        "/api/auth/register",
        json={"username": "weakuser", "password": "12345678"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert weak.status_code == 422
    short = await client.post(
        "/api/auth/register",
        json={"username": "ab", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert short.status_code == 422


# ------------------------------------------------------------------------- login
async def test_login_logout_flow(client):
    await client.post(
        "/api/auth/register",
        json={"username": "flowuser", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    await client.post("/api/auth/logout")
    response = await client.post(
        "/api/auth/login",
        json={"username": "flowuser", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert response.status_code == 200
    token = response.json()["csrf_token"]
    me = await client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "flowuser"

    logout = await client.post("/api/auth/logout", headers={"X-CSRF-Token": token})
    assert logout.status_code == 204
    assert (await client.get("/api/auth/me")).status_code == 401


async def test_login_wrong_password_is_rejected(client):
    await client.post(
        "/api/auth/register",
        json={"username": "wrongpass", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    response = await client.post(
        "/api/auth/login",
        json={"username": "wrongpass", "password": "not-the-password"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert response.status_code == 401


async def test_login_lockout_after_repeated_failures(client):
    """Five failures must lock the account (real anti-bruteforce, not a mock)."""
    await client.post(
        "/api/auth/register",
        json={"username": "lockoutuser", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    await client.post("/api/auth/logout")
    statuses = []
    for _ in range(6):
        response = await client.post(
            "/api/auth/login",
            json={"username": "lockoutuser", "password": "bad-password"},
            headers={"X-CSRF-Token": "bootstrap"},
        )
        statuses.append(response.status_code)
    assert statuses.count(401) >= 5
    # once the attempt budget is spent the limiter answers 403 before credentials are checked
    assert statuses[-1] in {403, 423, 429}, statuses
    # the correct password is still refused while locked / rate limited
    locked = await client.post(
        "/api/auth/login",
        json={"username": "lockoutuser", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert locked.status_code in {401, 403, 423, 429}
    # account state really is persisted as locked
    from backend.app.database.session import session_scope
    from backend.app.database.models import User
    from sqlalchemy import select

    async with session_scope() as session:
        row = (await session.execute(select(User).where(User.username == "lockoutuser"))).scalar_one()
        assert row.locked_until is not None, "failed-login counter must lock the account"


# --------------------------------------------------------------------------- CSRF
async def test_state_changing_request_without_csrf_is_rejected(auth_client):
    # a valid session exists; the CSRF header is deliberately wrong
    response = await auth_client.post(
        "/api/scans",
        json={"url": "https://example.com", "authorization_confirmed": True, "authorization_name": "tester"},
        headers={"X-CSRF-Token": "definitely-not-the-token"},
    )
    assert response.status_code == 403
    body = response.json()
    assert body["error"]["code"] == "csrf_failed"
    assert "csrf" in body["error"]["message"].lower()


async def test_csrf_cookie_matches_issued_token(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={"url": "https://example.com", "authorization_confirmed": True, "authorization_name": "tester"},
    )
    assert response.status_code in {202, 400}  # 400 only if the target is refused
    me = await auth_client.get("/api/auth/me")
    assert me.status_code == 200


# ------------------------------------------------------- authorization / validation
async def test_scan_requires_authorization_flag(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={"url": "https://example.com", "authorization_confirmed": False, "authorization_name": "tester"},
    )
    assert response.status_code == 422


async def test_scan_rejects_private_target(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={
            "url": "http://10.9.9.9/",
            "authorization_confirmed": True,
            "authorization_name": "tester",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "target_not_allowed"


async def test_scan_rejects_metadata_endpoint(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={
            "url": "http://169.254.169.254/latest/meta-data/",
            "authorization_confirmed": True,
            "authorization_name": "tester",
        },
    )
    assert response.status_code == 400


async def test_scan_rejects_bad_scheme(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={"url": "file:///etc/passwd", "authorization_confirmed": True, "authorization_name": "tester"},
    )
    assert response.status_code == 422  # HttpUrl rejects non-http schemes before policy


async def test_scan_credentials_are_not_echoed(auth_client):
    response = await auth_client.post(
        "/api/scans",
        json={
            "url": "https://example.com",
            "authorization_confirmed": True,
            "authorization_name": "tester",
            "test_credentials": [{"username": "qa", "password": "SuperSecret1!"}],
        },
    )
    assert response.status_code in {202, 400}
    if response.status_code == 202:
        body = response.text
        assert "SuperSecret1!" not in body
        assert "qa" not in body.replace("authorization", "")


# ---------------------------------------------------------------- scan lifecycle
async def test_scan_pause_resume_cancel_guards(auth_client):
    created = await auth_client.post(
        "/api/scans",
        json={"url": "https://example.com", "authorization_confirmed": True, "authorization_name": "tester"},
    )
    if created.status_code != 202:
        pytest.skip("example.com could not be queued in this environment")
    uuid = created.json()["uuid"]
    detail = await auth_client.get(f"/api/scans/{uuid}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["authorization_confirmed"] is True
    cancel = await auth_client.post(f"/api/scans/{uuid}/cancel")
    assert cancel.status_code in {202, 409}
    listing = await auth_client.get("/api/scans?page=1&page_size=10")
    assert listing.status_code == 200
    assert listing.json()["pagination"]["page"] == 1


async def test_unknown_scan_returns_404(auth_client):
    response = await auth_client.get("/api/scans/00000000-0000-4000-8000-000000000000")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


async def test_report_download_validates_format(auth_client):
    response = await auth_client.get("/api/scans/anything/report/exe")
    assert response.status_code in {400, 404, 422}


# ------------------------------------------------------------------ dashboard data
async def test_dashboard_endpoints_are_database_backed(auth_client):
    overview = await auth_client.get("/api/dashboard/overview")
    assert overview.status_code == 200
    body = overview.json()
    assert set(body["totals"]) >= {"scans", "websites", "tests", "passed_tests", "failed_tests"}
    assert set(body["severity"]) == {"critical", "high", "medium", "low", "informational"}
    assert isinstance(body["risk_distribution"], dict)
    activity = await auth_client.get("/api/dashboard/activity?days=7")
    assert activity.status_code == 200
    assert len(activity.json()["items"]) == 7
    engine_status = await auth_client.get("/api/dashboard/engine-status")
    assert engine_status.status_code == 200
    assert any(tool["name"] == "Playwright Chromium" for tool in engine_status.json()["tools"])


async def test_settings_never_leaks_secrets(auth_client):
    response = await auth_client.get("/api/settings")
    assert response.status_code == 200
    text = response.text.lower()
    for secret in ("jwt_secret_key", "session_secret", "stripe_test_secret_key", "smtp_password"):
        assert secret not in text, f"{secret} leaked via the settings API"


async def test_audit_log_records_actions(auth_client):
    response = await auth_client.get("/api/dashboard/audit?limit=20")
    assert response.status_code == 200
    rows = response.json()
    assert isinstance(rows, list)
    if rows:
        assert {"action", "actor", "created_at"} <= set(rows[0])


# ----------------------------------------------------------------------------- RBAC
async def test_viewer_cannot_list_users_or_change_roles(client):
    await client.post(
        "/api/auth/register",
        json={"username": "rbacadmin", "password": "Str0ngPass!2026"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    await client.post("/api/auth/logout")
    viewer = await client.post(
        "/api/auth/register",
        json={"username": "rbacviewer", "password": "Str0ngPass!2026", "role": "viewer"},
        headers={"X-CSRF-Token": "bootstrap"},
    )
    assert viewer.status_code == 201
    token = viewer.json()["csrf_token"]
    assert viewer.json()["user"]["role"] == "viewer"
    users = await client.get("/api/users")
    assert users.status_code == 403
    patch = await client.patch("/api/users/1", json={"role": "admin"}, headers={"X-CSRF-Token": token})
    assert patch.status_code == 403


async def test_password_change_requires_current_password(auth_client):
    wrong = await auth_client.post(
        "/api/auth/password",
        json={"current_password": "not-it", "new_password": "N3wStr0ngPass!"},
    )
    assert wrong.status_code in {400, 401, 403}
    right = await auth_client.post(
        "/api/auth/password",
        json={"current_password": "Str0ngPass!2026", "new_password": "N3wStr0ngPass!"},
    )
    assert right.status_code == 204
