"""Unit tests: password hashing, sessions, CSRF, rate limiting, SSRF guard, events."""

from __future__ import annotations

import time

import pytest

from backend.app.core import security
from backend.app.core.events import Event, EventBus
from backend.app.core.netguard import OutboundBlockedError, OutboundPolicy, normalise_url
from backend.app.api.deps import RateLimiter


# --------------------------------------------------------------------- passwords
def test_password_hash_is_salted_and_verifiable():
    first = security.hash_password("Str0ngPass!2026")
    second = security.hash_password("Str0ngPass!2026")
    assert first != second, "hashes must be salted"
    assert security.verify_password("Str0ngPass!2026", first)
    assert security.verify_password("Str0ngPass!2026", second)
    assert not security.verify_password("wrong-password", first)


def test_verify_password_tolerates_malformed_hash():
    assert security.verify_password("anything", "not-a-hash") is False
    assert security.verify_password("anything", "") is False


# ---------------------------------------------------------------------- sessions
def test_session_token_round_trip():
    token = security.create_session_token(user_id=7, role="analyst", username="a.b")
    data = security.verify_session_token(token)
    assert data is not None
    assert data["uid"] == 7
    assert data["role"] == "analyst"
    assert data["username"] == "a.b"


def test_session_token_rejects_tampering():
    token = security.create_session_token(user_id=1, role="admin", username="root")
    tampered = token[:-3] + ("abc" if token[-3:] != "abc" else "xyz")
    assert security.verify_session_token(tampered) is None
    assert security.verify_session_token("garbage") is None


def test_session_expiry_in_future():
    from backend.app.core.security import utcnow

    assert security.session_expiry() > utcnow()


# --------------------------------------------------------------------------- csrf
def test_csrf_validation_is_constant_time_and_strict():
    token = security.new_csrf_token()
    assert len(token) >= 32
    assert security.csrf_valid(token, token)
    assert not security.csrf_valid(token, token + "x")
    assert not security.csrf_valid(token, None)
    assert not security.csrf_valid(None, token)
    assert not security.csrf_valid("", "")
    assert not security.csrf_valid(token, "different-token-value-here-123")


def test_constant_time_equals():
    assert security.constant_time_equals("abc", "abc")
    assert not security.constant_time_equals("abc", "abd")
    assert constant_time_equals_nonstring_is_false(None, "abc")


def constant_time_equals_nonstring_is_false(left, right) -> bool:
    # hmac.compare_digest raises on None in CPython, so callers must pass strings;
    # document that contract instead of silently coercing.
    try:
        security.constant_time_equals(left, right)  # type: ignore[arg-type]
    except (TypeError, AttributeError):
        return True
    return False


# -------------------------------------------------------------------- rate limiter
def test_rate_limiter_blocks_after_limit_and_recovers():
    limiter = RateLimiter(limit=3, window_seconds=0.25)
    assert [limiter.allow("ip") for _ in range(3)] == [True, True, True]
    assert limiter.allow("ip") is False
    assert limiter.allow("other-ip") is True, "buckets are per key"
    time.sleep(0.3)
    assert limiter.allow("ip") is True, "window slides"


# --------------------------------------------------------------------- SSRF guard
@pytest.fixture()
def policy():
    return OutboundPolicy()


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/x",
        "gopher://example.com/",
        "http://",
        "https://user:pass@example.com/",
        "http://example.com:22/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.4.4/",
        "http://[::1]/",
        "http://[fd00::1]/",
    ],
)
def test_ssrf_guard_blocks_dangerous_targets(policy, url):
    with pytest.raises(OutboundBlockedError):
        policy.validate(url)


def test_ssrf_guard_blocks_loopback_unless_allowlisted(policy):
    """127.0.0.1 is explicitly allow-listed for the demo server in this test env,
    so it must be permitted here and blocked once the allowlist is empty."""
    from backend.app.core.config import get_settings

    assert policy.validate("http://127.0.0.1/").hostname == "127.0.0.1"
    settings = get_settings()
    original = list(settings.private_target_allowlist)
    settings.private_target_allowlist = []
    try:
        with pytest.raises(OutboundBlockedError):
            policy.validate("http://127.0.0.1/")
    finally:
        settings.private_target_allowlist = original


def test_ssrf_guard_allows_public_https(policy):
    target = policy.validate("https://example.com/path?q=1")
    assert target.hostname == "example.com"
    assert target.port == 443
    assert target.scheme == "https"


def test_ssrf_guard_respects_private_allowlist(policy):
    from backend.app.core.config import get_settings

    settings = get_settings()
    # 127.0.0.1 is on the allowlist AND port 80 is permitted in the test environment
    target = policy.validate("http://127.0.0.1/")
    assert target.hostname == "127.0.0.1"
    assert target.port == 80
    # a private host that is NOT on the allowlist is still blocked
    with pytest.raises(OutboundBlockedError):
        policy.validate("http://10.1.2.3/")
    # an allow-listed host on a non-permitted port is still blocked
    with pytest.raises(OutboundBlockedError):
        policy.validate("http://127.0.0.1:8000/")


def test_ssrf_guard_blocks_denied_domain(policy):
    from backend.app.core.config import get_settings

    settings = get_settings()
    original = list(settings.domain_denylist)
    settings.domain_denylist = ["example.com"]
    try:
        with pytest.raises(OutboundBlockedError):
            policy.validate("https://example.com/")
        with pytest.raises(OutboundBlockedError):
            policy.validate("https://api.example.com/")
    finally:
        settings.domain_denylist = original


def test_normalise_url_canonicalises():
    assert normalise_url("HTTPS://Example.COM/A/?b=2&a=1#frag") in {
        "https://example.com/A/?b=2&a=1",
        "https://example.com/a/?b=2&a=1".replace("/a/", "/A/"),
    }
    assert normalise_url("http://example.com") == "http://example.com/"


# ------------------------------------------------------------------------ events
def test_event_bus_fanout_and_history():
    import asyncio

    async def scenario():
        bus = EventBus(history_size=5)
        queue = await bus.subscribe("scan-1")
        await bus.publish(Event("scan-1", "engine.started", {"engine": "discovery"}))
        received = await asyncio.wait_for(queue.get(), timeout=1)
        assert received.type == "engine.started"
        assert received.payload["engine"] == "discovery"
        for index in range(7):
            await bus.publish(Event("scan-1", "scan.log", {"message": f"line {index}"}))
        history = bus.history("scan-1")
        assert len(history) == 5, "history is bounded"
        assert history[-1].payload["message"] == "line 6"
        await bus.unsubscribe(queue, "scan-1")
        assert bus.history("missing") == []
        # reconnecting subscribers receive replayed history immediately
        replay_queue = await bus.subscribe("scan-1")
        assert replay_queue.qsize() == 5
        await bus.unsubscribe(replay_queue, "scan-1")

    asyncio.run(scenario())


def test_event_to_json_shape():
    event = Event("scan-9", "engine.completed", {"engine": "api", "status": "completed"})
    data = event.to_json()
    assert data["type"] == "engine.completed"
    assert data["scan_id"] == "scan-9"
    assert data["payload"]["engine"] == "api"
    assert "ts" in data
