"""Redaction utilities: never persist secrets harvested during testing."""

from __future__ import annotations

import re

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "stripe-secret-key",
}

# Conservative patterns for obvious secrets. Matches are replaced by a marker
# that keeps the first 4 chars so reports remain useful without leaking.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}")),
    ("aws_secret", re.compile(r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("stripe_live", re.compile(r"(sk|rk)_live_[0-9a-zA-Z]{20,}")),
    ("stripe_test", re.compile(r"(sk|rk)_test_[0-9a-zA-Z]{20,}")),
    ("razorpay_secret", re.compile(r"rzp_(live|test)_[0-9a-zA-Z]{14,}")),
    ("github_token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("basic_credentials", re.compile(r"(?i)password\s*[:=]\s*['\"][^'\"]{3,}['\"]")),
]


def redact_text(text: str | None, max_length: int = 4000) -> str | None:
    """Redact likely secrets and truncate long evidence blobs."""
    if text is None:
        return None
    redacted = text
    for label, pattern in SECRET_PATTERNS:
        redacted = pattern.sub(lambda m, _l=label: f"[REDACTED:{_l}:{m.group(0)[:4]}...]", redacted)
    if len(redacted) > max_length:
        redacted = redacted[:max_length] + f"\n...[truncated {len(redacted) - max_length} chars]"
    return redacted


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADERS:
            out[key] = f"[REDACTED {len(value)} chars]"
        else:
            out[key] = redact_text(value, max_length=500) or ""
    return out


def contains_secret(text: str) -> list[str]:
    """Return the labels of secret patterns found in ``text`` (for exposure checks)."""
    found: list[str] = []
    for label, pattern in SECRET_PATTERNS[:10]:
        match = pattern.search(text)
        if match:
            found.append(label)
    return found


def scrub_url(url: str) -> str:
    """Remove credentials embedded in URLs."""
    return re.sub(r"//[^/@\s]+@", "//[REDACTED]@", url)
