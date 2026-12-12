"""Deterministic feature extraction shared by training and inference.

Feature order is a contract: models store the feature list in their metadata and
the inference layer reorders inputs to match, so schema drift is detected instead
of silently producing garbage predictions.
"""

from __future__ import annotations

import math
import re
from urllib.parse import urlsplit

import numpy as np

FEATURE_NAMES_VULN: list[str] = [
    "status_code", "response_time_ms_log", "body_bytes_log", "header_count",
    "content_type_json", "content_type_html", "has_csp", "has_hsts", "has_xfo",
    "has_xcto", "has_referrer_policy", "has_permissions_policy", "cors_wildcard",
    "cors_credentials", "set_cookie_count", "cookie_missing_secure",
    "cookie_missing_httponly", "error_keyword_count", "stack_trace_signature",
    "reflected_input", "param_count", "path_depth", "query_string_len_log",
    "is_authenticated_endpoint", "response_is_json_array", "response_has_secret_pattern",
    "reflects_html_tags", "is_https", "server_header_present", "powered_by_present",
]

FEATURE_NAMES_HTTP: list[str] = [
    "method_code", "status_code", "path_depth", "query_len", "param_count",
    "body_len_log", "header_count", "content_type_json", "has_authorization_header",
    "has_cookie", "user_agent_len", "special_char_ratio", "entropy_path",
    "uppercase_ratio", "digit_ratio", "has_encoded_chars", "dot_segments",
    "query_keyword_score", "header_suspicion_score", "time_since_prev_log",
]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _ratio(predicate, text: str) -> float:  # noqa: ANN001
    if not text:
        return 0.0
    return sum(1 for ch in text if predicate(ch)) / len(text)


VULN_KEYWORDS = re.compile(r"(?i)(error|exception|sql|warning|traceback|stack|denied|forbidden|unauthorized|invalid|overflow|undefined|null)")

QUERY_KEYWORDS = re.compile(
    r"(?i)(<script|javascript:|onerror|onload|alert\(|union\s+select|select\s+.*\s+from|drop\s+table|' or '1'='1|"
    r"\.\./|/etc/passwd|cmd=|exec\(|eval\(|base64_decode|sleep\(|benchmark\(|\$where|document\.cookie)"
)


def extract_http_features(
    *,
    method: str,
    url: str,
    status_code: int | None,
    body: str = "",
    elapsed_ms: float = 0.0,
    headers: dict[str, str] | None = None,
    time_since_prev: float = 0.5,
) -> dict[str, float]:
    """Features describing one HTTP request/response pair (used by the DL/anomaly model)."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    parts = urlsplit(url)
    path = parts.path or "/"
    query = parts.query or ""
    params = [q for q in query.split("&") if q]
    body_l = body or ""
    method_codes = {"GET": 0.0, "POST": 1.0, "PUT": 2.0, "PATCH": 3.0, "DELETE": 4.0, "HEAD": 5.0, "OPTIONS": 6.0, "TRACE": 7.0}
    return {
        "method_code": method_codes.get(method.upper(), 8.0),
        "status_code": float(status_code or 0),
        "path_depth": float(len([s for s in path.split("/") if s])),
        "query_len": float(len(query)),
        "param_count": float(len(params)),
        "body_len_log": math.log1p(len(body_l)),
        "header_count": float(len(headers)),
        "content_type_json": 1.0 if "json" in headers.get("content-type", "").lower() else 0.0,
        "has_authorization_header": 1.0 if "authorization" in headers else 0.0,
        "has_cookie": 1.0 if headers.get("cookie") else 0.0,
        "user_agent_len": float(len(headers.get("user-agent", ""))),
        "special_char_ratio": _ratio(lambda c: not c.isalnum(), path + query),
        "entropy_path": _entropy(path),
        "uppercase_ratio": _ratio(str.isupper, path),
        "digit_ratio": _ratio(str.isdigit, path),
        "has_encoded_chars": 1.0 if re.search(r"%[0-9a-fA-F]{2}", path + query) else 0.0,
        "dot_segments": float((path + query).count("..")),
        "query_keyword_score": float(len(QUERY_KEYWORDS.findall(query))),
        "header_suspicion_score": float(len(QUERY_KEYWORDS.findall(" ".join(headers.keys())))),
        "time_since_prev_log": math.log1p(max(time_since_prev, 0.0) * 1000),
    }


def extract_vulnerability_features(
    *,
    url: str,
    status_code: int | None,
    response_time_ms: float = 0.0,
    body: str = "",
    headers: dict[str, str] | None = None,
    param_count: int = 0,
    reflected_input: bool = False,
    is_authenticated_endpoint: bool = False,
) -> dict[str, float]:
    """Features used to *triage* a candidate finding (never to declare it confirmed)."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    body_l = (body or "")[:200_000]
    set_cookie = headers.get("set-cookie", "")
    cookie_parts = [c for c in re.split(r",\s*(?=[A-Za-z0-9_\-\.]+=)", set_cookie) if c]
    lower_body = body_l.lower()
    return {
        "status_code": float(status_code or 0),
        "response_time_ms_log": math.log1p(max(response_time_ms, 0.0)),
        "body_bytes_log": math.log1p(len(body_l.encode("utf-8", errors="replace"))),
        "header_count": float(len(headers)),
        "content_type_json": 1.0 if "json" in headers.get("content-type", "").lower() else 0.0,
        "content_type_html": 1.0 if "html" in headers.get("content-type", "").lower() else 0.0,
        "has_csp": 1.0 if "content-security-policy" in headers else 0.0,
        "has_hsts": 1.0 if "strict-transport-security" in headers else 0.0,
        "has_xfo": 1.0 if "x-frame-options" in headers else 0.0,
        "has_xcto": 1.0 if "x-content-type-options" in headers else 0.0,
        "has_referrer_policy": 1.0 if "referrer-policy" in headers else 0.0,
        "has_permissions_policy": 1.0 if "permissions-policy" in headers else 0.0,
        "cors_wildcard": 1.0 if headers.get("access-control-allow-origin") == "*" else 0.0,
        "cors_credentials": 1.0 if headers.get("access-control-allow-credentials", "").lower() == "true" else 0.0,
        "set_cookie_count": float(len(cookie_parts)),
        "cookie_missing_secure": float(sum(1 for c in cookie_parts if "secure" not in c.lower())),
        "cookie_missing_httponly": float(sum(1 for c in cookie_parts if "httponly" not in c.lower())),
        "error_keyword_count": float(len(VULN_KEYWORDS.findall(body_l[:50_000]))),
        "stack_trace_signature": 1.0
        if re.search(r"(traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|sqlstate)", lower_body)
        else 0.0,
        "reflected_input": 1.0 if reflected_input else 0.0,
        "param_count": float(param_count),
        "path_depth": float(len([s for s in urlsplit(url).path.split("/") if s])),
        "query_string_len_log": math.log1p(len(urlsplit(url).query)),
        "is_authenticated_endpoint": 1.0 if is_authenticated_endpoint else 0.0,
        "response_is_json_array": 1.0 if body_l.strip().startswith("[") else 0.0,
        "response_has_secret_pattern": 1.0
        if re.search(r"(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)", body_l)
        else 0.0,
        "reflects_html_tags": 1.0 if reflected_input and re.search(r"(?i)<[a-z][^>]*>", body_l) else 0.0,
        "is_https": 1.0 if url.startswith("https://") else 0.0,
        "server_header_present": 1.0 if "server" in headers else 0.0,
        "powered_by_present": 1.0 if "x-powered-by" in headers else 0.0,
    }


def to_vector(features: dict[str, float], feature_names: list[str]) -> np.ndarray:
    missing = [name for name in feature_names if name not in features]
    if missing:
        raise KeyError(f"Missing features required by the model: {missing}")
    return np.asarray([[float(features[name]) for name in feature_names]], dtype=np.float32)
