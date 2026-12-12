"""Deterministic synthetic dataset generator (bootstrap models, reproducible).

These datasets are *not* presented as real-world benchmarks. They encode
well-understood signal relationships (e.g. missing CSP + reflected input +
stack traces correlate with weaknesses) so the shipped baseline models are
meaningful before the operator trains on real data (CICIDS, CSIC, OWASP
Benchmark...) through the Kaggle pipeline. All generation is seeded.
"""

from __future__ import annotations

import math

import numpy as np
import pandas as pd

from ai.ml.features import FEATURE_NAMES_HTTP, FEATURE_NAMES_VULN


def generate_vulnerability_dataset(n_samples: int = 6000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    labels = []
    for _ in range(n_samples):
        is_vuln = rng.random() < 0.42
        if is_vuln:
            reflected = float(rng.random() < 0.75)
            stack = float(rng.random() < 0.65)
            has_csp = float(rng.random() < 0.25)
            cors_wc = float(rng.random() < 0.5)
            error_kw = float(rng.integers(3, 40))
            secret = float(rng.random() < 0.35)
            missing_secure = float(rng.integers(0, 4))
        else:
            reflected = float(rng.random() < 0.08)
            stack = float(rng.random() < 0.05)
            has_csp = float(rng.random() < 0.8)
            cors_wc = float(rng.random() < 0.08)
            error_kw = float(rng.integers(0, 6))
            secret = float(rng.random() < 0.02)
            missing_secure = float(rng.integers(0, 2))
        status = int(rng.choice([200, 200, 200, 302, 400, 401, 403, 500], p=[0.45, 0.2, 0.1, 0.05, 0.06, 0.05, 0.05, 0.04]))
        content_type = rng.choice(["json", "html"], p=[0.45, 0.55])
        features = {
            "status_code": float(status),
            "response_time_ms_log": float(abs(rng.normal(6.5 if is_vuln else 5.8, 0.9))),
            "body_bytes_log": float(abs(rng.normal(9.5, 2.0))),
            "header_count": float(rng.integers(4, 22)),
            "content_type_json": 1.0 if content_type == "json" else 0.0,
            "content_type_html": 1.0 if content_type == "html" else 0.0,
            "has_csp": has_csp,
            "has_hsts": float(rng.random() < (0.35 if is_vuln else 0.7)),
            "has_xfo": float(rng.random() < (0.3 if is_vuln else 0.75)),
            "has_xcto": float(rng.random() < (0.4 if is_vuln else 0.85)),
            "has_referrer_policy": float(rng.random() < (0.3 if is_vuln else 0.7)),
            "has_permissions_policy": float(rng.random() < (0.2 if is_vuln else 0.5)),
            "cors_wildcard": cors_wc,
            "cors_credentials": float(cors_wc and rng.random() < 0.4),
            "set_cookie_count": float(rng.integers(0, 4)),
            "cookie_missing_secure": missing_secure,
            "cookie_missing_httponly": float(rng.integers(0, 4)) if is_vuln else float(rng.integers(0, 2)),
            "error_keyword_count": error_kw,
            "stack_trace_signature": stack,
            "reflected_input": reflected,
            "param_count": float(rng.integers(0, 8)),
            "path_depth": float(rng.integers(0, 6)),
            "query_string_len_log": float(abs(rng.normal(3.0, 1.2))),
            "is_authenticated_endpoint": float(rng.random() < 0.3),
            "response_is_json_array": float(rng.random() < 0.2),
            "response_has_secret_pattern": secret,
            "reflects_html_tags": float(reflected and rng.random() < 0.75),
            "is_https": float(rng.random() < (0.7 if is_vuln else 0.95)),
            "server_header_present": float(rng.random() < 0.8),
            "powered_by_present": float(rng.random() < (0.35 if is_vuln else 0.12)),
        }
        # label: 1 = likely vulnerable (triaged candidate), 0 = benign
        rows.append([features[name] for name in FEATURE_NAMES_VULN])
        labels.append(1 if is_vuln else 0)
    frame = pd.DataFrame(rows, columns=FEATURE_NAMES_VULN)
    frame["label"] = labels
    return frame


def generate_http_traffic_dataset(n_samples: int = 8000, seed: int = 7) -> pd.DataFrame:
    """Benign / suspicious web-request classification (anomaly-style)."""
    rng = np.random.default_rng(seed)
    rows = []
    for _ in range(n_samples):
        attack = rng.random() < 0.35
        path = "/products/list" if not attack else rng.choice(["/search?q=<script>", "/item?id=1' OR '1'='1", "../../etc/passwd", "/api/cmd=;cat /etc/passwd"])
        query_len = 0.0 if not attack else float(rng.integers(15, 120))
        features = {
            "method_code": float(rng.choice([0, 1])),
            "status_code": float(rng.choice([200, 200, 302, 400, 500]) if not attack else rng.choice([200, 400, 403, 500])),
            "path_depth": float(rng.integers(1, 5)) if not attack else float(rng.integers(1, 9)),
            "query_len": query_len if attack else float(abs(rng.normal(12, 6))),
            "param_count": float(rng.integers(0, 3)) if not attack else float(rng.integers(1, 7)),
            "body_len_log": float(abs(rng.normal(2.5 if not attack else 3.8, 1.3))),
            "header_count": float(rng.integers(6, 16)),
            "content_type_json": float(rng.random() < 0.4),
            "has_authorization_header": float(rng.random() < 0.35),
            "has_cookie": float(rng.random() < 0.6),
            "user_agent_len": float(abs(rng.normal(70, 20)) if not attack else abs(rng.normal(25, 25))),
            "special_char_ratio": float(abs(rng.normal(0.05, 0.03)) if not attack else abs(rng.normal(0.25, 0.12))),
            "entropy_path": float(abs(rng.normal(3.0, 0.4)) if not attack else abs(rng.normal(4.2, 0.6))),
            "uppercase_ratio": float(abs(rng.normal(0.05, 0.04))),
            "digit_ratio": float(abs(rng.normal(0.1, 0.08)) if not attack else abs(rng.normal(0.2, 0.15))),
            "has_encoded_chars": float((not attack and rng.random() < 0.15) or (attack and rng.random() < 0.6)),
            "dot_segments": 0.0 if not attack else float(rng.integers(1, 5)),
            "query_keyword_score": 0.0 if not attack else float(rng.integers(1, 4)),
            "header_suspicion_score": 0.0,
            "time_since_prev_log": float(abs(rng.normal(math.log1p(500), 0.8))),
        }
        rows.append({**features, "label": 1 if attack else 0})
    return pd.DataFrame(rows)


def generate_error_pattern_dataset(n_samples: int = 5000, seed: int = 11) -> pd.DataFrame:
    """Classify response bodies into error categories (for error-signature clustering)."""
    rng = np.random.default_rng(seed)
    categories = ["sqli_syntax", "stack_trace", "authorization", "validation", "server_fault", "none"]
    rows = []
    for _ in range(n_samples):
        category = rng.choice(categories, p=[0.12, 0.2, 0.15, 0.2, 0.18, 0.15])
        severity = {
            "sqli_syntax": 9, "stack_trace": 6, "authorization": 4, "validation": 2, "server_fault": 7, "none": 0
        }[category]
        rows.append(
            {
                "error_keyword_count": max(0, int(rng.normal(severity * 2.5, 2))),
                "sql_signature": 1.0 if category == "sqli_syntax" else float(rng.random() < 0.03),
                "trace_signature": 1.0 if category == "stack_trace" else float(rng.random() < 0.05),
                "auth_signature": 1.0 if category == "authorization" else float(rng.random() < 0.05),
                "validation_signature": 1.0 if category == "validation" else float(rng.random() < 0.08),
                "status_code": float({"sqli_syntax": 500, "stack_trace": 500, "authorization": 403, "validation": 422, "server_fault": 502, "none": 200}[category]),
                "body_len_log": float(abs(rng.normal(7 if category != "none" else 9, 1.5))),
                "label": category,
            }
        )
    return pd.DataFrame(rows)
