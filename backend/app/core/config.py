"""Central configuration for SENTINEL AI.

Every runtime knob is exposed through environment variables (see .env.example).
The defaults are tuned for a 16 GB / no-GPU workstation and a conservative,
safety-first scanning posture.
"""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
INSTANCE_DIR = PROJECT_ROOT / "instance"


class Settings(BaseSettings):
    """Application settings loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"),),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ------------------------------------------------------------------ app
    app_name: str = "SENTINEL AI"
    app_version: str = "1.0.0"
    environment: Literal["development", "production", "test"] = "development"
    host: str = "0.0.0.0"
    port: int = 8000
    root_path: str = ""
    debug: bool = False
    log_level: str = "INFO"
    log_json: bool = False

    # ------------------------------------------------------------- security
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    session_cookie_name: str = "sentinel_session"
    session_max_age_seconds: int = 60 * 60 * 12  # 12h
    csrf_header_name: str = "X-CSRF-Token"
    password_min_length: int = 8
    allow_registration: bool = True
    default_admin_username: str = ""
    default_admin_password: str = ""
    login_rate_limit_per_minute: int = 10
    api_rate_limit_per_minute: int = 240
    secure_cookies: bool = False  # set true when served over HTTPS
    trusted_proxy_headers: bool = False
    cors_origins: list[str] = Field(default_factory=list)

    # ------------------------------------------------------------- database
    database_url: str = "sqlite+aiosqlite:///./instance/sentinel.db"
    # Verification queries used by the DB consistency tests (read-only DSN).
    readonly_database_url: str = ""
    db_echo: bool = False
    db_pool_size: int = 5

    # ------------------------------------------------------------ scanning
    scan_mode: Literal["safe", "load"] = "safe"
    allow_registration_scan: bool = True  # signature kept for clarity of intent
    max_concurrent_scans: int = 1
    scan_timeout_seconds: int = 60 * 15  # hard ceiling per scan
    engine_timeout_seconds: int = 60 * 5
    task_retry_attempts: int = 1
    task_retry_delay_seconds: float = 3.0

    # discovery
    crawl_max_pages: int = 15
    crawl_max_depth: int = 2
    crawl_requests_per_second: float = 2.0
    crawl_max_concurrency: int = 3
    crawl_timeout_seconds: float = 20.0
    crawl_respect_robots: bool = True
    crawl_user_agent: str = "SentinelAI-Scanner/1.0 (+authorized-security-assessment)"
    crawl_follow_external: bool = False  # never crawl other domains automatically
    max_response_bytes: int = 3_000_000

    # browser engine
    browser_enabled: bool = True
    browser_headless: bool = True
    browser_viewport_width: int = 1366
    browser_viewport_height: int = 900
    browser_navigation_timeout_ms: int = 25_000
    browser_page_timeout_ms: int = 20_000
    browser_max_contexts: int = 1
    browser_reuse: bool = True
    browser_proxy: str = ""
    artifact_dir: str = "artifacts"
    keep_screenshots: bool = True
    max_screenshots_per_scan: int = 60

    # frontend engine
    frontend_max_pages: int = 5
    frontend_forms_per_page: int = 4

    # backend/api engine
    api_max_endpoints: int = 40
    api_max_checks_per_endpoint: int = 3

    # security engine
    active_security_testing: bool = False  # off by default; opt-in per scan
    passive_rate_limit_probes: int = 8
    zap_api_url: str = ""       # optional OWASP ZAP daemon (e.g. http://127.0.0.1:8080)
    zap_api_key: str = ""
    zap_timeout_seconds: int = 120
    semgrep_enabled: bool = True
    semgrep_timeout_seconds: int = 120

    # payment engine
    payment_sandbox_mode: bool = True
    payment_test_enabled: bool = False  # requires explicit credentials + sandbox
    stripe_test_secret_key: str = ""
    razorpay_test_key_id: str = ""
    razorpay_test_key_secret: str = ""

    # performance
    performance_samples: int = 2
    lighthouse_enabled: bool = False  # requires node + lighthouse installed locally
    lighthouse_timeout_seconds: int = 90

    # ------------------------------------------------------------ ai / ml
    ai_enabled: bool = True
    ml_models_dir: str = "ai/models"
    ml_confidence_threshold: float = 0.60
    dl_sequence_window: int = 24
    dl_anomaly_threshold: float = 0.55
    lazy_model_loading: bool = True

    # ------------------------------------------------------------ resources
    low_resource_mode: bool = False
    memory_limit_mb: int = 0
    max_total_requests: int = 1200

    # ------------------------------------------------------------ reporting
    reports_dir: str = "reports"
    report_formats: list[str] = Field(default_factory=lambda: ["md", "json", "html", "pdf"])

    # ------------------------------------------------------- network guard
    block_private_networks: bool = True
    block_metadata_endpoints: bool = True
    # Private/loopback targets are refused unless explicitly allowlisted below
    # (used for testing local intentionally-vulnerable demo apps).
    allow_private_targets: bool = False
    private_target_allowlist: list[str] = Field(default_factory=list)
    pin_dns: bool = True
    domain_allowlist: list[str] = Field(default_factory=list)
    domain_denylist: list[str] = Field(default_factory=list)
    inbound_allow_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    outbound_allow_ports: list[int] = Field(default_factory=lambda: [80, 443])

    @field_validator(
        "cors_origins", "domain_allowlist", "domain_denylist", "private_target_allowlist", mode="before"
    )
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("report_formats", mode="before")
    @classmethod
    def _split_formats(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    # ------------------------------------------------------------- helpers
    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def path(self, relative: str | Path) -> Path:
        """Resolve a configured relative path against the project root."""
        p = Path(relative)
        return p if p.is_absolute() else (PROJECT_ROOT / p)

    @property
    def artifacts_root(self) -> Path:
        return self.path(self.artifact_dir)

    @property
    def reports_root(self) -> Path:
        return self.path(self.reports_dir)

    def effective_max_concurrency(self) -> int:
        if self.low_resource_mode:
            return 1
        return max(1, self.max_concurrent_scans)

    def effective_crawl_pages(self) -> int:
        pages = self.crawl_max_pages
        return min(pages, 8) if self.low_resource_mode else pages

    def public_dict(self) -> dict:
        """Configuration safe to render in the dashboard (no secrets)."""
        return {
            "app_name": self.app_name,
            "app_version": self.app_version,
            "environment": self.environment,
            "low_resource_mode": self.low_resource_mode,
            "browser_enabled": self.browser_enabled,
            "ai_enabled": self.ai_enabled,
            "active_security_testing": self.active_security_testing,
            "payment_sandbox_mode": self.payment_sandbox_mode,
            "payment_test_enabled": self.payment_test_enabled,
            "crawl_max_pages": self.effective_crawl_pages(),
            "crawl_max_depth": self.crawl_max_depth,
            "scan_timeout_seconds": self.scan_timeout_seconds,
            "block_private_networks": self.block_private_networks,
            "zap_configured": bool(self.zap_api_url),
            "lighthouse_enabled": self.lighthouse_enabled,
            "semgrep_enabled": self.semgrep_enabled,
            "report_formats": self.report_formats,
        }


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    settings.artifacts_root.mkdir(parents=True, exist_ok=True)
    settings.reports_root.mkdir(parents=True, exist_ok=True)
    return settings


def reload_settings() -> Settings:
    """Clear the cache (used by tests and the settings API)."""
    get_settings.cache_clear()
    os.environ.setdefault("SENTINEL_CONFIG_LOADED", "1")
    return get_settings()
