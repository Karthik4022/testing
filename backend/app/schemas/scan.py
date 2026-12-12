from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl, field_validator, model_validator

from backend.app.schemas.common import ORMModel


class ScanOptions(BaseModel):
    """Per-scan tuning; orchestrator clamps these to global safety ceilings."""

    crawl_max_pages: int | None = Field(default=None, ge=1, le=200)
    crawl_max_depth: int | None = Field(default=None, ge=0, le=5)
    crawl_requests_per_second: float | None = Field(default=None, gt=0, le=20)
    frontend_max_pages: int | None = Field(default=None, ge=1, le=50)
    api_max_endpoints: int | None = Field(default=None, ge=1, le=200)
    active_security_testing: bool | None = None
    load_testing: bool | None = None
    load_test_users: int | None = Field(default=None, ge=1, le=50)
    load_test_duration_seconds: int | None = Field(default=None, ge=5, le=120)
    payment_testing: bool | None = None
    performance_samples: int | None = Field(default=None, ge=1, le=5)
    enable_ai: bool | None = None
    respect_robots: bool | None = None
    extra_headers: dict[str, str] = Field(default_factory=dict)


class ScanCreate(BaseModel):
    url: HttpUrl
    project_id: int | None = None
    config_name: str | None = Field(default=None, max_length=120)
    authorization_confirmed: bool
    authorization_name: str = Field(min_length=2, max_length=255)
    authorization_statement: str | None = Field(default=None, max_length=2000)
    active_testing: bool = False
    load_testing: bool = False
    payment_testing: bool = False
    options: ScanOptions = Field(default_factory=ScanOptions)
    test_credentials: list[dict[str, str]] = Field(
        default_factory=list,
        max_length=5,
        description="Explicitly supplied test accounts: [{username,password,login_url?}]",
    )

    @field_validator("authorization_confirmed")
    @classmethod
    def _must_authorize(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "Explicit authorization is required: only test websites you own or are permitted to test"
            )
        return value

    @model_validator(mode="after")
    def _guard_credentials(self) -> "ScanCreate":
        for cred in self.test_credentials:
            if "username" not in cred or "password" not in cred:
                raise ValueError("test_credentials entries require username and password")
        if self.payment_testing and not self.authorization_confirmed:
            raise ValueError("Payment testing requires authorization")
        return self


class ScanOut(ORMModel):
    id: int
    uuid: str
    website_id: int
    status: str
    progress: float
    current_engine: str | None = None
    current_step: str | None = None
    authorization_confirmed: bool
    authorization_name: str | None = None
    active_testing_enabled: bool
    load_testing_enabled: bool
    payment_testing_enabled: bool
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    error_message: str | None = None
    total_tests: int
    passed_tests: int
    failed_tests: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    risk_score: float
    risk_level: str
    created_at: datetime


class ScanDetail(ScanOut):
    website_url: str | None = None
    hostname: str | None = None
    engine_runs: list[dict[str, Any]] = Field(default_factory=list)
    task_summary: dict[str, int] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)


class ScanTaskOut(ORMModel):
    id: int
    engine: str
    name: str
    status: str
    attempt: int
    weight: float
    progress: float
    message: str | None = None
    metrics: dict[str, Any]
    started_at: datetime | None = None
    finished_at: datetime | None = None


class WebsiteOut(ORMModel):
    id: int
    url: str
    normalized_url: str
    hostname: str
    scheme: str
    title: str | None = None
    last_scan_at: datetime | None = None
    created_at: datetime
    scan_count: int = 0


class PageOut(ORMModel):
    id: int
    url: str
    depth: int
    status_code: int | None = None
    content_type: str | None = None
    title: str | None = None
    response_time_ms: float | None = None
    size_bytes: int | None = None
    is_login_page: bool
    is_registration_page: bool
    is_checkout_page: bool
    is_external: bool
    is_broken: bool
    forms: list[dict[str, Any]]
    buttons: list[dict[str, Any]]
    js_errors: list[str]
    broken_resources: list[str]
    security_headers: dict[str, Any]
    meta: dict[str, Any]


class TechnologyOut(BaseModel):
    name: str
    category: str
    version: str | None = None
    confidence: float
    evidence: str | None = None


class WorkspaceOptions(BaseModel):
    """Generic key/value settings persisted in scan configurations."""

    values: dict[str, Any] = Field(default_factory=dict)


class ScanSummary(BaseModel):
    scan: ScanOut
    severity_counts: dict[str, int]
    test_counts: dict[str, int]
    technologies: list[TechnologyOut]
    pages: list[PageOut]
    top_vulnerabilities: list[dict[str, Any]]
    performance: dict[str, Any] = Field(default_factory=dict)
    accessibility: dict[str, Any] = Field(default_factory=dict)
    ai: dict[str, Any] = Field(default_factory=dict)
    payment: list[dict[str, Any]] = Field(default_factory=list)
    endpoints: list[dict[str, Any]] = Field(default_factory=list)


class ScanListFilter(BaseModel):
    status: Literal[
        "queued", "running", "paused", "cancelling", "cancelled", "completed", "failed", "timeout", "all"
    ] = "all"
    page: int = 1
    page_size: int = 20
