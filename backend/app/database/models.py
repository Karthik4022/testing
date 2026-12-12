"""SQLAlchemy ORM models for SENTINEL AI (SQLite + PostgreSQL compatible)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


# --------------------------------------------------------------------------- enums (string constants)


class UserRole:
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    ALL = (ADMIN, ANALYST, VIEWER)


class ScanStatus:
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    TERMINAL = (CANCELLED, COMPLETED, FAILED, TIMEOUT)


class EngineStatus:
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    CANCELLED = "cancelled"


class Severity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"
    ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
    ALL = (CRITICAL, HIGH, MEDIUM, LOW, INFO)


class ValidationStatus:
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"
    FALSE_POSITIVE = "false_positive"
    NOT_TESTED = "not_tested"
    ALL = (CONFIRMED, POTENTIAL, INFORMATIONAL, FALSE_POSITIVE, NOT_TESTED)


class TestStatus:
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    NOT_PERFORMED = "not_performed"
    ALL = (PASSED, FAILED, ERROR, SKIPPED, NOT_PERFORMED)


# --------------------------------------------------------------------------- core entities


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default=UserRole.ANALYST, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scans: Mapped[list[ScanJob]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class Project(Base, TimestampMixin):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    websites: Mapped[list[Website]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Website(Base, TimestampMixin):
    __tablename__ = "websites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"), nullable=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    scheme: Mapped[str] = mapped_column(String(8), default="https", nullable=False)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    server_header: Mapped[str | None] = mapped_column(String(255), nullable=True)
    final_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    redirect_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    project: Mapped[Project | None] = relationship(back_populates="websites")
    technologies: Mapped[list[WebsiteTechnology]] = relationship(
        back_populates="website", cascade="all, delete-orphan"
    )
    scans: Mapped[list[ScanJob]] = relationship(back_populates="website", cascade="all, delete-orphan")

    __table_args__ = (UniqueConstraint("normalized_url", name="uq_website_normalized_url"),)


class WebsiteTechnology(Base, TimestampMixin):
    __tablename__ = "website_technologies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    website_id: Mapped[int] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True, nullable=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(60), default="other", nullable=False)
    version: Mapped[str | None] = mapped_column(String(60), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)

    website: Mapped[Website] = relationship(back_populates="technologies")


class ScanConfiguration(Base, TimestampMixin):
    __tablename__ = "scan_configurations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class ScanJob(Base, TimestampMixin):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True, index=True, nullable=False)
    website_id: Mapped[int] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"), index=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    config_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_configurations.id", ondelete="SET NULL"), nullable=True
    )

    status: Mapped[str] = mapped_column(String(16), default=ScanStatus.QUEUED, index=True, nullable=False)
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    current_engine: Mapped[str | None] = mapped_column(String(40), nullable=True)
    current_step: Mapped[str | None] = mapped_column(String(255), nullable=True)

    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    authorization_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    active_testing_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    load_testing_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    payment_testing_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # aggregate scores (computed at report time)
    total_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    info_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)

    website: Mapped[Website] = relationship(back_populates="scans")
    owner: Mapped[User | None] = relationship(back_populates="scans")
    pages: Mapped[list[DiscoveredPage]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    tasks: Mapped[list[ScanTask]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    engine_runs: Mapped[list[EngineRun]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    test_cases: Mapped[list[TestCase]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    reports: Mapped[list[Report]] = relationship(back_populates="scan", cascade="all, delete-orphan")

    __table_args__ = (Index("ix_scan_jobs_status_created", "status", "created_at"),)


class ScanTask(Base, TimestampMixin):
    """Persisted orchestrator task state - enables pause/resume/cancel + recovery."""

    __tablename__ = "scan_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default=EngineStatus.PENDING, index=True, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[ScanJob] = relationship(back_populates="tasks")


class EngineRun(Base, TimestampMixin):
    """Per-engine execution record used for the "not performed/unavailable" reporting."""

    __tablename__ = "engine_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default=EngineStatus.PENDING, nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)

    scan: Mapped[ScanJob] = relationship(back_populates="engine_runs")


class DiscoveredPage(Base, TimestampMixin):
    __tablename__ = "discovered_pages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_login_page: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_registration_page: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_checkout_page: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_external: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_broken: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    robots_allowed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    forms: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    buttons: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    inputs: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    links_internal: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    links_external: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    js_errors: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    broken_resources: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    security_headers: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    scan: Mapped[ScanJob] = relationship(back_populates="pages")

    __table_args__ = (
        UniqueConstraint("scan_id", "normalized_url", name="uq_page_scan_url"),
        Index("ix_discovered_pages_scan_depth", "scan_id", "depth"),
    )


class APIEndpoint(Base, TimestampMixin):
    __tablename__ = "api_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    method: Mapped[str] = mapped_column(String(8), default="GET", nullable=False)
    source: Mapped[str] = mapped_column(String(40), default="network", nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    requires_auth: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    schema_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class TestCase(Base, TimestampMixin):
    __tablename__ = "test_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    suite: Mapped[str] = mapped_column(String(80), default="default", nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    target_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_result: Mapped[str | None] = mapped_column(Text, nullable=True)
    priority: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)

    results: Mapped[list[TestResult]] = relationship(
        back_populates="test_case", cascade="all, delete-orphan", order_by="TestResult.id"
    )
    scan: Mapped[ScanJob] = relationship(back_populates="test_cases")


class TestResult(Base, TimestampMixin):
    __tablename__ = "test_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    test_case_id: Mapped[int] = mapped_column(ForeignKey("test_cases.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    actual_result: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    test_case: Mapped[TestCase] = relationship(back_populates="results")
    evidence: Mapped[list[Evidence]] = relationship(back_populates="test_result", cascade="all, delete-orphan")


class Vulnerability(Base, TimestampMixin):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    test_result_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_results.id", ondelete="SET NULL"), nullable=True
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    base_severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    cwe: Mapped[str | None] = mapped_column(String(40), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(120), nullable=True)
    affected_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    parameter: Mapped[str | None] = mapped_column(String(255), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    detection_method: Mapped[str | None] = mapped_column(String(120), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    validation_status: Mapped[str] = mapped_column(
        String(20), default=ValidationStatus.POTENTIAL, index=True, nullable=False
    )
    reproduction_steps: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ml_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ml_prediction: Mapped[str | None] = mapped_column(String(40), nullable=True)
    validation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fingerprint: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)

    scan: Mapped[ScanJob] = relationship(back_populates="vulnerabilities")
    artifacts: Mapped[list[Evidence]] = relationship(back_populates="vulnerability", cascade="all, delete-orphan")


class Evidence(Base, TimestampMixin):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    vulnerability_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True
    )
    test_result_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_results.id", ondelete="CASCADE"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(40), default="text", nullable=False)
    title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)  # redacted snippet / log
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)  # relative artifact path
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    vulnerability: Mapped[Vulnerability | None] = relationship(back_populates="artifacts")
    test_result: Mapped[TestResult | None] = relationship(back_populates="evidence")
    screenshot: Mapped[Screenshot | None] = relationship(back_populates="evidence", uselist=False)


class Screenshot(Base, TimestampMixin):
    __tablename__ = "screenshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[int | None] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL"), unique=True, nullable=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    width: Mapped[int | None] = mapped_column(Integer, nullable=True)
    height: Mapped[int | None] = mapped_column(Integer, nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)

    evidence: Mapped[Evidence | None] = relationship(back_populates="screenshot")


class PaymentIntegration(Base, TimestampMixin):
    __tablename__ = "payment_integrations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(60), nullable=False)
    detected_on: Mapped[str] = mapped_column(String(2048), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(60), default="static", nullable=False)
    mode: Mapped[str | None] = mapped_column(String(20), nullable=True)  # sandbox/live/unknown
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    sandbox_tested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    test_outcome: Mapped[str | None] = mapped_column(String(40), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class MLModel(Base, TimestampMixin):
    __tablename__ = "ml_models"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    model_type: Mapped[str] = mapped_column(String(40), nullable=False)  # sklearn/xgboost/torch/onnx
    task: Mapped[str] = mapped_column(String(60), nullable=False)
    version: Mapped[str] = mapped_column(String(40), default="1.0.0", nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    onnx_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    features: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dataset: Mapped[str | None] = mapped_column(String(255), nullable=True)

    predictions: Mapped[list[ModelPrediction]] = relationship(
        back_populates="model", cascade="all, delete-orphan"
    )

    __table_args__ = (UniqueConstraint("name", "version", name="uq_model_name_version"),)


class ModelPrediction(Base, TimestampMixin):
    __tablename__ = "model_predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    model_id: Mapped[int] = mapped_column(ForeignKey("ml_models.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True, nullable=True
    )
    vulnerability_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True
    )
    task: Mapped[str] = mapped_column(String(60), nullable=False)
    input_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    label: Mapped[str] = mapped_column(String(60), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    probabilities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    model: Mapped[MLModel] = relationship(back_populates="predictions")


class Report(Base, TimestampMixin):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(8), nullable=False)  # md/json/html/pdf
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped[ScanJob] = relationship(back_populates="reports")

    __table_args__ = (UniqueConstraint("scan_id", "format", name="uq_report_scan_format"),)


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor: Mapped[str] = mapped_column(String(120), default="system", nullable=False)
    action: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scan_uuid: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), default="success", nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
