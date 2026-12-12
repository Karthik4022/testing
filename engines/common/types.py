"""Shared data contracts for all testing engines.

Engines never touch the database directly: they return an :class:`EngineReport`
which the orchestrator persists. This keeps engines independently testable and
replaceable (requirement: "Every engine must operate independently and
communicate through well-defined interfaces").
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "informational"]
TestStatus = Literal["passed", "failed", "error", "skipped", "not_performed"]
EngineStatus = Literal["completed", "failed", "skipped", "unavailable", "cancelled"]
ValidationStatus = Literal["confirmed", "potential", "informational", "false_positive", "not_tested"]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


@dataclass(slots=True)
class ArtifactRef:
    """A stored piece of evidence (screenshot, log, response body...)."""

    kind: str
    title: str
    content: str | None = None
    file_path: str | None = None  # relative to the artifacts root
    metadata: dict[str, Any] = field(default_factory=dict)
    sha256: str | None = None
    size_bytes: int | None = None
    width: int | None = None
    height: int | None = None
    is_screenshot: bool = False

    def compute_hash(self) -> None:
        if self.content:
            data = self.content.encode("utf-8", errors="replace")
            self.sha256 = hashlib.sha256(data).hexdigest()
            self.size_bytes = len(data)


@dataclass(slots=True)
class TestCaseRecord:
    engine: str
    suite: str
    name: str
    status: TestStatus
    expected_result: str | None = None
    actual_result: str | None = None
    target_url: str | None = None
    description: str | None = None
    error_message: str | None = None
    duration_ms: float | None = None
    priority: str = "medium"
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[ArtifactRef] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    """A potential vulnerability produced by a security engine (pre-validation)."""

    name: str
    slug: str
    severity: Severity
    affected_url: str
    description: str
    evidence: str | None = None
    cwe: str | None = None
    owasp_category: str | None = None
    parameter: str | None = None
    detection_method: str = "passive"
    confidence: float = 0.5
    validation_status: ValidationStatus = "potential"
    reproduction_steps: str | None = None
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    tags: list[str] = field(default_factory=list)
    ml_prediction: str | None = None
    ml_confidence: float | None = None
    validation_notes: str | None = None
    engine: str = "security"
    artifacts: list[ArtifactRef] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.slug}|{self.affected_url}|{self.parameter or ''}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def sort_key(self) -> tuple[int, float]:
        return (SEVERITY_ORDER.get(self.severity, 5), -self.confidence)


@dataclass(slots=True)
class EngineReport:
    engine: str
    status: EngineStatus = "completed"
    summary: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)
    test_cases: list[TestCaseRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    not_performed: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    duration_seconds: float | None = None
    artifacts: list[ArtifactRef] = field(default_factory=list)

    # ------------------------------------------------------------- helpers
    def add_test(self, **kwargs: Any) -> TestCaseRecord:
        record = TestCaseRecord(engine=self.engine, **kwargs)
        self.test_cases.append(record)
        return record

    def add_finding(self, **kwargs: Any) -> Finding:
        kwargs.setdefault("engine", self.engine)
        finding = Finding(**kwargs)
        self.findings.append(finding)
        return finding

    def add_observation(self, title: str, detail: str, **extra: Any) -> None:
        self.observations.append({"title": title, "detail": detail, **extra})

    def note_not_performed(self, reason: str) -> None:
        if reason not in self.not_performed:
            self.not_performed.append(reason)

    def outcome_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "passed": 0,
            "failed": 0,
            "error": 0,
            "skipped": 0,
            "not_performed": 0,
        }
        for test in self.test_cases:
            counts[test.status] = counts.get(test.status, 0) + 1
        return counts


@dataclass(slots=True)
class PageSnapshot:
    """Normalised view of a fetched page shared between engines."""

    url: str
    status_code: int | None
    content_type: str | None
    html: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float | None = None
    size_bytes: int | None = None
    title: str | None = None
    depth: int = 0
    links_internal: list[str] = field(default_factory=list)
    links_external: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    inputs: list[dict[str, Any]] = field(default_factory=list)
    buttons: list[dict[str, Any]] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    images: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    js_errors: list[str] = field(default_factory=list)
    broken_resources: list[str] = field(default_factory=list)
    is_login_page: bool = False
    is_registration_page: bool = False
    is_checkout_page: bool = False
    robots_allowed: bool | None = None
    raw_body: bytes | None = None


@dataclass(slots=True)
class HttpResult:
    url: str
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    raw: bytes | None = None
    elapsed_ms: float = 0.0
    error: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    final_url: str = ""
    content_type: str | None = None
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None

    @property
    def json_like(self) -> bool:
        return bool(self.content_type and "json" in self.content_type.lower())
