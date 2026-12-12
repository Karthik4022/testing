"""AI Orchestrator: central task manager for autonomous scans.

Responsibilities
* build the scan context from persisted scan options/credentials,
* execute the engine pipeline level by level with per-task timeout/retry,
* translate engine output into database rows (pages, endpoints, payments,
  tests, findings, engine runs, audit entries),
* publish structured real-time events to WebSocket subscribers,
* support pause / resume / cancel / retry and restart recovery,
* enforce global ceilings (scan duration, request budget, concurrency).

Safety: filesystem/browser isolation and outbound network policy live in the
engines; the orchestrator guarantees that nothing runs without a persisted
authorization confirmation flag.
"""

from __future__ import annotations

import asyncio
import json
import time
import traceback
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable
from uuid import uuid4

from sqlalchemy import select

from backend.app.core.config import get_settings
from backend.app.core.events import Event, event_bus
from backend.app.core.exceptions import (
    AuthorizationRequiredError,
    EngineUnavailableError,
    ScanStateError,
    SentinelError,
)
from backend.app.core.logging_config import get_logger, scan_id_var
from backend.app.database.models import (
    APIEndpoint,
    DiscoveredPage,
    EngineRun,
    Evidence,
    PaymentIntegration,
    Report,
    ScanJob,
    ScanTask,
    Screenshot,
    TestCase,
    TestResult,
    Vulnerability,
    Website,
    WebsiteTechnology,
    utcnow,
)
from backend.app.database.session import session_scope
from backend.app.orchestrator.pipeline import (
    FINDING_KEYS,
    PIPELINE,
    TOTAL_WEIGHT,
    dependency_order,
    spec_for,
)
from backend.app.services.audit import record as audit_record
from engines.common.context import EngineContext, ScanCancelled
from engines.common.types import EngineReport, Finding

logger = get_logger(__name__)


class JobHandle:
    """In-process handle for a running scan."""

    def __init__(self, scan_id: int, scan_uuid: str, ctx: EngineContext) -> None:
        self.scan_id = scan_id
        self.scan_uuid = scan_uuid
        self.ctx = ctx
        self.task: asyncio.Task | None = None
        self.started = time.monotonic()
        self.finished = False


class Orchestrator:
    def __init__(self) -> None:
        self.settings = get_settings()
        self._jobs: dict[str, JobHandle] = {}
        self._semaphore = asyncio.Semaphore(self.settings.effective_max_concurrency())
        self._lock = asyncio.Lock()
        self._engine_factories: dict[str, Callable[[EngineContext], Any]] = {}
        self._register_engines()

    # ------------------------------------------------------------------ registry
    def _register_engines(self) -> None:
        from ai.inference.intelligence import IntelligenceEngine
        from engines.accessibility.engine import AccessibilityEngine
        from engines.backend.engine import BackendEngine
        from engines.browser.engine import BrowserEngine
        from engines.discovery.engine import DiscoveryEngine
        from engines.frontend.engine import FrontendEngine
        from engines.payment.engine import PaymentEngine
        from engines.performance.engine import PerformanceEngine
        from engines.security.engine import SecurityEngine
        from engines.validation.engine import ValidationEngine

        self._engine_factories = {
            "discovery": DiscoveryEngine,
            "security-passive": SecurityEngine,
            "browser": BrowserEngine,
            "frontend": FrontendEngine,
            "api": BackendEngine,
            "payment": PaymentEngine,
            "performance": PerformanceEngine,
            "accessibility": AccessibilityEngine,
            "validation": ValidationEngine,
            "ai": IntelligenceEngine,
        }

    # ------------------------------------------------------------------ lifecycle
    async def start_scan(self, scan_id: int, *, test_credentials: list[dict[str, str]] | None = None) -> dict:
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is None:
                raise ScanStateError(f"scan {scan_id} not found")
            if not scan.authorization_confirmed:
                raise AuthorizationRequiredError("Authorization must be confirmed before scanning")
            if scan.status == "queued" and scan.uuid in self._jobs:
                raise ScanStateError("scan is already queued")
            if scan.status in {"running", "paused", "cancelling"}:
                raise ScanStateError(f"scan is already {scan.status}")
            website = await session.get(Website, scan.website_id)
            assert website is not None
            target_url = website.normalized_url
            options = dict(scan.options or {})
            scan.status = "queued"
            scan.progress = 0.0
            scan.error_message = None
            scan_uuid = scan.uuid
            active = scan.active_testing_enabled
            payment = scan.payment_testing_enabled
            load = scan.load_testing_enabled
        options["active_security_testing"] = bool(active)
        options["payment_testing"] = bool(payment)
        options["load_testing"] = bool(load)
        ctx = EngineContext(
            scan_uuid=scan_uuid,
            target_url=target_url,
            domain=website.hostname,
            options=options,
            active_testing=bool(active),
            payment_testing=bool(payment),
            load_testing=bool(load),
            test_credentials=test_credentials or [],
            settings=self.settings,
        )
        ctx.resume()
        handle = JobHandle(scan_id, scan_uuid, ctx)
        handle.task = asyncio.create_task(self._run_scan(handle), name=f"scan-{scan_uuid}")
        async with self._lock:
            self._jobs[scan_uuid] = handle
        await audit_record(
            "scan.started",
            scan_uuid=scan_uuid,
            target=target_url,
            details={"active_testing": bool(active), "payment_testing": bool(payment)},
        )
        return {"scan_uuid": scan_uuid, "status": "queued"}

    async def pause(self, scan_uuid: str) -> None:
        handle = self._jobs.get(scan_uuid)
        if handle is None:
            raise ScanStateError("scan is not running in this process")
        handle.ctx.pause()
        await self._set_status(handle.scan_id, "paused")
        await event_bus.publish(Event(scan_uuid, "scan.paused", {"message": "Scan paused by operator"}))
        await audit_record("scan.paused", scan_uuid=scan_uuid)

    async def resume(self, scan_uuid: str) -> None:
        handle = self._jobs.get(scan_uuid)
        if handle is None:
            raise ScanStateError("scan is not running in this process")
        handle.ctx.resume()
        await self._set_status(handle.scan_id, "running")
        await event_bus.publish(Event(scan_uuid, "scan.resumed", {"message": "Scan resumed"}))
        await audit_record("scan.resumed", scan_uuid=scan_uuid)

    async def cancel(self, scan_uuid: str) -> None:
        handle = self._jobs.get(scan_uuid)
        await self._set_status_by_uuid(scan_uuid, "cancelling")
        if handle is not None:
            handle.ctx.cancel()
        else:
            # scan from a previous process: mark cancelled directly
            await self._set_status_by_uuid(scan_uuid, "cancelled")
        await event_bus.publish(Event(scan_uuid, "scan.cancelling", {"message": "Cancellation requested"}))
        await audit_record("scan.cancelled", scan_uuid=scan_uuid)

    async def retry(self, scan_uuid: str) -> dict:
        async with session_scope() as session:
            result = await session.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))
            scan = result.scalar_one_or_none()
            if scan is None:
                raise ScanStateError("scan not found")
            if scan.status not in {"failed", "timeout", "cancelled"}:
                raise ScanStateError(f"only failed/timeout/cancelled scans can be retried (current: {scan.status})")
            scan_id = scan.id
        return await self.start_scan(scan_id)

    def status(self, scan_uuid: str) -> dict | None:
        handle = self._jobs.get(scan_uuid)
        if handle is None:
            return None
        return {
            "scan_uuid": scan_uuid,
            "running": handle.task is not None and not handle.task.done(),
            "finished": handle.finished,
            "elapsed_seconds": round(time.monotonic() - handle.started, 1),
            "requests_made": handle.ctx.http.request_count if handle.ctx._http else 0,
        }

    def active_jobs(self) -> list[dict]:
        return [
            {
                "scan_uuid": uuid,
                "scan_id": handle.scan_id,
                "running": handle.task is not None and not handle.task.done(),
                "elapsed_seconds": round(time.monotonic() - handle.started, 1),
            }
            for uuid, handle in self._jobs.items()
        ]

    async def recover_stale_scans(self) -> int:
        """Mark scans left running by a previous process as failed (resumable via retry)."""
        async with session_scope() as session:
            result = await session.execute(
                select(ScanJob).where(ScanJob.status.in_(["running", "queued", "cancelling", "paused"]))
            )
            stale = result.scalars().all()
            for scan in stale:
                scan.status = "failed"
                scan.error_message = "Interrupted: application restarted while the scan was running"
                scan.finished_at = utcnow()
            count = len(stale)
            for scan in stale:
                logger.warning("marked stale scan %s as failed", scan.uuid)
        if count:
            await audit_record("scan.recovery", details={"stale_scans": count}, outcome="warning")
        return count

    # ------------------------------------------------------------------ execution
    async def _run_scan(self, handle: JobHandle) -> None:
        ctx = handle.ctx
        scan_id = handle.scan_id
        scan_uuid = handle.scan_uuid
        scan_id_var.set(scan_uuid)
        started_monotonic = time.monotonic()
        deadline = started_monotonic + self.settings.scan_timeout_seconds
        await self._set_status_by_uuid(scan_uuid, "running", started_at=utcnow())
        await event_bus.publish(
            Event(scan_uuid, "scan.started", {"target": ctx.target_url, "active_testing": ctx.active_testing,
                                              "engines": [s.engine for s in PIPELINE]})
        )
        await self._create_tasks(scan_id)
        completed_weight = 0.0
        failures: list[str] = []
        reports: dict[str, EngineReport] = {}

        async with self._semaphore:
            try:
                for level in dependency_order():
                    runnable = []
                    for engine in level:
                        if engine == "report":
                            continue
                        runnable.append(engine)
                    results = await asyncio.gather(
                        *(self._execute_task(handle, engine, deadline) for engine in runnable if engine in self._engine_factories),
                        return_exceptions=True,
                    )
                    await self._handle_level_results(
                        handle, runnable, results, reports, failures
                    )
                    for engine in level:
                        spec = spec_for(engine)
                        completed_weight += spec.weight
                        await self._update_progress(scan_id, scan_uuid, completed_weight / TOTAL_WEIGHT)
                        if spec.critical and engine in failures:
                            raise ScanStateError(f"critical engine '{engine}' failed: {failures[-1]}")
                    await ctx.checkpoint()

                # report generation last (needs validated findings + ai data)
                report_stage = await self._execute_task(handle, "report", deadline)
                if isinstance(report_stage, EngineReport):
                    reports["report"] = report_stage
                    completed_weight += spec_for("report").weight
                await self._update_progress(scan_id, scan_uuid, 1.0)
                status = "completed"
                error_message = None
            except ScanCancelled:
                status = "cancelled"
                error_message = "Cancelled by operator"
            except asyncio.TimeoutError:
                status = "timeout"
                error_message = f"Scan exceeded the {self.settings.scan_timeout_seconds}s limit"
            except Exception as exc:  # noqa: BLE001
                status = "failed"
                error_message = f"{exc.__class__.__name__}: {exc}"[:2000]
                logger.error("scan %s failed: %s\n%s", scan_uuid, exc, traceback.format_exc())
            finally:
                handle.finished = True
                duration = round(time.monotonic() - started_monotonic, 2)
                await self._finalise_scan(handle, reports, status, error_message, duration)
                await ctx.close()
                async with self._lock:
                    if scan_uuid in self._jobs and self._jobs[scan_uuid].task is not None:
                        # keep handle for status queries but release the browser/http resources
                        self._jobs[scan_uuid].ctx._http = None

    async def _execute_task(self, handle: JobHandle, engine: str, deadline: float) -> EngineReport | None:
        ctx = handle.ctx
        scan_id = handle.scan_id
        scan_uuid = handle.scan_uuid
        spec = spec_for(engine)
        timeout = spec.timeout or self.settings.engine_timeout_seconds
        remaining = max(5.0, deadline - time.monotonic())
        await self._set_task_status(scan_id, engine, "running", started_at=utcnow())
        await self._set_current(scan_id, scan_uuid, engine, f"{spec.name} started")
        await event_bus.publish(
            Event(scan_uuid, "engine.started", {"engine": engine, "name": spec.name, "weight": spec.weight})
        )
        started = time.perf_counter()
        try:
            factory = self._engine_factories.get(engine)
            if factory is None and engine == "report":
                report = await self._generate_reports(handle)
                await self._set_task_status(scan_id, engine, "completed", finished_at=utcnow(), message=report.summary)
                await event_bus.publish(
                    Event(scan_uuid, "engine.completed", {"engine": engine, "summary": report.summary,
                                                          "duration": round(time.perf_counter() - started, 2)})
                )
                return report
            if factory is None:
                raise EngineUnavailableError(f"engine '{engine}' is not registered")
            engine_instance = factory(ctx)
            ctx.bind_progress(self._make_progress_cb(handle, engine))
            report = await asyncio.wait_for(
                engine_instance.run(),
                timeout=min(timeout, remaining),
            )
            if engine == "validation":
                # validation consumes findings from every engine
                pass
            if engine == "ai":
                pass
            report.engine = engine
            await self._persist_engine_report(handle, engine, report)
            await self._set_task_status(
                scan_id, engine, "completed" if report.status in {"completed", "skipped", "unavailable"} else report.status,
                finished_at=utcnow(), message=report.summary[:500], metrics=report.metrics,
            )
            await event_bus.publish(
                Event(
                    scan_uuid,
                    "engine.completed",
                    {
                        "engine": engine,
                        "status": report.status,
                        "summary": report.summary,
                        "findings": len(report.findings),
                        "duration": round(time.perf_counter() - started, 2),
                        "metrics": _slim(report.metrics),
                    },
                )
            )
            return report
        except ScanCancelled:
            await self._set_task_status(scan_id, engine, "cancelled", finished_at=utcnow())
            raise
        except asyncio.TimeoutError:
            message = f"engine timed out after {timeout}s"
            report = EngineReport(engine=engine, status="failed", summary=message, error=message)
            await self._persist_engine_report(handle, engine, report)
            await self._set_task_status(scan_id, engine, "failed", finished_at=utcnow(), message=message)
            await event_bus.publish(Event(scan_uuid, "engine.failed", {"engine": engine, "error": message}))
            return report
        except Exception as exc:  # noqa: BLE001
            message = f"{exc.__class__.__name__}: {str(exc)[:800]}"
            logger.exception("engine %s crashed", engine)
            report = EngineReport(engine=engine, status="failed", summary=message[:500], error=message)
            await self._persist_engine_report(handle, engine, report)
            await self._set_task_status(scan_id, engine, "failed", finished_at=utcnow(), message=message[:500])
            await event_bus.publish(Event(scan_uuid, "engine.failed", {"engine": engine, "error": message}))
            return report
        finally:
            ctx.bind_progress(None)

    def _make_progress_cb(self, handle: JobHandle, engine: str):
        async def callback(message: str, fraction: float | None, engine_name: str | None) -> None:
            await event_bus.publish(
                Event(
                    handle.scan_uuid,
                    "scan.log",
                    {"engine": engine_name or engine, "message": message, "fraction": fraction},
                )
            )
            await self._set_current(handle.scan_id, handle.scan_uuid, engine_name or engine, message)

        return callback

    async def _handle_level_results(
        self,
        handle: JobHandle,
        engines: list[str],
        results: list[Any],
        reports: dict[str, EngineReport],
        failures: list[str],
    ) -> None:
        for engine, result in zip(engines, results, strict=False):
            if isinstance(result, Exception):
                failures.append(f"{engine}: {result}")
                logger.warning("engine %s in level failed: %s", engine, result)
                continue
            if isinstance(result, EngineReport):
                reports[engine] = result
                if result.status == "failed":
                    failures.append(f"{engine}: {result.error or result.summary}")
                if result.findings:
                    handle.ctx.store(FINDING_KEYS.get(engine, f"{engine}_findings"), result.findings)

    # ------------------------------------------------------------------ persistence helpers
    async def _create_tasks(self, scan_id: int) -> None:
        async with session_scope() as session:
            existing = await session.execute(select(ScanTask.engine).where(ScanTask.scan_id == scan_id))
            have = set(existing.scalars().all())
            for spec in PIPELINE:
                if spec.engine in have:
                    continue
                session.add(
                    ScanTask(
                        scan_id=scan_id,
                        engine=spec.engine,
                        name=spec.name,
                        weight=spec.weight,
                        status="pending",
                    )
                )

    async def _set_task_status(self, scan_id: int, engine: str, status: str, **extra: Any) -> None:
        async with session_scope() as session:
            result = await session.execute(
                select(ScanTask).where(ScanTask.scan_id == scan_id, ScanTask.engine == engine)
            )
            task = result.scalar_one_or_none()
            if task is None:
                task = ScanTask(scan_id=scan_id, engine=engine, name=engine, weight=1.0)
                session.add(task)
            task.status = status
            for key, value in extra.items():
                if hasattr(task, key):
                    setattr(task, key, value)
            if status in {"failed", "cancelled"}:
                task.attempt += 1

    async def _set_status(self, scan_id: int, status: str, **extra: Any) -> None:
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is None:
                return
            scan.status = status
            for key, value in extra.items():
                if hasattr(scan, key):
                    setattr(scan, key, value)

    async def _set_status_by_uuid(self, scan_uuid: str, status: str, **extra: Any) -> None:
        async with session_scope() as session:
            result = await session.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))
            scan = result.scalar_one_or_none()
            if scan is None:
                return
            scan.status = status
            for key, value in extra.items():
                if hasattr(scan, key):
                    setattr(scan, key, value)

    async def _set_current(self, scan_id: int, scan_uuid: str, engine: str, message: str) -> None:
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is None:
                return
            scan.current_engine = engine
            scan.current_step = message[:255]

    async def _update_progress(self, scan_id: int, scan_uuid: str, fraction: float) -> None:
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is None:
                return
            scan.progress = round(min(1.0, max(0.0, fraction)), 4)
            progress = scan.progress
        await event_bus.publish(
            Event(scan_uuid, "scan.progress", {"progress": progress, "percent": round(progress * 100, 1)})
        )

    async def _persist_engine_report(self, handle: JobHandle, engine: str, report: EngineReport) -> None:
        scan_id = handle.scan_id
        ctx = handle.ctx
        scan_uuid = handle.scan_uuid
        async with session_scope() as session:
            session.add(
                EngineRun(
                    scan_id=scan_id,
                    engine=engine,
                    status=report.status,
                    summary=report.summary[:2000] if report.summary else None,
                    metrics=_slim(report.metrics),
                    error=report.error,
                    duration_seconds=report.duration_seconds,
                )
            )
            if report.not_performed:
                existing = ctx.recall("not_performed_reasons", []) or []
                ctx.store("not_performed_reasons", sorted(set(existing) | set(report.not_performed)))

            # discovered pages (discovery engine)
            if engine == "discovery":
                pages = ctx.recall("pages", [])
                for page in pages:
                    session.add(
                        DiscoveredPage(
                            scan_id=scan_id,
                            url=page.url[:2048],
                            normalized_url=page.url[:2048],
                            depth=page.depth,
                            status_code=page.status_code,
                            content_type=(page.content_type or "")[:120],
                            title=(page.title or "")[:512] if page.title else None,
                            response_time_ms=page.elapsed_ms,
                            size_bytes=page.size_bytes,
                            is_login_page=page.is_login_page,
                            is_registration_page=page.is_registration_page,
                            is_checkout_page=page.is_checkout_page,
                            is_external=False,
                            is_broken=page.status_code is not None and page.status_code >= 400,
                            robots_allowed=page.robots_allowed,
                            forms=[_slim_form(f) for f in page.forms],
                            buttons=page.buttons[:50],
                            inputs=page.inputs[:100],
                            links_internal=page.links_internal[:200],
                            links_external=page.links_external[:100],
                            js_errors=page.js_errors[:20],
                            broken_resources=page.broken_resources[:20],
                            security_headers={k: v for k, v in page.headers.items() if k.lower() in {
                                "content-security-policy", "strict-transport-security", "x-frame-options",
                                "x-content-type-options", "referrer-policy", "permissions-policy",
                                "server", "x-powered-by", "set-cookie",
                            }},
                            meta=_slim(page.meta),
                        )
                    )
                # technologies
                website = await session.get(Website, (await session.get(ScanJob, scan_id)).website_id)
                if website is not None:
                    website.title = pages[0].title if pages and pages[0].title else website.title
                    website.final_url = report.metrics.get("final_url") or website.final_url
                    website.redirect_count = len(report.metrics.get("redirect_chain") or [])
                    website.last_scan_at = utcnow()
                for tech in ctx.recall("technologies", []) or []:
                    session.add(
                        WebsiteTechnology(
                            website_id=website.id if website else 1,
                            scan_id=scan_id,
                            name=str(tech.get("name"))[:120],
                            category=str(tech.get("category"))[:60],
                            version=(str(tech.get("version"))[:60] if tech.get("version") else None),
                            confidence=float(tech.get("confidence") or 0.5),
                            evidence=str(tech.get("evidence") or "")[:1000],
                        )
                    )
            # API endpoints
            if engine == "api":
                seen: set[tuple[str, str]] = set()
                for endpoint in report.data.get("endpoints", []):
                    key = (endpoint.get("url", ""), endpoint.get("method", "GET"))
                    if key in seen:
                        continue
                    seen.add(key)
                    session.add(
                        APIEndpoint(
                            scan_id=scan_id,
                            url=str(endpoint.get("url"))[:2048],
                            method=str(endpoint.get("method", "GET"))[:8],
                            source=str(endpoint.get("source") or "network")[:40],
                            status_code=endpoint.get("status_code"),
                            content_type=(str(endpoint.get("content_type"))[:120] if endpoint.get("content_type") else None),
                            response_time_ms=endpoint.get("response_time_ms"),
                            requires_auth=endpoint.get("requires_auth"),
                            schema_json=endpoint.get("shape"),
                            metadata_json={"source": endpoint.get("source")},
                        )
                    )
            # payment integrations
            if engine == "payment":
                providers = report.metrics.get("providers") or {}
                sandbox_results = report.metrics.get("sandbox_api_tests") or {}
                for provider, meta in providers.items():
                    provider_result = sandbox_results.get(str(provider)) if isinstance(sandbox_results, dict) else None
                    outcome = None
                    if isinstance(provider_result, dict) and provider_result:
                        outcome = str(provider_result.get("status") or provider_result.get("outcome") or "tested")[:40]
                    session.add(
                        PaymentIntegration(
                            scan_id=scan_id,
                            provider=str(provider)[:60],
                            detected_on=str(meta.get("page") or ctx.target_url)[:2048],
                            detection_method=str(meta.get("detection_method") or "static")[:60],
                            mode=meta.get("mode"),
                            confidence=float(meta.get("confidence") or 0.5),
                            evidence=(str(meta.get("evidence"))[:2000] if meta.get("evidence") else None),
                            sandbox_tested=provider_result is not None,
                            test_outcome=outcome,
                            notes=None,
                            metadata_json=_slim(meta),
                        )
                    )
            # test cases + results
            for record in report.test_cases:
                test_case = TestCase(
                    scan_id=scan_id,
                    engine=engine,
                    suite=record.suite[:80],
                    name=record.name[:255],
                    target_url=(record.target_url or "")[:2048] or None,
                    description=record.description,
                    expected_result=record.expected_result,
                    priority=record.priority,
                )
                session.add(test_case)
                await session.flush()
                test_result = TestResult(
                    test_case_id=test_case.id,
                    scan_id=scan_id,
                    status=record.status,
                    actual_result=(record.actual_result or "")[:4000] if record.actual_result else None,
                    error_message=(record.error_message or "")[:4000] if record.error_message else None,
                    duration_ms=record.duration_ms,
                    details=_slim(record.details),
                )
                session.add(test_result)
                await session.flush()
                for artifact in record.evidence:
                    session.add(
                        Evidence(
                            scan_id=scan_id,
                            test_result_id=test_result.id,
                            kind=artifact.kind,
                            title=artifact.title,
                            content=artifact.content,
                            file_path=artifact.file_path,
                            sha256=artifact.sha256,
                            size_bytes=artifact.size_bytes,
                            metadata_json=artifact.metadata,
                        )
                    )
            # artifacts from the engine
            for artifact in report.artifacts:
                evidence = Evidence(
                    scan_id=scan_id,
                    kind=artifact.kind,
                    title=artifact.title,
                    content=artifact.content,
                    file_path=artifact.file_path,
                    sha256=artifact.sha256,
                    size_bytes=artifact.size_bytes,
                    metadata_json=artifact.metadata,
                )
                session.add(evidence)
                await session.flush()
                if artifact.is_screenshot and artifact.file_path:
                    session.add(
                        Screenshot(
                            scan_id=scan_id,
                            evidence_id=evidence.id,
                            url=ctx.target_url,
                            label=artifact.title,
                            file_path=artifact.file_path,
                            size_bytes=artifact.size_bytes,
                            width=artifact.width,
                            height=artifact.height,
                        )
                    )
            # findings (validation engine result is authoritative)
            if engine == "validation":
                validated: list[Finding] = ctx.recall("validated_findings", []) or []
                for finding in validated:
                    session.add(
                        Vulnerability(
                            scan_id=scan_id,
                            name=finding.name[:255],
                            slug=finding.slug[:120],
                            severity=finding.severity,
                            base_severity=finding.severity,
                            cwe=finding.cwe,
                            owasp_category=(finding.owasp_category or "")[:120] or None,
                            affected_url=finding.affected_url[:2048],
                            parameter=(finding.parameter or "")[:255] if finding.parameter else None,
                            description=finding.description,
                            evidence=finding.evidence,
                            detection_method=(finding.detection_method or "")[:120],
                            confidence=finding.confidence,
                            validation_status=finding.validation_status,
                            reproduction_steps=finding.reproduction_steps,
                            remediation=finding.remediation,
                            references=finding.references[:10],
                            ml_prediction=finding.ml_prediction,
                            ml_confidence=finding.ml_confidence,
                            validation_notes=finding.validation_notes,
                            fingerprint=finding.fingerprint,
                            tags=finding.tags[:10],
                        )
                    )
        await event_bus.publish(
            Event(scan_uuid, "scan.updated", {"engine": engine, "metrics": _slim(report.metrics)})
        )

    async def _generate_reports(self, handle: JobHandle) -> EngineReport:
        from ai.report.generator import ReportBuilder, ReportPayload, write_reports

        scan_id = handle.scan_id
        started = time.perf_counter()
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is None:
                return EngineReport(engine="report", status="failed", error="scan missing")
            website = await session.get(Website, scan.website_id)
            techs = (await session.execute(select(WebsiteTechnology).where(WebsiteTechnology.scan_id == scan_id))).scalars().all()
            pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.scan_id == scan_id))).scalars().all()
            endpoints = (await session.execute(select(APIEndpoint).where(APIEndpoint.scan_id == scan_id))).scalars().all()
            payments = (await session.execute(select(PaymentIntegration).where(PaymentIntegration.scan_id == scan_id))).scalars().all()
            vulns = (await session.execute(select(Vulnerability).where(Vulnerability.scan_id == scan_id))).scalars().all()
            tests = (
                await session.execute(
                    select(TestResult, TestCase).join(TestCase, TestResult.test_case_id == TestCase.id).where(TestResult.scan_id == scan_id)
                )
            ).all()
            engine_runs = (await session.execute(select(EngineRun).where(EngineRun.scan_id == scan_id))).scalars().all()

            payload = ReportPayload(
                scan=_row_to_dict(scan),
                website=_row_to_dict(website) if website else {},
                technologies=[_row_to_dict(t) for t in techs],
                pages=[_row_to_dict(p) for p in pages],
                endpoints=[_row_to_dict(e) for e in endpoints],
                payments=[_row_to_dict(p) for p in payments],
                findings=[
                    {
                        **_row_to_dict(v),
                        "_id": v.id,
                    }
                    for v in vulns
                ],
                tests=[
                    {
                        **{f"result_{k}": v for k, v in _row_to_dict(result).items() if k in {"status", "actual_result", "error_message", "duration_ms"}},
                        "engine": case.engine,
                        "name": case.name,
                        "expected_result": case.expected_result,
                        "status": result.status,
                        "actual_result": result.actual_result,
                        "target_url": case.target_url,
                        "suite": case.suite,
                        "priority": case.priority,
                    }
                    for result, case in tests
                ],
                engine_runs=[_row_to_dict(r) for r in engine_runs],
                performance=handle.ctx.recall("performance_metrics", {}) or {},
                accessibility=handle.ctx.recall("accessibility_metrics", {}) or self._accessibility_from_reports(engine_runs),
                ai=handle.ctx.recall("ai_analysis", {}) or {},
                not_performed=handle.ctx.recall("not_performed_reasons", []) or [],
            )
            for finding in payload.findings:
                finding.pop("created_at", None)
                finding.pop("updated_at", None)
                finding.pop("scan_id", None)
            builder = ReportBuilder(payload)
            directory = self.settings.reports_root / handle.scan_uuid
            outputs = write_reports(builder, directory, list(self.settings.report_formats))
            for fmt, meta in outputs.items():
                existing = await session.execute(
                    select(Report).where(Report.scan_id == scan_id, Report.format == fmt)
                )
                row = existing.scalar_one_or_none()
                if row is None:
                    row = Report(scan_id=scan_id, format=fmt, file_path=meta["path"], sha256=meta["sha256"])
                    session.add(row)
                row.file_path = meta["path"]
                row.sha256 = meta["sha256"]
                row.size_bytes = meta["size"]
                row.generated_at = utcnow()
            scan.risk_score = builder.risk_score
            scan.risk_level = builder.risk_level
            scan.critical_count = builder.severity_counts.get("critical", 0)
            scan.high_count = builder.severity_counts.get("high", 0)
            scan.medium_count = builder.severity_counts.get("medium", 0)
            scan.low_count = builder.severity_counts.get("low", 0)
            scan.info_count = builder.severity_counts.get("informational", 0)
            scan.total_tests = builder.test_counts["total"]
            scan.passed_tests = builder.test_counts["passed"]
            scan.failed_tests = builder.test_counts["failed"] + builder.test_counts["error"]
        report = EngineReport(engine="report", status="completed")
        report.metrics = {
            "risk_score": builder.risk_score,
            "risk_level": builder.risk_level,
            "severity_counts": builder.severity_counts,
            "formats": list(outputs.keys()),
            "report_directory": str(directory),
            "files": {k: v["filename"] for k, v in outputs.items()},
        }
        report.summary = (
            f"Generated {len(outputs)} report format(s); risk {builder.risk_level} ({builder.risk_score}/100)"
        )
        report.duration_seconds = time.perf_counter() - started
        await event_bus.publish(
            Event(
                handle.scan_uuid,
                "report.ready",
                {"formats": list(outputs.keys()), "risk": builder.risk_level, "score": builder.risk_score},
            )
        )
        return report

    @staticmethod
    def _accessibility_from_reports(engine_runs: list) -> dict:
        for run in engine_runs:
            if run.engine == "accessibility":
                return run.metrics or {}
        return {}

    async def _finalise_scan(
        self,
        handle: JobHandle,
        reports: dict[str, EngineReport],
        status: str,
        error_message: str | None,
        duration: float,
    ) -> None:
        scan_id = handle.scan_id
        scan_uuid = handle.scan_uuid
        async with session_scope() as session:
            scan = await session.get(ScanJob, scan_id)
            if scan is not None:
                scan.status = status
                scan.finished_at = utcnow()
                scan.duration_seconds = duration
                scan.error_message = error_message
                if status == "completed":
                    scan.progress = 1.0
                if status == "cancelled":
                    scan.current_step = "Cancelled"
        await event_bus.publish(
            Event(
                scan_uuid,
                "scan.finished",
                {"status": status, "duration_seconds": duration, "error": error_message},
            )
        )
        await audit_record(
            "scan.finished",
            scan_uuid=scan_uuid,
            outcome="success" if status == "completed" else "warning",
            details={"status": status, "duration_seconds": duration, "error": error_message},
        )
        logger.info("scan %s finished with status %s in %.1fs", scan_uuid, status, duration)


# ---------------------------------------------------------------------- small helpers
def _slim(data: Any) -> Any:
    """Make engine metrics JSON-serialisable and reasonably small for the DB."""
    try:
        blob = json.dumps(data, default=str)
    except (TypeError, ValueError):
        return {"_unserialisable": True}
    if len(blob) > 200_000:
        return {"_truncated": True, "preview": blob[:5000]}
    return json.loads(blob)


def _slim_form(form: dict[str, Any]) -> dict[str, Any]:
    return {
        "action": form.get("action"),
        "method": form.get("method"),
        "id": form.get("id"),
        "has_password": form.get("has_password"),
        "has_email": form.get("has_email"),
        "has_csrf_token": form.get("has_csrf_token"),
        "fields": (form.get("fields") or [])[:30],
    }


def _row_to_dict(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}


orchestrator = Orchestrator()
