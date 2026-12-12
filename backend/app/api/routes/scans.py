from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Annotated

from pathlib import Path

from fastapi import APIRouter, Depends, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from uuid import uuid4

from backend.app.api.deps import client_ip, get_current_user, require_csrf, require_role
from backend.app.core.config import get_settings
from backend.app.core.events import event_bus
from backend.app.core.exceptions import AuthorizationRequiredError, NotFoundError, ScanStateError, TargetNotAllowedError, ValidationError
from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import OutboundBlockedError, OutboundPolicy, normalise_url
from backend.app.core.security import verify_session_token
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
    User,
    UserRole,
    Vulnerability,
    Website,
    WebsiteTechnology,
    utcnow,
)
from backend.app.database.session import get_db, session_scope
from backend.app.orchestrator.orchestrator import orchestrator
from backend.app.schemas.common import Pagination
from backend.app.schemas.scan import ScanCreate, ScanDetail, ScanOut, ScanSummary
from backend.app.services.audit import record as audit_record

logger = get_logger(__name__)
router = APIRouter(prefix="/api/scans", tags=["scans"])

_credentials_cache: dict[str, list[dict[str, str]]] = {}


@router.post("", response_model=ScanOut, status_code=202)
async def create_scan(
    payload: ScanCreate,
    request: Request,
    user: User = Depends(require_csrf),
    db: AsyncSession = Depends(get_db),
):
    """Validates the target, persists the scan (with authorization) and queues it."""
    settings = get_settings()
    url = str(payload.url)
    policy = OutboundPolicy(settings)
    try:
        target = policy.validate(url)
    except OutboundBlockedError as exc:
        raise TargetNotAllowedError(str(exc)) from exc
    normalized = normalise_url(target.url)
    result = await db.execute(select(Website).where(Website.normalized_url == normalized))
    website = result.scalar_one_or_none()
    if website is None:
        website = Website(
            url=url,
            normalized_url=normalized,
            hostname=target.hostname,
            scheme=target.scheme,
            ip_address=target.ip,
        )
        db.add(website)
        await db.flush()
    scan_options = payload.options.model_dump(exclude_none=True)
    merged_options = {
        "extra_headers": scan_options.pop("extra_headers", {}) or {},
        **scan_options,
    }
    scan = ScanJob(
        uuid=str(uuid4()),
        website_id=website.id,
        owner_id=user.id,
        status="queued",
        authorization_confirmed=True,
        authorization_name=payload.authorization_name,
        authorization_statement=payload.authorization_statement
        or f"Operator {user.username} confirmed written authorization to test {target.hostname}",
        active_testing_enabled=bool(payload.active_testing),
        load_testing_enabled=bool(payload.load_testing),
        payment_testing_enabled=bool(payload.payment_testing),
        options=merged_options,
    )
    if payload.config_name:
        from backend.app.database.models import ScanConfiguration

        config = ScanConfiguration(name=payload.config_name, options=merged_options, owner_id=user.id)
        db.add(config)
        await db.flush()
        scan.config_id = config.id
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    if payload.test_credentials:
        _credentials_cache[scan.uuid] = [
            {k: str(v) for k, v in cred.items() if v is not None} for cred in payload.test_credentials
        ]
        # credentials are kept in memory for this process only, never persisted
    await audit_record(
        "scan.authorized",
        actor=user.username,
        actor_id=user.id,
        scan_uuid=scan.uuid,
        target=normalized,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details={
            "active_testing": payload.active_testing,
            "load_testing": payload.load_testing,
            "payment_testing": payload.payment_testing,
            "authorization_name": payload.authorization_name,
        },
    )
    try:
        await orchestrator.start_scan(scan.id, test_credentials=_credentials_cache.pop(scan.uuid, []))
    except (ScanStateError, AuthorizationRequiredError) as exc:
        raise ValidationError(str(exc)) from exc
    await db.refresh(scan)
    return ScanOut.model_validate(scan)


@router.get("")
async def list_scans(
    status: str = "all",
    page: int = 1,
    page_size: int = 20,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    page = max(1, page)
    page_size = min(max(1, page_size), 100)
    query = select(ScanJob).join(Website, ScanJob.website_id == Website.id)
    count_query = select(func.count(ScanJob.id))
    if status != "all":
        allowed = {"queued", "running", "paused", "cancelling", "cancelled", "completed", "failed", "timeout"}
        if status not in allowed:
            raise ValidationError(f"invalid status filter: {status}")
        query = query.where(ScanJob.status == status)
        count_query = count_query.where(ScanJob.status == status)
    if user.role == UserRole.VIEWER:
        query = query.where(ScanJob.owner_id == user.id)
        count_query = count_query.where(ScanJob.owner_id == user.id)
    total = (await db.execute(count_query)).scalar() or 0
    query = query.order_by(ScanJob.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    scans = (await db.execute(query)).scalars().all()
    items = []
    for scan in scans:
        website = await db.get(Website, scan.website_id)
        item = ScanOut.model_validate(scan).model_dump(mode="json")
        item["website_url"] = website.url if website else None
        item["hostname"] = website.hostname if website else None
        items.append(item)
    return {"items": items, "pagination": Pagination(page=page, page_size=page_size, total=total).model_dump()}


async def _get_scan(db: AsyncSession, scan_uuid: str) -> ScanJob:
    result = await db.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))
    scan = result.scalar_one_or_none()
    if scan is None:
        raise NotFoundError("Scan not found")
    return scan


@router.get("/{scan_uuid}", response_model=ScanDetail)
async def get_scan(scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = await _get_scan(db, scan_uuid)
    website = await db.get(Website, scan.website_id)
    tasks = (await db.execute(select(ScanTask).where(ScanTask.scan_id == scan.id))).scalars().all()
    runs = (await db.execute(select(EngineRun).where(EngineRun.scan_id == scan.id))).scalars().all()
    # Build from ScanOut first: ScanDetail declares engine_runs/task_summary as plain
    # dicts, so validating straight from the ORM object would attempt a lazy load.
    base = ScanOut.model_validate(scan).model_dump()
    detail = ScanDetail(
        **base,
        website_url=website.url if website else None,
        hostname=website.hostname if website else None,
        engine_runs=[
            {
                "engine": run.engine,
                "status": run.status,
                "summary": run.summary,
                "metrics": run.metrics,
                "error": run.error,
                "duration_seconds": run.duration_seconds,
                "generated_at": run.created_at,
            }
            for run in runs
        ],
        task_summary={},
        options=scan.options or {},
    )
    summary: dict[str, int] = {}
    for task in tasks:
        summary[task.status] = summary.get(task.status, 0) + 1
    detail.task_summary = summary
    return detail


@router.post("/{scan_uuid}/pause", status_code=202)
async def pause_scan(scan_uuid: str, user: User = Depends(require_csrf)):
    await orchestrator.pause(scan_uuid)
    return {"status": "pausing"}


@router.post("/{scan_uuid}/resume", status_code=202)
async def resume_scan(scan_uuid: str, user: User = Depends(require_csrf)):
    await orchestrator.resume(scan_uuid)
    return {"status": "resuming"}


@router.post("/{scan_uuid}/cancel", status_code=202)
async def cancel_scan(scan_uuid: str, user: User = Depends(require_csrf)):
    await orchestrator.cancel(scan_uuid)
    return {"status": "cancelling"}


@router.post("/{scan_uuid}/retry", status_code=202)
async def retry_scan(scan_uuid: str, user: User = Depends(require_csrf)):
    return await orchestrator.retry(scan_uuid)


@router.delete("/{scan_uuid}", status_code=204)
async def delete_scan(
    scan_uuid: str,
    request: Request,
    user: User = Depends(require_csrf),
    db: AsyncSession = Depends(get_db),
):
    """Delete a terminal scan and every derived row (cascade) - reports included."""
    scan = await _get_scan(db, scan_uuid)
    if scan.status in {"queued", "running", "paused", "cancelling"}:
        raise ScanStateError("Cancel the scan before deleting it")
    if user.role == UserRole.VIEWER and scan.owner_id != user.id:
        raise NotFoundError("Scan not found")
    report_rows = (await db.execute(select(Report).where(Report.scan_id == scan.id))).scalars().all()
    for row in report_rows:
        try:
            Path(row.file_path).unlink(missing_ok=True)
        except OSError:  # pragma: no cover - best effort cleanup
            logger.warning("report file cleanup failed", extra={"path": row.file_path})
    _credentials_cache.pop(scan_uuid, None)
    await db.delete(scan)
    await db.commit()
    await audit_record(
        "scan.delete", actor=user.username, actor_id=user.id, scan_uuid=scan_uuid,
        ip_address=client_ip(request), details={"reports_removed": len(report_rows)},
    )
    return Response(status_code=204)


@router.get("/{scan_uuid}/tasks")
async def scan_tasks(scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = await _get_scan(db, scan_uuid)
    tasks = (await db.execute(select(ScanTask).where(ScanTask.scan_id == scan.id).order_by(ScanTask.id))).scalars().all()
    return [
        {
            "engine": task.engine,
            "name": task.name,
            "status": task.status,
            "weight": task.weight,
            "attempt": task.attempt,
            "message": task.message,
            "metrics": task.metrics,
            "started_at": task.started_at,
            "finished_at": task.finished_at,
        }
        for task in tasks
    ]


@router.get("/{scan_uuid}/logs")
async def scan_logs(scan_uuid: str, limit: int = 200, user: User = Depends(get_current_user)):
    events = event_bus.history(scan_uuid)
    logs = []
    for event in events[-limit:]:
        if event.type in {"scan.log", "engine.started", "engine.completed", "engine.failed", "scan.progress", "scan.finished"}:
            logs.append(event.to_json())
    return {"items": logs}


@router.get("/{scan_uuid}/pages")
async def scan_pages(
    scan_uuid: str,
    offset: int = 0,
    limit: int = 100,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    scan = await _get_scan(db, scan_uuid)
    pages = (
        await db.execute(
            select(DiscoveredPage)
            .where(DiscoveredPage.scan_id == scan.id)
            .order_by(DiscoveredPage.depth, DiscoveredPage.id)
            .offset(offset)
            .limit(min(limit, 300))
        )
    ).scalars().all()
    return [
        {
            "id": page.id,
            "url": page.url,
            "depth": page.depth,
            "status_code": page.status_code,
            "content_type": page.content_type,
            "title": page.title,
            "response_time_ms": page.response_time_ms,
            "size_bytes": page.size_bytes,
            "is_login_page": page.is_login_page,
            "is_registration_page": page.is_registration_page,
            "is_checkout_page": page.is_checkout_page,
            "is_broken": page.is_broken,
            "robots_allowed": page.robots_allowed,
            "forms": page.forms,
            "buttons": page.buttons,
            "inputs": page.inputs,
            "js_errors": page.js_errors,
            "broken_resources": page.broken_resources,
            "security_headers": page.security_headers,
            "meta": page.meta,
        }
        for page in pages
    ]


@router.get("/{scan_uuid}/tests")
async def scan_tests(
    scan_uuid: str,
    engine: str | None = None,
    status: str | None = None,
    limit: int = 400,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    scan = await _get_scan(db, scan_uuid)
    query = (
        select(TestResult, TestCase)
        .join(TestCase, TestResult.test_case_id == TestCase.id)
        .where(TestResult.scan_id == scan.id)
    )
    if engine:
        query = query.where(TestCase.engine == engine)
    if status:
        query = query.where(TestResult.status == status)
    rows = (await db.execute(query.order_by(TestResult.id).limit(min(limit, 1000)))).all()
    return [
        {
            "id": result.id,
            "engine": case.engine,
            "suite": case.suite,
            "name": case.name,
            "target_url": case.target_url,
            "expected_result": case.expected_result,
            "actual_result": result.actual_result,
            "status": result.status,
            "duration_ms": result.duration_ms,
            "priority": case.priority,
            "details": result.details,
            "error_message": result.error_message,
        }
        for result, case in rows
    ]


@router.get("/{scan_uuid}/findings")
async def scan_findings(
    scan_uuid: str,
    severity: str | None = None,
    validation_status: str | None = None,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    scan = await _get_scan(db, scan_uuid)
    query = select(Vulnerability).where(Vulnerability.scan_id == scan.id)
    if severity:
        query = query.where(Vulnerability.severity == severity)
    if validation_status:
        query = query.where(Vulnerability.validation_status == validation_status)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    vulns = (await db.execute(query)).scalars().all()
    vulns = sorted(vulns, key=lambda v: (order.get(v.severity, 5), -v.confidence))
    evidence_rows = (
        await db.execute(select(Evidence).where(Evidence.scan_id == scan.id))
    ).scalars().all()
    screenshots = (await db.execute(select(Screenshot).where(Screenshot.scan_id == scan.id))).scalars().all()
    shots_by_evidence = {s.evidence_id: s.file_path for s in screenshots}
    return [
        {
            "id": v.id,
            "name": v.name,
            "slug": v.slug,
            "severity": v.severity,
            "cwe": v.cwe,
            "owasp_category": v.owasp_category,
            "affected_url": v.affected_url,
            "parameter": v.parameter,
            "description": v.description,
            "evidence": v.evidence,
            "detection_method": v.detection_method,
            "confidence": v.confidence,
            "validation_status": v.validation_status,
            "validation_notes": v.validation_notes,
            "reproduction_steps": v.reproduction_steps,
            "remediation": v.remediation,
            "references": v.references,
            "ml_prediction": v.ml_prediction,
            "ml_confidence": v.ml_confidence,
            "tags": v.tags,
        }
        for v in vulns
    ]


@router.get("/{scan_uuid}/evidence/{evidence_id}")
async def evidence_meta(evidence_id: int, scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = await _get_scan(db, scan_uuid)
    evidence = await db.get(Evidence, evidence_id)
    if evidence is None or evidence.scan_id != scan.id:
        raise NotFoundError("Evidence not found")
    return {
        "id": evidence.id,
        "kind": evidence.kind,
        "title": evidence.title,
        "content": evidence.content,
        "file_path": evidence.file_path,
        "sha256": evidence.sha256,
        "size_bytes": evidence.size_bytes,
    }


@router.get("/{scan_uuid}/summary", response_model=ScanSummary)
async def scan_summary(scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = await _get_scan(db, scan_uuid)
    website = await db.get(Website, scan.website_id)
    pages = (await db.execute(select(DiscoveredPage).where(DiscoveredPage.scan_id == scan.id))).scalars().all()
    techs = (await db.execute(select(WebsiteTechnology).where(WebsiteTechnology.scan_id == scan.id))).scalars().all()
    vulns = (await db.execute(select(Vulnerability).where(Vulnerability.scan_id == scan.id))).scalars().all()
    payments = (await db.execute(select(PaymentIntegration).where(PaymentIntegration.scan_id == scan.id))).scalars().all()
    endpoints = (await db.execute(select(APIEndpoint).where(APIEndpoint.scan_id == scan.id))).scalars().all()
    results = (await db.execute(select(TestResult.status, func.count(TestResult.id)).where(TestResult.scan_id == scan.id).group_by(TestResult.status))).all()
    runs = (await db.execute(select(EngineRun).where(EngineRun.scan_id == scan.id))).scalars().all()
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for vuln in vulns:
        severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    top = sorted(vulns, key=lambda v: (order.get(v.severity, 5), -v.confidence))[:10]
    perf = next((run.metrics for run in runs if run.engine == "performance"), {}) or {}
    a11y = next((run.metrics for run in runs if run.engine == "accessibility"), {}) or {}
    ai = next((run.metrics for run in runs if run.engine == "ai"), {}) or {}
    return ScanSummary(
        scan=ScanOut.model_validate(scan),
        severity_counts=severity_counts,
        test_counts={status: count for status, count in results},
        technologies=[
            {"name": t.name, "category": t.category, "version": t.version, "confidence": t.confidence, "evidence": t.evidence}
            for t in techs
        ],
        pages=[
            {
                "id": p.id,
                "url": p.url,
                "depth": p.depth,
                "status_code": p.status_code,
                "content_type": p.content_type,
                "title": p.title,
                "response_time_ms": p.response_time_ms,
                "size_bytes": p.size_bytes,
                "is_login_page": p.is_login_page,
                "is_registration_page": p.is_registration_page,
                "is_checkout_page": p.is_checkout_page,
                "is_external": p.is_external,
                "is_broken": p.is_broken,
                "forms": p.forms,
                "buttons": p.buttons,
                "js_errors": p.js_errors,
                "broken_resources": p.broken_resources,
                "security_headers": p.security_headers,
                "meta": p.meta,
            }
            for p in pages
        ],
        top_vulnerabilities=[
            {
                "name": v.name,
                "severity": v.severity,
                "validation_status": v.validation_status,
                "affected_url": v.affected_url,
                "confidence": v.confidence,
                "cwe": v.cwe,
            }
            for v in top
        ],
        performance=perf,
        accessibility=a11y.get("accessibility", a11y),
        ai=ai,
        payment=[
            {
                "provider": p.provider,
                "detected_on": p.detected_on,
                "mode": p.mode,
                "confidence": p.confidence,
                "sandbox_tested": p.sandbox_tested,
                "test_outcome": p.test_outcome,
            }
            for p in payments
        ],
        endpoints=[
            {
                "url": e.url,
                "method": e.method,
                "source": e.source,
                "status_code": e.status_code,
                "response_time_ms": e.response_time_ms,
                "requires_auth": e.requires_auth,
            }
            for e in endpoints
        ],
    )


@router.get("/{scan_uuid}/screenshots")
async def scan_screenshots(scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = await _get_scan(db, scan_uuid)
    shots = (await db.execute(select(Screenshot).where(Screenshot.scan_id == scan.id))).scalars().all()
    return [
        {"id": s.id, "url": s.url, "label": s.label, "file_path": s.file_path, "size_bytes": s.size_bytes}
        for s in shots
    ]


@router.get("/{scan_uuid}/report/{fmt}")
async def download_report(
    scan_uuid: str,
    fmt: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from pathlib import Path
    from fastapi.responses import FileResponse

    if fmt not in {"md", "json", "html", "pdf"}:
        raise ValidationError("format must be one of md, json, html, pdf")
    scan = await _get_scan(db, scan_uuid)
    row = (
        await db.execute(select(Report).where(Report.scan_id == scan.id, Report.format == fmt))
    ).scalar_one_or_none()
    if row is None:
        raise NotFoundError("Report not generated yet")
    settings = get_settings()
    path = Path(row.file_path).resolve()
    reports_root = settings.reports_root.resolve()
    if reports_root not in path.parents and path != reports_root:
        raise ValidationError("report path outside the reports directory")
    if not path.exists():
        raise NotFoundError("Report file missing on disk")
    await audit_record(
        "report.download", actor=user.username, actor_id=user.id, scan_uuid=scan_uuid,
        ip_address=client_ip(request), details={"format": fmt},
    )
    media = {"md": "text/markdown", "json": "application/json", "html": "text/html", "pdf": "application/pdf"}[fmt]
    return FileResponse(path, media_type=media, filename=f"SENTINEL_{scan_uuid[:8]}_FINAL_REPORT.{fmt}")


# --------------------------------------------------------------------------- websocket
@router.websocket("/{scan_uuid}/ws")
async def scan_websocket(websocket: WebSocket, scan_uuid: str):
    token = websocket.cookies.get(get_settings().session_cookie_name) or websocket.query_params.get("token")
    if not token or verify_session_token(token) is None:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = await event_bus.subscribe(scan_uuid)
    try:
        # send current persisted snapshot first so late subscribers are consistent
        async with session_scope() as session:
            result = await session.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))
            scan = result.scalar_one_or_none()
            if scan is not None:
                await websocket.send_text(
                    json.dumps(
                        {
                            "scan_id": scan_uuid,
                            "type": "scan.snapshot",
                            "payload": {
                                "status": scan.status,
                                "progress": scan.progress,
                                "current_engine": scan.current_engine,
                                "current_step": scan.current_step,
                                "risk_score": scan.risk_score,
                                "risk_level": scan.risk_level,
                            },
                            "ts": datetime.now(tz=timezone.utc).isoformat(),
                        }
                    )
                )
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=25)
                await websocket.send_text(json.dumps(event.to_json()))
            except asyncio.TimeoutError:
                await websocket.send_text(json.dumps({"type": "ping"}))
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        await event_bus.unsubscribe(queue, scan_uuid)


@router.websocket("/ws/all")
async def global_websocket(websocket: WebSocket):
    token = websocket.cookies.get(get_settings().session_cookie_name) or websocket.query_params.get("token")
    if not token or verify_session_token(token) is None:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = await event_bus.subscribe(None)
    try:
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=25)
                await websocket.send_text(json.dumps(event.to_json()))
            except asyncio.TimeoutError:
                await websocket.send_text(json.dumps({"type": "ping"}))
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        await event_bus.unsubscribe(queue, None)
