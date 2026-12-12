"""Dashboard aggregation endpoints - every number is computed from the database."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_current_user
from backend.app.database.models import (
    AuditLog,
    DiscoveredPage,
    EngineRun,
    ScanJob,
    TestCase,
    TestResult,
    User,
    Vulnerability,
    Website,
)
from backend.app.database.session import get_db
from backend.app.orchestrator.orchestrator import orchestrator
from engines.common.tools import tool_availability

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/overview")
async def overview(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    total_scans = (await db.execute(select(func.count(ScanJob.id)))).scalar() or 0
    running = (
        await db.execute(select(func.count(ScanJob.id)).where(ScanJob.status.in_(["running", "queued", "paused"])))
    ).scalar() or 0
    completed = (await db.execute(select(func.count(ScanJob.id)).where(ScanJob.status == "completed"))).scalar() or 0
    failed = (await db.execute(select(func.count(ScanJob.id)).where(ScanJob.status.in_(["failed", "timeout"])))).scalar() or 0

    test_rows = (
        await db.execute(select(TestResult.status, func.count(TestResult.id)).group_by(TestResult.status))
    ).all()
    test_counts = {status: count for status, count in test_rows}
    total_tests = sum(test_counts.values())

    sev_rows = (await db.execute(select(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity))).all()
    severity = {severity_name: 0 for severity_name in ("critical", "high", "medium", "low", "informational")}
    for name, count in sev_rows:
        severity[name] = count
    val_rows = (await db.execute(select(Vulnerability.validation_status, func.count(Vulnerability.id)).group_by(Vulnerability.validation_status))).all()
    validation = {status: count for status, count in val_rows}

    # average response time from performance engine metrics of the last 30 completed scans
    perf_runs = (
        await db.execute(
            select(EngineRun.metrics)
            .join(ScanJob, EngineRun.scan_id == ScanJob.id)
            .where(EngineRun.engine == "performance", ScanJob.status == "completed")
            .order_by(ScanJob.created_at.desc())
            .limit(30)
        )
    ).scalars().all()
    ttfb_values = [
        metrics.get("average_ttfb_ms")
        for metrics in perf_runs
        if isinstance(metrics, dict) and isinstance(metrics.get("average_ttfb_ms"), (int, float))
    ]
    avg_ttfb = round(sum(ttfb_values) / len(ttfb_values), 1) if ttfb_values else None

    websites = (await db.execute(select(func.count(Website.id)))).scalar() or 0
    pages = (await db.execute(select(func.count(DiscoveredPage.id)))).scalar() or 0
    risk_rows = (
        await db.execute(
            select(ScanJob.risk_level, func.count(ScanJob.id))
            .where(ScanJob.status == "completed")
            .group_by(ScanJob.risk_level)
        )
    ).all()
    risk_distribution = {level: 0 for level in ("critical", "high", "medium", "low", "informational", "none", "unknown")}
    for level, count in risk_rows:
        risk_distribution[level or "unknown"] = count

    return {
        "totals": {
            "scans": total_scans,
            "running": running,
            "completed": completed,
            "failed": failed,
            "websites": websites,
            "pages_discovered": pages,
            "tests": total_tests,
            "passed_tests": test_counts.get("passed", 0),
            "failed_tests": test_counts.get("failed", 0) + test_counts.get("error", 0),
            "not_performed": test_counts.get("not_performed", 0),
        },
        "severity": severity,
        "validation": validation,
        "average_response_time_ms": avg_ttfb,
        "risk_distribution": risk_distribution,
        "active_jobs": orchestrator.active_jobs(),
    }


@router.get("/activity")
async def activity(days: int = 14, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    days = min(max(days, 1), 90)
    since = datetime.now(tz=timezone.utc) - timedelta(days=days)
    scans = (
        await db.execute(select(ScanJob.created_at, ScanJob.status).where(ScanJob.created_at >= since))
    ).all()
    findings = (
        await db.execute(select(Vulnerability.created_at, Vulnerability.severity).where(Vulnerability.created_at >= since))
    ).all()
    buckets: dict[str, dict] = {}
    for offset in range(days):
        day = (since + timedelta(days=offset + 1)).date().isoformat()
        buckets.setdefault(day, {"date": day, "scans": 0, "findings": 0, "high_critical": 0})
    for created_at, _status in scans:
        if created_at is None:
            continue
        key = created_at.date().isoformat()
        if key in buckets:
            buckets[key]["scans"] += 1
    for created_at, severity_name in findings:
        if created_at is None:
            continue
        key = created_at.date().isoformat()
        if key in buckets:
            buckets[key]["findings"] += 1
            if severity_name in {"critical", "high"}:
                buckets[key]["high_critical"] += 1
    return {"items": list(buckets.values())}


@router.get("/latest")
async def latest(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(
            select(ScanJob, Website).join(Website, ScanJob.website_id == Website.id).order_by(ScanJob.created_at.desc()).limit(8)
        )
    ).all()
    items = []
    for scan, website in rows:
        items.append(
            {
                "uuid": scan.uuid,
                "url": website.url,
                "hostname": website.hostname,
                "status": scan.status,
                "progress": scan.progress,
                "risk_score": scan.risk_score,
                "risk_level": scan.risk_level,
                "critical": scan.critical_count,
                "high": scan.high_count,
                "medium": scan.medium_count,
                "low": scan.low_count,
                "created_at": scan.created_at,
                "duration_seconds": scan.duration_seconds,
            }
        )
    return {"items": items}


@router.get("/engine-status")
async def engine_status(user: User = Depends(get_current_user)):
    return {"tools": [tool.__dict__ for tool in tool_availability()]}


@router.get("/audit")
async def audit(limit: int = 100, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(limit, 500)))).scalars().all()
    return [
        {
            "id": row.id,
            "action": row.action,
            "actor": row.actor,
            "target": row.target,
            "scan_uuid": row.scan_uuid,
            "outcome": row.outcome,
            "ip_address": row.ip_address,
            "details": row.details,
            "created_at": row.created_at,
        }
        for row in rows
    ]


@router.get("/test-matrix")
async def test_matrix(scan_uuid: str | None = None, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Per-engine pass/fail matrix for a scan (or the latest completed scan)."""
    if scan_uuid:
        scan_row = (await db.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))).scalar_one_or_none()
    else:
        scan_row = (
            await db.execute(select(ScanJob).order_by(ScanJob.created_at.desc()).limit(1))
        ).scalar_one_or_none()
    if scan_row is None:
        return {"scan_uuid": None, "engines": []}
    rows = (
        await db.execute(
            select(TestCase.engine, TestResult.status, func.count(TestResult.id))
            .join(TestResult, TestResult.test_case_id == TestCase.id)
            .where(TestResult.scan_id == scan_row.id)
            .group_by(TestCase.engine, TestResult.status)
        )
    ).all()
    matrix: dict[str, dict[str, int]] = {}
    for engine_name, status, count in rows:
        matrix.setdefault(engine_name, {})[status] = count
    return {"scan_uuid": scan_row.uuid, "engines": [{"engine": name, "counts": counts} for name, counts in matrix.items()]}
