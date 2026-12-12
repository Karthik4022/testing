"""AI/ML endpoints: model inventory, scan AI analysis, and live demo inference."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.api.deps import get_current_user
from backend.app.core.config import get_settings
from backend.app.core.exceptions import NotFoundError
from backend.app.database.models import EngineRun, ScanJob, User
from backend.app.database.session import get_db
from ai.ml.features import extract_http_features, extract_vulnerability_features

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.get("/models")
async def models(user: User = Depends(get_current_user)):
    from ai.inference.engine import get_inference_engine

    engine = get_inference_engine()
    return engine.status(refresh=True)


@router.get("/scan/{scan_uuid}")
async def scan_ai(scan_uuid: str, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(ScanJob).where(ScanJob.uuid == scan_uuid))).scalar_one_or_none()
    if scan is None:
        raise NotFoundError("Scan not found")
    run = (
        await db.execute(select(EngineRun).where(EngineRun.scan_id == scan.id, EngineRun.engine == "ai"))
    ).scalar_one_or_none()
    if run is None:
        return {"available": False, "reason": "AI engine has not run for this scan yet", "metrics": {}}
    return {"available": run.status in {"completed", "skipped"}, "status": run.status, "summary": run.summary, "metrics": run.metrics}


class HttpInferenceRequest(BaseModel):
    method: str = Field(default="GET", max_length=10)
    url: str = Field(min_length=1, max_length=2048)
    status_code: int = Field(default=200, ge=100, le=599)
    body: str = Field(default="", max_length=20000)
    response_time_ms: float = Field(default=0.0, ge=0)


@router.post("/infer")
async def infer(payload: HttpInferenceRequest, user: User = Depends(get_current_user)):
    """Run the real models on operator-supplied request data (explanatory UI)."""
    if not get_settings().ai_enabled:
        raise HTTPException(status_code=503, detail="AI inference disabled in configuration")
    from ai.inference.engine import get_inference_engine

    engine = get_inference_engine()
    http_features = extract_http_features(
        method=payload.method,
        url=payload.url,
        status_code=payload.status_code,
        body=payload.body,
        elapsed_ms=payload.response_time_ms,
        headers={},
    )
    vuln_features = extract_vulnerability_features(
        url=payload.url,
        status_code=payload.status_code,
        body=payload.body,
        response_time_ms=payload.response_time_ms,
        reflected_input="<script" in payload.body.lower(),
        param_count=payload.url.count("="),
    )
    predictions = {
        "http_traffic": engine.predict_http(http_features).to_dict(),
        "vulnerability_triage": engine.predict_vulnerability(vuln_features).to_dict(),
        "anomaly": engine.detect_anomaly([http_features]).to_dict(),
        "error_signature": engine.classify_error_signature(
            {
                "error_keyword_count": float(len([w for w in ("error", "exception", "traceback") if w in payload.body.lower()]) * 5),
                "sql_signature": 1.0 if "sql" in payload.body.lower() else 0.0,
                "trace_signature": 1.0 if "traceback" in payload.body.lower() else 0.0,
                "auth_signature": 1.0 if payload.status_code in (401, 403) else 0.0,
                "validation_signature": 1.0 if payload.status_code in (400, 422) else 0.0,
                "status_code": float(payload.status_code),
                "body_len_log": float(len(payload.body) + 1).bit_length(),
            }
        ).to_dict(),
    }
    return {
        "predictions": predictions,
        "advisory": "ML/DL outputs are advisory only and never confirm a vulnerability by themselves.",
        "features": {"http": http_features, "vulnerability": vuln_features},
    }
