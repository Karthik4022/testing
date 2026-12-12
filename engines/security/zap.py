"""Optional OWASP ZAP integration (spider-free passive baseline only).

We deliberately avoid ``zap-baseline.py`` because it actively spiders/attacks.
Instead, when the operator runs a ZAP daemon and enables it, we submit the URLs
already discovered by *our* crawler to ZAP's passive scanner via the API and
collect alerts. If ZAP is not configured, this module reports unavailability
instead of faking results.
"""

from __future__ import annotations

import asyncio
import time

import httpx

from backend.app.core.config import get_settings
from backend.app.core.logging_config import get_logger
from engines.common.types import Finding, TestCaseRecord

logger = get_logger(__name__)


class ZapClient:
    def __init__(self, base_url: str | None = None, api_key: str | None = None, timeout: int | None = None):
        settings = get_settings()
        self.base_url = (base_url or settings.zap_api_url).rstrip("/")
        self.api_key = api_key or settings.zap_api_key
        self.timeout = timeout or settings.zap_timeout_seconds

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    async def _get(self, path: str, params: dict | None = None) -> dict:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
            response = await client.get(f"{self.base_url}{path}", params=query)
            response.raise_for_status()
            return response.json()

    async def version(self) -> str | None:
        try:
            payload = await self._get("/JSON/core/view/version/")
            return payload.get("version")
        except Exception as exc:  # noqa: BLE001
            logger.debug("ZAP version check failed: %s", exc)
            return None

    async def passive_scan(self, url: str) -> list[dict]:
        await self._get("/JSON/core/action/accessUrl/", {"url": url, "followRedirects": "false"})
        deadline = time.monotonic() + min(self.timeout, 60)
        while time.monotonic() < deadline:
            await asyncio.sleep(2)
            status = await self._get("/JSON/spider/action/status/")  # passive wait hook
            if status.get("status") in {"0", 0, None}:
                break
        alerts = await self._get("/JSON/core/view/alerts/", {"baseurl": url, "start": "0", "count": "100"})
        return alerts.get("alerts", [])

    async def stop_gracefully(self) -> None:
        try:
            await self._get("/JSON/core/action/shutdown/")
        except Exception:  # noqa: BLE001
            pass


RISK_TO_SEVERITY = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "informational"}


async def run_zap_passive(urls: list[str]) -> tuple[list[Finding], list[TestCaseRecord], dict]:
    client = ZapClient()
    if not client.configured:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="zap",
                name="OWASP ZAP passive scan",
                status="not_performed",
                expected_result="ZAP passive alerts",
                actual_result="ZAP daemon not configured (set ZAP_API_URL to enable)",
            )
        ], {"configured": False}
    version = await client.version()
    if not version:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="zap",
                name="OWASP ZAP passive scan",
                status="error",
                expected_result="ZAP passive alerts",
                actual_result=f"ZAP daemon unreachable at {client.base_url}",
            )
        ], {"configured": True, "reachable": False}

    findings: list[Finding] = []
    alerts_total = 0
    seen: set[tuple[str, str]] = set()
    for url in urls[:10]:
        try:
            alerts = await client.passive_scan(url)
        except Exception as exc:  # noqa: BLE001
            logger.warning("ZAP passive scan failed for %s: %s", url, exc)
            continue
        for alert in alerts:
            key = (alert.get("name", ""), alert.get("url", url))
            if key in seen:
                continue
            seen.add(key)
            alerts_total += 1
            findings.append(
                Finding(
                    name=f"ZAP: {alert.get('name', 'alert')}",
                    slug="zap-" + str(alert.get("pluginId", "unknown")),
                    severity=RISK_TO_SEVERITY.get(alert.get("risk", "Low"), "low"),  # type: ignore[arg-type]
                    affected_url=alert.get("url", url),
                    parameter=alert.get("param") or None,
                    description=alert.get("description", "")[:1000],
                    evidence=f"{alert.get('evidence', '')}\n{alert.get('other', '')}"[:1200],
                    cwe=f"CWE-{alert.get('cweid')}" if alert.get("cweid") and alert.get("cweid") != "-1" else None,
                    owasp_category="OWASP ZAP passive ruleset",
                    detection_method="OWASP ZAP passive scan",
                    confidence=float(alert.get("confidence", "Medium") == "High" and 0.9 or 0.6),
                    validation_status="potential",
                    reproduction_steps=alert.get("solution", "")[:400],
                    remediation=alert.get("solution", "")[:800],
                    references=[r for r in [alert.get("reference", "")] if r][:3],
                    tags=["zap"],
                )
            )
    return findings, [
        TestCaseRecord(
            engine="security",
            suite="zap",
            name="OWASP ZAP passive scan",
            status="passed" if alerts_total == 0 else "failed",
            expected_result="No ZAP passive alerts",
            actual_result=f"ZAP {version}: {alerts_total} alert(s) over {min(len(urls), 10)} URL(s)",
            details={"zap_version": version},
        )
    ], {"configured": True, "reachable": True, "version": version, "alerts": alerts_total}
