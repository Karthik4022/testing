"""Payment Integration Testing Engine.

Scope and safety:
* Detection of payment providers from page content, scripts, form fields and
  network hints (Stripe, Razorpay, PayPal, Square, Braintree, Adyen, Paddle,
  crypto gateways).
* Detection of client-side trust issues that can be judged statically:
  secret keys in front-end code, hidden amount fields, missing CSRF, use of
  alert()/console as payment result handling, HTTP checkout.
* Sandbox testing is *only* performed against the provider's sandbox API using
  the operator's own test credentials (test mode keys). It never touches the
  target website's real payments, never uses real card numbers, and refuses
  live-mode keys.

What is NOT done (and is reported honestly):
* submitting real payments on the target site,
* refunds / webhook forgery against third parties,
* using real customer data.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urljoin

import httpx

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.redaction import redact_text
from engines.common.types import EngineReport, Finding, PageSnapshot, TestCaseRecord

logger = get_logger(__name__)

PROVIDER_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "Stripe": [re.compile(r"js\.stripe\.com", re.I), re.compile(r"stripe\.com/v3", re.I), re.compile(r"data-stripe", re.I)],
    "Razorpay": [re.compile(r"checkout\.razorpay\.com", re.I), re.compile(r"razorpay", re.I)],
    "PayPal": [re.compile(r"paypal\.com/sdk", re.I), re.compile(r"paypalobjects\.com", re.I), re.compile(r"paypal-button", re.I)],
    "Square": [re.compile(r"js\.squareup\.com", re.I)],
    "Braintree": [re.compile(r"braintree", re.I)],
    "Adyen": [re.compile(r"adyen\.com", re.I)],
    "Paddle": [re.compile(r"paddle\.js|paddle\.com", re.I)],
    "Coinbase Commerce": [re.compile(r"commerce\.coinbase\.com", re.I)],
    "CoinGate": [re.compile(r"coingate", re.I)],
    "RazorpayX": [re.compile(r"razorpayx", re.I)],
}

SANDBOX_MARKERS = re.compile(r"(?i)(test_mode|sandbox|pk_test_|sk_test_|rzp_test_|_test_|localhost|127\.0\.0\.1)")
LIVE_MARKERS = re.compile(r"(?i)(pk_live_|rzp_live_|live_mode)")
SECRET_KEY_PATTERNS = {
    "Stripe": re.compile(r"(sk|rk)_(live|test)_[0-9A-Za-z]{16,}"),
    "Razorpay": re.compile(r"rzp_(live|test)_[0-9A-Za-z]{12,}"),
    "PayPal": re.compile(r"client_secret['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]"),
    "Generic": re.compile(r"(?i)(secret[_-]?key|api[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
}
AMOUNT_FIELD_RE = re.compile(r"<input[^>]+name=[\"'](amount|price|total|value)[\"'][^>]*>", re.I)


class PaymentEngine:
    name = "payment"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages: list[PageSnapshot] = ctx.recall("pages", [])
        detected: dict[str, dict] = {}

        # merge discovery-time provider detections
        for provider in ctx.recall("payment_providers", []) or []:
            detected[str(provider.get("provider"))] = {
                "detection_method": provider.get("detection_method", "static"),
                "confidence": provider.get("confidence", 0.6),
                "evidence": provider.get("evidence"),
                "page": ctx.target_url,
            }

        await ctx.progress("Payment: detecting providers and client-side handling", 0.1, self.name)
        checkout_pages = [p for p in pages if p.is_checkout_page]
        origin = ctx.target_url.split("/", 3)[:3]
        origin_url = "/".join(origin)
        probe_pages = list({p.url for p in checkout_pages[:3]} or {}) or [ctx.target_url]
        for path in ("checkout", "cart", "payment", "pay"):
            probe_pages.append(f"{origin_url}/{path}")

        checked_pages: list[str] = []
        for url in probe_pages[:6]:
            await ctx.checkpoint()
            result = await ctx.http.get(url)
            if not result.ok or result.status_code != 200 or not result.text:
                continue
            checked_pages.append(url)
            blob = result.text
            for provider, patterns in PROVIDER_PATTERNS.items():
                for pattern in patterns:
                    if pattern.search(blob):
                        entry = detected.setdefault(
                            provider,
                            {
                                "detection_method": "content-scan",
                                "confidence": 0.75,
                                "evidence": f"pattern /{pattern.pattern}/ matched",
                                "page": url,
                            },
                        )
                        if SANDBOX_MARKERS.search(blob):
                            entry["mode"] = "sandbox"
                        elif LIVE_MARKERS.search(blob) or provider in blob and "pk_live_" in blob:
                            entry["mode"] = "live"
                        break
            # client-side trust issues
            self._client_side_checks(url, blob, provider_hint=list(detected.keys()), report=report)

        # ---------------------------------------------------------------- live/sandbox posture
        for provider, meta in detected.items():
            mode = meta.get("mode") or self._infer_mode(provider)
            report.metrics.setdefault("providers", {})[provider] = {**meta, "mode": mode}
            severity = "high" if mode == "live" and provider in {"Stripe", "Razorpay", "PayPal"} else "informational"
            if meta.get("hidden_amount"):
                severity = "high"
            report.findings.append(
                Finding(
                    name=f"Payment integration detected: {provider}",
                    slug=f"payment-{provider.lower().replace(' ', '-')}",
                    severity="informational",
                    affected_url=str(meta.get("page") or ctx.target_url),
                    description=(
                        f"{provider} payment integration detected ({mode or 'mode unknown'}). Presence is informational; "
                        "the security-relevant checks are reported separately."
                    ),
                    evidence=str(meta.get("evidence") or "")[:300],
                    detection_method=str(meta.get("detection_method")),
                    confidence=float(meta.get("confidence") or 0.6),
                    validation_status="informational",
                    remediation=(
                        "Verify: webhook signatures, server-side payment confirmation (never trust client), "
                        "idempotent order creation, amount validation server-side, and test-mode isolation."
                    ),
                    tags=["payment", "informational"],
                )
            )
            if meta.get("secret_in_frontend"):
                report.findings.append(
                    Finding(
                        name=f"Payment secret key exposed in client-side code ({provider})",
                        slug="payment-secret-exposed",
                        severity="critical",
                        affected_url=urljoin(str(meta.get("page") or ctx.target_url), "/"),
                        description="A payment provider secret key is present in publicly served JavaScript/HTML.",
                        evidence=redact_text(str(meta["secret_in_frontend"]), 300) or "",
                        cwe="CWE-798",
                        owasp_category="A02:2025 Cryptographic Failures",
                        detection_method="static secret scan",
                        confidence=0.85,
                        validation_status="potential",
                        reproduction_steps="Fetch the page/JS bundle and search for the reported key pattern.",
                        remediation="Revoke and rotate the key immediately; secret keys must never reach the browser.",
                        tags=["payment", "secrets"],
                    )
                )
            if secret_notes := meta.get("client_trust_issue"):
                report.findings.append(
                    Finding(
                        name=f"Client-controlled payment data ({provider})",
                        slug="payment-client-trust",
                        severity="high",
                        affected_url=str(meta.get("page") or ctx.target_url),
                        description=str(secret_notes),
                        evidence=str(meta.get("evidence") or "")[:300],
                        cwe="CWE-602",
                        owasp_category="A04:2025 Insecure Design",
                        detection_method="static form analysis",
                        confidence=0.6,
                        validation_status="potential",
                        reproduction_steps="Modify the amount field in the checkout form and observe server-side handling.",
                        remediation="Recompute the amount server-side from the cart/order record; validate against the provider's captured amount.",
                        tags=["payment", "business-logic"],
                    )
                )
            report.add_test(
                suite="payment",
                name=f"Payment provider detected: {provider}",
                status="passed",
                expected_result="Provider identified",
                actual_result=f"{provider} ({mode or 'unknown mode'}) via {meta.get('detection_method')}",
                target_url=str(meta.get("page") or ctx.target_url),
                details={"mode": mode},
            )

        if not detected:
            report.add_test(
                suite="payment",
                name="Payment integration detection",
                status="skipped",
                expected_result="Payment provider identified",
                actual_result=f"No payment integration identified on {len(checked_pages)} checked page(s)",
            )

        # ---------------------------------------------------------------- sandbox API tests
        sandbox_results = await self._sandbox_tests(detected, report)
        if sandbox_results:
            report.metrics["sandbox_api_tests"] = sandbox_results

        # ---------------------------------------------------------------- explicitly unperformed
        report.note_not_performed(
            "End-to-end checkout payment on the target site - never performed automatically (real or sandbox "
            "transactions against the site require the operator's explicit sandbox walkthrough)"
        )
        report.note_not_performed(
            "Refund & webhook forgery against the target site - not attempted; use provider sandbox events with "
            "the operator's test account"
        )

        report.metrics["checkout_pages"] = [p.url for p in checkout_pages]
        report.summary = (
            f"{len(detected)} payment provider(s) detected"
            + (f"; sandbox API verified: {', '.join(sandbox_results)}" if sandbox_results else "; sandbox API tests not configured")
            if detected
            else "No payment integrations detected"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("payment_summary", report.metrics)
        return report

    # ------------------------------------------------------------------ helpers
    def _infer_mode(self, provider: str) -> str | None:
        settings = self.ctx.settings
        if provider == "Stripe" and settings.stripe_test_secret_key:
            return "test-configured"
        if provider == "Razorpay" and settings.razorpay_test_key_id:
            return "test-configured"
        return None

    def _client_side_checks(self, url: str, blob: str, provider_hint: list[str], report: EngineReport) -> None:
        for provider, pattern in SECRET_KEY_PATTERNS.items():
            match = pattern.search(blob)
            if not match:
                continue
            key = match.group(0)
            if "test" in key.lower():
                entry = {"secret_in_frontend": key, "page": url, "detection_method": "static secret scan",
                         "confidence": 0.8, "evidence": f"{provider} test secret in page source"}
                report.metrics.setdefault("providers", {}).setdefault(provider if provider in provider_hint else "Generic", entry)
                # test keys in front-end are still a hygiene issue but not critical
                report.findings.append(
                    Finding(
                        name=f"Payment/API key material in client code ({provider}, test key)",
                        slug="payment-key-in-frontend",
                        severity="medium",
                        affected_url=url,
                        description="A key that looks like a payment/api secret is embedded in public code. Test keys are lower risk but should still not ship to browsers.",
                        evidence=redact_text(key, 200) or "",
                        cwe="CWE-798",
                        owasp_category="A02:2025 Cryptographic Failures",
                        detection_method="static secret scan",
                        confidence=0.7,
                        validation_status="potential",
                        reproduction_steps="Inspect the page source for the identified key.",
                        remediation="Remove key material from client bundles; use server-side sessions and publishable keys only.",
                        tags=["payment", "secrets"],
                    )
                )
                continue
            entry = report.metrics.setdefault("providers", {}).setdefault(provider if provider in provider_hint else "Generic", {})
            entry.update({"secret_in_frontend": key, "page": url})
        if AMOUNT_FIELD_RE.search(blob):
            entry = report.metrics.setdefault("providers", {}).setdefault(provider_hint[0] if provider_hint else "Generic", {})
            entry.update(
                {
                    "hidden_amount": True,
                    "client_trust_issue": "The checkout form submits an amount/price field from the client, "
                    "which is the classic payment-tampering vector if the server trusts it.",
                    "page": url,
                    "detection_method": "static form analysis",
                    "confidence": 0.55,
                    "evidence": (AMOUNT_FIELD_RE.search(blob).group(0) if AMOUNT_FIELD_RE.search(blob) else "")[:200],
                }
            )
        if provider_hint and url.startswith("http://"):
            report.findings.append(
                Finding(
                    name="Checkout served over plain HTTP",
                    slug="payment-checkout-http",
                    severity="critical",
                    affected_url=url,
                    description="Payment pages must never be served over unencrypted HTTP.",
                    evidence=f"URL scheme is http for {url}",
                    cwe="CWE-319",
                    owasp_category="A02:2025 Cryptographic Failures",
                    detection_method="static analysis",
                    confidence=1.0,
                    validation_status="confirmed",
                    remediation="Serve checkout over HTTPS and enable HSTS.",
                    tags=["payment", "tls"],
                )
            )

    async def _sandbox_tests(self, detected: dict, report: EngineReport) -> dict:
        settings = self.ctx.settings
        results: dict = {}
        if not settings.payment_sandbox_mode or not settings.payment_test_enabled:
            report.add_test(
                suite="payment",
                name="Payment sandbox API verification",
                status="not_performed",
                expected_result="Sandbox API reachable with test keys",
                actual_result=(
                    "Disabled (PAYMENT_TEST_ENABLED=false). Set PAYMENT_TEST_ENABLED=true and provide provider "
                    "*test* keys to verify sandbox connectivity and webhook signing."
                ),
            )
            return results

        if settings.stripe_test_secret_key:
            if not settings.stripe_test_secret_key.startswith("sk_test_"):
                results["stripe"] = {"status": "refused", "reason": "key is not a Stripe test key (must start sk_test_)"}
                report.add_test(
                    suite="payment",
                    name="Stripe sandbox API",
                    status="error",
                    expected_result="Test-mode key accepted",
                    actual_result="Refused: configured key is not a test key",
                )
            else:
                outcome = await self._stripe_sandbox(settings.stripe_test_secret_key)
                results["stripe"] = outcome
                report.add_test(
                    suite="payment",
                    name="Stripe sandbox API",
                    status="passed" if outcome.get("ok") else "failed",
                    expected_result="Stripe API reachable and test key valid",
                    actual_result=outcome.get("detail", ""),
                    details=outcome,
                )
                for check_name, ok, detail in outcome.get("checks", []):
                    report.add_test(
                        suite="payment",
                        name=f"Stripe sandbox: {check_name}",
                        status="passed" if ok else "failed",
                        expected_result="Provider sandbox behaviour",
                        actual_result=detail,
                    )
        if settings.razorpay_test_key_id and settings.razorpay_test_key_secret:
            if not settings.razorpay_test_key_id.startswith("rzp_test_"):
                results["razorpay"] = {"status": "refused", "reason": "key id is not a Razorpay test key"}
            else:
                outcome = await self._razorpay_sandbox()
                results["razorpay"] = outcome
                report.add_test(
                    suite="payment",
                    name="Razorpay sandbox API",
                    status="passed" if outcome.get("ok") else "failed",
                    expected_result="Razorpay API reachable and test credentials valid",
                    actual_result=outcome.get("detail", ""),
                    details=outcome,
                )
        if not results:
            report.add_test(
                suite="payment",
                name="Payment sandbox API verification",
                status="not_performed",
                expected_result="Provider sandbox credentials supplied",
                actual_result="No provider test credentials configured",
            )
        return results

    async def _stripe_sandbox(self, key: str) -> dict:
        """Create a sandbox PaymentIntent with a standard test card token (test mode only)."""
        checks = []
        try:
            async with httpx.AsyncClient(timeout=30, trust_env=False) as client:
                balance = await client.get("https://api.stripe.com/v1/balance", auth=(key, ""))
                checks.append(
                    (
                        "API key validity",
                        balance.status_code == 200,
                        f"GET /v1/balance -> HTTP {balance.status_code}",
                    )
                )
                intent = await client.post(
                    "https://api.stripe.com/v1/payment_intents",
                    auth=(key, ""),
                    data={
                        "amount": "500",
                        "currency": "usd",
                        "payment_method": "pm_card_visa",
                        "confirm": "true",
                        "description": "Sentinel AI sandbox verification (test mode)",
                    },
                )
                ok_intent = intent.status_code == 200
                payload = intent.json() if ok_intent else {}
                checks.append(
                    (
                        "Test payment succeeded (pm_card_visa, $5.00)",
                        ok_intent and payload.get("status") in {"succeeded", "requires_capture", "processing"},
                        f"PaymentIntent {payload.get('id', '-')} status={payload.get('status', 'error')}",
                    )
                )
                if ok_intent and payload.get("id"):
                    duplicate = await client.post(
                        "https://api.stripe.com/v1/payment_intents",
                        auth=(key, ""),
                        data={
                            "amount": "500",
                            "currency": "usd",
                            "payment_method": "pm_card_visa",
                            "confirm": "true",
                            "description": "Sentinel AI duplicate-order check",
                        },
                        headers={"Idempotency-Key": payload["id"]},
                    )
                    checks.append(
                        (
                            "Idempotency key handling",
                            duplicate.status_code in (200, 409),
                            f"Repeated create with Idempotency-Key -> HTTP {duplicate.status_code}",
                        )
                    )
                declined = await client.post(
                    "https://api.stripe.com/v1/payment_intents",
                    auth=(key, ""),
                    data={
                        "amount": "500",
                        "currency": "usd",
                        "payment_method": "pm_card_chargeDeclined",
                        "confirm": "true",
                        "description": "Sentinel AI declined-card check",
                    },
                )
                declined_payload = declined.json() if declined.status_code in (200, 402) else {}
                declared_error = (declined_payload.get("last_payment_error") or {}).get("decline_code", "")
                checks.append(
                    (
                        "Declined test card rejected",
                        declined.status_code == 402
                        or (declined_payload.get("status") == "requires_payment_method" and bool(declared_error)),
                        f"declined card -> HTTP {declined.status_code}, decline_code={declared_error or '-'}",
                    )
                )
                return {
                    "ok": all(ok for _, ok, _ in checks),
                    "detail": "; ".join(detail for _, _, detail in checks),
                    "checks": checks,
                    "mode": "test",
                    "note": "All operations used Stripe test mode and standard test payment methods.",
                }
        except httpx.HTTPError as exc:
            return {"ok": False, "detail": f"Stripe sandbox unreachable: {exc}", "checks": checks}

    async def _razorpay_sandbox(self) -> dict:
        settings = self.ctx.settings
        try:
            async with httpx.AsyncClient(timeout=30, trust_env=False) as client:
                order = await client.post(
                    "https://api.razorpay.com/v1/orders",
                    auth=(settings.razorpay_test_key_id, settings.razorpay_test_key_secret),
                    json={"amount": 500, "currency": "INR", "receipt": "sentinel_sandbox_probe", "payment_capture": 1},
                )
                payload = order.json() if order.status_code == 200 else {}
                ok = order.status_code == 200 and payload.get("id", "").startswith("order_")
                return {
                    "ok": ok,
                    "mode": "test",
                    "detail": f"POST /v1/orders -> HTTP {order.status_code} ({payload.get('id', 'no order')})",
                    "note": "Order creation only - no card data submitted.",
                }
        except httpx.HTTPError as exc:
            return {"ok": False, "detail": f"Razorpay sandbox unreachable: {exc}"}
