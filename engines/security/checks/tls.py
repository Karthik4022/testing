"""TLS/transport checks: HTTPS availability, certificate hygiene, mixed content."""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone

from engines.common.types import Finding, PageSnapshot, TestCaseRecord


async def inspect_tls(hostname: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Fetch certificate metadata + negotiated protocol without failing the scan."""

    def _probe() -> dict:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                return {
                    "ok": True,
                    "version": tls.version(),
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                    "not_after": cert.get("notAfter"),
                    "not_before": cert.get("notBefore"),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "san": [value for key, value in cert.get("subjectAltName", []) if key == "DNS"][:20],
                }

    try:
        return await asyncio.wait_for(asyncio.to_thread(_probe), timeout=timeout + 2)
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "error": f"certificate verification failed: {exc.verify_message or exc}"}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": "TLS handshake timed out"}
    except OSError as exc:
        return {"ok": False, "error": f"TLS connection failed: {exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"TLS inspection error: {exc}"}


def _parse_cert_date(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


MIXED_CONTENT_RE = re.compile(r"""(?:src|href|action)\s*=\s*["'](http://[^"']+)["']""", re.I)


def check_transport(
    target_url: str, tls_info: dict | None, snapshots: list[PageSnapshot]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    tests: list[TestCaseRecord] = []
    uses_https = target_url.startswith("https://")

    if not uses_https:
        findings.append(
            Finding(
                name="Site served over plain HTTP",
                slug="no-https",
                severity="high",
                affected_url=target_url,
                description="The target is served without TLS; traffic, credentials and session cookies can be intercepted.",
                evidence=f"Target URL scheme: {target_url.split(':', 1)[0]}",
                cwe="CWE-319",
                owasp_category="A02:2025 Cryptographic Failures",
                detection_method="passive transport check",
                confidence=1.0,
                validation_status="confirmed",
                reproduction_steps=f"Request {target_url} over HTTP - no encryption is applied.",
                remediation="Serve all content over HTTPS and redirect HTTP with HSTS.",
                tags=["tls"],
            )
        )

    if tls_info is not None:
        if not tls_info.get("ok"):
            findings.append(
                Finding(
                    name="TLS certificate problem",
                    slug="tls-certificate-error",
                    severity="high",
                    affected_url=target_url,
                    description="The TLS certificate could not be validated, breaking confidentiality guarantees.",
                    evidence=str(tls_info.get("error"))[:500],
                    cwe="CWE-295",
                    owasp_category="A02:2025 Cryptographic Failures",
                    detection_method="TLS handshake inspection",
                    confidence=0.9,
                    reproduction_steps=f"openssl s_client -connect {target_url.split('//')[-1].split('/')[0]}:443",
                    remediation="Install a valid certificate from a trusted CA and renew before expiry.",
                    tags=["tls", "certificate"],
                )
            )
        else:
            version = tls_info.get("version") or ""
            if version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
                findings.append(
                    Finding(
                        name=f"Deprecated TLS version negotiated ({version})",
                        slug="deprecated-tls-version",
                        severity="high",
                        affected_url=target_url,
                        description="An obsolete TLS version is enabled, exposing traffic to known cryptographic attacks.",
                        evidence=f"Negotiated protocol: {version}; cipher: {tls_info.get('cipher')}",
                        cwe="CWE-326",
                        owasp_category="A02:2025 Cryptographic Failures",
                        detection_method="TLS handshake inspection",
                        confidence=0.95,
                        reproduction_steps=f"Negotiate TLS with {target_url} and inspect the protocol version.",
                        remediation="Disable TLS 1.0/1.1 and enable TLS 1.2+ (prefer TLS 1.3).",
                        tags=["tls"],
                    )
                )
            not_after = _parse_cert_date(tls_info.get("not_after"))
            if not_after:
                days_left = (not_after - datetime.now(tz=timezone.utc)).days
                tls_info["days_until_expiry"] = days_left
                if days_left < 0:
                    findings.append(
                        Finding(
                            name="Expired TLS certificate",
                            slug="expired-certificate",
                            severity="high",
                            affected_url=target_url,
                            description="The server certificate is expired.",
                            evidence=f"notAfter={tls_info.get('not_after')}",
                            cwe="CWE-298",
                            owasp_category="A02:2025 Cryptographic Failures",
                            detection_method="TLS handshake inspection",
                            confidence=1.0,
                            reproduction_steps="Inspect certificate validity dates.",
                            remediation="Renew the certificate and automate renewal.",
                            tags=["tls", "certificate"],
                        )
                    )
                elif days_left < 21:
                    findings.append(
                        Finding(
                            name="TLS certificate expiring soon",
                            slug="certificate-expiring",
                            severity="low",
                            affected_url=target_url,
                            description="The server certificate expires within three weeks.",
                            evidence=f"notAfter={tls_info.get('not_after')} ({days_left} days left)",
                            cwe="CWE-298",
                            owasp_category="A02:2025 Cryptographic Failures",
                            detection_method="TLS handshake inspection",
                            confidence=1.0,
                            reproduction_steps="Inspect certificate validity dates.",
                            remediation="Renew the certificate now and set up renewal monitoring.",
                            tags=["tls", "certificate"],
                        )
                    )
            tests.append(
                TestCaseRecord(
                    engine="security",
                    suite="tls",
                    name="TLS configuration",
                    status="passed" if version not in {"TLSv1", "TLSv1.1", "SSLv3"} else "failed",
                    expected_result="TLS 1.2+ with a valid certificate",
                    actual_result=f"{version} negotiated, cipher {tls_info.get('cipher')}, "
                    f"{tls_info.get('days_until_expiry', '?')} days to expiry",
                    target_url=target_url,
                    details={k: v for k, v in tls_info.items() if k not in {"subject", "issuer"} or True},
                )
            )

    # mixed content
    mixed: list[str] = []
    for snapshot in snapshots:
        if not snapshot.html or not snapshot.url.startswith("https://"):
            continue
        for match in MIXED_CONTENT_RE.finditer(snapshot.html):
            url = match.group(1)
            if url not in mixed:
                mixed.append(url)
    if mixed:
        findings.append(
            Finding(
                name="Mixed content (insecure HTTP resources on HTTPS page)",
                slug="mixed-content",
                severity="medium",
                affected_url=snapshots[0].url if snapshots else target_url,
                description="HTTPS pages load resources over HTTP, which browsers block/flag and attackers can tamper with.",
                evidence="Insecure resource references:\n" + "\n".join(mixed[:8]),
                cwe="CWE-319",
                owasp_category="A02:2025 Cryptographic Failures",
                detection_method="passive HTML analysis",
                confidence=0.9,
                reproduction_steps="Search page source for http:// references in src/href/action attributes.",
                remediation="Serve all sub-resources over HTTPS and add the upgrade-insecure-requests CSP directive.",
                tags=["tls", "mixed-content"],
            )
        )
    tests.append(
        TestCaseRecord(
            engine="security",
            suite="tls",
            name="Mixed content detection",
            status="passed" if not mixed else "failed",
            expected_result="No HTTP resources referenced from HTTPS pages",
            actual_result=f"{len(mixed)} insecure reference(s)" if mixed else "No mixed content found",
            target_url=target_url,
        )
    )
    return findings, tests
