"""Technology fingerprinting from headers, HTML, script URLs and cookies.

Pure, deterministic signal matching (no external service). Each detection
carries the evidence that triggered it plus a confidence score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from bs4 import BeautifulSoup

from engines.common.types import PageSnapshot


@dataclass(frozen=True)
class Signature:
    name: str
    category: str
    headers: tuple[str, ...] = ()
    cookies: tuple[str, ...] = ()
    html: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    meta_generator: tuple[str, ...] = ()
    version_regex: str | None = None
    confidence: float = 0.85


SIGNATURES: tuple[Signature, ...] = (
    # servers / runtimes
    Signature("Nginx", "web server", headers=("server:nginx",), version_regex=r"nginx/([\d.]+)"),
    Signature("Apache HTTP Server", "web server", headers=("server:apache",), version_regex=r"Apache/([\d.]+)"),
    Signature("Microsoft IIS", "web server", headers=("server:microsoft-iis",)),
    Signature("LiteSpeed", "web server", headers=("server:litespeed",)),
    Signature("Cloudflare", "cdn", headers=("server:cloudflare", "cf-ray:",)),
    Signature("Akamai", "cdn", headers=("server:akamaighost", "x-akamai-transformed:")),
    Signature("Amazon CloudFront", "cdn", headers=("via:cloudfront", "x-amz-cf-id:")),
    # languages / frameworks
    Signature("PHP", "programming language", headers=("x-powered-by:php",), version_regex=r"PHP/([\d.]+)"),
    Signature("ASP.NET", "web framework", headers=("x-aspnet-version:", "x-powered-by:asp.net")),
    Signature("Express / Node.js", "web framework", headers=("x-powered-by:express",)),
    Signature("Django", "web framework", cookies=("csrftoken",), html=("csrfmiddlewaretoken",)),
    Signature("Laravel", "web framework", cookies=("laravel_session", "xsrf-token")),
    Signature("Ruby on Rails", "web framework", cookies=("_rails_session",), html=("csrf-param",)),
    Signature("Spring Boot", "web framework", headers=("x-application-context:",)),
    Signature("Flask", "web framework", headers=("server:werkzeug",)),
    # frontend frameworks / libs
    Signature("React", "javascript framework", html=('data-reactroot', 'id="root"'), scripts=("react",)),
    Signature("Next.js", "javascript framework", html=("__next_data__", "/_next/static"), scripts=("_next/",)),
    Signature("Vue.js", "javascript framework", html=("data-v-",), scripts=("vue",)),
    Signature("Nuxt", "javascript framework", html=("__nuxt",), scripts=("_nuxt/",)),
    Signature("Angular", "javascript framework", html=("ng-version=", "ng-app"), scripts=("angular",)),
    Signature("Svelte", "javascript framework", scripts=("svelte",)),
    Signature("Alpine.js", "javascript framework", scripts=("alpine",)),
    Signature("jQuery", "javascript library", scripts=("jquery",), version_regex=r"jquery[.-]?([\d.]+)"),
    Signature("Bootstrap", "css framework", scripts=("bootstrap",), html=("bootstrap.min.css", "bootstrap.css")),
    Signature("Tailwind CSS", "css framework", html=("tailwind",)),
    # CMS / e-commerce
    Signature("WordPress", "cms", html=("wp-content", "wp-includes"), scripts=("wp-content",), meta_generator=("wordpress",)),
    Signature("Drupal", "cms", headers=("x-generator:drupal",), html=("drupal.js",)),
    Signature("Joomla", "cms", meta_generator=("joomla",)),
    Signature("Shopify", "e-commerce", headers=("x-shopid:", "x-shopify-stage:"), html=("cdn.shopify.com",)),
    Signature("WooCommerce", "e-commerce", html=("woocommerce",)),
    Signature("Magento", "e-commerce", html=("mage/cookies", "magento"), cookies=("frontend",)),
    # analytics / marketing
    Signature("Google Analytics", "analytics", scripts=("google-analytics.com", "gtag/js")),
    Signature("Google Tag Manager", "tag manager", scripts=("googletagmanager.com",)),
    Signature("Meta Pixel", "analytics", scripts=("connect.facebook.net",)),
    Signature("Hotjar", "analytics", scripts=("hotjar",)),
    # auth / security
    Signature("Auth0", "authentication", scripts=("auth0",)),
    Signature("Okta", "authentication", scripts=("okta",)),
    Signature("Google reCAPTCHA", "security", scripts=("recaptcha", "gstatic.com/recaptcha")),
    Signature("hCaptcha", "security", scripts=("hcaptcha.com",)),
    Signature("Cloudflare Turnstile", "security", scripts=("challenges.cloudflare.com",)),
    # payments
    Signature("Stripe", "payment", scripts=("js.stripe.com", "stripe.com/v3")),
    Signature("Razorpay", "payment", scripts=("checkout.razorpay.com",)),
    Signature("PayPal", "payment", scripts=("paypal.com/sdk", "paypalobjects.com")),
    Signature("Square", "payment", scripts=("squareup.com", "js.squareup.com")),
    Signature("Braintree", "payment", scripts=("braintreegateway.com", "braintree-web")),
    Signature("Adyen", "payment", scripts=("adyen.com",)),
    Signature("Paddle", "payment", scripts=("paddle.js", "paddle.com")),
    Signature("Coinbase Commerce", "payment", scripts=("commerce.coinbase.com",)),
    Signature("CoinGate", "payment", scripts=("coingate.com",)),
    # infra
    Signature("Vercel", "hosting", headers=("server:vercel", "x-vercel-id:")),
    Signature("Netlify", "hosting", headers=("server:netlify", "x-nf-request-id:")),
    Signature("GitHub Pages", "hosting", headers=("server:github.com",)),
    Signature("Firebase Hosting", "hosting", headers=("server:firebase", "x-firebase-hosting:"), scripts=("firebase",)),
)


def _iter_source_text(snapshot: PageSnapshot) -> tuple[str, str, str, str]:
    headers_blob = "\n".join(f"{k.lower()}:{v}" for k, v in snapshot.headers.items()).lower()
    html_blob = (snapshot.html or "").lower()
    scripts_blob = " ".join(snapshot.scripts or []).lower()
    cookie_blob = " ".join(
        v for k, v in snapshot.headers.items() if k.lower() == "set-cookie"
    ).lower()
    return headers_blob, html_blob, scripts_blob, cookie_blob


def detect_technologies(snapshot: PageSnapshot) -> list[dict[str, object]]:
    headers_blob, html_blob, scripts_blob, cookie_blob = _iter_source_text(snapshot)
    generator = ""
    if snapshot.html:
        soup = BeautifulSoup(snapshot.html, "lxml")
        gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
        if gen and gen.get("content"):
            generator = str(gen["content"]).lower()

    detections: dict[str, dict[str, object]] = {}

    def record(sig: Signature, evidence: str, weight: float) -> None:
        entry = detections.setdefault(
            sig.name,
            {"name": sig.name, "category": sig.category, "confidence": 0.0, "evidence": [], "version": None},
        )
        entry["confidence"] = min(0.99, max(float(entry["confidence"]), weight))
        evidence_list = entry["evidence"]
        if isinstance(evidence_list, list) and evidence not in evidence_list:
            evidence_list.append(evidence)
        if sig.version_regex and not entry["version"]:
            combined = "\n".join((snapshot.html or "", "\n".join(f"{k}: {v}" for k, v in snapshot.headers.items())))
            match = re.search(sig.version_regex, combined, re.I)
            if match:
                entry["version"] = match.group(1)

    for sig in SIGNATURES:
        for header_sig in sig.headers:
            if header_sig in headers_blob:
                record(sig, f"header signal '{header_sig}'", sig.confidence)
        for cookie_sig in sig.cookies:
            if cookie_sig in cookie_blob:
                record(sig, f"cookie '{cookie_sig}'", sig.confidence * 0.9)
        for html_sig in sig.html:
            if html_sig in html_blob:
                record(sig, f"html marker '{html_sig}'", sig.confidence * 0.9)
        for script_sig in sig.scripts:
            if script_sig in scripts_blob or script_sig in html_blob:
                record(sig, f"script reference '{script_sig}'", sig.confidence)
        for gen_sig in sig.meta_generator:
            if generator and gen_sig in generator:
                record(sig, f"meta generator '{generator}'", 0.95)

    # generic meta generator fallback
    if generator and not any(name.lower() in generator for name, _ in detections.items()):
        detections[generator[:60]] = {
            "name": generator[:60].title(),
            "category": "unknown",
            "confidence": 0.6,
            "evidence": [f"meta generator '{generator}'"],
            "version": None,
        }

    out: list[dict[str, object]] = []
    for entry in detections.values():
        evidence = entry["evidence"]
        entry["evidence"] = "; ".join(evidence)[:500] if isinstance(evidence, list) else evidence
        out.append(entry)
    out.sort(key=lambda item: (-float(item["confidence"]), str(item["name"])))
    return out


def detect_frontend_frameworks(technologies: Iterable[dict[str, object]]) -> list[str]:
    return [
        str(t["name"])
        for t in technologies
        if t.get("category") in {"javascript framework", "javascript library", "css framework"}
    ]


def detect_backend_hints(snapshot: PageSnapshot, technologies: Iterable[dict[str, object]]) -> list[str]:
    hints = []
    for tech in technologies:
        if tech.get("category") in {"web framework", "programming language", "web server", "cms"}:
            hints.append(str(tech["name"]))
    powered = snapshot.headers.get("x-powered-by") or snapshot.headers.get("X-Powered-By")
    if powered and powered not in hints:
        hints.append(f"X-Powered-By: {powered}")
    return hints


def detect_payment_providers(snapshot: PageSnapshot, technologies: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    providers = []
    for tech in technologies:
        if tech.get("category") == "payment":
            providers.append(
                {
                    "provider": tech.get("name"),
                    "detection_method": "static",
                    "confidence": tech.get("confidence", 0.6),
                    "evidence": tech.get("evidence"),
                }
            )
    html = (snapshot.html or "").lower()
    crypto_markers = {
        "Bitcoin": ("bitcoin:", "btc_qr", "data-coin=btc"),
        "Ethereum": ("ethereum:", "metamask"),
        "Coinbase Commerce": ("commerce.coinbase.com",),
        "CoinGate": ("coingate",),
        "NOWPayments": ("nowpayments",),
    }
    known = {str(p["provider"]).lower() for p in providers}
    for name, markers in crypto_markers.items():
        if name.lower() in known:
            continue
        if any(marker in html for marker in markers):
            providers.append(
                {
                    "provider": name,
                    "detection_method": "static",
                    "confidence": 0.55,
                    "evidence": f"crypto payment marker '{next(m for m in markers if m in html)}'",
                }
            )
    return providers
