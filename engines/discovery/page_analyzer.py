"""HTML analysis: links, forms, inputs, buttons, login/checkout detection."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag

LOGIN_PATTERNS = re.compile(r"/(login|signin|sign-in|log-in|auth|session|account/login|wp-login)", re.I)
REGISTRATION_PATTERNS = re.compile(r"/(register|signup|sign-up|create-account|join|enroll)", re.I)
CHECKOUT_PATTERNS = re.compile(r"/(checkout|cart|basket|payment|order|billing|pay)", re.I)
SENSITIVE_PATTERNS = re.compile(r"/(admin|dashboard|internal|private|secret|config|debug)", re.I)
ASSET_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip", ".xml", ".json", ".txt", ".map",
)


def is_asset_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in ASSET_EXTENSIONS)


def analyze_html(html: str, base_url: str) -> dict[str, object]:
    """Extract structure from a page. Pure function - easy to unit test."""
    soup = BeautifulSoup(html, "lxml")
    base_host = (urlsplit(base_url).hostname or "").lower()

    title = soup.title.get_text(strip=True) if soup.title else None

    meta: dict[str, object] = {
        "description": None,
        "viewport": None,
        "charset": None,
        "canonical": None,
        "og": {},
        "generator": None,
    }
    for tag in soup.find_all("meta"):
        name = (tag.get("name") or tag.get("property") or "").lower()
        content = tag.get("content")
        if not content:
            continue
        if name == "description":
            meta["description"] = content[:500]
        elif name == "viewport":
            meta["viewport"] = content[:200]
        elif name == "generator":
            meta["generator"] = content[:120]
        elif name.startswith("og:"):
            og = meta["og"]
            if isinstance(og, dict) and len(og) < 12:
                og[name] = content[:200]
    charset_meta = soup.find("meta", attrs={"charset": True})
    if charset_meta:
        meta["charset"] = charset_meta.get("charset")
    canonical = soup.find("link", rel=lambda v: v and "canonical" in [x.lower() for x in (v if isinstance(v, list) else [v])])
    if isinstance(canonical, Tag) and canonical.get("href"):
        meta["canonical"] = urljoin(base_url, str(canonical["href"]))

    internal: list[str] = []
    external: list[str] = []
    seen: set[str] = set()
    for anchor in soup.find_all("a", href=True):
        raw = str(anchor["href"]).strip()
        if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
            continue
        absolute = urljoin(base_url, raw).split("#")[0]
        if absolute in seen:
            continue
        seen.add(absolute)
        host = (urlsplit(absolute).hostname or "").lower()
        if host == base_host or host.endswith("." + base_host):
            if absolute not in internal:
                internal.append(absolute)
        elif host:
            if absolute not in external:
                external.append(absolute)

    forms: list[dict[str, object]] = []
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        method = (form.get("method") or "get").lower()
        fields = []
        for field in form.find_all(("input", "select", "textarea")):
            ftype = (field.get("type") or ("textarea" if field.name == "textarea" else "text")).lower()
            if ftype in {"hidden", "submit", "button", "reset", "image"}:
                continue
            fields.append(
                {
                    "name": field.get("name"),
                    "type": ftype,
                    "required": field.has_attr("required"),
                    "placeholder": field.get("placeholder"),
                }
            )
        buttons = [
            {
                "text": (btn.get_text(strip=True) or str(btn.get("value") or ""))[:80],
                "type": btn.get("type") or "submit",
            }
            for btn in form.find_all(("button", "input"))
            if (btn.name == "button" or (btn.get("type") or "").lower() in {"submit", "button"})
        ]
        forms.append(
            {
                "action": urljoin(base_url, action) if action else base_url,
                "method": method,
                "id": form.get("id"),
                "name": form.get("name"),
                "fields": fields[:40],
                "buttons": buttons[:10],
                "has_password": any(f["type"] == "password" for f in fields),
                "has_email": any(f["type"] == "email" or (f["name"] or "").lower() == "email" for f in fields),
                "has_file_upload": any(f["type"] == "file" for f in fields),
                "has_csrf_token": any(
                    (f.get("name") or "").lower() in {"csrf_token", "_token", "csrfmiddlewaretoken", "authenticity_token"}
                    or "csrf" in (f.get("name") or "").lower()
                    for f in form.find_all("input", type="hidden")
                ),
            }
        )

    inputs: list[dict[str, object]] = []
    for field in soup.find_all(("input", "select", "textarea")):
        inputs.append(
            {
                "name": field.get("name"),
                "type": (field.get("type") or field.name or "text"),
                "required": field.has_attr("required"),
                "id": field.get("id"),
                "aria_label": field.get("aria-label"),
                "has_label": bool(_find_label(soup, field)),
                "placeholder": field.get("placeholder"),
            }
        )

    buttons_all: list[dict[str, object]] = []
    for btn in soup.find_all(["button"]):
        buttons_all.append(
            {
                "text": btn.get_text(strip=True)[:80],
                "type": btn.get("type") or "button",
                "id": btn.get("id"),
                "aria_label": btn.get("aria-label"),
            }
        )

    images = []
    for img in soup.find_all("img"):
        images.append(
            {
                "src": urljoin(base_url, str(img.get("src") or img.get("data-src") or "")),
                "alt": img.get("alt"),
                "loading": img.get("loading"),
            }
        )

    scripts = []
    for script in soup.find_all("script", src=True):
        src = str(script["src"]).strip()
        if src:
            scripts.append(urljoin(base_url, src))
    inline_scripts = "".join(s.get_text() for s in soup.find_all("script") if not s.get("src"))

    stylesheets = [
        urljoin(base_url, str(link["href"]))
        for link in soup.find_all("link", href=True)
        if "stylesheet" in " ".join(link.get("rel") or []).lower()
    ]

    headings = {"h1": 0, "h2": 0, "h3": 0, "h4": 0, "h5": 0, "h6": 0}
    for level in headings:
        headings[level] = len(soup.find_all(level))
    h1_texts = [h.get_text(strip=True)[:120] for h in soup.find_all("h1")][:5]

    forms_have_password = any(f["has_password"] for f in forms)

    return {
        "title": title,
        "meta": meta,
        "links_internal": internal[:300],
        "links_external": external[:150],
        "forms": forms,
        "inputs": inputs[:200],
        "buttons": buttons_all[:100],
        "images": images[:200],
        "scripts": scripts[:120],
        "inline_scripts_sample": inline_scripts[:4000],
        "stylesheets": stylesheets[:60],
        "headings": headings,
        "h1_texts": h1_texts,
        "is_login_page": bool(LOGIN_PATTERNS.search(urlsplit(base_url).path or "")) or (
            forms_have_password and any(f["has_email"] for f in forms)
        ),
        "is_registration_page": bool(REGISTRATION_PATTERNS.search(urlsplit(base_url).path or "")),
        "is_checkout_page": bool(CHECKOUT_PATTERNS.search(urlsplit(base_url).path or "")),
        "is_sensitive_path": bool(SENSITIVE_PATTERNS.search(urlsplit(base_url).path or "")),
        "sensitive_comment_count": html.count("<!--") if "<!--" in html else 0,
    }


def _find_label(soup: BeautifulSoup, field: Tag) -> Tag | None:
    field_id = field.get("id")
    if field_id:
        label = soup.find("label", attrs={"for": field_id})
        if label:
            return label
    parent = field.parent
    depth = 0
    while parent is not None and depth < 3:
        if parent.name == "label":
            return parent
        parent = parent.parent
        depth += 1
    return None


def extract_api_hints(html: str, scripts: list[str]) -> list[str]:
    """Find candidate API paths referenced in HTML/inline JS."""
    candidates: list[str] = []
    pattern = re.compile(r"""["'`](/api/[A-Za-z0-9_\-/{}.]+|/v\d+/[A-Za-z0-9_\-/{}.]+|/graphql)["'`]""")
    for match in pattern.finditer(html or ""):
        candidate = match.group(1)
        if candidate not in candidates and len(candidates) < 60:
            candidates.append(candidate)
    for script in scripts:
        if any(k in script.lower() for k in ("swagger", "openapi", "api-docs")):
            if script not in candidates:
                candidates.append(script)
    return candidates
