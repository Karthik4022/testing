"""robots.txt and sitemap.xml handling (RFC 9309 subset)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from engines.common.http_client import PolicyHttpClient
from engines.common.types import HttpResult


@dataclass
class RobotsRules:
    found: bool = False
    raw: str = ""
    sitemaps: list[str] = field(default_factory=list)
    disallow: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    crawl_delay: float | None = None
    status_code: int | None = None

    def is_allowed(self, url: str) -> bool:
        """Longest-match allow/disallow evaluation for the '*' user agent."""
        path = urlsplit(url).path or "/"
        best_len = -1
        allowed = True
        for pattern in self.disallow:
            if _pattern_matches(pattern, path) and len(pattern) >= best_len:
                best_len = len(pattern)
                allowed = False
        for pattern in self.allow:
            if _pattern_matches(pattern, path) and len(pattern) > best_len:
                best_len = len(pattern)
                allowed = True
        return allowed


def _pattern_matches(pattern: str, path: str) -> bool:
    if not pattern:
        return False
    regex = re.escape(pattern).replace(r"\*", ".*")
    if regex.endswith(r"\$"):
        regex = regex[:-2] + "$"
    else:
        regex = regex
    try:
        return re.match(regex, path) is not None
    except re.error:
        return path.startswith(pattern)


def parse_robots(text: str) -> RobotsRules:
    rules = RobotsRules(found=True, raw=text[:20000])
    current_agents: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            current_agents = [value.lower()]
        elif key == "sitemap":
            if value:
                rules.sitemaps.append(value)
        elif key in {"disallow", "allow", "crawl-delay"}:
            applies = not current_agents or "*" in current_agents or any(
                "sentinel" in a for a in current_agents
            )
            if not applies:
                continue
            if key == "disallow" and value:
                rules.disallow.append(value)
            elif key == "allow" and value:
                rules.allow.append(value)
            elif key == "crawl-delay":
                try:
                    rules.crawl_delay = min(float(value), 10.0)
                except ValueError:
                    pass
    return rules


async def fetch_robots(client: PolicyHttpClient, base_url: str) -> RobotsRules:
    parts = urlsplit(base_url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    result: HttpResult = await client.get(robots_url)
    if result.error or result.status_code != 200 or not result.text:
        return RobotsRules(found=False, status_code=result.status_code)
    parsed = parse_robots(result.text)
    parsed.status_code = result.status_code
    return parsed


def parse_sitemap(xml_text: str, limit: int = 500) -> list[str]:
    urls: list[str] = []
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        # sometimes sitemaps are HTML error pages or badly formed; fall back to regex
        return re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text)[:limit]
    namespace = ""
    if root.tag.startswith("{"):
        namespace = root.tag.split("}")[0] + "}"
    for loc in root.iter(f"{namespace}loc"):
        if loc.text and loc.text.strip():
            urls.append(loc.text.strip())
            if len(urls) >= limit:
                break
    return urls


async def fetch_sitemaps(
    client: PolicyHttpClient, base_url: str, robots: RobotsRules, limit: int = 200
) -> tuple[list[str], list[str]]:
    """Return (page_urls, sitemap_urls_found)."""
    parts = urlsplit(base_url)
    candidates = list(dict.fromkeys(robots.sitemaps)) or [f"{parts.scheme}://{parts.netloc}/sitemap.xml"]
    found_sitemaps: list[str] = []
    page_urls: list[str] = []
    for sitemap_url in candidates[:4]:
        if len(page_urls) >= limit:
            break
        result = await client.get(sitemap_url)
        if result.error or result.status_code != 200 or not result.text:
            continue
        found_sitemaps.append(sitemap_url)
        locs = parse_sitemap(result.text, limit=limit)
        # a sitemap can index other sitemaps
        if any(loc.endswith(".xml") for loc in locs[:3]):
            for child in locs[:3]:
                child_result = await client.get(child)
                if child_result.ok and child_result.text:
                    found_sitemaps.append(child)
                    locs_child = parse_sitemap(child_result.text, limit=limit)
                    if not any(loc.endswith(".xml") for loc in locs_child[:3]):
                        page_urls.extend(locs_child)
        else:
            page_urls.extend(locs)
    # keep only same-site URLs and drop assets
    host = (parts.hostname or "").lower()
    clean: list[str] = []
    for url in page_urls:
        try:
            h = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if h == host or h.endswith("." + host):
            absolute = urljoin(base_url, url)
            if absolute not in clean:
                clean.append(absolute)
    return clean[:limit], found_sitemaps
