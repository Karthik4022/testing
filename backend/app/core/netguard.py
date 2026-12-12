"""Outbound network safety controls (anti-SSRF for the scanner itself).

Every outbound connection made by a testing engine must first be approved by
:class:`OutboundPolicy`. The policy:

* validates the URL scheme (http/https only, ports restricted),
* resolves the hostname and rejects private / loopback / link-local / reserved
  address ranges and cloud metadata endpoints (defence in depth),
* honours the operator allow/deny lists,
* supports *DNS pinning*: callers connect to the validated IP while sending the
  original ``Host`` header + SNI, which closes the DNS-rebinding hole.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from backend.app.core.config import Settings, get_settings

METADATA_IPS = {
    "169.254.169.254",  # AWS / GCP / Azure IMDS
    "169.254.170.2",    # ECS task metadata
    "100.100.100.200",  # Alibaba Cloud
    "fd00:ec2::254",    # AWS IPv6 IMDS
}
METADATA_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "metadata.azure.internal",
}
FORBIDDEN_PORTS = {22, 23, 25, 110, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 11211, 27017}
CONNECT_TIMEOUT = 10.0


class OutboundBlockedError(ValueError):
    """Raised when an outbound request violates the security policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str               # normalised URL (may keep original hostname for display/TLS)
    scheme: str
    hostname: str
    port: int
    ip: str | None         # resolved address used for pinning
    sni_hostname: str | None

    @property
    def is_pinned(self) -> bool:
        return bool(self.ip and self.sni_hostname)


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (ip.version == 6 and ip.ipv4_mapped is not None and _ip_is_blocked(ip.ipv4_mapped))
    )


def _host_matches(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for raw in patterns:
        pat = raw.strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif pat.startswith("."):
            if host.endswith(pat):
                return True
        elif host == pat:
            return True
    return False


class OutboundPolicy:
    """Stateful, cached implementation of the outbound rules."""

    def __init__(self, settings: Settings | None = None) -> None:
        # ``None`` means "always read the live settings object", so a configuration
        # reload (tests, settings API) is picked up without rebuilding the policy.
        self._explicit_settings = settings
        self._dns_cache: dict[str, list[str]] = {}

    @property
    def settings(self) -> Settings:
        return self._explicit_settings or get_settings()

    # ------------------------------------------------------------------ dns
    def resolve(self, hostname: str) -> list[str]:
        key = hostname.lower()
        if key in self._dns_cache:
            return self._dns_cache[key]
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise OutboundBlockedError(f"DNS resolution failed for {hostname}: {exc}") from exc
        ips = sorted({info[4][0] for info in infos})
        self._dns_cache[key] = ips
        return ips

    # -------------------------------------------------------------- validate
    def validate(self, url: str, *, allow_private: bool | None = None) -> ValidatedTarget:
        settings = self.settings
        if not url or not isinstance(url, str):
            raise OutboundBlockedError("URL is required")
        url = url.strip()
        if len(url) > 2048:
            raise OutboundBlockedError("URL too long")
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        if scheme not in {"http", "https"}:
            raise OutboundBlockedError(f"Unsupported URL scheme: {scheme or '(none)'}")
        hostname = (parts.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise OutboundBlockedError("URL has no hostname")
        if len(hostname) > 253:
            raise OutboundBlockedError("Hostname too long")
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise OutboundBlockedError(f"Invalid port: {exc}") from exc
        if port not in settings.outbound_allow_ports:
            raise OutboundBlockedError(f"Destination port {port} is not permitted")
        if parts.username or parts.password:
            raise OutboundBlockedError("URLs containing credentials are not permitted")

        if settings.domain_denylist and _host_matches(hostname, settings.domain_denylist):
            raise OutboundBlockedError(f"Host {hostname} is on the configured deny list")
        if settings.domain_allowlist and not _host_matches(hostname, settings.domain_allowlist):
            raise OutboundBlockedError(f"Host {hostname} is not on the configured allow list")

        if settings.block_metadata_endpoints and (
            hostname in METADATA_HOSTNAMES or _host_matches(hostname, list(METADATA_HOSTNAMES))
        ):
            raise OutboundBlockedError("Cloud metadata endpoints are blocked")

        # literal IP targets
        literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None

        # Private targets require BOTH the global opt-in *and* an explicit host
        # allowlist entry. An empty allowlist therefore permits nothing - turning
        # the feature on can never silently widen access to every private host.
        allow_private_effective = settings.allow_private_targets if allow_private is None else allow_private
        private_ok = bool(allow_private_effective) and bool(settings.private_target_allowlist) and _host_matches(
            hostname, settings.private_target_allowlist
        )

        candidate_ips: list[str] = []
        if literal_ip is not None:
            candidate_ips = [str(literal_ip)]
        elif settings.pin_dns or settings.block_private_networks:
            candidate_ips = self.resolve(hostname)

        for raw_ip in candidate_ips:
            ip = ipaddress.ip_address(raw_ip)
            if str(ip) in METADATA_IPS and settings.block_metadata_endpoints:
                raise OutboundBlockedError("Cloud metadata endpoints are blocked")
            if settings.block_private_networks and _ip_is_blocked(ip) and not private_ok:
                raise OutboundBlockedError(
                    f"Destination {hostname} resolves to a non-public address ({ip}); "
                    "private-network scanning is disabled"
                )

        pinned_ip = candidate_ips[0] if (candidate_ips and literal_ip is None and settings.pin_dns) else None
        normalised = urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, parts.fragment))
        return ValidatedTarget(
            url=normalised,
            scheme=scheme,
            hostname=hostname,
            port=port,
            ip=pinned_ip,
            sni_hostname=hostname if pinned_ip else None,
        )

    def validate_many(self, urls: list[str]) -> list[ValidatedTarget]:
        out: list[ValidatedTarget] = []
        for url in urls:
            try:
                out.append(self.validate(url))
            except OutboundBlockedError:
                continue
        return out


def normalise_url(url: str) -> str:
    """Strip fragments, normalise scheme/host casing, keep query strings."""
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "https").lower()
    netloc = parts.netloc.lower()
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def same_registrable_domain(hostname: str, scope: str) -> bool:
    """Conservative subdomain check used to keep crawling on-scope."""
    hostname = hostname.lower().rstrip(".")
    scope = scope.lower().rstrip(".")
    if hostname == scope:
        return True
    return hostname.endswith("." + scope) or scope.endswith("." + hostname)


def url_origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"
