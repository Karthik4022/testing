"""Policy-enforcing HTTP client used by all non-browser engines.

* every request is validated by :class:`OutboundPolicy`
* DNS pinning: the TCP connection goes to the vetted IP while Host/SNI keep the
  real hostname (see :mod:`engines.common.pinned_transport`) - no rebinding hole,
* redirects are followed manually so every hop is re-validated,
* bodies are size-capped, rate-limited and counted against a per-scan budget.
"""

from __future__ import annotations

import asyncio
import httpcore
import httpx
import ssl
import time
from typing import Any
from urllib.parse import urljoin

from backend.app.core.config import get_settings
from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import OutboundBlockedError, OutboundPolicy
from engines.common.pinned_transport import PinnedNetworkBackend, PinnedTransport
from engines.common.types import HttpResult

logger = get_logger(__name__)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE", "POST", "PUT", "PATCH", "DELETE"}
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}


class RequestBudgetExceeded(RuntimeError):
    pass


class RateLimiter:
    """Async limiter enforcing a minimum interval between acquisitions."""

    def __init__(self, rate_per_second: float) -> None:
        self.min_interval = 1.0 / max(rate_per_second, 0.01)
        self._lock = asyncio.Lock()
        self._next_at = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            wait = self._next_at - now
            self._next_at = max(now, self._next_at) + self.min_interval
        if wait > 0:
            await asyncio.sleep(wait)


class PolicyHttpClient:
    def __init__(
        self,
        *,
        policy: OutboundPolicy | None = None,
        rate_per_second: float | None = None,
        max_requests: int | None = None,
        timeout: float | None = None,
        max_bytes: int | None = None,
        default_headers: dict[str, str] | None = None,
        allow_private: bool | None = None,
    ) -> None:
        settings = get_settings()
        self.settings = settings
        self.policy = policy or OutboundPolicy(settings)
        self.limiter = RateLimiter(rate_per_second or settings.crawl_requests_per_second)
        self.max_requests = max_requests or settings.max_total_requests
        self.timeout = timeout or settings.crawl_timeout_seconds
        self.max_bytes = max_bytes or settings.max_response_bytes
        self.allow_private = allow_private
        self.request_count = 0
        self.blocked_requests: list[str] = []
        self.default_headers = {
            "User-Agent": settings.crawl_user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if default_headers:
            self.default_headers.update(default_headers)
        self._backend: PinnedNetworkBackend | None = None
        self._transport: PinnedTransport | None = None
        self._client: httpx.AsyncClient | None = None

    # ------------------------------------------------------------------ client
    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._backend = PinnedNetworkBackend()
            self._transport = PinnedTransport(
                self._backend,
                max_connections=max(4, self.settings.crawl_max_concurrency * 2),
                ssl_context=ssl.create_default_context(),
                read_cap=self.max_bytes,
            )
            self._client = httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(self.timeout, connect=min(self.timeout, 15.0)),
                headers=self.default_headers,
                follow_redirects=False,
                http2=False,
                trust_env=False,
            )
        return self._client

    def _pin(self, target) -> None:  # noqa: ANN001
        if target.is_pinned and target.ip and self._backend is not None:
            self._backend.pin(target.hostname, target.ip)

    def _unpin(self, target) -> None:  # noqa: ANN001
        if self._backend is not None:
            self._backend.mapping.pop(target.hostname, None)

    # ------------------------------------------------------------------ request
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        content: bytes | str | None = None,
        follow_redirects: bool = True,
        max_redirects: int = 5,
        allow_private: bool | None = None,
        timeout: float | None = None,
        cookies: dict[str, str] | None = None,
    ) -> HttpResult:
        method = method.upper()
        if method not in SAFE_METHODS:
            raise OutboundBlockedError(f"Unsupported HTTP method: {method}")
        chain: list[str] = []
        current = url
        started = time.perf_counter()
        result = HttpResult(url=url, final_url=url)
        client = self._get_client()
        for _hop in range(max_redirects + 1):
            if self.request_count >= self.max_requests:
                raise RequestBudgetExceeded(f"Request budget of {self.max_requests} exhausted")
            try:
                target = self.policy.validate(
                    current, allow_private=self.allow_private if allow_private is None else allow_private
                )
            except OutboundBlockedError as exc:
                self.blocked_requests.append(current)
                result.error = f"blocked: {exc}"
                result.final_url = current
                return result
            await self.limiter.acquire()
            self.request_count += 1
            chain.append(current)
            self._pin(target)
            try:
                response = await client.request(
                    method,
                    current,
                    headers=headers,
                    params=params,
                    data=data,
                    json=json,
                    content=content,
                    cookies=cookies,
                    timeout=timeout or self.timeout,
                )
            except (httpx.TimeoutException, httpcore.TimeoutException) as exc:
                result.error = f"timeout: {exc.__class__.__name__}"
                break
            except (httpx.HTTPError, httpcore.NetworkError, httpcore.ProtocolError, OSError, ssl.SSLError) as exc:
                result.error = f"connection error: {exc.__class__.__name__}: {str(exc)[:200]}"
                break
            finally:
                self._unpin(target)

            location = response.headers.get("location")
            if response.status_code in (301, 302, 303, 307, 308) and location and follow_redirects:
                current = urljoin(current, location)
                continue
            body = response.content or b""
            result.status_code = response.status_code
            result.headers = {k.lower(): v for k, v in response.headers.items()}
            result.content_type = response.headers.get("content-type", "")
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
            result.raw = body
            result.truncated = bool(response.extensions.get("truncated"))
            result.final_url = str(response.request.url) if response.request is not None else current
            try:
                result.text = body.decode(response.encoding or "utf-8", errors="replace")
            except (LookupError, UnicodeDecodeError):
                result.text = body.decode("utf-8", errors="replace")
            break
        result.redirect_chain = chain[:-1] if chain else []
        if result.elapsed_ms == 0.0:
            result.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return result

    async def get(self, url: str, **kwargs: Any) -> HttpResult:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> HttpResult:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> HttpResult:
        return await self.request("OPTIONS", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> HttpResult:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> HttpResult:
        return await self.request("PUT", url, **kwargs)

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        if self._transport is not None:
            await self._transport.aclose()
            self._transport = None

    async def __aenter__(self) -> "PolicyHttpClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()
