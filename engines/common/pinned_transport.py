"""HTTP transport with DNS pinning that preserves TLS SNI/Host headers.

Rationale: to defeat DNS rebinding we must connect to the IP we validated rather
than re-resolving at request time. Naively rewriting the URL to an IP breaks TLS
(SNI/certificate hostname). Instead we keep the hostname in the URL and inject a
custom httpcore network backend that maps host -> vetted IP at TCP-connect time.
SNI and certificate validation therefore still use the original hostname.
"""

from __future__ import annotations

import ssl
from typing import Any

import httpcore
import httpx


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Delegates to httpcore's default backend but redirects hosts to pinned IPs."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping: dict[str, str] = dict(mapping or {})
        self._inner = httpcore.AnyIOBackend()

    def pin(self, host: str, ip: str) -> None:
        self.mapping[host.lower()] = ip

    def clear(self) -> None:
        self.mapping.clear()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        target = self.mapping.get(str(host).lower(), host)
        return await self._inner.connect_tcp(
            target, port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(*args, **kwargs)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _core_url(url: httpx.URL) -> httpcore.URL:
    target = url.raw_path
    return httpcore.URL(
        scheme=url.raw_scheme,
        host=url.raw_host,
        port=url.port,
        target=target,
    )


class PinnedTransport(httpx.AsyncBaseTransport):
    """httpx transport backed by httpcore with a pinned network backend."""

    def __init__(
        self,
        backend: PinnedNetworkBackend,
        *,
        max_connections: int = 20,
        max_keepalive: int = 10,
        ssl_context: ssl.SSLContext | None = None,
        read_cap: int = 3_000_000,
    ) -> None:
        self.backend = backend
        self.read_cap = read_cap
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context or ssl.create_default_context(),
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive,
            keepalive_expiry=30.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        timeout = request.extensions.get("timeout", {}) or {}
        core_request = httpcore.Request(
            method=request.method.encode(),
            url=_core_url(request.url),
            headers=[(k, v) for k, v in request.headers.raw],
            content=request.stream,
            extensions={
                "timeout": {
                    "connect": timeout.get("connect"),
                    "read": timeout.get("read"),
                    "write": timeout.get("write"),
                    "pool": timeout.get("pool"),
                }
            },
        )
        try:
            core_response = await self._pool.handle_async_request(core_request)
        except httpcore.ConnectTimeout as exc:
            raise httpx.ConnectTimeout(str(exc), request=request) from exc
        except httpcore.ReadTimeout as exc:
            raise httpx.ReadTimeout(str(exc), request=request) from exc
        except httpcore.WriteTimeout as exc:
            raise httpx.WriteTimeout(str(exc), request=request) from exc
        except httpcore.PoolTimeout as exc:
            raise httpx.PoolTimeout(str(exc), request=request) from exc
        except httpcore.ConnectError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        except httpcore.RemoteProtocolError as exc:
            raise httpx.RemoteProtocolError(str(exc), request=request) from exc

        truncated = False
        chunks: list[bytes] = []
        total = 0
        try:
            async for chunk in core_response.stream:
                total += len(chunk)
                if total > self.read_cap:
                    chunks.append(chunk[: max(0, self.read_cap - (total - len(chunk)))])
                    truncated = True
                    break
                chunks.append(chunk)
        finally:
            await core_response.aclose()

        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in core_response.headers]
        response = httpx.Response(
            status_code=core_response.status,
            headers=headers,
            content=b"".join(chunks),
            extensions={"truncated": truncated, **core_response.extensions},
        )
        response.request = request
        return response

    async def aclose(self) -> None:
        await self._pool.aclose()
