"""Execution context handed to every engine.

Owns: HTTP client, artifact storage, cooperative pause/cancel, logging, and the
shared scan state produced by earlier engines (discovery pages, endpoints...).
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from backend.app.core.config import Settings, get_settings
from backend.app.core.logging_config import get_logger, scan_id_var
from engines.common.http_client import PolicyHttpClient
from engines.common.types import ArtifactRef, PageSnapshot

logger = get_logger(__name__)

ProgressCallback = Callable[[str, float | None, str | None], Awaitable[None]]


class ScanCancelled(Exception):
    """Raised inside engines when the operator cancels the scan."""


class ScanPaused(Exception):
    """Internal control-flow marker (the orchestrator waits while paused)."""


def slugify(value: str, max_length: int = 80) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value).strip("-").lower()
    return slug[:max_length] or "scan"


@dataclass
class EngineContext:
    scan_uuid: str
    target_url: str
    domain: str
    options: dict[str, Any] = field(default_factory=dict)
    active_testing: bool = False
    payment_testing: bool = False
    load_testing: bool = False
    test_credentials: list[dict[str, str]] = field(default_factory=list)
    settings: Settings = field(default_factory=get_settings)
    emitted: dict[str, Any] = field(default_factory=dict)  # shared state from previous engines
    _cancel: asyncio.Event = field(default_factory=asyncio.Event)
    _pause: asyncio.Event = field(default_factory=asyncio.Event)
    _progress_cb: ProgressCallback | None = None
    _http: PolicyHttpClient | None = None
    _screenshot_count: int = 0
    _log: list[dict[str, Any]] = field(default_factory=list)

    # ------------------------------------------------------------- lifecycle
    def __post_init__(self) -> None:
        scan_id_var.set(self.scan_uuid)

    def bind_progress(self, callback: ProgressCallback | None) -> None:
        self._progress_cb = callback

    @property
    def artifact_root(self) -> Path:
        path = self.settings.artifacts_root / slugify(self.scan_uuid, 60)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def is_cancelled(self) -> bool:
        return self._cancel.is_set()

    def cancel(self) -> None:
        self._cancel.set()
        self._pause.set()  # release any waiter so it can observe cancellation

    def pause(self) -> None:
        self._pause.clear()

    def resume(self) -> None:
        self._pause.set()

    async def checkpoint(self) -> None:
        """Cooperative cancellation + pause gate. Call between units of work."""
        if self._cancel.is_set():
            raise ScanCancelled()
        if not self._pause.is_set():
            try:
                await asyncio.wait_for(self._pause.wait(), timeout=self.settings.scan_timeout_seconds)
            except asyncio.TimeoutError as exc:
                raise ScanCancelled() from exc
        if self._cancel.is_set():
            raise ScanCancelled()

    async def progress(self, message: str, fraction: float | None = None, engine: str | None = None) -> None:
        self.log("info", message)
        if self._progress_cb is not None:
            try:
                await self._progress_cb(message, fraction, engine)
            except Exception:  # noqa: BLE001 - progress reporting must never break a scan
                logger.exception("progress callback failed")

    def log(self, level: str, message: str, **extra: Any) -> None:
        entry = {"ts": time.time(), "level": level, "message": message, **extra}
        self._log.append(entry)
        if len(self._log) > 2000:
            del self._log[:500]
        getattr(logger, level if level in {"debug", "info", "warning", "error"} else "info")(message)

    def logs(self) -> list[dict[str, Any]]:
        return list(self._log)

    # ------------------------------------------------------------- http
    @property
    def http(self) -> PolicyHttpClient:
        if self._http is None:
            rate = self.options.get("crawl_requests_per_second")
            self._http = PolicyHttpClient(
                rate_per_second=rate,
                default_headers=self.options.get("extra_headers") or None,
            )
        return self._http

    async def close(self) -> None:
        if self._http is not None:
            await self._http.close()
            self._http = None

    # ------------------------------------------------------------- state
    def store(self, key: str, value: Any) -> None:
        self.emitted[key] = value

    def recall(self, key: str, default: Any = None) -> Any:
        return self.emitted.get(key, default)

    @property
    def pages(self) -> list[PageSnapshot]:
        return self.emitted.get("pages", [])

    # ------------------------------------------------------------- artifacts
    def save_text(self, name: str, content: str, *, kind: str = "log", title: str | None = None) -> ArtifactRef:
        rel = Path(slugify(name, 100) or "artifact")
        if rel.suffix == "":
            rel = rel.with_suffix(".txt")
        path = self.artifact_root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        ref = ArtifactRef(
            kind=kind,
            title=title or name,
            file_path=str(path.relative_to(self.settings.artifacts_root)),
            sha256=hashlib.sha256(content.encode()).hexdigest(),
            size_bytes=path.stat().st_size,
        )
        return ref

    def save_binary(
        self, name: str, data: bytes, *, kind: str = "binary", title: str | None = None
    ) -> ArtifactRef:
        path = self.artifact_root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return ArtifactRef(
            kind=kind,
            title=title or name,
            file_path=str(path.relative_to(self.settings.artifacts_root)),
            sha256=hashlib.sha256(data).hexdigest(),
            size_bytes=len(data),
        )

    def screenshot_budget_left(self) -> bool:
        return self._screenshot_count < self.settings.max_screenshots_per_scan

    def register_screenshot(self) -> None:
        self._screenshot_count += 1

    @property
    def screenshot_count(self) -> int:
        return self._screenshot_count
