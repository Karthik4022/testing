"""In-process event bus used to fan scan progress out to WebSocket clients.

Events are also persisted to the audit log by the orchestrator; this bus is the
real-time transport. Subscribers get bounded queues so a slow/broken websocket
can never block a scan.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class Event:
    scan_id: str
    type: str
    payload: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=lambda: datetime.now(tz=timezone.utc).isoformat())

    def to_json(self) -> dict[str, Any]:
        return {"scan_id": self.scan_id, "type": self.type, "payload": self.payload, "ts": self.ts}


class EventBus:
    def __init__(self, history_size: int = 300) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[Event]]] = {}
        self._global_subscribers: set[asyncio.Queue[Event]] = set()
        self._history: dict[str, deque[Event]] = {}
        self._history_size = history_size
        self._lock = asyncio.Lock()

    async def publish(self, event: Event) -> None:
        async with self._lock:
            history = self._history.setdefault(event.scan_id, deque(maxlen=self._history_size))
            history.append(event)
            targets = set(self._subscribers.get(event.scan_id, set())) | self._global_subscribers
        for queue in list(targets):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass  # drop for slow consumers instead of blocking the engine

    def publish_nowait(self, event: Event) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(self.publish(event))

    async def subscribe(self, scan_id: str | None = None, max_queue: int = 500) -> asyncio.Queue[Event]:
        queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=max_queue)
        async with self._lock:
            if scan_id:
                self._subscribers.setdefault(scan_id, set()).add(queue)
                # replay recent history so the UI paints instantly after (re)connect
                for event in self._history.get(scan_id, deque()):
                    try:
                        queue.put_nowait(event)
                    except asyncio.QueueFull:
                        break
            else:
                self._global_subscribers.add(queue)
        return queue

    async def unsubscribe(self, queue: asyncio.Queue[Event], scan_id: str | None = None) -> None:
        async with self._lock:
            if scan_id and scan_id in self._subscribers:
                self._subscribers[scan_id].discard(queue)
                if not self._subscribers[scan_id]:
                    self._subscribers.pop(scan_id, None)
            self._global_subscribers.discard(queue)

    def history(self, scan_id: str) -> list[Event]:
        return list(self._history.get(scan_id, deque()))


event_bus = EventBus()
