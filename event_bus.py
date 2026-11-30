"""Thread-safe in-process event bus for the IDPS runtime and SOC adapters."""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import asdict, dataclass, field
from threading import RLock
from time import time
from typing import Any, Callable
from uuid import uuid4

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class IDPSEvent:
    """Immutable event delivered to runtime subscribers and UI adapters."""
    event_type: str
    payload: dict[str, Any]
    event_id: str = field(default_factory=lambda: uuid4().hex)
    timestamp: float = field(default_factory=time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


Subscriber = Callable[[IDPSEvent], None]


class EventBus:
    """Bounded, thread-safe synchronous pub/sub bus with replay history."""

    def __init__(self, max_history: int = 500):
        if max_history < 1:
            raise ValueError("max_history must be at least 1")
        self._history: deque[IDPSEvent] = deque(maxlen=max_history)
        self._subscribers: set[Subscriber] = set()
        self._lock = RLock()

    def subscribe(self, callback: Subscriber) -> None:
        if not callable(callback):
            raise TypeError("subscriber must be callable")
        with self._lock:
            self._subscribers.add(callback)

    def unsubscribe(self, callback: Subscriber) -> None:
        with self._lock:
            self._subscribers.discard(callback)

    def publish(self, event_type: str, payload: dict[str, Any] | None = None) -> IDPSEvent:
        event_type = str(event_type).strip()
        if not event_type:
            raise ValueError("event_type is required")
        event = IDPSEvent(event_type=event_type, payload=dict(payload or {}))
        with self._lock:
            self._history.append(event)
            subscribers = tuple(self._subscribers)
        for callback in subscribers:
            try:
                callback(event)
            except Exception:
                logger.exception("Event subscriber failed for event type %s", event.event_type)
        return event

    def recent(self, limit: int = 100) -> list[IDPSEvent]:
        if limit < 0:
            raise ValueError("limit must be non-negative")
        with self._lock:
            if limit == 0:
                return []
            return list(self._history)[-limit:]

    def clear(self) -> None:
        with self._lock:
            self._history.clear()

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)


# One process-wide bus is enough for the current IDPS runtime.
event_bus = EventBus()


def _persist_event(event: IDPSEvent) -> None:
    """Best-effort durable copy; SOC persistence must never stop packet processing.

    Events are queued and written in batches by soc_store's background writer
    (previously one SQLite connection + commit per event on the packet thread).
    """
    try:
        from soc_store import soc_event_store
        soc_event_store.enqueue_event(event)
    except Exception:
        logger.exception("Failed to persist SOC event %s", event.event_id)


event_bus.subscribe(_persist_event)
