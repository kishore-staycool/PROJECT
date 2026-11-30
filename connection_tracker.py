"""Connection/state tracker to distinguish locally-initiated flows from inbound attacks.

This module maintains an in-memory table of active connections (5-tuple flows)
and provides a simple API to:

- register a new flow when a packet is seen,
- determine whether a packet is part of a locally-initiated connection,
- treat the reverse direction as a legitimate response.

This prevents normal request/response traffic (e.g., browsing Google/YouTube)
from being misclassified as an attack just because many packets are seen.
"""
from __future__ import annotations

import heapq
import itertools
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Set, Tuple

# Flow key: (src_ip, src_port, dst_ip, dst_port, proto)
FlowKey = Tuple[str, Optional[int], str, Optional[int], int]


@dataclass
class Connection:
    initiator_ip: str
    start_time: float
    last_seen: float
    packets_out: int = 0
    packets_in: int = 0
    state: str = "UNKNOWN"
    tags: Set[str] = field(default_factory=set)


class ConnectionTracker:
    """Thread-safe connection tracker for request/response correlation."""

    def __init__(self, ttl_seconds: float = 120.0, max_connections: int = 5000):
        self.ttl_seconds = float(ttl_seconds)
        self.max_connections = int(max_connections)

        self._lock = threading.RLock()
        self._connections: Dict[FlowKey, Connection] = {}
        # PERF (pure, output-identical): prune_expired used to scan and, over
        # the cap, sort every connection on every new flow (~15 ms per packet
        # in a flood). A lazily-invalidated min-heap of (last_seen, insertion
        # sequence, key) yields the same victims in the same order: sorted()
        # is stable, so ties on last_seen fall back to dict insertion order,
        # which is exactly the per-key insertion sequence kept here.
        self._seq: Dict[FlowKey, int] = {}
        self._heap: list = []
        self._counter = itertools.count()

    def _normalize_key(
        self,
        src_ip: str,
        src_port: Optional[int],
        dst_ip: str,
        dst_port: Optional[int],
        proto: int,
    ) -> FlowKey:
        return (str(src_ip), src_port, str(dst_ip), dst_port, int(proto))

    def _reverse_key(self, key: FlowKey) -> FlowKey:
        src_ip, src_port, dst_ip, dst_port, proto = key
        return (dst_ip, dst_port, src_ip, src_port, proto)

    def _touch(self, key: FlowKey, conn: Connection) -> None:
        """Index the connection's current last_seen (called after every change)."""
        heapq.heappush(self._heap, (conn.last_seen, self._seq[key], key))
        if len(self._heap) > 4 * len(self._connections) + 64:
            self._heap = [(c.last_seen, self._seq[k], k) for k, c in self._connections.items()]
            heapq.heapify(self._heap)

    def _valid_top(self):
        """Smallest live (last_seen, seq, key) entry, dropping stale ones."""
        heap = self._heap
        while heap:
            last_seen, seq, key = heap[0]
            conn = self._connections.get(key)
            if conn is not None and conn.last_seen == last_seen and self._seq.get(key) == seq:
                return heap[0]
            heapq.heappop(heap)
        return None

    def _remove(self, key: FlowKey) -> None:
        self._connections.pop(key, None)
        self._seq.pop(key, None)

    def prune_expired(self, now: Optional[float] = None) -> None:
        if now is None:
            now = time.time()

        with self._lock:
            # Victims, in the original order: the (n - max) oldest by
            # last_seen when over the cap, plus every connection whose
            # last_seen is older than the TTL. Both sets are prefixes of the
            # stable last_seen order, so popping the heap front is exact.
            excess = max(0, len(self._connections) - self.max_connections)
            while True:
                top = self._valid_top()
                if top is None:
                    break
                last_seen, _, key = top
                if excess > 0 or now - last_seen > self.ttl_seconds:
                    heapq.heappop(self._heap)
                    self._remove(key)
                    excess = max(0, excess - 1)
                else:
                    break

    def record_packet(
        self,
        src_ip: str,
        src_port: Optional[int],
        dst_ip: str,
        dst_port: Optional[int],
        proto: int,
        local_ips: Set[str],
        now: Optional[float] = None,
    ) -> Connection:
        """Record a packet and return the associated Connection.

        If this is a new flow, a new Connection is created.
        If this matches an existing flow (or its reverse), the existing
        Connection is updated.

        The 'initiator_ip' is set based on the first packet seen for that flow.
        """
        if now is None:
            now = time.time()

        key = self._normalize_key(src_ip, src_port, dst_ip, dst_port, proto)
        rev_key = self._reverse_key(key)

        with self._lock:
            # Check direct flow
            conn = self._connections.get(key)
            if conn is not None:
                conn.last_seen = now
                self._touch(key, conn)
                # Heuristic: if src matches initiator, count as out, else in
                if src_ip == conn.initiator_ip:
                    conn.packets_out += 1
                else:
                    conn.packets_in += 1
                return conn

            # Check reverse flow
            conn = self._connections.get(rev_key)
            if conn is not None:
                conn.last_seen = now
                self._touch(rev_key, conn)
                if src_ip == conn.initiator_ip:
                    conn.packets_out += 1
                else:
                    conn.packets_in += 1
                return conn

            # New flow
            initiator_ip = src_ip 
            conn = Connection(
                initiator_ip=initiator_ip,
                start_time=now,
                last_seen=now,
                packets_out=1 if src_ip == initiator_ip else 0,
                packets_in=1 if src_ip != initiator_ip else 0,
                state="NEW",
            )
            self._connections[key] = conn
            self._seq[key] = next(self._counter)
            self._touch(key, conn)

            # Prune if needed
            self.prune_expired(now)

            return conn

    def is_legitimate_response(
        self,
        src_ip: str,
        src_port: Optional[int],
        dst_ip: str,
        dst_port: Optional[int],
        proto: int,
        local_ips: Set[str],
        now: Optional[float] = None,
    ) -> bool:
        """Return True if this packet is a legitimate response to a locally-initiated flow."""
        if now is None:
            now = time.time()

        key = self._normalize_key(src_ip, src_port, dst_ip, dst_port, proto)
        rev_key = self._reverse_key(key)

        with self._lock:
            # If this is the reverse of a flow we initiated, it's a legitimate response
            conn = self._connections.get(rev_key)
            if conn is not None:
                if conn.initiator_ip in local_ips:
                    return True

            # Also treat same-direction packets on a locally-initiated flow as legitimate
            conn = self._connections.get(key)
            if conn is not None:
                if conn.initiator_ip in local_ips:
                    return True

            return False

    def get_connection(
        self,
        src_ip: str,
        src_port: Optional[int],
        dst_ip: str,
        dst_port: Optional[int],
        proto: int,
    ) -> Optional[Connection]:
        key = self._normalize_key(src_ip, src_port, dst_ip, dst_port, proto)
        rev_key = self._reverse_key(key)
        with self._lock:
            return self._connections.get(key) or self._connections.get(rev_key)

    def clear(self) -> None:
        with self._lock:
            self._connections.clear()
            self._seq.clear()
            self._heap = []


# Global singleton used by app.py
connection_tracker = ConnectionTracker()