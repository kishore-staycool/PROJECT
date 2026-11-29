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

    def prune_expired(self, now: Optional[float] = None) -> None:
        if now is None:
            now = time.time()

        with self._lock:
            if len(self._connections) <= self.max_connections:
                # Just expire by TTL
                to_remove = [
                    k
                    for k, conn in self._connections.items()
                    if now - conn.last_seen > self.ttl_seconds
                ]
            else:
                # Expire oldest first if we exceed max
                sorted_conns = sorted(
                    self._connections.items(),
                    key=lambda item: item[1].last_seen,
                )
                to_remove = [k for k, _ in sorted_conns[: len(self._connections) - self.max_connections]]
                # Also remove any clearly expired
                to_remove.extend(
                    [
                        k
                        for k, conn in self._connections.items()
                        if now - conn.last_seen > self.ttl_seconds
                    ]
                )

            for k in set(to_remove):
                self._connections.pop(k, None)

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


# Global singleton used by app.py
connection_tracker = ConnectionTracker()