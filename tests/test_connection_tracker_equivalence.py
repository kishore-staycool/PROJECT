"""connection_tracker.py is frozen: prove the heap-based prune is output-identical.

``_ReferenceTracker`` is the previous implementation, verbatim in behaviour.
Both trackers receive the same random operations (new flows, updates, reverse
packets, explicit prunes, timestamp ties and a clock that sometimes goes
backwards) and must hold exactly the same connections with the same fields
after every step, and answer every query the same way.
"""
from __future__ import annotations

import random
import threading
import time
from dataclasses import asdict

import pytest

from connection_tracker import Connection, ConnectionTracker


class _ReferenceTracker:
    """The pre-optimisation ConnectionTracker (sort-based prune)."""

    def __init__(self, ttl_seconds=120.0, max_connections=5000):
        self.ttl_seconds = float(ttl_seconds)
        self.max_connections = int(max_connections)
        self._lock = threading.RLock()
        self._connections = {}

    def prune_expired(self, now=None):
        if now is None:
            now = time.time()
        with self._lock:
            if len(self._connections) <= self.max_connections:
                to_remove = [k for k, c in self._connections.items() if now - c.last_seen > self.ttl_seconds]
            else:
                sorted_conns = sorted(self._connections.items(), key=lambda item: item[1].last_seen)
                to_remove = [k for k, _ in sorted_conns[: len(self._connections) - self.max_connections]]
                to_remove.extend([k for k, c in self._connections.items() if now - c.last_seen > self.ttl_seconds])
            for k in set(to_remove):
                self._connections.pop(k, None)

    def record_packet(self, src_ip, src_port, dst_ip, dst_port, proto, local_ips, now=None):
        if now is None:
            now = time.time()
        key = (str(src_ip), src_port, str(dst_ip), dst_port, int(proto))
        rev_key = (key[2], key[3], key[0], key[1], key[4])
        with self._lock:
            for k in (key, rev_key):
                conn = self._connections.get(k)
                if conn is not None:
                    conn.last_seen = now
                    if src_ip == conn.initiator_ip:
                        conn.packets_out += 1
                    else:
                        conn.packets_in += 1
                    return conn
            conn = Connection(initiator_ip=src_ip, start_time=now, last_seen=now, packets_out=1,
                              packets_in=0, state="NEW")
            self._connections[key] = conn
            self.prune_expired(now)
            return conn

    def is_legitimate_response(self, src_ip, src_port, dst_ip, dst_port, proto, local_ips, now=None):
        key = (str(src_ip), src_port, str(dst_ip), dst_port, int(proto))
        rev_key = (key[2], key[3], key[0], key[1], key[4])
        with self._lock:
            conn = self._connections.get(rev_key)
            if conn is not None and conn.initiator_ip in local_ips:
                return True
            conn = self._connections.get(key)
            return bool(conn is not None and conn.initiator_ip in local_ips)


def _state(tracker):
    return [(k, asdict(c)) for k, c in tracker._connections.items()]


@pytest.mark.parametrize("seed", range(8))
@pytest.mark.parametrize("max_connections, ttl", [(15, 5.0), (40, 2.0), (200, 30.0)])
def test_random_operations_are_identical(seed, max_connections, ttl):
    rng = random.Random(seed * 1000 + max_connections)
    new = ConnectionTracker(ttl_seconds=ttl, max_connections=max_connections)
    ref = _ReferenceTracker(ttl_seconds=ttl, max_connections=max_connections)
    local = {"10.0.0.5"}
    hosts = ["10.0.0.5"] + [f"203.0.113.{i}" for i in range(1, 9)]
    now = 1000.0
    for step in range(900):
        roll = rng.random()
        if roll < 0.55:
            now += rng.choice((0.0, 0.0, 0.001, 0.05, 0.3, 1.0))      # many exact ties
        elif roll < 0.6:
            now -= rng.uniform(0, 2.0)                                # clock steps back
        elif roll < 0.62:
            now += ttl * rng.uniform(0.5, 2.5)                        # idle gap
        src, dst = rng.sample(hosts, 2)
        args = (src, rng.randint(1, 12), dst, rng.choice((22, 80, 443)), rng.choice((6, 17)))
        action = rng.random()
        if action < 0.85:
            a = new.record_packet(*args, local_ips=local, now=now)
            b = ref.record_packet(*args, local_ips=local, now=now)
            assert asdict(a) == asdict(b)
        elif action < 0.9:
            new.prune_expired(now)
            ref.prune_expired(now)
        assert new.is_legitimate_response(*args, local_ips=local, now=now) == \
            ref.is_legitimate_response(*args, local_ips=local, now=now)
        assert _state(new) == _state(ref), f"diverged at step {step}"


def test_flood_of_new_flows_identical_and_fast():
    new = ConnectionTracker(max_connections=500)
    ref = _ReferenceTracker(max_connections=500)
    now = 5000.0
    for i in range(1500):  # past the cap: every new flow evicts the oldest
        if i % 3 == 0:
            now += 0.001
        args = (f"198.18.{i % 50}.{i % 200}", 1024 + i, "10.0.0.5", 80, 6)
        new.record_packet(*args, local_ips=set(), now=now)
        ref.record_packet(*args, local_ips=set(), now=now)
    assert _state(new) == _state(ref)

    big = ConnectionTracker(max_connections=5000)
    for i in range(5000):
        big.record_packet(f"198.18.0.{i % 250}", i, "10.0.0.5", 80, 6, local_ips=set(), now=now)
    start = time.perf_counter()
    for i in range(2000):
        big.record_packet(f"198.19.0.{i % 250}", 30000 + i, "10.0.0.5", 80, 6, local_ips=set(), now=now + i)
    per_packet_ms = (time.perf_counter() - start) / 2000 * 1000
    assert per_packet_ms < 1.0, per_packet_ms  # was ~15 ms per new flow at the cap


def test_clear_resets_index():
    t = ConnectionTracker(ttl_seconds=1, max_connections=3)
    for i in range(5):
        t.record_packet("1.1.1.1", i, "2.2.2.2", 80, 6, local_ips=set(), now=float(i))
    t.clear()
    assert t._connections == {} and t._heap == [] and t._seq == {}
    t.record_packet("1.1.1.1", 1, "2.2.2.2", 80, 6, local_ips=set(), now=10.0)
    assert len(t._connections) == 1
