"""SOC event store: async batched writer (P4), retention (P5), LIKE escaping (P27)."""
from __future__ import annotations

import time

from event_bus import IDPSEvent
from soc_store import SOCEventStore


def _event(i, ts=None, **payload):
    payload.setdefault("source_ip", "203.0.113.5")
    payload.setdefault("destination_ip", "10.0.0.1")
    payload.setdefault("owner_user_id", 1)
    return IDPSEvent(event_type=payload.pop("event_type", "detection.attack"), payload=payload,
                     event_id=f"ev-{i}", timestamp=ts if ts is not None else time.time())


def test_enqueue_matches_sync_append(tmp_path):
    a = SOCEventStore(str(tmp_path / "a.db"))
    b = SOCEventStore(str(tmp_path / "b.db"))
    events = [_event(i, ts=1000.0 + i, attack_type="DoS", severity="HIGH", risk_score=i, incident_id=f"I{i}")
              for i in range(50)]
    for e in events:
        assert a.append_event(e)
        assert b.enqueue_event(e)
    assert b.flush(10)
    assert not a.append_event(events[0])  # duplicate rejected
    assert b.enqueue_event(events[0]) and b.flush(10)  # duplicate ignored, not an error
    ra = a.search(limit=1000)
    rb = b.search(limit=1000)
    strip = lambda rows: [{k: v for k, v in r.items() if k != "id"} for r in rows]
    assert strip(ra) == strip(rb) and len(rb) == 50


def test_payload_is_captured_at_enqueue_time(tmp_path):
    store = SOCEventStore(str(tmp_path / "p.db"))
    e = _event(1, attack_type="PortScan")
    store.enqueue_event(e)
    e.payload["attack_type"] = "MUTATED"
    store.flush(10)
    assert store.search(limit=5)[0]["attack_type"] == "PortScan"


def test_retention_by_age_and_row_cap(tmp_path):
    store = SOCEventStore(str(tmp_path / "r.db"), retention_days=1, max_events=10)
    now = time.time()
    for i in range(5):
        store.append_event(_event(f"old{i}", ts=now - 3 * 86400))
    for i in range(15):
        store.append_event(_event(f"new{i}", ts=now - i))
    removed = store.purge_expired()
    rows = store.search(limit=1000)
    assert removed == 10
    assert len(rows) == 10
    assert all(r["timestamp"] > now - 86400 for r in rows)
    assert {r["event_id"] for r in rows} == {f"ev-new{i}" for i in range(10)}  # newest kept


def test_search_treats_like_wildcards_literally(tmp_path):
    store = SOCEventStore(str(tmp_path / "s.db"))
    store.append_event(_event(1, attack_type="DoS_Hulk"))
    store.append_event(_event(2, attack_type="DoSxHulk"))
    store.append_event(_event(3, attack_type="100% scan"))
    hits = store.search_for_tenant(user_id=1, protected_ips=["10.0.0.1"], query="DoS_Hulk")
    assert [h["attack_type"] for h in hits] == ["DoS_Hulk"]
    hits = store.search_for_tenant(user_id=1, protected_ips=[], query="100%")
    assert [h["attack_type"] for h in hits] == ["100% scan"]
    assert len(store.search(query="Hulk")) == 2


def test_tenant_visibility_unchanged(tmp_path):
    store = SOCEventStore(str(tmp_path / "t.db"))
    store.append_event(_event(1, owner_user_id=1))
    store.append_event(_event(2, owner_user_id=2))
    store.append_event(_event(3, owner_user_id=None, destination_ip="10.9.9.9"))
    assert {h["event_id"] for h in store.search_for_tenant(user_id=1, protected_ips=["10.0.0.1"])} == {"ev-1"}
    assert {h["event_id"] for h in store.search_for_tenant(user_id=3, protected_ips=["10.9.9.9"])} == {"ev-3"}
