"""Incident lifecycle: idle resolution, lifetime split, migration, prune order."""
from __future__ import annotations

import sqlite3

import pytest

from incident_manager import IncidentManager


class Clock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def _ingest(mgr, src="203.0.113.5", attack="DoS", dst="10.0.0.2", ts=None, severity="HIGH"):
    return mgr.ingest_detection(
        source_ip=src, attack_type=attack, destination_ip=dst, protocol=6,
        destination_port=80, severity=severity, timestamp=ts,
    )


def test_continuous_activity_stays_one_incident():
    clock = Clock()
    mgr = IncidentManager(idle_seconds=900, max_lifetime_seconds=3600, clock=clock)
    first, created = _ingest(mgr, ts=clock.t)
    assert created
    for step in range(1, 10):  # every 5 minutes: never idle, under the lifetime cap
        again, created = _ingest(mgr, ts=clock.t + step * 300)
        assert not created and again.incident_id == first.incident_id
    assert first.packet_count == 10


def test_idle_incident_is_resolved_by_timer_tick():
    clock = Clock()
    mgr = IncidentManager(idle_seconds=900, clock=clock)
    inc, _ = _ingest(mgr, ts=clock.t)
    assert mgr.resolve_idle(now=clock.t + 899) == []
    assert mgr.resolve_idle(now=clock.t + 901) == [inc.incident_id]
    got = mgr.get(inc.incident_id)
    assert got["status"] == "RESOLVED" and got["resolution"] == "idle"
    assert mgr.list_active() == []


def test_activity_after_resolve_opens_new_incident():
    clock = Clock()
    mgr = IncidentManager(idle_seconds=900, clock=clock)
    old, _ = _ingest(mgr, ts=clock.t)
    mgr.resolve_idle(now=clock.t + 1000)
    new, created = _ingest(mgr, ts=clock.t + 1001)
    assert created and new.incident_id != old.incident_id
    assert mgr.get(old.incident_id)["status"] == "RESOLVED"


def test_manually_resolved_incident_is_not_reused():
    mgr = IncidentManager(idle_seconds=900)
    old, _ = _ingest(mgr)
    assert mgr.resolve(old.incident_id)["status"] == "RESOLVED"
    new, created = _ingest(mgr)
    assert created and new.incident_id != old.incident_id


def test_idle_gap_without_timer_still_opens_new_incident():
    mgr = IncidentManager(idle_seconds=900)
    old, _ = _ingest(mgr, ts=1000.0)
    new, created = _ingest(mgr, ts=1000.0 + 901)
    assert created and new.incident_id != old.incident_id
    assert mgr.get(old.incident_id)["status"] == "RESOLVED"


def test_lifetime_cap_splits_and_links_incidents():
    mgr = IncidentManager(idle_seconds=900, max_lifetime_seconds=3600)
    first, _ = _ingest(mgr, ts=0.0)
    t = 0.0
    while t < 3600:
        t += 600
        _ingest(mgr, ts=t)  # keeps it busy: never idle
    second, created = _ingest(mgr, ts=3601.0 + 1)
    assert created
    assert second.previous_incident_id == first.incident_id
    old = mgr.get(first.incident_id)
    assert old["status"] == "RESOLVED" and old["resolution"] == "max_lifetime"


def test_reopen_and_idle_uses_reopen_time():
    clock = Clock()
    mgr = IncidentManager(idle_seconds=900, clock=clock)
    inc, _ = _ingest(mgr, ts=clock.t)
    mgr.resolve(inc.incident_id)
    clock.t += 5000
    reopened, err = mgr.reopen(inc.incident_id)
    assert err is None and reopened["status"] == "ACTIVE"
    assert mgr.resolve_idle(now=clock.t + 10) == []  # not immediately re-resolved
    again, created = _ingest(mgr, ts=clock.t + 20)
    assert not created and again.incident_id == inc.incident_id


def test_reopen_refused_when_fingerprint_already_active():
    mgr = IncidentManager(idle_seconds=900)
    old, _ = _ingest(mgr)
    mgr.resolve(old.incident_id)
    _ingest(mgr)  # a new ACTIVE incident for the same fingerprint
    incident, err = mgr.reopen(old.incident_id)
    assert incident is None and "already active" in err


def test_prune_removes_oldest_resolved_never_active():
    mgr = IncidentManager(idle_seconds=900, max_incidents=3)
    a, _ = _ingest(mgr, src="1.1.1.1", ts=10.0)
    b, _ = _ingest(mgr, src="1.1.1.2", ts=20.0)
    mgr.resolve(a.incident_id)
    mgr.resolve(b.incident_id)
    c, _ = _ingest(mgr, src="1.1.1.3", ts=30.0)
    d, _ = _ingest(mgr, src="1.1.1.4", ts=40.0)  # 4 > cap: oldest RESOLVED (a) goes
    assert mgr.get(a.incident_id) is None
    assert mgr.get(b.incident_id) is not None
    e, _ = _ingest(mgr, src="1.1.1.5", ts=50.0)  # b goes next
    assert mgr.get(b.incident_id) is None
    f, _ = _ingest(mgr, src="1.1.1.6", ts=60.0)  # only ACTIVE left: nothing is pruned
    for inc in (c, d, e, f):
        assert mgr.get(inc.incident_id)["status"] == "ACTIVE"


def test_list_incidents_filters_and_orders():
    mgr = IncidentManager(idle_seconds=900)
    a, _ = _ingest(mgr, src="1.1.1.1", ts=100.0)
    b, _ = _ingest(mgr, src="1.1.1.2", ts=200.0)
    c, _ = _ingest(mgr, src="1.1.1.3", ts=300.0)
    mgr.resolve(b.incident_id)
    assert [i["incident_id"] for i in mgr.list_incidents("active")] == [c.incident_id, a.incident_id]
    assert [i["incident_id"] for i in mgr.list_incidents("resolved")] == [b.incident_id]
    assert len(mgr.list_incidents("all")) == 3
    assert [i["incident_id"] for i in mgr.list_incidents("all", since=150.0)] == [c.incident_id, b.incident_id]
    assert len(mgr.list_incidents("all", limit=1)) == 1
    with pytest.raises(ValueError):
        mgr.list_incidents("bogus")


def test_list_active_shape_unchanged():
    mgr = IncidentManager()
    _ingest(mgr)
    (item,) = mgr.list_active()
    for key in ("incident_id", "source_ip", "attack_type", "first_seen", "last_seen", "severity",
                "risk_score", "ai_confidence", "packet_count", "flow_count", "status",
                "policy_action", "firewall_status", "detection_methods", "destination_ip",
                "protocol", "destination_port", "alert_sent", "alert_sent_severity",
                "anomaly_score", "detection_method", "protected_ip"):
        assert key in item
    assert isinstance(item["detection_methods"], list)


def test_archive_resolved_deletes_only_old_resolved(tmp_path):
    db = str(tmp_path / "inc.db")
    mgr = IncidentManager(idle_seconds=900, db_path=db)
    day = 86400.0
    now = 100 * day
    old, _ = _ingest(mgr, src="1.1.1.1", ts=now - 10 * day)
    recent, _ = _ingest(mgr, src="1.1.1.2", ts=now - 1 * day)
    active, _ = _ingest(mgr, src="1.1.1.3", ts=now - 9 * day)
    mgr.resolve(old.incident_id)
    mgr.resolve(recent.incident_id)
    assert mgr.archive_resolved(7, now=now) == 1
    assert mgr.get(old.incident_id) is None
    assert mgr.get(recent.incident_id) is not None
    assert mgr.get(active.incident_id)["status"] == "ACTIVE"
    with sqlite3.connect(db) as conn:
        ids = {r[0] for r in conn.execute("SELECT incident_id FROM incidents")}
    assert old.incident_id not in ids and recent.incident_id in ids


def _legacy_db(path, rows):
    """An incidents.db exactly as the previous version created it."""
    with sqlite3.connect(path) as conn:
        conn.execute(
            """CREATE TABLE incidents (incident_id TEXT PRIMARY KEY, source_ip TEXT NOT NULL,
            attack_type TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
            severity TEXT NOT NULL, risk_score REAL, ai_confidence REAL, packet_count INTEGER NOT NULL,
            flow_count INTEGER NOT NULL, status TEXT NOT NULL, policy_action TEXT, firewall_status TEXT,
            detection_methods_json TEXT NOT NULL, destination_ip TEXT, protocol TEXT,
            destination_port INTEGER, alert_sent INTEGER NOT NULL, alert_sent_severity TEXT,
            anomaly_score REAL, detection_method TEXT, protected_ip TEXT)"""
        )
        for incident_id, src, last_seen in rows:
            conn.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (incident_id, src, "DoS", last_seen - 5, last_seen, "MEDIUM", 50.0, 0.5, 3, 1,
                 "ACTIVE", "NOTIFY", "NOT_BLOCKED", "[]", "10.0.0.2", "6", 80, 0, None, None,
                 "none", "10.0.0.2"),
            )


def test_startup_migration_resolves_stale_active_and_persists(tmp_path):
    db = str(tmp_path / "legacy.db")
    now = 1_000_000.0
    _legacy_db(db, [
        ("INC-STALE", "1.1.1.1", now - 2000),     # idle > 900 s -> RESOLVED
        ("INC-FRESH", "1.1.1.2", now - 100),      # still active
        ("INC-DUP-OLD", "1.1.1.2", now - 300),    # same fingerprint as FRESH, older -> superseded
    ])
    mgr = IncidentManager(idle_seconds=900, db_path=db, clock=Clock(now))
    assert mgr.get("INC-STALE")["status"] == "RESOLVED"
    assert mgr.get("INC-STALE")["resolution"] == "startup_migration"
    assert mgr.get("INC-DUP-OLD")["resolution"] == "superseded"
    assert [i["incident_id"] for i in mgr.list_active()] == ["INC-FRESH"]
    # new detections continue the NEWEST active duplicate
    inc, created = _ingest(mgr, src="1.1.1.2", ts=now)
    assert not created and inc.incident_id == "INC-FRESH"
    with sqlite3.connect(db) as conn:
        status = dict(conn.execute("SELECT incident_id, status FROM incidents"))
    assert status == {"INC-STALE": "RESOLVED", "INC-FRESH": "ACTIVE", "INC-DUP-OLD": "RESOLVED"}
    # and a restart keeps them resolved
    again = IncidentManager(idle_seconds=900, db_path=db, clock=Clock(now))
    assert [i["incident_id"] for i in again.list_active()] == ["INC-FRESH"]


def test_write_behind_flush_persists_counter_updates(tmp_path):
    db = str(tmp_path / "wb.db")
    mgr = IncidentManager(idle_seconds=900, db_path=db)
    inc, _ = _ingest(mgr, ts=10.0)
    for t in range(11, 20):
        _ingest(mgr, ts=float(t))
    assert mgr.flush() == 1
    with sqlite3.connect(db) as conn:
        (count,) = conn.execute("SELECT packet_count FROM incidents WHERE incident_id=?",
                                (inc.incident_id,)).fetchone()
    assert count == 10


def test_lifecycle_timer_resolves_in_background():
    import time as _time
    clock = Clock()
    mgr = IncidentManager(idle_seconds=900, clock=clock)
    inc, _ = _ingest(mgr, ts=clock.t)
    clock.t += 1000
    mgr.start_lifecycle(interval=0.01, flush_interval=0.01)
    try:
        deadline = _time.time() + 3
        while _time.time() < deadline and mgr.get(inc.incident_id)["status"] == "ACTIVE":
            _time.sleep(0.02)
    finally:
        mgr.stop_lifecycle()
    assert mgr.get(inc.incident_id)["status"] == "RESOLVED"


def test_block_alert_claimed_once():
    mgr = IncidentManager()
    inc, _ = _ingest(mgr)
    assert mgr.claim_block_alert(inc.incident_id) is True
    assert mgr.claim_block_alert(inc.incident_id) is False


def test_packet_path_does_no_sqlite_io(tmp_path, monkeypatch):
    mgr = IncidentManager(idle_seconds=900, max_incidents=2, db_path=str(tmp_path / "io.db"))

    def no_io():
        raise AssertionError("SQLite opened on the packet path")

    monkeypatch.setattr(mgr, "_connect", no_io)
    for i in range(5):  # new incidents, updates, idle split, pruning
        inc, _ = _ingest(mgr, src=f"1.1.1.{i}", ts=10.0 * i)
        mgr.update_outcome(inc.incident_id, firewall_status="DRY_RUN", policy_action="BLOCK")
        mgr.claim_block_alert(inc.incident_id)
    _ingest(mgr, src="1.1.1.4", ts=5000.0)


def test_flush_writes_latest_state_and_deletes(tmp_path):
    db = str(tmp_path / "f.db")
    mgr = IncidentManager(idle_seconds=900, db_path=db)
    inc, _ = _ingest(mgr, ts=1.0)
    mgr.update_outcome(inc.incident_id, firewall_status="BLOCKED")
    mgr.resolve(inc.incident_id)  # flushes
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT status, firewall_status FROM incidents").fetchone() == ("RESOLVED", "BLOCKED")
    mgr.archive_resolved(0, now=10 ** 9)
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone() == (0,)


def test_pending_never_overwrites_final_firewall_result():
    mgr = IncidentManager()
    inc, _ = _ingest(mgr)
    mgr.update_outcome(inc.incident_id, firewall_status="BLOCKED")
    mgr.update_outcome(inc.incident_id, firewall_status="PENDING")
    assert mgr.get(inc.incident_id)["firewall_status"] == "BLOCKED"
    mgr.update_outcome(inc.incident_id, firewall_status="EXPIRED")
    assert mgr.get(inc.incident_id)["firewall_status"] == "EXPIRED"


def test_unknown_status_is_rejected():
    mgr = IncidentManager()
    inc, _ = _ingest(mgr)
    with pytest.raises(ValueError):
        mgr.update_outcome(inc.incident_id, status="EXPLODED")


def test_corrupt_persisted_row_is_skipped(tmp_path):
    db = str(tmp_path / "corrupt.db")
    _legacy_db(db, [("INC-GOOD", "1.1.1.1", 1_000_000.0 - 10), ("INC-BAD", "1.1.1.2", 1_000_000.0 - 20)])
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE incidents SET detection_methods_json='{not json' WHERE incident_id='INC-BAD'")
    mgr = IncidentManager(idle_seconds=900, db_path=db, clock=Clock(1_000_000.0))
    assert mgr.get("INC-GOOD") is not None and mgr.get("INC-BAD") is None
