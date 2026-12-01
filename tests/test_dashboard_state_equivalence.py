"""P18: the copy-free dashboard_state readers must return exactly what the
previous implementation returned. The reference functions below are verbatim
copies of the pre-optimisation code (commit 6389209)."""
from __future__ import annotations

import random

import pytest

import dashboard_state as ds


# ---- reference (old) implementation ---------------------------------------
def _old_copy_filtered(items, protected_ips, limit):
    output = [dict(item) for item in items if ds._matches_protected(item, protected_ips)]
    output.sort(key=lambda row: float(row.get("timestamp") or 0.0), reverse=True)
    return output[: max(1, min(int(limit), 2000))]


def _old_snapshot(protected_ips=None):
    with ds._LOCK:
        traffic = [dict(x) for x in ds._live_traffic if ds._matches_protected(x, protected_ips)]
        detections = [dict(x) for x in ds._detections if ds._matches_protected(x, protected_ips)]
        incidents = [dict(x) for x in ds._incidents if ds._matches_protected(x, protected_ips)]
        blocks = [dict(x) for x in ds._firewall_blocks if ds._matches_protected(x, protected_ips)]
        recon_events = [dict(x) for x in ds._reconnaissance.values() if ds._matches_protected(x, protected_ips)]
    recon_events.sort(key=lambda row: float(row.get("timestamp") or 0.0), reverse=True)
    attack_count = sum(1 for x in detections if x.get("is_attack"))
    normal_count = sum(1 for x in traffic if ds._classification_of(x) == "NORMAL")
    recon_packets = sum(1 for x in traffic if ds._classification_of(x) == "RECONNAISSANCE")
    total = len(traffic)
    normal_pct = round((normal_count / total) * 100, 2) if total else 0.0
    return {
        "total_packets": total, "total_attacks": attack_count, "normal_traffic_pct": normal_pct,
        "active_incidents": incidents, "active_blocks": blocks, "traffic_records": total,
        "detection_records": len(detections), "total_reconnaissance": len(recon_events),
        "reconnaissance_packets": recon_packets, "reconnaissance_events": recon_events[:50],
    }


IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "203.0.113.9", "198.51.100.7"]


@pytest.fixture()
def populated():
    ds.clear_dashboard_state()
    ds._reconnaissance.clear()
    rng = random.Random(7)
    base = 1_700_000_000.0
    for n in range(2600):  # overflows the 2000-entry traffic deque
        ts = None if n % 97 == 0 else base + rng.choice([n, n, n - 3, 5])  # duplicates + out-of-order + None
        src, dst = rng.sample(IPS, 2)
        kind = rng.choice(["NORMAL", "NORMAL", "ATTACK", "RECONNAISSANCE", None])
        ds.record_live_traffic({
            "timestamp": ts, "source_ip": src, "destination_ip": dst, "source_port": rng.randint(1, 65535),
            "destination_port": 443, "protocol": rng.choice(["TCP", "UDP"]),
            "protected_ip": rng.choice([dst, None]), "classification": kind,
            "is_attack": kind == "ATTACK", "severity": rng.choice(["NORMAL", "LOW", "HIGH"]),
        })
        if n % 3 == 0:
            ds.record_detection({"timestamp": ts, "src_ip": src, "dst_ip": dst, "is_attack": rng.random() < 0.4,
                                 "classification": kind})
        if n % 5 == 0:
            ds.record_risk_entry(source_ip=src, destination_ip=dst, risk_score=rng.random() * 100,
                                 risk_level="HIGH", protected_ip=dst, timestamp=ts)
        if n % 11 == 0:
            ds.record_block({"src_ip": src, "dst_ip": dst, "protected_ip": dst}, {"action": "BLOCK"})
        if n % 13 == 0:
            ds.record_incident({"incident_id": f"INC-{n % 40}", "source_ip": src, "destination_ip": dst,
                                "protected_ip": dst, "last_seen": ts})
        if n % 7 == 0:
            ds.record_reconnaissance({"alert_id": f"A{n % 60}", "src_ip": src, "dst_ip": dst,
                                      "protected_ip": dst, "timestamp": ts, "severity": "SUSPICIOUS"})
    yield
    ds.clear_dashboard_state()
    ds._reconnaissance.clear()


SCOPES = [None, set(), {"10.0.0.1"}, ["10.0.0.2", "198.51.100.7"], ("203.0.113.9",), {"192.0.2.1"}]


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("limit", [1, 50, 250, 500, 5000])
def test_readers_identical(populated, scope, limit):
    with ds._LOCK:
        assert ds.get_live_traffic(limit, protected_ips=scope) == _old_copy_filtered(ds._live_traffic, scope, limit)
        assert ds.get_risk_history(limit, protected_ips=scope) == _old_copy_filtered(ds._risk_history, scope, limit)
        assert ds.get_firewall_blocks(protected_ips=scope, limit=limit) == _old_copy_filtered(ds._firewall_blocks, scope, limit)
        assert ds.get_reconnaissance_events(protected_ips=scope, limit=limit) == _old_copy_filtered(
            ds._reconnaissance.values(), scope, limit)


@pytest.mark.parametrize("scope", SCOPES)
def test_snapshot_identical(populated, scope):
    snap = ds.get_dashboard_snapshot(protected_ips=scope)
    # P19 (task 4) added lifetime counters; every task 1 key is unchanged.
    assert {k: v for k, v in snap.items() if k not in ("lifetime_packets", "lifetime_attacks", "window_size")}         == _old_snapshot(scope)


def test_returned_rows_are_copies(populated):
    rows = ds.get_live_traffic(5)
    rows[0]["source_ip"] = "mutated"
    assert ds.get_live_traffic(5)[0]["source_ip"] != "mutated"
    snap = ds.get_dashboard_snapshot()
    if snap["reconnaissance_events"]:
        snap["reconnaissance_events"][0]["attack_type"] = "mutated"
        assert ds.get_dashboard_snapshot()["reconnaissance_events"][0]["attack_type"] != "mutated"
