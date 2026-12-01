"""Task 3 / Problem 3: pre-bucketed risk time series and its endpoint."""
from __future__ import annotations

import json
import time

import pytest

import dashboard_state as ds

NOW = 1_800_000_005.0  # 5 s into a 10 s bucket


@pytest.fixture(autouse=True)
def clean():
    ds.clear_dashboard_state()
    yield
    ds.clear_dashboard_state()


def _entry(t, score, attack="DoS", protected="10.0.0.5"):
    ds.record_risk_entry(source_ip="203.0.113.1", destination_ip=protected, protected_ip=protected,
                         risk_score=score, risk_level="HIGH", attack_type=attack, timestamp=t)


def test_bucket_boundaries_max_avg_count_and_empty_buckets():
    last = int(NOW // 10) * 10
    _entry(last, 40)
    _entry(last + 9.999, 80)          # same bucket as `last`
    _entry(last - 0.001, 60)          # previous bucket
    _entry(last - 10 * 89, 20)        # oldest bucket still in range
    _entry(last - 10 * 90, 99)        # just outside 15 min: ignored
    ts = ds.get_risk_timeseries("15m", now=NOW)
    assert ts["n"] == 90 and ts["step"] == 10 and ts["t0"] == last - 890
    assert ts["max"][-1] == 80 and ts["avg"][-1] == 60.0 and ts["count"][-1] == 2
    assert ts["max"][-2] == 60 and ts["count"][-2] == 1
    assert ts["max"][0] == 20
    assert ts["max"][1] is None and ts["avg"][1] is None and ts["count"][1] == 0
    assert ts["summary"]["peak"] == 80 and ts["summary"]["detections"] == 4


@pytest.mark.parametrize("name, n, step", [("15m", 90, 10), ("1h", 60, 60), ("24h", 288, 300)])
def test_ranges_and_resolutions(name, n, step):
    _entry(NOW - 1, 50)
    ts = ds.get_risk_timeseries(name, now=NOW)
    assert ts["n"] == n and ts["step"] == step and len(ts["max"]) == n and ts["max"][-1] == 50


def test_by_type_top_attack_and_other():
    for i, attack in enumerate(["DoS", "DoS", "PortScan", "A", "B", "C", "D", "E"]):
        _entry(NOW - 1, 50 + i, attack)
    ts = ds.get_risk_timeseries("15m", now=NOW)
    assert ts["top"][-1] == "DoS" and ts["summary"]["top_attack"] == "DoS"
    # top 5 by count, ties by name: DoS (2), then A, B, C, D (1 each); the rest is "Other"
    assert set(ts["by_type"]) == {"DoS", "A", "B", "C", "D", "Other"}
    assert sum(series[-1] for series in ts["by_type"].values()) == 8


def test_tenant_filtering():
    _entry(NOW - 1, 70, protected="10.0.0.5")
    _entry(NOW - 1, 90, protected="10.0.0.6")
    assert ds.get_risk_timeseries("15m", protected_ips={"10.0.0.5"}, now=NOW)["max"][-1] == 70
    assert ds.get_risk_timeseries("15m", protected_ips=set(), now=NOW)["summary"]["detections"] == 0
    assert ds.get_risk_timeseries("15m", now=NOW)["max"][-1] == 90


def test_markers_in_range_and_scoped():
    ds.record_firewall_marker("block", ip="203.0.113.1", attack_type="DoS", permanent=True,
                              duration_seconds=0, reason="Severe DoS: risk 97", protected_ip="10.0.0.5",
                              timestamp=NOW - 30)
    ds.record_firewall_marker("expire", ip="203.0.113.2", protected_ip="10.0.0.5", timestamp=NOW - 2000)
    ds.record_firewall_marker("unblock", ip="203.0.113.3", protected_ip="10.0.0.9", timestamp=NOW - 10)
    ts = ds.get_risk_timeseries("15m", protected_ips={"10.0.0.5"}, now=NOW)
    (marker,) = ts["markers"]
    assert marker["kind"] == "block" and marker["permanent"] and marker["duration_seconds"] is None
    assert "protected_ip" not in marker and ts["summary"]["blocks"] == 1


def test_response_is_small_and_cheap_under_load():
    for i in range(20000):  # a long flood over 24 h
        _entry(NOW - (i * 4.3) % 86400, (i * 7) % 100, ["DoS", "DDoS", "PortScan", "BruteForce"][i % 4])
    for i in range(500):
        ds.record_firewall_marker("block", ip=f"203.0.113.{i % 250}", protected_ip="10.0.0.5", timestamp=NOW - i)
    start = time.perf_counter()
    ts = ds.get_risk_timeseries("24h", protected_ips={"10.0.0.5"}, now=NOW)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert len(json.dumps(ts)) <= 30 * 1024
    assert elapsed_ms < 15, elapsed_ms


def test_unknown_range_rejected():
    with pytest.raises(ValueError):
        ds.get_risk_timeseries("7d")


# --- endpoint -------------------------------------------------------------------
def test_endpoint_thresholds_markers_cache(monkeypatch):
    import app
    from tests.test_incident_firewall_api import _FakeSniffer, _user_with_endpoint

    # never start capture from this test
    monkeypatch.setattr(app.ids_app, "sniffer_factory", _FakeSniffer)
    monkeypatch.setattr(app.ids_app, "reconcile_after_endpoint_change", lambda: None)
    client = app.app.test_client()
    ip = _user_with_endpoint(app, client, monkeypatch)
    now = time.time()
    _entry(now - 1, 88, protected=ip)
    ds.record_firewall_marker("block", ip="203.0.113.1", attack_type="DoS", duration_seconds=3600,
                              protected_ip=ip, timestamp=now - 1)
    body = client.get("/api/risk/timeseries?range=15m").get_json()
    import risk_engine
    # whatever IDPS_BLOCK_THRESHOLD / IDPS_CRITICAL_THRESHOLD say in this environment
    assert body["thresholds"] == {"medium": 50.0, "high": float(risk_engine._HIGH_THRESHOLD),
                                  "critical": float(risk_engine._CRITICAL_THRESHOLD)}
    assert body["max"][-1] == 88 and body["markers"][0]["duration_seconds"] == 3600
    _entry(now - 1, 99, protected=ip)
    assert client.get("/api/risk/timeseries?range=15m").get_json()["max"][-1] == 88  # cached 2 s
    assert client.get("/api/risk/timeseries?range=5y").status_code == 400
    assert app.app.test_client().get("/api/risk/timeseries").status_code == 401
