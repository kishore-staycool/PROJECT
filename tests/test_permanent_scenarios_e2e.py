"""Task 3 scenarios through the REAL pipeline (detect -> risk -> incident -> policy -> firewall).

dos-repeat, dos-severe and mode-switch from tools/attack_scenarios.py. detect.py
and the policy see the scenario clock; the firewall runs a fake netsh (no
subprocess), so firewall status and block times can be asserted.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import attack_scenarios as sc  # noqa: E402
from tests.test_firewall import FakeNetsh, _wait  # noqa: E402
from tests.test_response_matrix_e2e import _Registry  # noqa: E402


@pytest.fixture()
def run_scenario(monkeypatch, tmp_path):
    import app
    import detect
    import policy_engine
    from firewall import FirewallManager
    from incident_manager import IncidentManager

    def refuse(*a, **k):
        raise AssertionError(f"subprocess must not run in this test: {a[:1]}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    clock = SimpleNamespace(t=time.time())
    monkeypatch.setattr(detect, "classify", lambda packet: detect._classify_at(packet, clock.t))
    monkeypatch.setattr(policy_engine, "time", SimpleNamespace(time=lambda: clock.t, sleep=time.sleep))
    detect.reset_state()
    policy_engine.reset_escalation()

    netsh = FakeNetsh()
    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), runner=netsh,
                         local_ips=lambda: {sc.PROTECTED, "127.0.0.1"}, system_ips=lambda: set(),
                         is_elevated=lambda: True, sweep_interval=0.05)
    fw.add_listener(app.on_firewall_change)
    fw.start()
    incidents = IncidentManager(idle_seconds=900)
    snapshots = []
    monkeypatch.setattr(app, "firewall_manager", fw)
    monkeypatch.setattr(app, "incident_manager", incidents)
    monkeypatch.setattr(app.ids_app, "endpoint_registry", _Registry())
    monkeypatch.setattr(app.ids_app, "capture_observed_packet", lambda *a, **k: [])
    monkeypatch.setattr(app.ids_app, "_ddos_targets", {})
    monkeypatch.setattr(app.ids_app, "_flood_sources", {})
    monkeypatch.setattr(app, "get_local_ips_cached", lambda *a, **k: {sc.PROTECTED, "127.0.0.1"})
    monkeypatch.setattr(app.ids_app, "dispatch_alert", lambda *a, **k: None)

    def switch_to_enforce():
        snapshots.append(("before-switch", [dict(b) for b in fw.list_blocks()]))
        fw.mode = "enforce"

    actions = {"switch-to-enforce": switch_to_enforce}

    def run(name, between=None):
        settings = sc.SCENARIO_SETTINGS.get(name, {})
        if "permanent_risk_score" in settings:
            monkeypatch.setitem(policy_engine.PERMANENT_TIERS, "risk_score", settings["permanent_risk_score"])
        start = clock.t
        previous = 0.0
        for offset, packet in sc.build(name):
            if between and previous < between[0] <= offset:
                between[1]()
            previous = offset
            clock.t = start + offset
            if isinstance(packet, tuple):
                actions[packet[1]]()
            else:
                app.ids_app.process_packet(packet)
        return SimpleNamespace(incidents=incidents.list_incidents("all"), fw=fw, netsh=netsh,
                               snapshots=snapshots)

    yield run
    fw.shutdown(timeout=2)
    detect.reset_state()
    policy_engine.reset_escalation()


def _dos_blocks(result):
    return [b for b in result.fw.list_blocks() if b["ip"] == sc.ATTACKER]


def test_dos_repeat_second_flood_is_permanent(run_scenario):
    seen = {}

    def after_first_flood():
        (block,) = [b for b in _dos_blocks(SimpleNamespace(fw=fw_holder["fw"])) if b["active"]]
        seen["first"] = dict(block)

    fw_holder = {}
    import app
    fw_holder["fw"] = app.firewall_manager
    # gap starts right after the first 10 s flood
    result = run_scenario("dos-repeat", between=(150.0, after_first_flood))
    first = seen["first"]
    assert first["permanent"] is False and first["status"] == "DRY_RUN"
    assert first["duration_seconds"] == 3600 and first["expires_at"] > first["blocked_at"] + 3590
    (block,) = [b for b in _dos_blocks(result) if b["active"]]
    assert block["permanent"] is True and block["expires_at"] is None and block["remaining_seconds"] is None
    assert block["block_id"] == first["block_id"]  # the same record, upgraded in place
    assert block["reason"].startswith("Repeat offender: 2nd DoS in 24 h")
    incident = max((i for i in result.incidents if i["attack_type"] == "DoS"), key=lambda i: i["last_seen"])
    assert incident["permanent"] is True and incident["expires_at"] is None
    assert incident["block_reason"].startswith("Repeat offender: 2nd DoS in 24 h")


def test_dos_severe_is_permanent_at_first_offence(run_scenario):
    result = run_scenario("dos-severe")
    (block,) = [b for b in _dos_blocks(result) if b["active"]]
    assert block["permanent"] is True and block["reason"].startswith("Severe DoS: risk 9")
    assert block["blocked_at"] and block["expires_at"] is None


def test_mode_switch_turns_stale_dry_run_into_real_block(run_scenario):
    result = run_scenario("mode-switch")
    (label, before), = result.snapshots
    (dry,) = [b for b in before if b["ip"] == sc.ATTACKER and b["active"]]
    assert dry["status"] == "DRY_RUN" and dry["mode"] == "dry_run"
    assert _wait(lambda: _dos_blocks(result)[0]["status"] == "BLOCKED")
    (block,) = _dos_blocks(result)
    assert block["mode"] == "enforce" and block["block_id"] == dry["block_id"] and not block["permanent"]
    adds = [c for c in result.netsh.calls if c[3] == "add"]
    assert len(adds) == 1 and f"remoteip={sc.ATTACKER}" in adds[0] and "dir=in" in adds[0]
    assert block["duration_seconds"] == 3600 and block["expires_at"] > block["blocked_at"] + 3590
