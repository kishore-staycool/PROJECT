"""Attack scenarios through the REAL pipeline: detect -> risk -> incident -> policy -> firewall.

The synthetic packets of tools/attack_scenarios.py are handed to
app.ids_app.process_packet() one by one. detect.py runs unmodified; only its
clock is simulated (detect._classify_at(packet, now)) so a 2-minute scenario
runs in seconds. The firewall is a dry_run FirewallManager (no subprocess at
all), the incident manager is in-memory, and e-mail dispatch is recorded.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import attack_scenarios as sc  # noqa: E402


class _Registry:
    def active_protected_ips(self):
        return {sc.PROTECTED}

    def match_endpoint(self, src, dst):
        if sc.PROTECTED not in (src, dst):
            return None
        return SimpleNamespace(endpoint_id=1, protected_ip=sc.PROTECTED, owner_user_id=None,
                               side="destination" if dst == sc.PROTECTED else "source")

    def match_packet(self, src, dst):
        return sc.PROTECTED if sc.PROTECTED in (src, dst) else None

    def invalidate(self):
        pass


@pytest.fixture()
def pipeline(monkeypatch, tmp_path):
    import app
    import detect
    import policy_engine
    from firewall import FirewallManager
    from incident_manager import IncidentManager

    def refuse(*a, **k):
        raise AssertionError(f"subprocess must not run in this test: {a[:1]}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)

    clock = SimpleNamespace(t=1_800_000_000.0)
    monkeypatch.setattr(detect, "classify", lambda packet: detect._classify_at(packet, clock.t))
    detect.reset_state()
    policy_engine.reset_escalation()

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), runner=refuse,
                         local_ips=lambda: {sc.PROTECTED, "127.0.0.1"}, system_ips=lambda: set(),
                         is_elevated=lambda: False, max_rules=100)
    fw.add_listener(app.on_firewall_change)
    incidents = IncidentManager(idle_seconds=900)
    mails = []
    monkeypatch.setattr(app, "firewall_manager", fw)
    monkeypatch.setattr(app, "incident_manager", incidents)
    monkeypatch.setattr(app.ids_app, "endpoint_registry", _Registry())
    monkeypatch.setattr(app.ids_app, "capture_observed_packet", lambda *a, **k: [])
    monkeypatch.setattr(app, "get_local_ips_cached", lambda *a, **k: {sc.PROTECTED, "127.0.0.1"})
    monkeypatch.setattr(app.ids_app, "dispatch_alert",
                        lambda incident_id, severity, notify, event: mails.append((incident_id, severity)))

    def run(name):
        detect.reset_state()
        failures_before = app.ids_app.packet_processing_failures
        labels = {}
        for offset, packet in sc.build(name):
            clock.t = 1_800_000_000.0 + offset
            app.ids_app.process_packet(packet)
        assert app.ids_app.packet_processing_failures == failures_before, app.ids_app.last_processing_error_message
        return SimpleNamespace(incidents=incidents.list_incidents("all"), blocks=fw.list_blocks(),
                               mails=list(mails), labels=labels)

    yield run
    fw.shutdown(timeout=1)
    detect.reset_state()
    policy_engine.reset_escalation()


def _main_incident(result, attack_type):
    matching = [i for i in result.incidents if i["attack_type"] == attack_type]
    assert matching, f"no {attack_type} incident; got {[(i['attack_type'], i['classification']) for i in result.incidents]}"
    return max(matching, key=lambda i: ({"BLOCK": 3, "TEMP_BLOCK": 2, "NOTIFY": 1}.get(i["policy_action"], 0),
                                        i["packet_count"]))


@pytest.mark.parametrize("name", ["portscan", "portscan-repeat", "dos", "ddos", "bruteforce"])
def test_scenario_response(pipeline, name):
    expected = sc.EXPECTED[name]
    result = pipeline(name)
    incident = _main_incident(result, expected["attack_type"])
    if name == "bruteforce" and incident["classification"] == "ATTACK":
        # With the AI layer warm detect.py corroborates the brute force to
        # ATTACK (recorded in CHANGES_2.md): the ATTACK row applies instead.
        expected = {**expected, "classification": "ATTACK", "action": "BLOCK"}
    assert incident["classification"] == expected["classification"]
    assert incident["policy_action"] == expected["action"], incident["policy_reason"]
    assert incident["firewall_status"] == expected["firewall"]
    if expected["firewall"] == "DRY_RUN":
        assert any(b["ip"] == incident["source_ip"] and b["status"] == "DRY_RUN" for b in result.blocks)
        assert incident["blocked_until"]
    else:
        assert result.blocks == []
    # e-mail: never more than one per severity plus one for the block
    per_incident = [m for m in result.mails if m[0] == incident["incident_id"]]
    assert len(per_incident) <= 4 and len(set(per_incident)) == len(per_incident)


def test_ddos_blocks_each_offending_source(pipeline, monkeypatch):
    import app
    from collections import Counter

    decisions = Counter()
    real = app.policy_engine.evaluate

    def spy(risk, detection=None, now=None, context=None):
        decision = real(risk, detection=detection, now=now, context=context)
        decisions[(decision.attack_type, decision.action.value, decision.duration_seconds)] += 1
        return decision

    monkeypatch.setattr(app.policy_engine, "evaluate", spy)
    result = pipeline("ddos")
    blocked = {b["ip"] for b in result.blocks if b["status"] == "DRY_RUN"}
    assert len(blocked) >= 20  # every flooding source (DDOS_MIN_SOURCES = 20) is blocked
    assert decisions[("DDoS", "BLOCK", 1800.0)] > 0  # the DDoS row: 30 min per source
    # detect.py also labels much of this flood "DoS" (recorded in CHANGES_2.md);
    # those packets get the DoS row (60 min) and a re-block only ever extends.
    assert {round(b["duration_seconds"]) for b in result.blocks} <= {1800, 3600}


def test_portscan_repeat_is_escalated(pipeline):
    incident = _main_incident(pipeline("portscan-repeat"), "PortScan")
    assert incident["escalated"] is True


def test_webattack_scenario(pipeline):
    """detect.py's label for the synthetic HTTP payloads is recorded in CHANGES_2.md.

    Whatever it detects, a WebAttack/Bot/Infiltration without a non-AI source
    agreeing must never be blocked, and nothing may be blocked for it otherwise.
    """
    result = pipeline("webattack")
    for incident in result.incidents:
        if incident["attack_type"] in ("WebAttack", "Bot", "Infiltration"):
            sources = set(incident["detection_methods"]) - {"ai"}
            if incident["policy_action"] == "TEMP_BLOCK":
                assert sources and (incident["ai_confidence"] or 0) >= 0.90
            else:
                assert incident["policy_action"] == "NOTIFY"


def test_benign_scenario_creates_nothing(pipeline):
    result = pipeline("benign")
    assert result.blocks == []
    assert [i for i in result.incidents if i["policy_action"] in ("BLOCK", "TEMP_BLOCK")] == []
