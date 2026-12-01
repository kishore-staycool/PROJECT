"""Task 4 / Problem 3: no incident / alert / e-mail storm from an already-blocked source.

Packets keep arriving after a block (the firewall drops them, it cannot stop
the attacker transmitting). Only incident/alert creation is suppressed while
the block is ACTIVE (BLOCKED, PENDING, PERMANENT); Live Traffic still counts.
Fake netsh only; detect.classify is replaced by a fixed verdict.
"""
from __future__ import annotations

import subprocess
from collections import OrderedDict
from types import SimpleNamespace

import pytest

from tests.test_firewall import FakeNetsh, _wait

ATTACKER = "192.168.56.101"
PROTECTED = "10.250.0.10"


class _Registry:
    def active_protected_ips(self):
        return {PROTECTED}

    def match_endpoint(self, src, dst):
        if PROTECTED not in (src, dst):
            return None
        return SimpleNamespace(endpoint_id=1, protected_ip=PROTECTED, owner_user_id=None,
                               side="destination" if dst == PROTECTED else "source")

    def match_packet(self, src, dst):
        return PROTECTED if PROTECTED in (src, dst) else None


def _verdict(src=ATTACKER, **kw):
    from detect import DetectionResult

    base = dict(src_ip=src, dst_ip=PROTECTED, src_port=40000, dst_port=80, protocol=6, attack_type="DoS",
                is_attack=True, ai_score=0.3, anomaly_score=0.1, rule_score=0.9, detection_method="rule",
                detected_by={"rule"}, severity="ATTACK", risk_score=0.85, classification="ATTACK", new_alert=True)
    base.update(kw)
    return DetectionResult(**base)


def _packet(src=ATTACKER, sport=40000):
    from scapy.layers.inet import IP, TCP

    return IP(src=src, dst=PROTECTED) / TCP(sport=sport, dport=80, flags="S")


@pytest.fixture()
def storm(monkeypatch, tmp_path):
    import app
    import detect
    import policy_engine
    from firewall import FirewallManager
    from incident_manager import IncidentManager

    def refuse(*a, **k):
        raise AssertionError("no real subprocess in this test")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    policy_engine.reset_escalation()
    made = []

    def make(mode="enforce"):
        netsh = FakeNetsh()
        fw = FirewallManager(mode=mode, db_path=str(tmp_path / f"{mode}.db"), runner=netsh,
                             local_ips=lambda: {PROTECTED, "127.0.0.1"}, system_ips=lambda: set(),
                             is_elevated=lambda: True, sweep_interval=0.05)
        fw.add_listener(app.on_firewall_change)
        fw.start(discover=False)
        incidents = IncidentManager(idle_seconds=900)
        mails, live = [], []
        verdict = {"v": _verdict()}
        monkeypatch.setattr(app, "firewall_manager", fw)
        monkeypatch.setattr(app, "incident_manager", incidents)
        monkeypatch.setattr(app.ids_app, "endpoint_registry", _Registry())
        monkeypatch.setattr(app.ids_app, "capture_observed_packet", lambda *a, **k: [])
        monkeypatch.setattr(app.ids_app, "_flood_sources", {})
        monkeypatch.setattr(app.ids_app, "suppressed_total", 0)
        monkeypatch.setattr(app.ids_app, "_suppressed", OrderedDict())
        monkeypatch.setattr(app, "get_local_ips_cached", lambda *a, **k: {PROTECTED, "127.0.0.1"})
        monkeypatch.setattr(app, "record_live_traffic", lambda record: live.append(record))
        monkeypatch.setattr(detect, "classify", lambda packet: verdict["v"])

        def dispatch(incident_id, severity, notify, event):
            mails.append((incident_id, severity))
            incidents.mark_alert_sent(incident_id)

        monkeypatch.setattr(app.ids_app, "dispatch_alert", dispatch)

        def send(n=1, **kw):
            for _ in range(n):
                app.ids_app.process_packet(_packet(**kw))

        env = SimpleNamespace(app=app, fw=fw, netsh=netsh, incidents=incidents, mails=mails, live=live,
                              verdict=verdict, send=send)
        made.append(env)
        return env

    yield make
    for env in made:
        env.fw.shutdown(timeout=2)
    policy_engine.reset_escalation()


def _blocked(env, status="BLOCKED"):
    return _wait(lambda: env.fw.status_for(ATTACKER) == status, timeout=5)


def test_packets_from_actively_blocked_ip_create_no_incident_or_mail(storm):
    env = storm("enforce")
    env.send()
    assert _blocked(env)
    (incident,) = env.incidents.list_incidents("all")
    assert _wait(lambda: len(env.mails) == 1)
    assert env.mails == [(incident["incident_id"], "BLOCK")]
    before = env.incidents.get(incident["incident_id"])

    env.send(25)

    assert len(env.incidents.list_incidents("all")) == 1  # no new incident
    after = env.incidents.get(incident["incident_id"])
    assert after["packet_count"] == before["packet_count"] + 25  # quietly updated
    assert after["last_seen"] >= before["last_seen"]
    assert env.mails == [(incident["incident_id"], "BLOCK")]  # no new e-mail
    assert len(env.live) == 26  # Live Traffic keeps counting every packet
    assert env.app.ids_app.suppressed_total == 25
    (view,) = [env.app._block_view(b) for b in env.fw.list_blocks() if b["ip"] == ATTACKER]
    assert view["suppressed"] == 25


def test_permanent_block_also_suppresses(storm):
    env = storm("enforce")
    assert env.fw.block_ip(ATTACKER, 0, "manual permanent").permanent
    assert _blocked(env, "PERMANENT")
    env.send(3)
    assert env.incidents.list_incidents("all") == [] and env.mails == []
    assert env.app.ids_app.suppressed_total == 3


def test_pending_block_suppresses(storm):
    env = storm("enforce")
    env.netsh.delay = 0.5  # the worker is still applying the rule
    env.send()
    assert env.fw.status_for(ATTACKER) == "PENDING"
    env.send(4)
    assert len(env.incidents.list_incidents("all")) == 1 and env.app.ids_app.suppressed_total == 4


def test_unblocked_ip_resumes_normal_incident_creation(storm):
    env = storm("enforce")
    env.send()
    assert _blocked(env)
    (first,) = env.incidents.list_incidents("all")
    env.send(3)
    assert env.app.ids_app.suppressed_total == 3
    env.fw.unblock_ip(ATTACKER)
    assert _wait(lambda: env.fw.status_for(ATTACKER) is None)
    env.incidents.resolve(first["incident_id"])  # the operator closed the old incident
    env.send()
    assert len(env.incidents.list_incidents("all")) == 2  # a new incident: suppression lifted
    assert env.app.ids_app.suppressed_total == 3
    assert _blocked(env)  # blocked again, same offence (no quiet gap): still step 1
    (block,) = [b for b in env.fw.list_blocks() if b["active"]]
    assert block["duration_seconds"] == 3600


def test_expired_block_does_not_suppress(storm):
    env = storm("enforce")
    clock = {"t": 1_000_000.0}
    env.fw._clock = lambda: clock["t"]
    env.fw.block_ip(ATTACKER, 60, "short")
    assert _blocked(env)
    clock["t"] += 61  # expired, the sweeper has not closed it yet
    assert env.fw.status_for(ATTACKER) == "EXPIRED"
    env.send()
    assert len(env.incidents.list_incidents("all")) == 1 and env.app.ids_app.suppressed_total == 0


def test_dry_run_never_suppresses(storm):
    env = storm("dry_run")
    env.send()
    assert env.fw.status_for(ATTACKER) == "DRY_RUN"
    env.send(3)
    assert env.app.ids_app.suppressed_total == 0
    (incident,) = env.incidents.list_incidents("all")
    assert incident["packet_count"] == 4


def test_blocked_source_suppresses_high_risk_and_recon_events(storm):
    env = storm("enforce")
    env.fw.block_ip(ATTACKER, 3600, "earlier block")
    assert _blocked(env)
    env.verdict["v"] = _verdict(attack_type=None, suspected_attack_type="BruteForce", is_attack=False,
                                severity="HIGH_RISK", classification="NORMAL", risk_score=0.72, dst_port=22)
    env.send()
    env.verdict["v"] = _verdict(attack_type="PortScan", is_attack=False, severity="HIGH_RISK",
                                classification="RECONNAISSANCE", is_reconnaissance=True)
    env.send()
    assert env.incidents.list_incidents("all") == [] and env.mails == []
    assert env.app.ids_app.suppressed_total == 2


def test_status_for_states(tmp_path):
    from firewall import FirewallManager

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "s.db"), local_ips=lambda: set(),
                         system_ips=lambda: set())
    assert fw.status_for(None) is None and fw.status_for("not-an-ip") is None
    assert fw.status_for("203.0.113.9") is None
    fw.block_ip("203.0.113.9", 600, "x")
    assert fw.status_for("203.0.113.9") == "DRY_RUN"
    assert fw.active_block("203.0.113.9")["reason"] == "x"
    fw.shutdown(timeout=1)


def test_firewall_status_api_reports_suppressed(storm, monkeypatch):
    env = storm("enforce")
    env.send()
    assert _blocked(env)
    env.send(2)
    monkeypatch.setattr(env.app, "auth_user", lambda token: {"id": 1, "email": "a@b.c"})
    client = env.app.app.test_client()
    with client.session_transaction() as sess:
        sess["session_token"] = "x"
    resp = client.get("/api/firewall/status")
    assert resp.status_code == 200 and resp.get_json()["suppressed_already_blocked"] == 2
