"""Escalation ladder (task 4), permanent blocks (task 3): offences, persistence, app wiring, e-mail."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

import policy_engine
from policy_engine import OffenceLog, PolicyActionType as A, evaluate
from risk_engine import RiskAssessment, RiskLevel

SRC = "192.168.56.101"


@pytest.fixture(autouse=True)
def fresh():
    policy_engine.reset_escalation()
    yield
    policy_engine.reset_escalation()


def risk(score=85.0):
    return RiskAssessment(risk_score=score, risk_level=RiskLevel.HIGH, threat_intel_score=0.5, behavior_score=0.5,
                          asset_criticality="MEDIUM", detection_method="rule", anomaly_score=0.1)


def det(attack="DoS", fusion=0.80, src=SRC):
    return SimpleNamespace(src_ip=src, dst_ip="192.168.56.1", attack_type=attack, suspected_attack_type=None,
                           classification="ATTACK", severity="ATTACK", detected_by={"rule"}, ai_score=0.2,
                           risk_score=fusion, is_legitimate_response=False)


def ev(*args, **kw):
    """evaluate() + what app.py does after an applied block: record a new offence."""
    d = evaluate(*args, **kw)
    if d is not None and d.new_offence:
        policy_engine.record_offence(d.attack_type, d.src_ip, now=kw.get("now"))
    return d


def test_first_dos_offence_is_step_1():
    d = evaluate(risk(), det(), now=0, context={"active_block": False})
    assert d.action is A.BLOCK and d.duration_seconds == 3600 and not d.permanent
    assert d.reason == "DoS (ATTACK): 1st offence, step 1/5 -- block 1 h" and not d.escalated


@pytest.mark.parametrize("engine_score, fusion, expected", [(95.0, 0.5, 95), (60.0, 0.97, 97)])
def test_severe_dos_is_permanent(engine_score, fusion, expected):
    d = evaluate(risk(engine_score), det(fusion=fusion), now=0, context={})
    assert d.permanent and d.duration_seconds == 0 and d.escalated
    assert d.reason.startswith(f"Severe DoS: risk {expected}")


def test_second_dos_offence_is_step_2():
    # first flood: many packets, one offence, step 1
    for t in range(0, 100, 5):
        d = ev(risk(), det(), now=t, context={})
        assert d.duration_seconds == 3600 and not d.permanent
    # a second flood after a quiet gap (> 120 s), even while still blocked
    d = ev(risk(), det(), now=300, context={"active_block": True})
    assert d.duration_seconds == 7200 and not d.permanent and d.escalated
    assert "2nd offence, step 2/5 -- block 2 h" in d.reason
    assert ev(risk(), det(), now=305, context={}).duration_seconds == 7200
    assert len(policy_engine.offence_log) == 1  # one source tracked
    assert policy_engine.offence_log.count("DoS", SRC, now=305, window=86400) == 2


def test_continuous_flood_is_one_offence():
    for t in range(0, 3600, 60):  # an hour, never quiet for 120 s
        assert ev(risk(), det(), now=t, context={}).duration_seconds == 3600


def test_offence_after_reset_period_restarts_ladder():
    ev(risk(), det(), now=0, context={})
    reset = policy_engine.PERMANENT_TIERS["reset_seconds"]
    assert reset == 30 * 86400
    assert ev(risk(), det(), now=reset - 10, context={}).duration_seconds == 7200  # within 30 days: step 2
    d = ev(risk(), det(), now=2 * reset + 60, context={})  # 30+ days with no offence
    assert d.duration_seconds == 3600 and "step 1/5" in d.reason


def test_ddos_is_never_permanent():
    for t in (0, 10, 20):
        policy_engine.record_offence("DDoS", SRC, now=t)
    d = evaluate(risk(99.0), det("DDoS", fusion=0.97), now=30, context={})
    assert d.action is A.BLOCK and d.duration_seconds == 1800 and not d.permanent


def test_multi_source_flood_disables_permanent():
    policy_engine.record_offence("DoS", SRC, now=0)
    d = evaluate(risk(99.0), det(fusion=0.97), now=7200, context={"multi_source_flood": True})
    assert not d.permanent and d.duration_seconds == 3600


def test_bruteforce_follows_the_ladder_and_severe_never_skips_it():
    # severe risk alone never makes BruteForce permanent
    assert not evaluate(risk(99.0), det("BruteForce", fusion=0.97), now=0, context={}).permanent
    policy_engine.reset_escalation()
    decisions = [ev(risk(), det("BruteForce"), now=i * 1000, context={}) for i in range(6)]
    assert [d.duration_seconds for d in decisions] == [3600, 7200, 21600, 86400, 0, 0]
    assert [d.permanent for d in decisions] == [False] * 4 + [True] * 2
    assert "5th BruteForce offence" in decisions[4].reason


def test_dos_and_bruteforce_counters_are_independent():
    for i in range(3):
        ev(risk(), det("BruteForce"), now=i * 1000, context={})
    d = ev(risk(), det("DoS"), now=5000, context={})
    assert d.duration_seconds == 3600 and "step 1/5" in d.reason


def test_offences_are_only_recorded_for_known_kinds():
    policy_engine.record_offence("PortScan", SRC, now=0)
    assert len(policy_engine.offence_log) == 0


def test_offence_log_persists(tmp_path):
    db = str(tmp_path / "fw.db")
    log = OffenceLog(db_path=db)
    log.record("DoS", SRC, now=1000.0)
    log.flush()
    again = OffenceLog(db_path=db)
    assert again.count("DoS", SRC, now=2000.0, window=86400) == 1
    assert again.count("DoS", "203.0.113.1", now=2000.0, window=86400) == 0


def test_offence_log_is_capped():
    log = OffenceLog(db_path="", max_sources=5)
    for i in range(20):
        log.record("DoS", f"10.0.0.{i}", now=1.0)
    assert len(log) == 5


def test_env_overrides():
    """Checked in a fresh interpreter: reloading the module here would replace its enums."""
    import os
    import subprocess as sp
    import sys
    from pathlib import Path

    code = ("import policy_engine as p, risk_engine as r; from types import SimpleNamespace as N;"
            "risk=r.RiskAssessment(81.0, r.RiskLevel.HIGH, .5, .5, 'MEDIUM', 'rule', .1);"
            "d=N(src_ip='1.2.3.4', dst_ip='5.6.7.8', attack_type='DoS', suspected_attack_type=None,"
            " classification='ATTACK', severity='ATTACK', detected_by={'rule'}, ai_score=.2, risk_score=.5,"
            " is_legitimate_response=False);"
            "print(p.PERMANENT_TIERS['risk_score'], p.PERMANENT_TIERS['offence_gap_seconds'],"
            " p.PERMANENT_TIERS['reset_seconds'], *p.LADDERS['DoS'], *p.LADDERS['BruteForce'],"
            " p.BLOCK_HIGH_RISK_BRUTEFORCE, p.evaluate(risk, d, now=0, context={}).permanent)")
    env = dict(os.environ, IDPS_PERMANENT_RISK_SCORE="80", IDPS_OFFENCE_GAP_SECONDS="30",
               IDPS_OFFENCE_RESET_SECONDS="600", IDPS_DOS_STEP1_SECONDS="60", IDPS_DOS_STEP4_SECONDS="999",
               IDPS_BLOCK_BRUTEFORCE_SECONDS="120", IDPS_BRUTEFORCE_STEP2_SECONDS="240",
               IDPS_BLOCK_HIGH_RISK_BRUTEFORCE="false", IDPS_FIREWALL_DB="")
    repo = Path(__file__).resolve().parent.parent
    out = sp.run([sys.executable, "-c", code], cwd=repo, env=env, capture_output=True, text=True, timeout=120)
    assert out.stdout.split() == ["80.0", "30.0", "600.0", "60.0", "7200.0", "21600.0", "999.0",
                                  "120.0", "240.0", "21600.0", "86400.0", "False", "True"], out.stderr[-500:]


# --- e-mail text -------------------------------------------------------------
def test_email_shows_block_times():
    from notification_service import _format_incident_email

    base = {"incident_id": "INC-1", "attack_type": "DoS", "source_ip": SRC, "blocked_at": 1_800_000_000.0,
            "policy_reason": "DoS (ATTACK) confirmed -- block 60 min"}
    temp = dict(base, permanent=False, expires_at=1_800_003_600.0, block_reason="DoS (ATTACK) confirmed")
    subject, body = _format_incident_email("192.168.56.1", "HIGH", temp, "BLOCK", "BLOCKED")
    assert "Blocked at" in body and "60 min, expires" in body and "Block reason       : DoS (ATTACK)" in body
    perm = dict(base, permanent=True, expires_at=None, block_reason="Repeat offender: 2nd DoS in 24 h")
    subject, body = _format_incident_email("192.168.56.1", "HIGH", perm, "BLOCK", "BLOCKED")
    assert subject.startswith("[CHIPI-IDPS] PERMANENT block") and "PERMANENT (never expires" in body
    assert "Repeat offender" in body
    _, body = _format_incident_email("192.168.56.1", "HIGH", base, "NOTIFY", "ALERT_ONLY")
    assert "Blocked at" not in body


# --- app wiring ---------------------------------------------------------------
@pytest.fixture()
def app_env(monkeypatch, tmp_path):
    import app
    from firewall import FirewallManager
    from incident_manager import IncidentManager

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), local_ips=lambda: set(),
                         system_ips=lambda: set(), runner=lambda a: (_ for _ in ()).throw(AssertionError(a)))
    incidents = IncidentManager()
    monkeypatch.setattr(app, "firewall_manager", fw)
    monkeypatch.setattr(app, "incident_manager", incidents)
    monkeypatch.setattr(app.ids_app, "dispatch_alert", lambda *a, **k: None)
    monkeypatch.setattr(app.ids_app, "_flood_sources", {})
    yield SimpleNamespace(app=app, fw=fw, incidents=incidents)
    fw.shutdown(timeout=1)


def _respond(env, detection, incident):
    import risk_engine
    return env.app.ids_app.respond(detection, risk_engine.assess(detection), incident, severity="HIGH",
                                   protected_ip="192.168.56.1", owner_user_id=None, alert_event={})


def _real_detection(**kw):
    from detect import DetectionResult
    base = dict(src_ip=SRC, dst_ip="192.168.56.1", src_port=40000, dst_port=80, protocol=6, attack_type="DoS",
                is_attack=True, ai_score=0.3, anomaly_score=0.1, rule_score=0.9, detection_method="rule",
                detected_by={"rule"}, severity="ATTACK", risk_score=0.85, classification="ATTACK", new_alert=True)
    base.update(kw)
    return DetectionResult(**base)


def test_app_second_dos_episode_is_step_2_even_after_manual_unblock(app_env, monkeypatch):
    det1 = _real_detection()
    clock = {"t": time.time()}
    # only the policy's clock moves (the firewall and incidents keep real time)
    monkeypatch.setattr(policy_engine, "time", SimpleNamespace(time=lambda: clock["t"], sleep=time.sleep))
    inc1, _ = app_env.incidents.ingest_detection(source_ip=SRC, attack_type="DoS", destination_ip="192.168.56.1",
                                                 protocol=6, destination_port=80, severity="HIGH")
    for _ in range(5):  # one flood: one offence, step 1
        policy, fw = _respond(app_env, det1, inc1)
    got = app_env.incidents.get(inc1.incident_id)
    assert not policy.permanent and got["permanent"] is False
    assert got["blocked_at"] and got["expires_at"] and 3500 < got["remaining_seconds"] <= 3600
    # the operator ends the block early: the offence still counts
    assert app_env.fw.unblock_ip(SRC).status.value == "UNBLOCKED"
    clock["t"] += 300  # the source floods again after 5 quiet minutes
    policy, fw = _respond(app_env, det1, inc1)
    assert not policy.permanent and policy.duration_seconds == 7200 and fw.applied
    got = app_env.incidents.get(inc1.incident_id)
    assert 7100 < got["remaining_seconds"] <= 7200 and "step 2/5" in got["block_reason"]
    (block,) = [b for b in app_env.fw.list_blocks() if b["active"]]
    assert block["duration_seconds"] == 7200 and not block["permanent"]


def test_app_fifth_offence_is_permanent(app_env, monkeypatch):
    clock = {"t": time.time()}
    monkeypatch.setattr(policy_engine, "time", SimpleNamespace(time=lambda: clock["t"], sleep=time.sleep))
    for i in range(4):
        policy_engine.record_offence("DoS", SRC, now=clock["t"] - 40000 + i * 10000)
    inc, _ = app_env.incidents.ingest_detection(source_ip=SRC, attack_type="DoS", destination_ip="192.168.56.1",
                                                protocol=6, destination_port=80, severity="HIGH")
    policy, fw = _respond(app_env, _real_detection(), inc)
    assert policy.permanent and fw.permanent
    got = app_env.incidents.get(inc.incident_id)
    assert got["permanent"] is True and got["expires_at"] is None and got["remaining_seconds"] is None
    assert got["block_reason"].startswith("Repeat offender: 5th DoS offence")


def test_running_block_steps_up_in_place(tmp_path):
    from firewall import FirewallManager

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "s.db"), local_ips=lambda: set(),
                         system_ips=lambda: set())
    first = fw.block_ip("203.0.113.5", 3600, "step 1")
    same = fw.block_ip("203.0.113.5", 3600, "step 1")
    assert first.new and not same.new and not same.upgraded
    second = fw.block_ip("203.0.113.5", 7200, "step 2")
    assert second.upgraded and second.block_id == first.block_id
    (block,) = [b for b in fw.list_blocks() if b["active"]]
    assert block["duration_seconds"] == 7200 and block["reason"] == "step 2"
    fw.shutdown(timeout=1)


def test_app_flood_from_many_sources_is_never_permanent(app_env):
    inc, _ = app_env.incidents.ingest_detection(source_ip=SRC, attack_type="DoS", destination_ip="192.168.56.1",
                                                protocol=6, destination_port=80, severity="HIGH")
    for i in range(4):  # several sources flooding the same target
        _respond(app_env, _real_detection(src_ip=f"203.0.113.{i + 1}", risk_score=0.97), inc)
    policy, _ = _respond(app_env, _real_detection(src_ip="203.0.113.9", risk_score=0.97), inc)
    assert not policy.permanent


def test_app_manual_permanent_block_api(monkeypatch, app_env):
    client = app_env.app.app.test_client()
    from tests.test_incident_firewall_api import _user_with_endpoint
    _user_with_endpoint(app_env.app, client, monkeypatch)
    resp = client.post("/api/firewall/block", json={"ip": "203.0.113.77", "permanent": True, "reason": "lab"})
    assert resp.status_code == 200 and resp.get_json()["result"]["permanent"] is True
    (block,) = [b for b in client.get("/api/firewall/blocks").get_json()["blocks"] if b["ip"] == "203.0.113.77"]
    assert block["permanent"] and block["expires_at"] is None and block["remaining_seconds"] is None
    assert block["blocked_at"]
    assert client.post("/api/firewall/unblock", json={"ip": "203.0.113.77"}).get_json()["result"]["status"] \
        == "UNBLOCKED"
    time.sleep(0.01)


def test_offence_not_recorded_when_block_not_applied():
    """A refused block (protected / cap / not admin) is not an offence."""
    d = evaluate(risk(), det(), now=0, context={})
    assert d.new_offence  # app.py would record it only if fw.applied
    d2 = evaluate(risk(), det(), now=300, context={})
    assert not d2.permanent  # nothing was recorded for the first flood


def test_restart_mid_attack_is_the_same_offence(tmp_path, monkeypatch):
    log = OffenceLog(db_path=str(tmp_path / "fw.db"))
    log.record("DoS", SRC, now=1000.0)
    log.flush()
    monkeypatch.setattr(policy_engine, "offence_log", OffenceLog(db_path=str(tmp_path / "fw.db")))
    policy_engine._last_decision.clear()  # restart: no in-memory episode state
    d = evaluate(risk(), det(), now=1030.0, context={})  # flood still going on, 30 s later
    assert not d.new_offence and not d.permanent


def test_permanent_cap_falls_back_to_temporary(tmp_path):
    from firewall import FirewallManager

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "c.db"), local_ips=lambda: set(),
                         system_ips=lambda: set(), max_permanent=1)
    assert fw.block_ip("203.0.113.1", 0).permanent
    second = fw.block_ip("203.0.113.2", 0, "Severe DoS", fallback_seconds=3600)
    assert not second.permanent and second.status.value == "DRY_RUN"
    (b2,) = [b for b in fw.list_blocks() if b["ip"] == "203.0.113.2"]
    assert "permanent cap 1 reached" in b2["reason"] and b2["duration_seconds"] == 3600
    assert fw.status()["active_permanent"] == 1 and fw.status()["max_permanent"] == 1
    fw.shutdown(timeout=1)



def test_offence_is_not_lost_when_the_first_block_fails():
    """Review fix: a refused first block no longer swallows the whole episode."""
    d = evaluate(risk(), det(), now=0, context={})
    assert d.new_offence
    policy_engine.forget_episode("DoS", SRC)  # what app.py does when the block was not applied
    d2 = evaluate(risk(), det(), now=5, context={})
    assert d2.new_offence  # the next packet opens the offence again
    policy_engine.record_offence("DoS", SRC, now=5)
    assert not evaluate(risk(), det(), now=10, context={}).new_offence
