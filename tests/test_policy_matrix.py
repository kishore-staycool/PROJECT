"""Response matrix: one test per row, plus the escalation windows."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import policy_engine
from policy_engine import PolicyActionType as A, evaluate
from risk_engine import RiskAssessment, RiskLevel

SRC = "192.168.56.101"
DST = "192.168.56.1"


@pytest.fixture(autouse=True)
def fresh_counters():
    policy_engine.reset_escalation()
    yield
    policy_engine.reset_escalation()


def risk(level=RiskLevel.HIGH, score=80.0):
    return RiskAssessment(risk_score=score, risk_level=level, threat_intel_score=0.5, behavior_score=0.5,
                          asset_criticality="MEDIUM", detection_method="rule", anomaly_score=0.1)


def det(attack_type=None, classification="ATTACK", severity="ATTACK", detected_by=("rule",), ai=0.0,
        suspected=None, src=SRC, legit=False):
    return SimpleNamespace(src_ip=src, dst_ip=DST, attack_type=attack_type, suspected_attack_type=suspected,
                           classification=classification, severity=severity, detected_by=set(detected_by),
                           ai_score=ai, is_legitimate_response=legit)


def recon(src=SRC):
    return det("PortScan", "RECONNAISSANCE", "HIGH_RISK", src=src)


def bf_high_risk(src=SRC):
    return det(None, "NORMAL", "HIGH_RISK", suspected="BruteForce", src=src)


# --- one test per matrix row ------------------------------------------------
def test_portscan_alerts():
    d = evaluate(risk(RiskLevel.MEDIUM), recon(), now=0)
    assert d.action is A.NOTIFY and not d.escalated and d.duration_seconds == 0
    assert (d.src_ip, d.dst_ip, d.attack_type, d.classification) == (SRC, DST, "PortScan", "RECONNAISSANCE")
    assert d.rule == "reconnaissance"


def test_dos_attack_blocks_60_min():
    d = evaluate(risk(), det("DoS"), now=0)
    assert d.action is A.BLOCK and d.duration_seconds == 3600 and d.src_ip == SRC
    assert d.classification == "ATTACK" and d.attack_type == "DoS" and not d.escalated


def test_ddos_attack_blocks_each_source_30_min():
    for i in range(3):
        d = evaluate(risk(RiskLevel.CRITICAL), det("DDoS", src=f"203.0.113.{i}"), now=0)
        assert d.action is A.BLOCK and d.duration_seconds == 1800 and d.src_ip == f"203.0.113.{i}"


def test_bruteforce_attack_blocks_60_min():
    d = evaluate(risk(), det("BruteForce"), now=0)
    assert d.action is A.BLOCK and d.duration_seconds == 3600


def test_bruteforce_high_risk_blocks_1h_on_first_sighting():
    d = evaluate(risk(RiskLevel.LOW, 30), bf_high_risk(), now=0)
    assert d.action is A.BLOCK and d.classification == "HIGH_RISK" and d.attack_type == "BruteForce"
    assert d.rule == "bruteforce_high_risk" and d.duration_seconds == 3600 and not d.permanent
    assert "step 1/5" in d.reason and d.new_offence


@pytest.fixture()
def high_risk_bf_alert_only(monkeypatch):
    """IDPS_BLOCK_HIGH_RISK_BRUTEFORCE=false: the task 2 alert + escalation behaviour."""
    monkeypatch.setattr(policy_engine, "BLOCK_HIGH_RISK_BRUTEFORCE", False)


def test_bruteforce_high_risk_alerts_when_disabled(high_risk_bf_alert_only):
    d = evaluate(risk(RiskLevel.LOW, 30), bf_high_risk(), now=0)
    assert d.action is A.NOTIFY and d.classification == "HIGH_RISK" and d.attack_type == "BruteForce"
    assert d.rule == "bruteforce_high_risk"


@pytest.mark.parametrize("label", ["WebAttack", "Bot", "Infiltration"])
def test_gated_types_alert_without_corroboration(label):
    assert evaluate(risk(), det(label, detected_by=("ai",), ai=0.99), now=0).action is A.NOTIFY
    assert evaluate(risk(), det(label, detected_by=("ai", "rule"), ai=0.89), now=0).action is A.NOTIFY


@pytest.mark.parametrize("label", ["WebAttack", "Bot", "Infiltration"])
@pytest.mark.parametrize("other", ["rule", "behavior", "behaviour", "anomaly"])
def test_gated_types_temp_block_when_corroborated(label, other):
    d = evaluate(risk(), det(label, detected_by=("ai", other), ai=0.90), now=0)
    assert d.action is A.TEMP_BLOCK and d.duration_seconds == 900


def test_anomaly_only_never_blocks():
    critical = evaluate(risk(RiskLevel.CRITICAL, 99), det(None, detected_by=("anomaly",)), now=0)
    assert critical.action is A.NOTIFY and critical.rule == "anomaly_only"
    low = evaluate(risk(RiskLevel.LOW, 30), det(None, "NORMAL", "SUSPICIOUS", detected_by=("anomaly",)), now=0)
    assert low.action is A.LOG


def test_other_medium_alerts_and_low_logs():
    assert evaluate(risk(RiskLevel.MEDIUM, 55), det(None, "NORMAL", "HIGH_RISK", suspected="DoS"),
                    now=0).action is A.NOTIFY
    assert evaluate(risk(RiskLevel.LOW, 30), det(None, "NORMAL", "SUSPICIOUS"), now=0).action is A.LOG
    assert evaluate(risk(RiskLevel.INFO, 10), det(None, "NORMAL", "NORMAL"), now=0).action is A.LOG


def test_unlisted_attack_type_is_not_blocked():
    d = evaluate(risk(RiskLevel.CRITICAL, 99), det("UNKNOWN"), now=0)
    assert d.action is A.NOTIFY and d.rule == "default"


def test_dos_high_risk_is_not_blocked():
    d = evaluate(risk(RiskLevel.MEDIUM), det(None, "NORMAL", "HIGH_RISK", suspected="DoS"), now=0)
    assert d.action is A.NOTIFY


def test_legitimate_response_logs():
    d = evaluate(risk(RiskLevel.CRITICAL), det("DoS", legit=True), now=0)
    assert d.action is A.LOG and d.rule == "legitimate_response"


def test_none_risk_returns_none():
    assert evaluate(None, det("DoS")) is None


# --- escalation windows -------------------------------------------------------
def test_recon_escalates_on_third_event_within_10_min():
    assert evaluate(risk(), recon(), now=0).action is A.NOTIFY
    assert evaluate(risk(), recon(), now=300).action is A.NOTIFY
    third = evaluate(risk(), recon(), now=599)
    assert third.action is A.TEMP_BLOCK and third.escalated and third.duration_seconds == 600


def test_recon_events_outside_window_do_not_escalate():
    assert evaluate(risk(), recon(), now=0).action is A.NOTIFY
    assert evaluate(risk(), recon(), now=400).action is A.NOTIFY
    assert evaluate(risk(), recon(), now=700).action is A.NOTIFY  # event at t=0 left the window


def test_recon_counters_are_per_source():
    evaluate(risk(), recon("10.9.9.1"), now=0)
    evaluate(risk(), recon("10.9.9.2"), now=1)
    assert evaluate(risk(), recon("10.9.9.3"), now=2).action is A.NOTIFY


def test_bruteforce_high_risk_escalates_on_second_event(high_risk_bf_alert_only):
    assert evaluate(risk(), bf_high_risk(), now=0).action is A.NOTIFY
    d = evaluate(risk(), bf_high_risk(), now=599)
    assert d.action is A.TEMP_BLOCK and d.escalated and d.duration_seconds == 900


def test_bruteforce_high_risk_window_expires(high_risk_bf_alert_only):
    evaluate(risk(), bf_high_risk(), now=0)
    assert evaluate(risk(), bf_high_risk(), now=601).action is A.NOTIFY


def test_tracker_is_capped():
    tracker = policy_engine.EscalationTracker(max_sources=5)
    for i in range(50):
        tracker.record("r", f"10.0.0.{i}", 600, now=0)
    assert len(tracker) == 5


def test_durations_are_env_overridable(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("IDPS_BLOCK_DOS_SECONDS", "120")
    monkeypatch.setenv("IDPS_FIREWALL_DB", str(tmp_path / "isolated.db"))  # no offences from other tests
    reloaded = importlib.reload(policy_engine)
    try:
        assert reloaded.evaluate(risk(), det("DoS"), now=0).duration_seconds == 120
    finally:
        monkeypatch.delenv("IDPS_BLOCK_DOS_SECONDS")
        importlib.reload(policy_engine)


def test_decision_dict_is_additive():
    data = evaluate(risk(), det("DoS"), now=0).to_dict()
    for key in ("action", "duration_seconds", "reason", "detection_method", "anomaly_score",
                "src_ip", "dst_ip", "attack_type", "classification", "escalated"):
        assert key in data
