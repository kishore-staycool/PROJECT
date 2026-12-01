"""Task 4 / Problem 5: the corroborated web-attack block path, end to end through app.py.

detect.py's real field names and values are used (attack_type / suspected_attack_type
"WebAttack", detected_by {"ai", "anomaly"} or {"ai", "rule"}, ai_score); only
classify() is replaced by a fixed verdict. Thresholds are not changed.
"""
from __future__ import annotations

import pytest

from tests.test_alert_storm import ATTACKER, _verdict, storm  # noqa: F401  (fixture)


def _web(**kw):
    base = dict(attack_type="WebAttack", dst_port=443, ai_score=0.95, detected_by={"ai", "anomaly"},
                detection_method="hybrid", severity="ATTACK", classification="ATTACK", is_attack=True,
                risk_score=0.86)
    base.update(kw)
    return _verdict(**base)


@pytest.mark.parametrize("sources", [{"ai", "anomaly"}, {"ai", "rule"}])
def test_confirmed_webattack_corroborated_blocks_and_mails(storm, sources):  # noqa: F811
    env = storm("dry_run")
    env.verdict["v"] = _web(detected_by=sources)
    env.send()
    (incident,) = env.incidents.list_incidents("all")
    assert incident["attack_type"] == "WebAttack"
    assert incident["policy_action"] == "TEMP_BLOCK" and incident["firewall_status"] == "DRY_RUN"
    assert "corroborated by" in incident["policy_reason"]
    assert env.mails == [(incident["incident_id"], "BLOCK")]
    (block,) = [b for b in env.fw.list_blocks() if b["ip"] == ATTACKER]
    assert block["duration_seconds"] == 900


def test_high_risk_webattack_corroborated_blocks(storm):  # noqa: F811
    """detect.py caps an uncorroborated flow at HIGH_RISK and moves the label to
    suspected_attack_type; the HIGH_RISK handler must still reach the gate."""
    env = storm("dry_run")
    env.verdict["v"] = _web(attack_type=None, suspected_attack_type="WebAttack", is_attack=False,
                            severity="HIGH_RISK", classification="NORMAL", risk_score=0.7)
    env.send()
    (incident,) = env.incidents.list_incidents("all")
    assert incident["attack_type"] == "WebAttack" and incident["classification"] == "HIGH_RISK"
    assert incident["policy_action"] == "TEMP_BLOCK" and incident["firewall_status"] == "DRY_RUN"
    assert env.mails == [(incident["incident_id"], "BLOCK")]


@pytest.mark.parametrize("ai, sources", [(0.89, {"ai", "anomaly"}), (0.99, {"ai"})])
def test_uncorroborated_or_low_confidence_webattack_alerts_and_mails(storm, ai, sources):  # noqa: F811
    env = storm("dry_run")
    env.verdict["v"] = _web(ai_score=ai, detected_by=sources)
    env.send()
    (incident,) = env.incidents.list_incidents("all")
    assert incident["policy_action"] == "NOTIFY" and incident["firewall_status"] == "ALERT_ONLY"
    assert env.mails == [(incident["incident_id"], incident["severity"])]
    assert env.fw.list_blocks() == []


def test_no_non_ai_detector_ever_labels_webattack():
    """Why corroboration can only come from the anomaly detector (CHANGES_4.md):
    the flow rules and behavioural detectors never output WebAttack."""
    import inspect

    import detect

    rules = inspect.getsource(detect._detect_by_rules_detailed)
    assert "WebAttack" not in rules
    assert detect._LABEL_MAP[6] == "WebAttack"
    src = inspect.getsource(detect)
    # the only other "WebAttack" is the legacy port-based helper classify() no longer uses
    assert src.count('"WebAttack"') == 2
