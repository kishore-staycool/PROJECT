"""Incident lifecycle + firewall APIs and the app's response wiring.

The firewall manager is a dry_run/fake-netsh instance, the incident manager
is in-memory, and e-mail dispatch is recorded instead of sent.
"""
from __future__ import annotations

import itertools
import time
from types import SimpleNamespace

import pytest

from detect import DetectionResult
from firewall import FirewallManager
from incident_manager import IncidentManager
import policy_engine

_counter = itertools.count(1)
ATTACKER = "192.168.56.101"


class _FakeSniffer:
    running = False

    def __init__(self, *a, **k):
        pass

    def start(self, cb):
        return False

    def stop(self):
        pass


@pytest.fixture(scope="module")
def app_module():
    import app as app_module

    app_module.ids_app.sniffer_factory = _FakeSniffer
    app_module.ids_app.reconcile_after_endpoint_change = lambda: None
    app_module.app.config["TESTING"] = True
    return app_module


@pytest.fixture()
def env(app_module, monkeypatch, tmp_path):
    incidents = IncidentManager(idle_seconds=900)
    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), local_ips=lambda: {"127.0.0.1"},
                         system_ips=lambda: set(), runner=_refuse, is_elevated=lambda: False,
                         sweep_interval=0.05)
    fw.add_listener(app_module.on_firewall_change)
    mails = []
    monkeypatch.setattr(app_module, "incident_manager", incidents)
    monkeypatch.setattr(app_module, "firewall_manager", fw)
    def fake_dispatch(incident_id, severity, notify, event):
        mails.append((incident_id, severity))
        if env_state["deliver"]:
            incidents.mark_alert_sent(incident_id)  # what a successful delivery does

    env_state = {"deliver": True}
    monkeypatch.setattr(app_module.ids_app, "dispatch_alert", fake_dispatch)
    policy_engine.reset_escalation()
    yield SimpleNamespace(incidents=incidents, fw=fw, mails=mails, state=env_state)
    fw.shutdown(timeout=1)
    policy_engine.reset_escalation()


def _refuse(args):
    raise AssertionError(f"netsh must not run in dry_run: {args}")


@pytest.fixture()
def client(app_module):
    return app_module.app.test_client()


def _user_with_endpoint(app_module, client, monkeypatch):
    email = f"fw{next(_counter)}@example.com"
    password = "Str0ng-Passw0rd!"
    _, token = app_module.auth_store.register_user(email, password)
    assert app_module.auth_store.verify_email(token)
    assert client.post("/api/auth/login", json={"email": email, "password": password}).status_code == 200
    ip = f"10.88.{next(_counter) % 250}.{next(_counter) % 250 + 1}"
    monkeypatch.setattr(app_module, "is_local_ip", lambda ip, local_ips=None: True)
    resp = client.post("/api/endpoints", json={"device_name": "pc", "local_ip": ip, "criticality": "HIGH"})
    assert resp.status_code == 201, resp.get_json()
    return ip


def _incident(env, protected_ip, src=ATTACKER, attack="DoS", ts=None, severity="HIGH"):
    inc, _ = env.incidents.ingest_detection(source_ip=src, attack_type=attack, destination_ip=protected_ip,
                                            protocol=6, destination_port=80, severity=severity,
                                            protected_ip=protected_ip, timestamp=ts)
    return inc


# --- /api/incidents ----------------------------------------------------------
def test_incidents_without_params_keeps_shape(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    _incident(env, ip)
    body = client.get("/api/incidents").get_json()
    assert set(body) == {"incidents"} and len(body["incidents"]) == 1


def test_incidents_status_filter_and_summary(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    active = _incident(env, ip, src="203.0.113.1", severity="HIGH")
    resolved = _incident(env, ip, src="203.0.113.2", severity="MEDIUM")
    old = _incident(env, ip, src="203.0.113.3", severity="LOW", ts=time.time() - 3 * 86400)
    env.incidents.resolve(resolved.incident_id)
    _incident(env, "10.250.250.250", src="203.0.113.9")  # another tenant's incident

    body = client.get("/api/incidents?status=all").get_json()
    assert {i["incident_id"] for i in body["incidents"]} == {active.incident_id, resolved.incident_id,
                                                             old.incident_id}
    assert body["summary"]["active"] == {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1}
    assert body["summary"]["last_24h"] == {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0}
    resolved_only = client.get("/api/incidents?status=resolved").get_json()["incidents"]
    assert [i["incident_id"] for i in resolved_only] == [resolved.incident_id]
    since = client.get(f"/api/incidents?status=all&since={time.time() - 3600}").get_json()["incidents"]
    assert old.incident_id not in {i["incident_id"] for i in since}
    assert len(client.get("/api/incidents?status=all&limit=1").get_json()["incidents"]) == 1
    for bad in ("status=bogus", "since=abc", "limit=0", "limit=5000", "since=nan"):
        assert client.get(f"/api/incidents?{bad}").status_code == 400, bad


def test_resolve_reopen_and_tenant_isolation(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    inc = _incident(env, ip)
    foreign = _incident(env, "10.251.0.1", src="203.0.113.77")
    resp = client.post(f"/api/incidents/{inc.incident_id}/resolve")
    assert resp.status_code == 200 and resp.get_json()["incident"]["status"] == "RESOLVED"
    resp = client.post(f"/api/incidents/{inc.incident_id}/reopen")
    assert resp.status_code == 200 and resp.get_json()["incident"]["status"] == "ACTIVE"
    assert client.post(f"/api/incidents/{foreign.incident_id}/resolve").status_code == 404
    assert client.post("/api/incidents/INC-NOPE/reopen").status_code == 404
    # reopen conflicts with a newer active incident of the same fingerprint
    client.post(f"/api/incidents/{inc.incident_id}/resolve")
    _incident(env, ip)
    assert client.post(f"/api/incidents/{inc.incident_id}/reopen").status_code == 409


def test_archive_resolved_only_touches_own_old_resolved(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    old = _incident(env, ip, src="203.0.113.1", ts=time.time() - 10 * 86400)
    recent = _incident(env, ip, src="203.0.113.2")
    foreign = _incident(env, "10.251.0.2", src="203.0.113.3", ts=time.time() - 10 * 86400)
    for i in (old, recent, foreign):
        env.incidents.resolve(i.incident_id)
    resp = client.post("/api/incidents/archive-resolved", json={"days": 7})
    assert resp.status_code == 200 and resp.get_json()["archived"] == 1
    assert env.incidents.get(old.incident_id) is None
    assert env.incidents.get(recent.incident_id) is not None
    assert env.incidents.get(foreign.incident_id) is not None
    assert client.post("/api/incidents/archive-resolved", json={"days": -1}).status_code == 400
    assert client.post("/api/incidents/archive-resolved", json={"days": "x"}).status_code == 400


def test_new_routes_require_auth(client):
    for path in ("/api/incidents/INC-1/resolve", "/api/incidents/INC-1/reopen",
                 "/api/incidents/archive-resolved", "/api/firewall/block", "/api/firewall/unblock"):
        assert client.post(path, json={}).status_code == 401
    assert client.get("/api/firewall/status").status_code == 401


# --- firewall API -------------------------------------------------------------
def test_firewall_status(app_module, client, env, monkeypatch):
    _user_with_endpoint(app_module, client, monkeypatch)
    body = client.get("/api/firewall/status").get_json()
    assert body["mode"] == "dry_run" and body["cap"] == 100 and body["active_rules"] == 0
    assert "elevated" in body and "spoofed" in body["ddos_note"].lower()


def test_manual_block_and_unblock_dry_run(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    inc = _incident(env, ip)
    resp = client.post("/api/firewall/block",
                       json={"ip": ATTACKER, "minutes": 15, "reason": "lab", "incident_id": inc.incident_id})
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["result"]["status"] == "DRY_RUN"
    assert env.incidents.get(inc.incident_id)["firewall_status"] == "DRY_RUN"
    blocks = client.get("/api/firewall/blocks").get_json()["blocks"]
    (block,) = [b for b in blocks if b["ip"] == ATTACKER]
    for key in ("timestamp", "source_ip", "destination_ip", "protected_ip", "action", "duration_seconds",
                "status", "firewall_status", "verified", "error", "expires_at", "remaining_seconds",
                "incident_id", "mode"):
        assert key in block, key
    assert block["source_ip"] == ATTACKER and block["action"] == "MANUAL_BLOCK"
    assert 880 < block["remaining_seconds"] <= 900
    resp = client.post("/api/firewall/unblock", json={"ip": ATTACKER})
    assert resp.status_code == 200 and resp.get_json()["result"]["status"] == "UNBLOCKED"
    assert client.post("/api/firewall/unblock", json={"ip": ATTACKER}).status_code == 404


def test_manual_block_validation_and_safety(app_module, client, env, monkeypatch):
    ip = _user_with_endpoint(app_module, client, monkeypatch)
    assert client.post("/api/firewall/block", json={"ip": "not-an-ip"}).status_code == 400
    assert client.post("/api/firewall/block", json={"ip": ATTACKER, "minutes": 0}).status_code == 400
    assert client.post("/api/firewall/block", json={"ip": ATTACKER, "minutes": "x"}).status_code == 400
    for protected in ("127.0.0.1", "224.0.0.1", "0.0.0.0"):
        resp = client.post("/api/firewall/block", json={"ip": protected, "minutes": 5})
        assert resp.status_code == 409 and resp.get_json()["result"]["status"] == "SKIPPED_PROTECTED"
    # the user's own registered endpoint is protected too
    monkeypatch.setattr(env.fw, "_protected_ips_fn", lambda: {ip})
    resp = client.post("/api/firewall/block", json={"ip": ip, "minutes": 5})
    assert resp.status_code == 409


def test_unblock_other_users_manual_block_is_404(app_module, client, env, monkeypatch):
    _user_with_endpoint(app_module, client, monkeypatch)
    env.fw.block_ip("203.0.113.200", 600, "someone else", created_by="999999")
    assert client.post("/api/firewall/unblock", json={"ip": "203.0.113.200"}).status_code == 404
    assert all(b["ip"] != "203.0.113.200" for b in client.get("/api/firewall/blocks").get_json()["blocks"])


# --- response wiring (respond / recon / HIGH_RISK) ---------------------------
def _detection(**kw):
    base = dict(src_ip=ATTACKER, dst_ip="10.99.0.5", src_port=40000, dst_port=80, protocol=6,
                attack_type="DoS", is_attack=True, ai_score=0.5, anomaly_score=0.1, rule_score=0.9,
                detection_method="rule", detected_by={"rule"}, severity="ATTACK", risk_score=0.9,
                classification="ATTACK", new_alert=True)
    base.update(kw)
    return DetectionResult(**base)


def _risk(app_module, detection):
    import risk_engine
    return risk_engine.assess(detection)


def test_attack_blocks_source_ip_once_and_mails_once(app_module, env):
    det = _detection()
    inc = _incident(env, "10.99.0.5")
    for _ in range(20):  # a flood: same incident, one block, one e-mail
        app_module.ids_app.respond(det, _risk(app_module, det), inc, severity="HIGH",
                                   protected_ip="10.99.0.5", owner_user_id=None, alert_event={})
    got = env.incidents.get(inc.incident_id)
    assert got["policy_action"] == "BLOCK" and got["firewall_status"] == "DRY_RUN"
    assert got["blocked_until"] and got["classification"] == "ATTACK"
    (block,) = env.fw.list_blocks()
    assert block["ip"] == ATTACKER and block["incident_id"] == inc.incident_id
    assert block["protected_ip"] == "10.99.0.5"
    assert env.mails == [(inc.incident_id, "BLOCK")]


def test_alert_mail_once_per_severity(app_module, env):
    det = _detection(attack_type="WebAttack", detected_by={"ai"}, ai_score=0.5)
    inc = _incident(env, "10.99.0.5", attack="WebAttack", severity="MEDIUM")
    for _ in range(5):
        app_module.ids_app.respond(det, _risk(app_module, det), inc, severity="MEDIUM",
                                   protected_ip="10.99.0.5", owner_user_id=None, alert_event={})
        env.incidents.mark_alert_sent(inc.incident_id)
    assert env.mails == [(inc.incident_id, "MEDIUM")]
    app_module.ids_app.respond(det, _risk(app_module, det), inc, severity="HIGH",
                               protected_ip="10.99.0.5", owner_user_id=None, alert_event={})
    assert env.mails[-1] == (inc.incident_id, "HIGH") and len(env.mails) == 2
    assert env.incidents.get(inc.incident_id)["firewall_status"] == "ALERT_ONLY"


def test_reconnaissance_goes_through_policy_and_escalates(app_module, env, monkeypatch):
    monkeypatch.setattr(app_module.ids_app, "resolve_protected_match",
                        lambda s, d: SimpleNamespace(protected_ip="10.99.0.5", owner_user_id=None))
    scan = _detection(attack_type="PortScan", is_attack=False, severity="HIGH_RISK",
                      classification="RECONNAISSANCE", is_reconnaissance=True, risk_score=0.6)
    for n in range(3):
        app_module.ids_app.handle_reconnaissance(scan, scan.to_dict(), "10.99.0.5")
        (inc,) = env.incidents.list_active()
        if n < 2:
            assert inc["policy_action"] == "NOTIFY" and inc["firewall_status"] == "ALERT_ONLY"
    assert inc["policy_action"] == "TEMP_BLOCK" and inc["escalated"] is True
    assert inc["firewall_status"] == "DRY_RUN" and inc["classification"] == "RECONNAISSANCE"
    assert env.fw.list_blocks()[0]["ip"] == ATTACKER
    # one alert mail for the incident, one for the block -- not one per scan event
    assert [m[1] for m in env.mails] == ["MEDIUM", "BLOCK"]


def test_reconnaissance_without_new_alert_is_dashboard_only(app_module, env):
    scan = _detection(attack_type="PortScan", is_attack=False, severity="HIGH_RISK",
                      classification="RECONNAISSANCE", is_reconnaissance=True, new_alert=False)
    app_module.ids_app.handle_reconnaissance(scan, scan.to_dict(), "10.99.0.5")
    assert env.incidents.list_active() == [] and env.mails == []


def test_high_risk_bruteforce_blocks_on_first_sighting(app_module, env, monkeypatch):
    """Task 4: a HIGH_RISK BruteForce is step 1 of the ladder (1 h block)."""
    monkeypatch.setattr(app_module.ids_app, "resolve_protected_match",
                        lambda s, d: SimpleNamespace(protected_ip="10.99.0.5", owner_user_id=None))
    bf = _detection(attack_type=None, suspected_attack_type="BruteForce", is_attack=False,
                    severity="HIGH_RISK", classification="NORMAL", risk_score=0.72, dst_port=22)
    app_module.ids_app.handle_high_risk(bf, "10.99.0.5")
    (inc,) = env.incidents.list_active()
    assert inc["attack_type"] == "BruteForce" and inc["classification"] == "HIGH_RISK"
    assert inc["policy_action"] == "BLOCK" and inc["firewall_status"] == "DRY_RUN"
    assert "step 1/5" in inc["policy_reason"] and 3590 < inc["remaining_seconds"] <= 3600
    assert env.mails == [(inc["incident_id"], "BLOCK")]


def test_high_risk_bruteforce_alerts_then_escalates_when_disabled(app_module, env, monkeypatch):
    import policy_engine
    monkeypatch.setattr(policy_engine, "BLOCK_HIGH_RISK_BRUTEFORCE", False)
    monkeypatch.setattr(app_module.ids_app, "resolve_protected_match",
                        lambda s, d: SimpleNamespace(protected_ip="10.99.0.5", owner_user_id=None))
    bf = _detection(attack_type=None, suspected_attack_type="BruteForce", is_attack=False,
                    severity="HIGH_RISK", classification="NORMAL", risk_score=0.72, dst_port=22)
    app_module.ids_app.handle_high_risk(bf, "10.99.0.5")
    (inc,) = env.incidents.list_active()
    assert inc["attack_type"] == "BruteForce" and inc["classification"] == "HIGH_RISK"
    assert inc["severity"] == "MEDIUM" and inc["policy_action"] == "NOTIFY"
    app_module.ids_app.handle_high_risk(bf, "10.99.0.5")
    (inc,) = env.incidents.list_active()
    assert inc["policy_action"] == "TEMP_BLOCK" and inc["firewall_status"] == "DRY_RUN"
    assert inc["escalated"] is True


def test_firewall_listener_updates_incident(app_module, env):
    inc = _incident(env, "10.99.0.5")
    app_module.on_firewall_change({
        "incident_id": inc.incident_id, "status": "BLOCKED", "detail": "inbound rule verified",
        "active": True, "expires_at": time.time() + 600, "ip": ATTACKER, "protected_ip": "10.99.0.5",
        "mode": "enforce",
    })
    got = env.incidents.get(inc.incident_id)
    assert got["firewall_status"] == "BLOCKED" and got["blocked_until"]
    assert env.mails == [(inc.incident_id, "BLOCK")]
    app_module.on_firewall_change({
        "incident_id": inc.incident_id, "status": "EXPIRED", "detail": "block expired", "active": False,
        "expires_at": time.time(), "ip": ATTACKER, "mode": "enforce",
    })
    assert env.incidents.get(inc.incident_id)["firewall_status"] == "EXPIRED"
    assert len(env.mails) == 1


def test_firewall_failure_never_breaks_respond(app_module, env, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("netsh exploded")

    monkeypatch.setattr(env.fw, "_block_ip", boom)
    det = _detection()
    inc = _incident(env, "10.99.0.5")
    policy, fw = app_module.ids_app.respond(det, _risk(app_module, det), inc, severity="HIGH",
                                            protected_ip="10.99.0.5", owner_user_id=None, alert_event={})
    assert policy.action.value == "BLOCK" and fw.status.value == "FAILED"
    assert env.incidents.get(inc.incident_id)["firewall_status"] == "FAILED"


def test_undelivered_alert_is_not_retried_per_packet(app_module, env):
    env.state["deliver"] = False  # e.g. SMTP not configured / recipient opted out
    det = _detection(attack_type="WebAttack", detected_by={"ai"}, ai_score=0.5)
    inc = _incident(env, "10.99.0.5", attack="WebAttack", severity="MEDIUM")
    for _ in range(50):
        app_module.ids_app.respond(det, _risk(app_module, det), inc, severity="MEDIUM",
                                   protected_ip="10.99.0.5", owner_user_id=None, alert_event={})
    assert env.mails == [(inc.incident_id, "MEDIUM")]


def test_claim_alert_retries_after_window():
    mgr = IncidentManager()
    inc, _ = mgr.ingest_detection(source_ip="1.2.3.4", attack_type="DoS", severity="HIGH", timestamp=0.0)
    assert mgr.claim_alert(inc.incident_id, now=0) is True
    assert mgr.claim_alert(inc.incident_id, now=100) is False
    assert mgr.claim_alert(inc.incident_id, now=301) is True  # undelivered: one retry later
    mgr.mark_alert_sent(inc.incident_id)
    assert mgr.claim_alert(inc.incident_id, now=10_000) is False  # delivered: done for HIGH


def test_manual_block_rejects_zone_ids_and_overflow(app_module, client, env, monkeypatch):
    _user_with_endpoint(app_module, client, monkeypatch)
    assert client.post("/api/firewall/block", json={"ip": "fe80::1%eth0 x", "minutes": 5}).status_code == 400
    resp = client.post("/api/firewall/block", data='{"ip": "203.0.113.5", "minutes": 1e999}',
                       content_type="application/json")
    assert resp.status_code == 400
    assert client.post("/api/firewall/block", json={"ip": "203.0.113.5", "minutes": 2000}).status_code == 400


def test_manual_block_quota_and_foreign_rule(app_module, client, env, monkeypatch):
    _user_with_endpoint(app_module, client, monkeypatch)
    monkeypatch.setattr(app_module, "MANUAL_BLOCK_QUOTA", 2)
    assert client.post("/api/firewall/block", json={"ip": "203.0.113.31", "minutes": 5}).status_code == 200
    assert client.post("/api/firewall/block", json={"ip": "203.0.113.32", "minutes": 5}).status_code == 200
    resp = client.post("/api/firewall/block", json={"ip": "203.0.113.33", "minutes": 5})
    assert resp.status_code == 409 and "quota" in resp.get_json()["error"]
    # re-blocking one of your own IPs (extending it) is still allowed at the quota
    assert client.post("/api/firewall/block", json={"ip": "203.0.113.31", "minutes": 10}).status_code == 200
    env.fw.block_ip("203.0.113.40", 600, "other user's block", created_by="424242")
    resp = client.post("/api/firewall/block", json={"ip": "203.0.113.40", "minutes": 5})
    assert resp.status_code == 409 and "another rule" in resp.get_json()["error"]


def test_manual_block_is_rate_limited(app_module, client, env, monkeypatch):
    _user_with_endpoint(app_module, client, monkeypatch)
    monkeypatch.setattr(app_module, "manual_block_limiter", app_module.SlidingWindowLimiter(limit=2, window_seconds=600))
    codes = [client.post("/api/firewall/block", json={"ip": "203.0.113.50", "minutes": 5}).status_code
             for _ in range(3)]
    assert codes[:2] == [200, 200] and codes[2] == 429


def test_scan_of_many_ports_is_one_incident(app_module, env, monkeypatch):
    monkeypatch.setattr(app_module.ids_app, "resolve_protected_match",
                        lambda s, d: SimpleNamespace(protected_ip="10.99.0.5", owner_user_id=None))
    for port in (22, 80, 443, 631, 3389):
        scan = _detection(attack_type="PortScan", is_attack=False, severity="SUSPICIOUS",
                          classification="RECONNAISSANCE", is_reconnaissance=True, dst_port=port)
        app_module.ids_app.handle_reconnaissance(scan, scan.to_dict(), "10.99.0.5")
    (incident,) = env.incidents.list_active()
    assert incident["packet_count"] == 5 and incident["destination_port"] is None
