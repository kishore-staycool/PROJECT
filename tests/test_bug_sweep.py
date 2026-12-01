"""Task 4 / Problem 6: previously skipped low-severity findings, now fixed.

One test (or a few) per finding ID from docs/ecc/findings.md.
"""
from __future__ import annotations

import sqlite3

import pytest

from tests.test_app_api import _FakeSniffer, _counter, _login, _verified_user


@pytest.fixture(scope="module")
def app_module():
    import app as app_module

    app_module.ids_app.sniffer_factory = _FakeSniffer
    app_module.ids_app.reconcile_after_endpoint_change = lambda: None
    app_module.app.config["TESTING"] = True
    return app_module


@pytest.fixture()
def client(app_module):
    return app_module.app.test_client()


@pytest.fixture()
def signed_in(app_module, client):
    email, password = _verified_user(app_module)
    _login(client, email, password)
    return client


# --- S11: no raw exception text in API responses -------------------------------
SECRET = r"C:\Users\someone\secret\path.db"


def test_s11_detection_reset_error_is_generic(app_module, signed_in, monkeypatch):
    import detect

    monkeypatch.setattr(detect, "reset_state", lambda: (_ for _ in ()).throw(RuntimeError(SECRET)))
    monkeypatch.setattr(app_module, "is_admin", lambda user: True)
    resp = signed_in.post("/api/detection/reset")
    assert resp.status_code == 500 and SECRET not in resp.get_data(as_text=True)


def test_s11_interface_detection_error_is_generic(app_module, signed_in, monkeypatch):
    monkeypatch.setattr(app_module, "usable_interface_addresses",
                        lambda max_age=0: (_ for _ in ()).throw(OSError(SECRET)))
    resp = signed_in.get("/api/endpoints/detect")
    assert resp.status_code == 503 and SECRET not in resp.get_data(as_text=True)


def test_s11_capture_stop_error_is_generic(app_module, signed_in, monkeypatch):
    import capture_session

    monkeypatch.setattr(capture_session, "get_active_session_id", lambda user_id: "CAP-1")
    monkeypatch.setattr(capture_session, "stop_session",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError(SECRET)))
    resp = signed_in.post("/api/capture/stop")
    assert resp.status_code == 500 and SECRET not in resp.get_data(as_text=True)


# --- S12: endpoint fields are type-checked, status is validated -----------------
@pytest.mark.parametrize("body, problem", [
    ({"device_name": {"x": 1}, "local_ip": "10.77.0.6"}, "device_name must be a string"),
    ({"device_name": "pc", "local_ip": "10.77.0.6", "interface_name": 5}, "interface_name must be a string"),
    ({"device_name": "pc", "local_ip": "10.77.0.6", "interface_type": ["eth"]}, "interface_type must be a string"),
    ({"device_name": "x" * 129, "local_ip": "10.77.0.6"}, "too long"),
    ({"device_name": "pc", "local_ip": "10.77.0.6", "criticality": "EXTREME"}, "criticality must be one of"),
    ({"device_name": "", "local_ip": "10.77.0.6"}, "required"),
])
def test_s12_register_endpoint_validation(app_module, signed_in, monkeypatch, body, problem):
    monkeypatch.setattr(app_module, "is_local_ip", lambda ip, local_ips=None: True)
    resp = signed_in.post("/api/endpoints", json=body)
    assert resp.status_code == 400 and problem in resp.get_json()["error"]


def test_s12_update_endpoint_status_validation(app_module, signed_in, monkeypatch):
    monkeypatch.setattr(app_module, "is_local_ip", lambda ip, local_ips=None: True)
    resp = signed_in.post("/api/endpoints", json={"device_name": "pc", "local_ip": "10.77.0.7"})
    endpoint_id = resp.get_json()["endpoint_id"]
    url = f"/api/endpoints/{endpoint_id}"
    assert signed_in.put(url, json={"status": "HACKED"}).status_code == 400
    assert signed_in.put(url, json={"status": 1}).status_code == 400
    assert signed_in.put(url, json={"interface_name": {"a": 1}}).status_code == 400
    assert signed_in.put(url, json={"device_name": "  "}).status_code == 400
    ok = signed_in.put(url, json={"status": "inactive", "interface_name": "Ethernet 2"})
    assert ok.status_code == 200 and ok.get_json()["endpoint"]["status"] == "INACTIVE"
    assert signed_in.put(url, json={"status": "ACTIVE"}).status_code == 200


# --- S14: register / resend do not reveal whether an account exists -------------
def test_s14_register_existing_email_looks_like_a_new_one(app_module, client, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "send_verification_email", lambda e, t: sent.append(e) or True)
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))
    email = f"enum{next(_counter)}@example.com"
    first = client.post("/api/auth/register", json={"email": email, "password": "Str0ng-Passw0rd!"})
    again = client.post("/api/auth/register", json={"email": email, "password": "Other-Passw0rd!9"})
    assert first.status_code == again.status_code == 201
    assert first.get_json() == again.get_json()  # no user_id, identical body
    assert sent == [email]  # no mail for the existing account
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))


def test_s14_resend_cooldown_gets_the_generic_answer(app_module, client, monkeypatch):
    monkeypatch.setattr(app_module, "send_resend_verification_email", lambda e, t: True)
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))
    email = f"cool{next(_counter)}@example.com"
    app_module.auth_store.register_user(email, "Str0ng-Passw0rd!")  # token issued just now: cooldown
    unknown = client.post("/api/auth/resend-verification", json={"email": f"nobody{next(_counter)}@example.com"})
    cooling = client.post("/api/auth/resend-verification", json={"email": email})
    assert unknown.status_code == cooling.status_code == 200
    assert unknown.get_json() == cooling.get_json()
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))


# --- P29: a database error is not "invalid token" -------------------------------
def test_p29_verify_email_db_error_is_503(app_module, client, monkeypatch):
    def broken(token):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(app_module.auth_store, "verify_email", broken)
    resp = client.post("/api/auth/verify-email", json={"token": "abc"})
    assert resp.status_code == 503 and "temporarily unavailable" in resp.get_json()["error"]
    monkeypatch.undo()
    assert client.post("/api/auth/verify-email", json={"token": "abc"}).status_code == 400


# --- S8: shared runtime controls are administrator-only ------------------------
def test_s8_runtime_controls_need_the_administrator(app_module, client, monkeypatch):
    calls = []
    monkeypatch.setattr(app_module.ids_app, "start", lambda: calls.append("start") or True)
    monkeypatch.setattr(app_module.ids_app, "stop", lambda: calls.append("stop"))
    import detect
    monkeypatch.setattr(detect, "reset_state", lambda: calls.append("reset"))
    monkeypatch.delenv("IDPS_ADMIN_EMAILS", raising=False)
    admin_id = app_module.auth_store.first_user_id()
    email, password = _verified_user(app_module)
    _login(client, email, password)
    if admin_id is None:  # this test's user is the first account of the suite
        pytest.skip("needs an earlier account")
    assert client.get("/api/auth/me").get_json()["is_admin"] is False
    for url in ("/api/runtime/start", "/api/runtime/stop", "/api/detection/reset"):
        assert client.post(url).status_code == 403
    assert calls == []
    monkeypatch.setenv("IDPS_ADMIN_EMAILS", f"someone@example.com, {email.upper()}")
    assert client.get("/api/auth/me").get_json()["is_admin"] is True
    assert client.post("/api/runtime/stop").status_code == 200
    assert client.post("/api/detection/reset").status_code == 200
    assert calls == ["stop", "reset"]
    assert client.get("/api/runtime/health").status_code == 200  # read-only stays open to all users


def test_s8_first_account_is_the_default_administrator(tmp_path):
    from auth_service import AuthStore

    store = AuthStore(str(tmp_path / "a.db"))
    store.initialize()
    assert store.first_user_id() is None
    uid1, tok1 = store.register_user("first@example.com", "Str0ng-Passw0rd!")
    uid2, tok2 = store.register_user("second@example.com", "Str0ng-Passw0rd!")
    assert store.first_user_id() is None  # unverified accounts never count
    store.verify_email(tok2)
    assert store.first_user_id() == uid2
    store.verify_email(tok1)
    assert store.first_user_id() == uid1


# --- S19: an operator's stop survives endpoint changes ---------------------------
def test_s19_endpoint_change_does_not_restart_a_user_stopped_runtime(app_module, monkeypatch):
    rt = app_module.AIIDPSApplication(sniffer_factory=_FakeSniffer)
    starts = []
    monkeypatch.setattr(rt, "start", lambda: starts.append(1) or True)
    rt.user_stopped = True
    rt.reconcile_after_endpoint_change()
    assert starts == [] and rt.health["user_stopped"] is True
    rt.user_stopped = False
    rt.reconcile_after_endpoint_change()
    assert starts == [1]


def test_s19_stop_and_start_api_set_the_flag(app_module, client, monkeypatch):
    monkeypatch.setattr(app_module, "is_admin", lambda user: True)
    monkeypatch.setattr(app_module.ids_app, "start", lambda: True)
    monkeypatch.setattr(app_module.ids_app, "stop", lambda: None)
    email, password = _verified_user(app_module)
    _login(client, email, password)
    client.post("/api/runtime/stop")
    assert app_module.ids_app.user_stopped is True
    client.post("/api/runtime/start")
    assert app_module.ids_app.user_stopped is False


# --- S18: failing packets do not flood the log with tracebacks --------------------
def test_s18_one_traceback_per_interval(app_module, caplog):
    import logging

    rt = app_module.AIIDPSApplication(sniffer_factory=_FakeSniffer)
    caplog.set_level(logging.DEBUG, logger="app")
    for i in range(50):
        rt.record_processing_failure(ValueError(f"bad packet {i}"))
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and errors[0].exc_info is not None
    assert rt.packet_processing_failures == 50 and rt.last_processing_error_message == "bad packet 49"
    rt._failure_log_at["ValueError"] -= rt.FAILURE_LOG_INTERVAL  # a minute later
    rt.record_processing_failure(ValueError("again"))
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 2 and "49 more ValueError failure(s)" in errors[1].getMessage()
    rt.record_processing_failure(KeyError("other type"))  # each type gets its own first traceback
    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 3


# --- P30: endpoint matches carry the real endpoint_id -----------------------------
def test_p30_match_endpoint_returns_endpoint_id(tmp_path):
    from auth_service import AuthStore
    from protected_endpoint_registry import ProtectedEndpointRegistry

    store = AuthStore(str(tmp_path / "p30.db"))
    store.initialize()
    uid, token = store.register_user("p30@example.com", "Str0ng-Passw0rd!")
    store.verify_email(token)
    endpoint_id = store.register_endpoint(uid, "pc", "10.88.0.5", "Ethernet", "ethernet")
    assert store.find_endpoint_match("10.88.0.5") == {"endpoint_id": endpoint_id, "user_id": uid,
                                                      "protected_ip": "10.88.0.5"}
    assert store.find_endpoint_match("10.88.0.6") is None
    registry = ProtectedEndpointRegistry(store)
    inbound = registry.match_endpoint("203.0.113.1", "10.88.0.5")
    assert (inbound.endpoint_id, inbound.owner_user_id, inbound.protected_ip, inbound.side) == \
        (endpoint_id, uid, "10.88.0.5", "destination")
    assert registry.match_endpoint("10.88.0.5", "203.0.113.1").side == "source"
    assert registry.match_endpoint("203.0.113.1", "203.0.113.2") is None


# --- P19: real lifetime totals next to the recent-window counts -------------------
def test_p19_lifetime_totals_keep_counting_past_the_window():
    import dashboard_state as ds

    ds.clear_dashboard_state()
    try:
        ds.record_live_traffic({"source_ip": "203.0.113.9", "destination_ip": "10.2.2.2", "protected_ip": "10.2.2.2"})
        for i in range(2500):  # more than the 2000-record live-traffic window
            ds.record_live_traffic({"source_ip": "203.0.113.1", "destination_ip": "10.1.1.1",
                                    "protected_ip": "10.1.1.1"})
        for i in range(1200):
            ds.record_detection({"source_ip": "203.0.113.1", "protected_ip": "10.1.1.1", "is_attack": True})
        snap = ds.get_dashboard_snapshot({"10.1.1.1"})
        assert snap["total_packets"] == 2000 and snap["lifetime_packets"] == 2500
        assert snap["total_attacks"] == 1000 and snap["lifetime_attacks"] == 1200
        assert snap["window_size"] == {"packets": 2000, "detections": 1000}
        everything = ds.get_dashboard_snapshot()
        assert everything["lifetime_packets"] == 2501
        assert ds.get_dashboard_snapshot({"10.2.2.2"})["lifetime_packets"] == 1
    finally:
        ds.clear_dashboard_state()
        assert ds.get_dashboard_snapshot()["lifetime_packets"] == 0


# --- P26: runtime-config values are applied or reported, never silently ignored ---
def test_p26_runtime_config_values(app_module, tmp_path, monkeypatch, caplog):
    import json
    import logging

    from firewall import FirewallManager

    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), local_ips=lambda: set(),
                         system_ips=lambda: set())
    monkeypatch.setattr(app_module, "firewall_manager", fw)
    root = logging.getLogger()
    monkeypatch.setattr(root, "level", root.level)
    cfg = tmp_path / "runtime_config.json"
    cfg.write_text(json.dumps({"log_level": "warning", "firewall_enabled": False, "ai_threshold": 0.3,
                               "alert_severities": ["LOW"]}), encoding="utf-8")
    caplog.set_level(logging.WARNING)
    app_module.apply_runtime_config(str(cfg))
    assert root.level == logging.WARNING
    assert fw.mode == "off" and "firewall_enabled=false" in fw.mode_source
    text = caplog.text
    assert "'ai_threshold' is ignored" in text and "'alert_severities' is ignored" in text
    assert "'protected_ips'" not in text  # default value: nothing to report
    import detect
    assert detect.AI_THRESHOLD != 0.3  # never wired into detection

    cfg.write_text(json.dumps({"firewall_enabled": True}), encoding="utf-8")
    fw2 = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw2.db"), local_ips=lambda: set(),
                          system_ips=lambda: set())
    monkeypatch.setattr(app_module, "firewall_manager", fw2)
    app_module.apply_runtime_config(str(cfg))
    assert fw2.mode == "dry_run"  # true never turns enforcement on or changes the mode
    app_module.apply_runtime_config(str(tmp_path / "missing.json"))  # defaults: no change
    assert fw2.mode == "dry_run"


# --- P35: secondary adapters' addresses are local addresses -----------------------
def test_p35_get_local_ips_includes_secondary_adapters(monkeypatch):
    from types import SimpleNamespace

    import network_identity as ni
    from scapy.config import conf

    fake = {"primary": SimpleNamespace(ip="192.168.1.20", ips={4: ["192.168.1.20"], 6: []}),
            "hostonly": SimpleNamespace(ip=None, ips={4: ["192.168.56.1"], 6: ["fe80::1", "fd00::5"]}),
            "down": SimpleNamespace(ip="0.0.0.0", ips={})}
    monkeypatch.setattr(conf, "ifaces", SimpleNamespace(items=lambda: list(fake.items())), raising=False)
    ips = ni.get_local_ips()
    assert {"192.168.1.20", "192.168.56.1", "fd00::5", "127.0.0.1"} <= ips
    assert "0.0.0.0" not in ips and "fe80::1" not in ips
    assert ni.is_local_ip("192.168.56.1", ips)


def test_p35_discovery_failure_is_harmless(monkeypatch):
    import network_identity as ni
    from scapy.config import conf

    class Broken:
        def items(self):
            raise RuntimeError("npcap missing")

    monkeypatch.setattr(conf, "ifaces", Broken(), raising=False)
    assert "127.0.0.1" in ni.get_local_ips()


# --- P33: launcher start-up failures are reported, exit code 1 --------------------
def test_p33_launcher_reports_import_failure(tmp_path):
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    repo = Path(__file__).resolve().parent.parent
    shutil.copy(repo / "launcher.py", tmp_path / "launcher.py")  # BASE = tmp_path: logs/ go there
    (tmp_path / "app.py").write_text("raise RuntimeError('broken install')\n", encoding="utf-8")
    out = subprocess.run([sys.executable, str(tmp_path / "launcher.py")], cwd=tmp_path, stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 1, out.stderr[-500:]
    assert "CHIPI could not start" in out.stdout and "broken install" in out.stdout
    log = tmp_path / "logs" / "launcher_error.log"
    assert log.exists() and "broken install" in log.read_text(encoding="utf-8")


# --- P34: the sniffer demo loop sleeps (pure perf, frozen file) --------------------
def test_p34_sniffer_demo_loop_sleeps():
    import ast
    import inspect

    import sniffer

    tree = ast.parse(inspect.getsource(sniffer))
    loops = [n for n in ast.walk(tree) if isinstance(n, ast.While)
             and "running" in ast.unparse(n.test)]
    assert loops and all("time.sleep" in ast.unparse(loop) for loop in loops)
    assert not any(isinstance(b, ast.Pass) for loop in loops for b in loop.body)


# --- P31: model files are verified before detect.py unpickles them ----------------
def test_p31_shipped_model_hashes_match():
    from pathlib import Path

    import model_integrity

    repo = Path(__file__).resolve().parent.parent
    hashes = model_integrity.load_hashes(repo / "model_hashes.json")
    for name in ("scaler.pkl", "anomaly_isolation_forest.pkl", "best_model.keras"):
        assert hashes[name] == model_integrity.sha256(repo / name)


def test_p31_tampered_or_unknown_model_is_not_loaded(tmp_path, monkeypatch):
    import os
    from types import SimpleNamespace

    import model_integrity

    good = tmp_path / "scaler.pkl"
    good.write_bytes(b"trusted")
    evil = tmp_path / "anomaly_isolation_forest.pkl"
    evil.write_bytes(b"tampered")
    other = tmp_path / "attacker.pkl"
    other.write_bytes(b"x")
    hashes = {"scaler.pkl": model_integrity.sha256(good), "anomaly_isolation_forest.pkl": "0" * 64}
    fake = SimpleNamespace(SCALER_PATH=str(good), ANOMALY_MODEL_PATH=str(evil), MODEL_PATH=str(other))
    monkeypatch.delenv("IDPS_VERIFY_MODELS", raising=False)
    problems = model_integrity.guard_detect_models(fake, hashes)
    assert len(problems) == 2
    assert fake.SCALER_PATH == str(good)  # verified: unchanged
    assert fake.ANOMALY_MODEL_PATH.endswith(model_integrity.REFUSED_SUFFIX)
    assert fake.MODEL_PATH.endswith(model_integrity.REFUSED_SUFFIX)  # not listed at all
    assert not os.path.exists(fake.ANOMALY_MODEL_PATH)  # detect.py then reports "file not found"


def test_p31_check_can_be_disabled_and_missing_list_is_tolerated(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import model_integrity

    p = tmp_path / "scaler.pkl"
    p.write_bytes(b"x")
    fake = SimpleNamespace(SCALER_PATH=str(p), ANOMALY_MODEL_PATH=None, MODEL_PATH=None)
    monkeypatch.setenv("IDPS_VERIFY_MODELS", "false")
    assert model_integrity.guard_detect_models(fake, {}) == [] and fake.SCALER_PATH == str(p)
    monkeypatch.delenv("IDPS_VERIFY_MODELS")
    monkeypatch.setattr(model_integrity, "_hash_file_candidates", lambda: [tmp_path / "none.json"])
    assert model_integrity.guard_detect_models(fake) == [] and fake.SCALER_PATH == str(p)


def test_p31_app_import_keeps_the_real_models():
    import app  # noqa: F401  (guard ran at import)
    import detect
    import model_integrity

    for attr in model_integrity.MODEL_ATTRS:
        assert not str(getattr(detect, attr)).endswith(model_integrity.REFUSED_SUFFIX)


# --- task 3 low item: risk-series visibility matches the tables -------------------
def test_risk_series_visible_to_either_protected_side():
    import time

    import dashboard_state as ds

    ds.clear_dashboard_state()
    try:
        now = time.time()
        # no protected_ip: an outbound record whose protected side is the SOURCE
        ds.record_risk_entry(source_ip="10.5.5.5", destination_ip="203.0.113.7", risk_score=70.0,
                             risk_level="HIGH", timestamp=now)
        ds.record_risk_entry(source_ip="203.0.113.8", destination_ip="10.6.6.6", risk_score=40.0,
                             risk_level="MEDIUM", protected_ip="10.6.6.6", timestamp=now)
        mine = ds.get_risk_timeseries("15m", protected_ips={"10.5.5.5"}, now=now)
        other = ds.get_risk_timeseries("15m", protected_ips={"10.6.6.6"}, now=now)
        assert sum(mine["count"]) == 1 and mine["summary"]["peak"] == 70.0
        assert sum(other["count"]) == 1 and other["summary"]["peak"] == 40.0
        assert sum(ds.get_risk_timeseries("15m", now=now)["count"]) == 2
        # a manual block marker without protected_ip is visible to the owner of its IP
        ds.record_firewall_marker("block", ip="10.5.5.5", timestamp=now)
        assert len(ds.get_risk_timeseries("15m", protected_ips={"10.5.5.5"}, now=now)["markers"]) == 1
        assert ds.get_risk_timeseries("15m", protected_ips={"10.6.6.6"}, now=now)["markers"] == []
    finally:
        ds.clear_dashboard_state()


# --- task 3 "not fixed": CHIPI rules missing from firewall.db are discovered ------
def test_orphan_chipi_rules_are_adopted_and_unblockable(tmp_path):
    from firewall import FirewallManager
    from tests.test_firewall import FakeNetsh, _wait

    class Runner(FakeNetsh):
        def __call__(self, args):
            if args[3] == "show" and "name=all" in args:
                self.calls.append(list(args))
                listing = "".join(f"Regelname:   {n}\nRemoteIP:  {ip}/32\n\n" for n, ip in self.rules.items())
                return True, "Regelname:   Some other rule\n\n" + listing, ""
            return super().__call__(args)

    netsh = Runner()
    netsh.rules = {"CHIPI_BLOCK_203.0.113.50": "203.0.113.50", "CHIPI_BLOCK_10.0.0.1": "10.0.0.1"}
    fw = FirewallManager(mode="enforce", db_path=str(tmp_path / "fresh.db"), runner=netsh,
                         local_ips=lambda: {"10.0.0.1"}, system_ips=lambda: set(), is_elevated=lambda: True,
                         sweep_interval=0.05, adopt_orphans=True)
    fw.start(discover=False)
    try:
        assert _wait(lambda: fw.status_for("203.0.113.50") == "PERMANENT")
        (block,) = [b for b in fw.list_blocks() if b["active"]]
        assert block["ip"] == "203.0.113.50" and "not in firewall.db" in block["reason"]
        assert _wait(lambda: "CHIPI_BLOCK_10.0.0.1" not in netsh.rules)  # local IP: rule removed
        fw.unblock_ip("203.0.113.50")
        assert _wait(lambda: "CHIPI_BLOCK_203.0.113.50" not in netsh.rules)
    finally:
        fw.shutdown(timeout=2)


def test_no_discovery_outside_enforce(tmp_path):
    from firewall import FirewallManager

    calls = []
    fw = FirewallManager(mode="dry_run", db_path=str(tmp_path / "d.db"), runner=lambda a: calls.append(a),
                         local_ips=lambda: set(), system_ips=lambda: set(), is_elevated=lambda: True,
                         adopt_orphans=True)
    fw.start(discover=False)
    fw.shutdown(timeout=2)
    assert calls == []



def test_p31_broken_or_missing_hash_list(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import model_integrity

    bad = tmp_path / "model_hashes.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    model = tmp_path / "scaler.pkl"
    model.write_bytes(b"x")
    monkeypatch.setattr(model_integrity, "_hash_file_candidates", lambda: [bad])
    fake = SimpleNamespace(SCALER_PATH=str(model), ANOMALY_MODEL_PATH=None, MODEL_PATH=None)
    assert model_integrity.guard_detect_models(fake) == [] and fake.SCALER_PATH == str(model)  # dev: warn only
    monkeypatch.setattr(model_integrity, "_frozen", lambda: True)  # the exe fails closed
    problems = model_integrity.guard_detect_models(fake)
    assert problems and fake.SCALER_PATH.endswith(model_integrity.REFUSED_SUFFIX)
    fake.SCALER_PATH = str(model)
    monkeypatch.setattr(model_integrity, "_hash_file_candidates", lambda: [tmp_path / "missing.json"])
    assert model_integrity.guard_detect_models(fake) and fake.SCALER_PATH.endswith(model_integrity.REFUSED_SUFFIX)



def test_s8_administrator_is_fixed_once_resolved(tmp_path):
    from auth_service import AuthStore

    store = AuthStore(str(tmp_path / "adm.db"))
    store.initialize()
    uid1, tok1 = store.register_user("early@example.com", "Str0ng-Passw0rd!")
    uid2, tok2 = store.register_user("setup@example.com", "Str0ng-Passw0rd!")
    store.verify_email(tok2)
    assert store.admin_user_id() == uid2  # the first VERIFIED account
    store.verify_email(tok1)  # an older account verifying later does not take over
    assert store.first_user_id() == uid1 and store.admin_user_id() == uid2
