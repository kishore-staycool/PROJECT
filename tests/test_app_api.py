"""API-level regression tests for app.py fixes (ECC optimisation pass).

Capture, firewall and runtime start are neutralised: the sniffer factory is a
fake, endpoint reconciliation is a no-op and firewall.execute is never reached.
SMTP is stubbed by tests/conftest.py.
"""
from __future__ import annotations

import itertools

import pytest

_counter = itertools.count(1)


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
    app_module.execute = lambda policy: False
    app_module.app.config["TESTING"] = True
    return app_module


def _verified_user(app_module, password="Str0ng-Passw0rd!"):
    email = f"user{next(_counter)}@example.com"
    _, token = app_module.auth_store.register_user(email, password)
    assert app_module.auth_store.verify_email(token)
    return email, password


@pytest.fixture()
def client(app_module):
    return app_module.app.test_client()


def _login(client, email, password):
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.get_json()


def test_settings_blueprint_works(app_module, client):
    email, password = _verified_user(app_module)
    _login(client, email, password)
    resp = client.get("/api/settings")
    assert resp.status_code == 200
    assert "critical_enabled" in resp.get_json()["preferences"]
    resp = client.put("/api/settings", json={"low_enabled": False})
    assert resp.status_code == 200
    assert resp.get_json()["preferences"]["low_enabled"] is False
    assert client.put("/api/settings", json=[1, 2]).status_code == 400


def test_preferences_accept_only_real_booleans(app_module, client):
    """S10: bool("false") is True, so string/number values are refused, not coerced."""
    email, password = _verified_user(app_module)
    _login(client, email, password)
    for url in ("/api/settings", "/api/preferences/notifications"):
        assert client.put(url, json={"high_enabled": False}).status_code == 200
        for bad in ("false", "true", 0, 1, None, [True]):
            resp = client.put(url, json={"high_enabled": bad})
            assert resp.status_code == 400 and "true or false" in resp.get_json()["error"]
        assert client.get(url).get_json()["preferences"]["high_enabled"] is False
        assert client.put(url, json=[True]).status_code == 400
        assert client.put(url, json={"unknown": "x", "high_enabled": True}).status_code == 200


def test_sound_preferences_are_stored_per_user(app_module, client):
    """Task 4: the alert-sound switch and volume live in the preferences API, not localStorage."""
    email, password = _verified_user(app_module)
    _login(client, email, password)
    prefs = client.get("/api/preferences/notifications").get_json()["preferences"]
    assert prefs["sound_enabled"] is False and prefs["sound_volume"] == 80
    resp = client.put("/api/preferences/notifications", json={"sound_enabled": True, "sound_volume": 35})
    assert resp.status_code == 200
    assert resp.get_json()["preferences"]["sound_enabled"] is True
    assert client.get("/api/settings").get_json()["preferences"]["sound_volume"] == 35
    for bad in (101, -1, 50.5, "60", True, None):
        assert client.put("/api/preferences/notifications", json={"sound_volume": bad}).status_code == 400
    assert client.get("/api/preferences/notifications").get_json()["preferences"]["sound_volume"] == 35


def test_sound_columns_are_added_to_an_old_database(tmp_path):
    import sqlite3

    from auth_service import AuthStore

    db = tmp_path / "old.db"
    with sqlite3.connect(db) as conn:  # the task 3 schema, without the sound columns
        conn.execute("CREATE TABLE notification_preferences (user_id INTEGER PRIMARY KEY, "
                     "critical_enabled INTEGER NOT NULL DEFAULT 1, high_enabled INTEGER NOT NULL DEFAULT 1, "
                     "medium_enabled INTEGER NOT NULL DEFAULT 1, low_enabled INTEGER NOT NULL DEFAULT 1, "
                     "firewall_enabled INTEGER NOT NULL DEFAULT 1, system_enabled INTEGER NOT NULL DEFAULT 1)")
        conn.execute("INSERT INTO notification_preferences(user_id) VALUES (7)")
    store = AuthStore(str(db))
    store.initialize()
    prefs = store.get_notification_preferences(7)
    assert prefs["sound_enabled"] is False and prefs["sound_volume"] == 80 and prefs["high_enabled"] is True


def test_endpoint_registration_syncs_asset_inventory(app_module, client, monkeypatch):
    email, password = _verified_user(app_module)
    _login(client, email, password)
    monkeypatch.setattr(app_module, "is_local_ip", lambda ip, local_ips=None: True)
    resp = client.post("/api/endpoints", json={
        "device_name": "laptop", "local_ip": "10.77.0.5", "criticality": "HIGH",
    })
    assert resp.status_code == 201, resp.get_json()
    asset = app_module.asset_inventory.get("10.77.0.5")
    assert asset is not None and asset["criticality"] == "HIGH" and asset["name"] == "laptop"


def test_auth_user_uses_module_store(app_module, monkeypatch):
    class Store:
        def resolve_session(self, token):
            return {"user_id": 42, "email": "x@example.com"} if token == "t" else None

    monkeypatch.setattr(app_module, "auth_store", Store())
    assert app_module.auth_user("t")["user_id"] == 42
    assert app_module.auth_user("nope") is None
    assert app_module.auth_user(None) is None


def test_unauthenticated_api_returns_401(client):
    for path in ("/api/auth/me", "/api/runtime/health", "/api/incidents", "/api/settings"):
        assert client.get(path).status_code == 401


def test_health_never_loads_models_in_request(app_module, client, monkeypatch):
    """B1: a cold /api/runtime/health returns immediately with a 'loading' status."""
    import threading
    import detect

    release = threading.Event()
    calls = []

    def slow_ai_status():
        calls.append(1)
        release.wait(10)
        return {"ai_available": True, "ai_error": None, "anomaly_available": True, "anomaly_error": None}

    monkeypatch.setattr(detect, "ai_status", slow_ai_status)
    monkeypatch.setattr(app_module, "_model_warmup_thread", None)
    monkeypatch.setattr(app_module, "_model_warmup_done", threading.Event())

    email, password = _verified_user(app_module)
    _login(client, email, password)
    resp = client.get("/api/runtime/health")
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["ai_available"] is False and body["ai_error"] == app_module.MODELS_LOADING_MESSAGE
    # state_lock is free while the models load
    assert app_module.ids_app.state_lock.acquire(timeout=1)
    app_module.ids_app.state_lock.release()

    release.set()
    app_module._model_warmup_thread.join(5)
    body = client.get("/api/runtime/health").get_json()
    assert body["ai_available"] is True and body["ai_error"] is None
    assert set(body) >= {"state", "packets_received", "anomaly_available", "anomaly_error"}


def test_foreign_host_and_cross_origin_writes_rejected(app_module, client):
    # DNS-rebinding style Host
    assert client.get("/api/auth/me", headers={"Host": "evil.example:5050"}).status_code == 421
    assert client.get("/", headers={"Host": "127.0.0.1:5050"}).status_code == 200
    # cross-origin state-changing request
    resp = client.post("/api/auth/logout", headers={"Origin": "http://localhost:8080"})
    assert resp.status_code == 403
    resp = client.post("/api/auth/logout", headers={"Origin": "null"})
    assert resp.status_code == 403
    # same-origin (what the dashboard sends) and no-Origin clients still work
    assert client.post("/api/auth/logout", headers={"Origin": "http://localhost"}).status_code == 200
    assert client.post("/api/auth/logout").status_code == 200


def test_login_lockout_after_repeated_failures(app_module, client):
    email, password = _verified_user(app_module)
    app_module.login_failures.reset(("127.0.0.1", email))
    for _ in range(10):
        assert client.post("/api/auth/login", json={"email": email, "password": "wrong-Passw0rd!"}).status_code == 403
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 429  # locked even with the right password
    app_module.login_failures.reset(("127.0.0.1", email))
    assert client.post("/api/auth/login", json={"email": email, "password": password}).status_code == 200


def test_verification_mail_rate_limit(app_module, client, monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "send_verification_email", lambda e, t: sent.append(e) or True)
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))
    codes = [client.post("/api/auth/register", json={"email": f"rl{i}x{next(_counter)}@example.com",
                                                     "password": "Str0ng-Passw0rd!"}).status_code
             for i in range(6)]
    assert codes == [201] * 5 + [429]
    assert len(sent) == 5
    app_module.verification_mail_limiter.reset(("mail", "127.0.0.1"))


def test_unknown_email_still_pays_hash_cost(app_module, monkeypatch):
    import auth_service

    calls = []
    real = auth_service.check_password_hash
    monkeypatch.setattr(auth_service, "check_password_hash", lambda h, p: calls.append(1) or real(h, p))
    assert app_module.auth_store.authenticate("nobody-here@example.com", "x") is None
    assert calls == [1]
