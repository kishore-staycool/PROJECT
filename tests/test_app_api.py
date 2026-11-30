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
