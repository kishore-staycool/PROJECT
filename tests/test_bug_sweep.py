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
