"""Task 4 / Problem 7: SMTP settings from the Settings page, password encrypted at rest.

No real e-mail: smtplib.SMTP is replaced by a recorder (conftest already refuses
real connections).
"""
from __future__ import annotations

import logging

import pytest

from tests.test_app_api import _FakeSniffer, _login, _verified_user

PASSWORD = "Sm7p-Secret-Value!"


class _RecordingSMTP:
    sent: list = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.tls = context is not None

    def login(self, user, password):
        self.user, self.password = user, password

    def send_message(self, msg):
        _RecordingSMTP.sent.append((self.host, self.port, self.user, self.password, msg["To"], msg["Subject"]))


@pytest.fixture()
def env(monkeypatch):
    import app
    import email_verification

    app.ids_app.sniffer_factory = _FakeSniffer
    app.ids_app.reconcile_after_endpoint_change = lambda: None
    app.app.config["TESTING"] = True
    _RecordingSMTP.sent = []
    monkeypatch.setattr(email_verification.smtplib, "SMTP", _RecordingSMTP)
    app.auth_store.set_setting("smtp", None)
    client = app.app.test_client()
    email, password = _verified_user(app)
    _login(client, email, password)
    yield app, client, email, monkeypatch
    app.auth_store.set_setting("smtp", None)


def _admin(app, monkeypatch, value=True):
    monkeypatch.setattr(app, "is_admin", lambda user: value)


def test_non_admin_can_read_but_not_change(env):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch, False)
    body = client.get("/api/settings/mail").get_json()
    assert body["editable"] is False and body["source"] == "env" and "password" not in body
    assert client.put("/api/settings/mail", json={"host": "smtp.example.com"}).status_code == 403
    assert client.post("/api/settings/mail/test").status_code == 403


def test_saved_settings_are_used_and_password_is_encrypted(env, caplog):
    app, client, email, monkeypatch = env
    _admin(app, monkeypatch)
    caplog.set_level(logging.DEBUG)
    resp = client.put("/api/settings/mail", json={"host": "smtp.example.com", "port": 2525,
                                                  "from_addr": "alerts@example.com", "username": "mailer",
                                                  "password": PASSWORD})
    assert resp.status_code == 200, resp.get_json()
    body = resp.get_json()
    assert body["password_set"] is True and body["source"] == "settings" and "password" not in body
    raw = app.auth_store.get_setting("smtp")
    assert PASSWORD not in raw and '"password": "dpapi:' in raw  # encrypted at rest
    assert PASSWORD not in caplog.text  # never logged
    # every mail now goes through the saved server, with the saved login
    test = client.post("/api/settings/mail/test")
    assert test.status_code == 200 and test.get_json()["to"] == email
    assert _RecordingSMTP.sent[-1][:5] == ("smtp.example.com", 2525, "mailer", PASSWORD, email)
    import email_verification
    assert email_verification.send_verification_email("new@example.com", "123456") is True
    assert _RecordingSMTP.sent[-1][0] == "smtp.example.com"


def test_password_is_kept_cleared_and_host_clear_returns_to_env(env):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch)
    base = {"host": "smtp.example.com", "port": 587, "from_addr": "alerts@example.com"}
    client.put("/api/settings/mail", json=dict(base, password=PASSWORD))
    kept = client.put("/api/settings/mail", json=dict(base, port=465)).get_json()
    assert kept["password_set"] is True and kept["port"] == 465
    assert app.mail_settings.effective()["password"] == PASSWORD
    cleared = client.put("/api/settings/mail", json={"password": ""}).get_json()
    assert cleared["password_set"] is False and cleared["host"] == "smtp.example.com"
    back = client.put("/api/settings/mail", json={"host": ""}).get_json()
    assert back["stored"] is False and back["source"] == "env"
    assert app.auth_store.get_setting("smtp") is None


@pytest.mark.parametrize("body, problem", [
    ({"host": "bad host!", "from_addr": "a@example.com"}, "host"),
    ({"host": "smtp.example.com", "port": 0, "from_addr": "a@example.com"}, "port"),
    ({"host": "smtp.example.com", "port": "25", "from_addr": "a@example.com"}, "port"),
    ({"host": "smtp.example.com", "port": True, "from_addr": "a@example.com"}, "port"),
    ({"host": "smtp.example.com", "from_addr": "not-an-address"}, ""),
    ({"host": "smtp.example.com"}, "from_addr"),
    ({"host": "smtp.example.com", "from_addr": "a@example.com", "password": 5}, "password"),
    ({"host": 7}, "host"),
])
def test_invalid_mail_settings_are_refused(env, body, problem):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch)
    resp = client.put("/api/settings/mail", json=body)
    assert resp.status_code == 400 and problem in resp.get_json()["error"]
    assert app.auth_store.get_setting("smtp") is None


def test_test_mail_failure_is_generic(env):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch)
    client.put("/api/settings/mail", json={"host": "smtp.example.com", "from_addr": "a@example.com",
                                           "password": PASSWORD})

    class Failing(_RecordingSMTP):
        def login(self, user, password):
            raise OSError(f"auth failed for {password}")

    import email_verification
    monkeypatch.setattr(email_verification.smtplib, "SMTP", Failing)
    resp = client.post("/api/settings/mail/test")
    assert resp.status_code == 502 and PASSWORD not in resp.get_data(as_text=True)



# --- fresh install: the first account can be created before any mail server exists -----
@pytest.fixture()
def fresh_install(monkeypatch, tmp_path):
    import app
    from auth_service import AuthStore

    store = AuthStore(str(tmp_path / "fresh.db"))
    store.initialize()
    monkeypatch.setattr(app, "auth_store", store)
    monkeypatch.setattr(app, "verification_email_configured", lambda: False)
    monkeypatch.setattr(app, "send_verification_email", lambda *a: (_ for _ in ()).throw(AssertionError("no mail")))
    app.verification_mail_limiter.reset(("mail", "127.0.0.1"))
    app.app.config["TESTING"] = True
    yield app, store, app.app.test_client()
    app.verification_mail_limiter.reset(("mail", "127.0.0.1"))


def test_first_account_without_mail_server_is_verified_admin(fresh_install, monkeypatch):
    app, store, client = fresh_install
    monkeypatch.delenv("IDPS_ADMIN_EMAILS", raising=False)
    resp = client.post("/api/auth/register", json={"email": "owner@example.com", "password": "Str0ng-Passw0rd!"})
    assert resp.status_code == 201 and resp.get_json()["verified"] is True
    assert client.post("/api/auth/login", json={"email": "owner@example.com",
                                                "password": "Str0ng-Passw0rd!"}).status_code == 200
    assert client.get("/api/auth/me").get_json()["is_admin"] is True
    assert client.get("/api/settings/mail").get_json()["editable"] is True
    # the second account gets the normal rules: no mail server -> 503, nothing created
    other = app.app.test_client()
    second = other.post("/api/auth/register", json={"email": "second@example.com", "password": "Str0ng-Passw0rd!"})
    assert second.status_code == 503 and store.user_count() == 1


def test_bootstrap_only_from_this_machine(fresh_install):
    app, store, client = fresh_install
    resp = client.post("/api/auth/register", json={"email": "remote@example.com", "password": "Str0ng-Passw0rd!"},
                       environ_base={"REMOTE_ADDR": "192.168.1.50"})
    assert resp.status_code == 503 and store.user_count() == 0


def test_bootstrap_not_used_when_mail_is_configured(fresh_install, monkeypatch):
    app, store, client = fresh_install
    monkeypatch.setattr(app, "verification_email_configured", lambda: True)
    sent = []
    monkeypatch.setattr(app, "send_verification_email", lambda e, t: sent.append(e) or True)
    resp = client.post("/api/auth/register", json={"email": "owner@example.com", "password": "Str0ng-Passw0rd!"})
    assert resp.status_code == 201 and "verified" not in resp.get_json() and sent == ["owner@example.com"]
    assert store.first_user_id() is None  # still needs the code



def test_test_mail_is_rate_limited(env):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch)
    client.put("/api/settings/mail", json={"host": "smtp.example.com", "from_addr": "a@example.com",
                                           "password": PASSWORD})
    codes = [client.post("/api/settings/mail/test").status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    app.mail_test_limiter._events.clear()



def test_saved_config_never_mixes_with_env_user_name(env):
    app, client, _, monkeypatch = env
    _admin(app, monkeypatch)
    monkeypatch.setenv("IDPS_SMTP_USERNAME", "env-user")
    client.put("/api/settings/mail", json={"host": "smtp.example.com", "from_addr": "a@example.com",
                                           "password": PASSWORD})  # no user name saved
    assert client.post("/api/settings/mail/test").status_code == 200
    assert _RecordingSMTP.sent[-1][2] == "a@example.com"  # the saved sender, not the .env user
    app.mail_test_limiter._events.clear()
