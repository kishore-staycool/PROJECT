"""Incident e-mail delivery off the packet thread (P13) and verified STARTTLS (S3).
No real SMTP: smtplib.SMTP is replaced by a recorder in every test."""
from __future__ import annotations

import ssl
import threading
import time

import email_verification
from notification_service import AsyncAlertDispatcher


def _wait(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_dispatcher_does_not_block_and_dedups_in_flight():
    d = AsyncAlertDispatcher()
    release = threading.Event()
    sent, delivered = [], []

    def slow_send():
        release.wait(5)
        sent.append(1)
        return True

    t0 = time.perf_counter()
    assert d.submit(("INC-1", "HIGH"), slow_send, lambda: delivered.append("INC-1/HIGH"))
    assert time.perf_counter() - t0 < 0.5  # caller is not blocked by SMTP
    assert not d.submit(("INC-1", "HIGH"), slow_send, lambda: delivered.append("dup"))  # same key in flight
    assert d.submit(("INC-1", "CRITICAL"), lambda: True, lambda: delivered.append("INC-1/CRITICAL"))  # escalation
    release.set()
    assert _wait(lambda: d.in_flight() == 0)
    assert delivered == ["INC-1/HIGH", "INC-1/CRITICAL"] and sent == [1]
    # after completion the same key can be sent again (e.g. retry after failure)
    assert d.submit(("INC-1", "HIGH"), lambda: False, lambda: delivered.append("never"))
    assert _wait(lambda: d.in_flight() == 0)
    assert "never" not in delivered


def test_dispatcher_survives_send_exceptions():
    d = AsyncAlertDispatcher()

    def boom():
        raise OSError("smtp down")

    assert d.submit("k", boom)
    assert _wait(lambda: d.in_flight() == 0)
    assert d.submit("k", lambda: True)


class _RecordingSMTP:
    instances: list = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.calls = host, port, []
        _RecordingSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.calls.append(("starttls", context))

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, msg):
        self.calls.append(("send", msg["To"], msg["Subject"]))


def test_smtp_send_verifies_server_certificate(monkeypatch):
    _RecordingSMTP.instances.clear()
    monkeypatch.setattr(email_verification.smtplib, "SMTP", _RecordingSMTP)
    assert email_verification.send_verification_email("u@example.com", "TOKEN123")
    (conn,) = _RecordingSMTP.instances
    kind, ctx = conn.calls[0]
    assert kind == "starttls" and isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert conn.calls[-1] == ("send", "u@example.com", "Verify your CHIPI-IDPS account")


def test_smtp_failure_returns_false(monkeypatch):
    class Down:
        def __init__(self, *a, **k):
            raise OSError("connection refused")

    monkeypatch.setattr(email_verification.smtplib, "SMTP", Down)
    assert email_verification.send_verification_email("u@example.com", "T") is False


def test_bad_smtp_port_does_not_crash(monkeypatch):
    monkeypatch.setenv("IDPS_SMTP_PORT", "not-a-port")
    assert email_verification._get_smtp_config()[1] == 587


def test_app_dispatch_alert_marks_and_publishes(monkeypatch):
    import app

    marked, published = [], []
    monkeypatch.setattr(app.incident_email_notifier, "notify", lambda **kw: kw["severity"] == "HIGH")
    monkeypatch.setattr(app.incident_manager, "mark_alert_sent", lambda incident_id: marked.append(incident_id))
    monkeypatch.setattr(app.AIIDPSApplication, "publish_event",
                        staticmethod(lambda event_type, **payload: published.append((event_type, payload))))
    ok = app.ids_app.dispatch_alert("INC-9", "HIGH", {"severity": "HIGH"}, {"incident_id": "INC-9", "severity": "HIGH"})
    assert ok
    assert _wait(lambda: marked == ["INC-9"])
    assert published == [("alert.sent", {"incident_id": "INC-9", "severity": "HIGH"})]
    # failed delivery: nothing marked / published
    app.ids_app.dispatch_alert("INC-10", "LOW", {"severity": "LOW"}, {"incident_id": "INC-10"})
    assert _wait(lambda: app.alert_dispatcher.in_flight() == 0)
    assert marked == ["INC-9"] and len(published) == 1
