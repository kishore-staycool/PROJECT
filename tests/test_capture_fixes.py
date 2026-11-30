"""capture_session / capture_session_api fixes: P7 (per-connection pragmas), P28 (no orphan
ACTIVE row when the PCAP cannot be opened), P22 (large downloads are streamed)."""
from __future__ import annotations

import contextlib
import sqlite3

import pytest

import capture_session


def test_wal_pragma_once_per_db(monkeypatch):
    conn = capture_session._connect()
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        conn.close()
    assert capture_session._db_path() in capture_session._prepared_db_paths


def test_failed_session_insert_leaves_nothing_behind(monkeypatch):
    @contextlib.contextmanager
    def broken_db():
        raise sqlite3.OperationalError("database is locked")
        yield  # pragma: no cover

    before = dict(capture_session._active_sessions)
    monkeypatch.setattr(capture_session, "_db", broken_db)
    with pytest.raises(sqlite3.OperationalError):
        capture_session.start_session(987654)
    assert capture_session._active_sessions == before
    assert capture_session.get_active_session_id(987654) is None
    # the PCAP handle was closed, so the file can be removed (Windows would refuse otherwise)
    for pcap in (capture_session._data_root() / "987654").glob("*/capture.pcap"):
        pcap.unlink()


@pytest.fixture()
def logged_in_client():
    import app as app_module
    from tests.test_app_api import _login, _verified_user

    app_module.ids_app.reconcile_after_endpoint_change = lambda: None
    client = app_module.app.test_client()
    email, password = _verified_user(app_module)
    _login(client, email, password)
    return app_module, client


@pytest.mark.parametrize("threshold", [0, 10**9])
def test_download_buffered_and_streamed_return_same_bytes(logged_in_client, monkeypatch, tmp_path, threshold):
    import capture_session_api

    app_module, client = logged_in_client
    payload = bytes(range(256)) * 400
    f = tmp_path / "capture.pcap"
    f.write_bytes(payload)
    monkeypatch.setattr(capture_session, "resolve_download_path", lambda uid, sid, kind: f)
    monkeypatch.setattr(capture_session_api, "STREAM_DOWNLOAD_THRESHOLD_BYTES", threshold)
    resp = client.get("/api/capture-sessions/SES-ABC/download/pcap")
    assert resp.status_code == 200
    assert resp.data == payload
    assert "SES-ABC-capture.pcap" in resp.headers["Content-Disposition"]
    resp.close()
