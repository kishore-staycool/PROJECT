"""AuthStore: atomic token use / endpoint registration (P23), indexes + token retention (P20)."""
from __future__ import annotations

import sqlite3
import threading
import time

import pytest

from auth_service import AuthStore


@pytest.fixture()
def store(tmp_path):
    return AuthStore(tmp_path / "idps.db")


def _user(store, n):
    user_id, token = store.register_user(f"u{n}@example.com", "Str0ng-Passw0rd!")
    return user_id, token


def _race(fn, n=8):
    barrier = threading.Barrier(n)
    results = []

    def run():
        barrier.wait()
        try:
            results.append(fn())
        except Exception as exc:  # noqa: BLE001
            results.append(exc)

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_verification_token_single_use_even_concurrently(store):
    _, token = _user(store, 1)
    results = _race(lambda: store.verify_email(token))
    assert results.count(True) == 1 and results.count(False) == len(results) - 1
    assert store.verify_email(token) is False


def test_concurrent_cross_tenant_registration_has_one_owner(store):
    users = []
    for n in range(2, 6):
        uid, tok = _user(store, n)
        assert store.verify_email(tok)
        users.append(uid)
    it = iter(users * 2)
    lock = threading.Lock()

    def register():
        with lock:
            uid = next(it)
        return store.register_endpoint(uid, "pc", "10.20.30.40")

    results = _race(register, n=8)
    owners = {r for r in results if isinstance(r, int)}
    errors = [r for r in results if isinstance(r, Exception)]
    assert errors and all(isinstance(e, ValueError) for e in errors), errors
    with sqlite3.connect(store.db_path) as db:
        active = db.execute(
            "SELECT DISTINCT e.user_id FROM protected_ips p JOIN endpoints e ON e.id=p.endpoint_id "
            "WHERE p.ip_address='10.20.30.40' AND p.is_active=1").fetchall()
    assert len(active) == 1 and len(owners) == 1


def test_stale_tokens_are_purged(store):
    uid, tok = _user(store, 7)
    assert store.verify_email(tok)
    now = time.time()
    with sqlite3.connect(store.db_path) as db:
        db.execute("UPDATE user_tokens SET used_at=? WHERE user_id=?", (now - 3 * 86400, uid))
        db.execute("INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) "
                   "VALUES(?,?,?,?,?)", (uid, "old-session", "SESSION", now - 2 * 86400, now - 9 * 86400))
        db.execute("INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) "
                   "VALUES(?,?,?,?,?)", (uid, "live-session", "SESSION", now + 3600, now))
    assert store.purge_stale_tokens() == 2
    with sqlite3.connect(store.db_path) as db:
        left = [r[0] for r in db.execute("SELECT token_digest FROM user_tokens WHERE user_id=?", (uid,))]
    assert left == ["live-session"]


def test_login_and_session_still_work(store):
    uid, tok = _user(store, 8)
    assert store.authenticate("u8@example.com", "Str0ng-Passw0rd!") is None  # not verified
    assert store.verify_email(tok)
    session = store.authenticate("u8@example.com", "Str0ng-Passw0rd!")
    assert session and store.resolve_session(session)["user_id"] == uid
    store.logout(session)
    assert store.resolve_session(session) is None


def test_lookup_indexes_exist(store):
    with sqlite3.connect(store.db_path) as db:
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_endpoints_local_ip", "idx_protected_ips_ip", "idx_tokens_user_purpose"} <= names
