"""Task 3 / Problem 2: permanent firewall blocks."""
from __future__ import annotations

import sqlite3
import subprocess
import time

import pytest

from firewall import FirewallManager, FirewallStatus, is_permanent_duration
from tests.test_firewall import ATTACKER, Clock, FakeNetsh, _wait


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError(f"real subprocess call attempted: {a}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def _mgr(tmp_path, netsh=None, clock=None, mode="enforce", **kw):
    mgr = FirewallManager(mode=mode, db_path=str(tmp_path / "fw.db"), runner=netsh or FakeNetsh(),
                          is_elevated=lambda: True, local_ips=lambda: {"10.0.0.5"},
                          system_ips=lambda: {"10.0.0.1"}, clock=clock or Clock(), sweep_interval=0.02, **kw)
    mgr.start()
    return mgr


@pytest.mark.parametrize("value, expected", [(0, True), ("permanent", True), ("PERMANENT", True),
                                             (0.0, True), (60, False), ("60", False), (None, False)])
def test_permanent_duration_values(value, expected):
    assert is_permanent_duration(value) is expected


def test_permanent_block_api_fields_and_never_swept(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh, clock)
    result = mgr.block_ip(ATTACKER, "permanent", "Severe DoS: risk 97", attack_type="DoS")
    assert result.permanent and result.expires_at is None
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    (block,) = mgr.list_blocks()
    assert block["permanent"] is True and block["expires_at"] is None and block["remaining_seconds"] is None
    assert block["duration_seconds"] == 0 and block["blocked_at"] == block["created_at"]
    clock.t += 20 * 365 * 86400  # 20 years later
    time.sleep(0.2)
    assert mgr.list_blocks()[0]["status"] == "BLOCKED"
    assert not any(c[3] == "delete" for c in netsh.calls[1:])  # only the pre-add dedup delete
    mgr.shutdown()


def test_duration_zero_is_permanent(tmp_path):
    mgr = _mgr(tmp_path, mode="dry_run")
    assert mgr.block_ip(ATTACKER, 0).permanent
    assert mgr.list_blocks()[0]["permanent"] is True
    mgr.shutdown()


def test_temporary_block_upgraded_to_permanent_in_place(tmp_path):
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh)
    first = mgr.block_ip(ATTACKER, 3600, "DoS")
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    adds = sum(c[3] == "add" for c in netsh.calls)
    upgraded = mgr.block_ip(ATTACKER, 0, "Repeat offender: 2nd DoS in 24 h")
    assert upgraded.upgraded and upgraded.permanent and upgraded.block_id == first.block_id
    assert sum(c[3] == "add" for c in netsh.calls) == adds  # same rule, no new netsh
    (block,) = mgr.list_blocks()
    assert block["permanent"] and block["reason"].startswith("Repeat offender")
    later = mgr.block_ip(ATTACKER, 3600, "DoS")  # a temporary decision never downgrades
    assert later.permanent and not later.upgraded
    mgr.shutdown()


def test_restart_keeps_permanent(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh, clock)
    mgr.block_ip(ATTACKER, 0, "severe")
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    mgr.shutdown()
    clock.t += 365 * 86400
    again = _mgr(tmp_path, netsh, clock)
    assert _wait(lambda: any(c[3] == "show" for c in netsh.calls[-2:]))
    (block,) = again.list_blocks()
    assert block["permanent"] and block["status"] == "BLOCKED" and block["expires_at"] is None
    assert f"CHIPI_BLOCK_{ATTACKER}" in netsh.rules
    again.shutdown()


def test_unblock_removes_permanent(tmp_path):
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh)
    mgr.block_ip(ATTACKER, 0)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    assert mgr.unblock_ip(ATTACKER).status is FirewallStatus.PENDING
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "UNBLOCKED")
    assert f"CHIPI_BLOCK_{ATTACKER}" not in netsh.rules
    mgr.shutdown()


@pytest.mark.parametrize("keep, survives", [(True, True), (False, False)])
def test_cleanup_on_exit_and_keep_permanent(tmp_path, keep, survives):
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh, cleanup_on_exit=True, keep_permanent_on_exit=keep)
    mgr.block_ip("203.0.113.1", 0)
    mgr.block_ip("203.0.113.2", 600)
    assert _wait(lambda: len(netsh.rules) == 2)
    mgr.shutdown()
    assert ("CHIPI_BLOCK_203.0.113.1" in netsh.rules) is survives
    assert "CHIPI_BLOCK_203.0.113.2" not in netsh.rules


def test_permanent_obeys_protection_and_cap(tmp_path):
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, netsh, max_rules=1, allowlist="198.51.100.0/24")
    for ip in ("10.0.0.5", "10.0.0.1", "127.0.0.1", "198.51.100.9"):
        assert mgr.block_ip(ip, 0).status is FirewallStatus.SKIPPED_PROTECTED, ip
    assert mgr.block_ip("203.0.113.1", 0).status is FirewallStatus.PENDING
    assert mgr.block_ip("203.0.113.2", 0).status is FirewallStatus.CAP_REACHED
    mgr.shutdown()


def test_old_database_is_migrated(tmp_path):
    db = tmp_path / "fw.db"
    with sqlite3.connect(db) as conn:
        conn.execute("""CREATE TABLE firewall_blocks (block_id TEXT PRIMARY KEY, ip TEXT NOT NULL, reason TEXT,
            incident_id TEXT, attack_type TEXT, created_at REAL NOT NULL, expires_at REAL NOT NULL,
            status TEXT NOT NULL, mode TEXT NOT NULL, detail TEXT, updated_at REAL, duration_seconds REAL,
            protected_ip TEXT, created_by TEXT)""")
        conn.execute("INSERT INTO firewall_blocks VALUES ('FW-OLD','203.0.113.9','r',NULL,'DoS',?,?, "
                     "'DRY_RUN','dry_run',NULL,?,3600,NULL,NULL)", (1_000_000.0, 1_003_600.0, 1_000_000.0))
    mgr = _mgr(tmp_path, mode="dry_run")
    (block,) = mgr.list_blocks()
    assert block["block_id"] == "FW-OLD" and block["permanent"] is False
    mgr.block_ip("203.0.113.10", 0)
    mgr.shutdown()
    with sqlite3.connect(db) as conn:
        assert dict(conn.execute("SELECT block_id, permanent FROM firewall_blocks")) == {
            "FW-OLD": 0, next(b["block_id"] for b in mgr.list_blocks() if b["ip"] == "203.0.113.10"): 1}
