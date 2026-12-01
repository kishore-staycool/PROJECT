"""Task 3 / Problem 1: a stale DRY_RUN record must never stop real blocking."""
from __future__ import annotations

import logging
import subprocess

import pytest

from firewall import FirewallManager, FirewallStatus, NOT_ADMIN_REASON
from tests.test_firewall import ATTACKER, Clock, FakeNetsh, _wait


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError(f"real subprocess call attempted: {a}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def _mgr(tmp_path, mode, netsh=None, clock=None, elevated=True):
    mgr = FirewallManager(mode=mode, db_path=str(tmp_path / "fw.db"), runner=netsh or FakeNetsh(),
                          is_elevated=lambda: elevated, local_ips=lambda: {"10.0.0.5"},
                          system_ips=lambda: {"10.0.0.1"}, clock=clock or Clock(), sweep_interval=0.02)
    mgr.start()
    return mgr


def _adds(netsh):
    return [c for c in netsh.calls if c[3] == "add"]


def test_dry_run_record_is_upgraded_in_enforce_same_process(tmp_path):
    """Same manager, mode flipped at runtime (e.g. mode-switch scenario)."""
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, "dry_run", netsh)
    first = mgr.block_ip(ATTACKER, 600, "DoS")
    assert first.status is FirewallStatus.DRY_RUN and netsh.calls == []
    mgr.mode = "enforce"
    again = mgr.block_ip(ATTACKER, 600, "DoS")
    assert again.status is FirewallStatus.PENDING and again.new and again.block_id == first.block_id
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    (add,) = _adds(netsh)  # real netsh args executed exactly once
    assert add[4:] == ["rule", f"name=CHIPI_BLOCK_{ATTACKER}", "dir=in", "action=block",
                       f"remoteip={ATTACKER}", "enable=yes", "profile=any"]
    blocks = mgr.list_blocks()
    assert len(blocks) == 1 and blocks[0]["mode"] == "enforce"  # one record per IP
    mgr.block_ip(ATTACKER, 600, "DoS")  # now a real block: extend only
    assert len(_adds(netsh)) == 1
    mgr.shutdown()


def test_restart_in_enforce_reapplies_live_dry_run_block_and_closes_expired(tmp_path):
    clock = Clock()
    dry = _mgr(tmp_path, "dry_run", clock=clock)
    dry.block_ip(ATTACKER, 3600, "DoS")
    dry.block_ip("203.0.113.7", 60, "short")
    dry.shutdown()
    clock.t += 120  # the short one expired meanwhile

    netsh = FakeNetsh()
    enforce = _mgr(tmp_path, "enforce", netsh, clock=clock)
    assert _wait(lambda: any(b["ip"] == ATTACKER and b["status"] == "BLOCKED" for b in enforce.list_blocks()))
    assert [c[5] for c in _adds(netsh)] == [f"name=CHIPI_BLOCK_{ATTACKER}"]
    by_ip = {b["ip"]: b for b in enforce.list_blocks()}
    assert by_ip[ATTACKER]["mode"] == "enforce"
    assert by_ip["203.0.113.7"]["status"] == "EXPIRED"
    assert enforce.status()["active_rules"] == 1
    enforce.shutdown()


def test_restart_in_enforce_not_admin_fails_dry_run_conversion(tmp_path):
    clock = Clock()
    dry = _mgr(tmp_path, "dry_run", clock=clock)
    dry.block_ip(ATTACKER, 3600, "DoS")
    dry.shutdown()
    netsh = FakeNetsh()
    enforce = _mgr(tmp_path, "enforce", netsh, clock=clock, elevated=False)
    assert _wait(lambda: enforce.list_blocks()[0]["status"] == "FAILED")
    assert enforce.list_blocks()[0]["detail"] == NOT_ADMIN_REASON and netsh.calls == []
    enforce.shutdown()


def test_restart_protected_dry_run_block_is_not_applied(tmp_path):
    clock = Clock()
    dry = FirewallManager(mode="dry_run", db_path=str(tmp_path / "fw.db"), runner=FakeNetsh(),
                          local_ips=lambda: set(), system_ips=lambda: set(), clock=clock)
    dry.block_ip("10.0.0.1", 3600, "x")  # not yet known as the gateway
    dry.shutdown()
    netsh = FakeNetsh()
    enforce = _mgr(tmp_path, "enforce", netsh, clock=clock)  # gateway 10.0.0.1 now known
    assert _wait(lambda: enforce.list_blocks()[0]["status"] == "SKIPPED_PROTECTED")
    assert _adds(netsh) == []
    enforce.shutdown()


def test_dry_run_mode_never_upgrades(tmp_path):
    netsh = FakeNetsh()
    mgr = _mgr(tmp_path, "dry_run", netsh)
    for _ in range(3):
        assert mgr.block_ip(ATTACKER, 600).status is FirewallStatus.DRY_RUN
    mgr.shutdown()
    assert netsh.calls == []


def test_real_rule_kept_and_shown_after_switch_to_dry_run(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    real = _mgr(tmp_path, "enforce", netsh, clock=clock)
    real.block_ip(ATTACKER, 60)
    assert _wait(lambda: real.list_blocks()[0]["status"] == "BLOCKED")
    real.shutdown()
    dry = _mgr(tmp_path, "dry_run", netsh, clock=clock)
    (block,) = dry.list_blocks()
    assert block["status"] == "BLOCKED" and block["mode"] == "enforce"  # true status
    clock.t += 120
    import time
    time.sleep(0.2)  # sweeps run, but dry_run never deletes a real rule
    assert f"CHIPI_BLOCK_{ATTACKER}" in netsh.rules
    assert dry.list_blocks()[0]["status"] == "BLOCKED"
    dry.shutdown()


@pytest.mark.parametrize("env, explicit, expected", [
    ({"IDPS_FIREWALL_MODE": "enforce"}, None, "os-env"),
    ({}, None, "default"),
    ({}, "dry_run", "explicit"),
])
def test_mode_source(monkeypatch, tmp_path, env, explicit, expected):
    monkeypatch.delenv("IDPS_FIREWALL_MODE", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    mgr = FirewallManager(mode=explicit, db_path=str(tmp_path / "m.db"), runner=FakeNetsh())
    assert mgr.mode_source == expected and mgr.status()["mode_source"] == expected


def test_startup_log_line(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="firewall")
    mgr = FirewallManager(mode="dry_run", db_path=str(tmp_path / "l.db"), runner=FakeNetsh(),
                          allowlist="10.9.0.0/16,10.8.0.1", is_elevated=lambda: False)
    mgr.set_mode_source(r".env at D:\x\.env")
    mgr.start()
    assert (r"Firewall mode=dry_run (source: .env at D:\x\.env), elevated=False, "
            "allowlist=2 entries, active_blocks=0") in caplog.text
    mgr.shutdown()


def test_app_setting_source_and_unloaded_dotenv(monkeypatch, tmp_path):
    import app

    monkeypatch.setattr(app, "_ENV_BEFORE_DOTENV", frozenset({"A"}))
    monkeypatch.setattr(app, "DOTENV_PATH", str(tmp_path / "loaded" / ".env"))
    monkeypatch.setenv("A", "1")
    monkeypatch.setenv("B", "1")
    monkeypatch.delenv("C", raising=False)
    assert app.setting_source("A") == "os-env"
    assert app.setting_source("B") == f".env at {tmp_path / 'loaded' / '.env'}"
    assert app.setting_source("C") == "default"
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / ".env").write_text("X=1\n", encoding="utf-8")
    monkeypatch.chdir(other)
    assert app.unloaded_dotenv_files()[0] == str(other / ".env")
    assert app.api_firewall_status  # route exists; mode_source is in firewall status()
