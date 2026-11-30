"""Firewall enforcement with a fake netsh: no real firewall command ever runs."""
from __future__ import annotations

import subprocess
import threading
import time

import pytest

import firewall
from firewall import FirewallManager, FirewallStatus, NOT_ADMIN_REASON

ATTACKER = "192.168.56.101"


class FakeNetsh:
    """Records every command and keeps a fake rule table."""

    def __init__(self, delay: float = 0.0, show_override: str | None = None, fail_add: bool = False):
        self.calls: list[list[str]] = []
        self.rules: dict[str, str] = {}
        self.delay = delay
        self.show_override = show_override
        self.fail_add = fail_add

    def __call__(self, args):
        self.calls.append(list(args))
        if self.delay:
            time.sleep(self.delay)
        assert args[:3] == ["netsh", "advfirewall", "firewall"], args
        verb = args[3]
        name = next(a.split("=", 1)[1] for a in args if a.startswith("name="))
        if verb == "add":
            if self.fail_add:
                return False, "", "The requested operation requires elevation."
            remote = next(a.split("=", 1)[1] for a in args if a.startswith("remoteip="))
            self.rules[name] = remote
            return True, "Ok.", ""
        if verb == "delete":
            if self.rules.pop(name, None) is None:
                return False, "No rules match the specified criteria.", ""
            return True, "Deleted 1 rule(s).\nOk.", ""
        if verb == "show":
            if self.show_override is not None:
                return True, self.show_override, ""
            if name not in self.rules:
                return False, "No rules match the specified criteria.", ""
            return True, (
                f"\nRule Name:                            {name}\n"
                "----------------------------------------------------------------------\n"
                "Enabled:                              Yes\n"
                "Direction:                            In\n"
                "Profiles:                             Domain,Private,Public\n"
                "LocalIP:                              Any\n"
                f"RemoteIP:                             {self.rules[name]}/32\n"
                "Protocol:                             Any\n"
                "Action:                               Block\nOk.\n"
            ), ""
        raise AssertionError(f"unexpected netsh verb {verb}")

    def verbs(self):
        return [c[3] for c in self.calls]


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _manager(tmp_path, mode="enforce", runner=None, elevated=True, clock=None, start=True, **kw):
    kw.setdefault("local_ips", lambda: {"10.0.0.5", "127.0.0.1"})
    kw.setdefault("protected_ips", lambda: {"10.0.0.5"})
    kw.setdefault("system_ips", lambda: {"10.0.0.1", "8.8.8.8", "10.0.0.255"})
    mgr = FirewallManager(
        mode=mode, db_path=str(tmp_path / "fw.db"), runner=runner or FakeNetsh(),
        is_elevated=lambda: elevated, clock=clock or Clock(), sweep_interval=0.02,
        allowlist=kw.pop("allowlist", "172.16.0.0/12, 198.51.100.9"), max_rules=kw.pop("max_rules", 100), **kw,
    )
    if start:
        mgr.start()  # as app.main() does: gateways/DNS known before the first block
    return mgr


def _wait(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError(f"real subprocess call attempted: {a}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def test_enforce_creates_inbound_rule_for_attacker_and_verifies(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    result = mgr.block_ip(ATTACKER, 600, "DoS", incident_id="INC-1", attack_type="DoS")
    assert result.status is FirewallStatus.PENDING and result.new
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    add = next(c for c in netsh.calls if c[3] == "add")
    assert add == [
        "netsh", "advfirewall", "firewall", "add", "rule", f"name=CHIPI_BLOCK_{ATTACKER}",
        "dir=in", "action=block", f"remoteip={ATTACKER}", "enable=yes", "profile=any",
    ]
    assert netsh.verbs().count("show") == 1  # ONE verification call
    block = mgr.list_blocks()[0]
    assert block["incident_id"] == "INC-1" and block["attack_type"] == "DoS"
    assert block["rule_name"] == f"CHIPI_BLOCK_{ATTACKER}"
    mgr.shutdown()


def test_reblock_only_extends_expiry(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, clock=clock)
    first = mgr.block_ip(ATTACKER, 600, "x")
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    calls = len(netsh.calls)
    clock.t += 100
    again = mgr.block_ip(ATTACKER, 600, "x")
    assert again.status is FirewallStatus.BLOCKED and not again.new
    assert again.expires_at == pytest.approx(first.expires_at + 100)
    shorter = mgr.block_ip(ATTACKER, 10, "x")  # never shortens
    assert shorter.expires_at == again.expires_at
    time.sleep(0.1)
    assert len(netsh.calls) == calls  # no new netsh work
    assert mgr.status()["active_rules"] == 1
    mgr.shutdown()


@pytest.mark.parametrize("ip, why", [
    ("10.0.0.5", "local"), ("127.0.0.1", "loopback"), ("169.254.1.1", "link-local"),
    ("224.0.0.251", "multicast"), ("255.255.255.255", "broadcast"), ("0.0.0.0", "unspecified"),
    ("10.0.0.1", "gateway"), ("8.8.8.8", "DNS"), ("10.0.0.255", "subnet broadcast"),
    ("172.20.1.1", "allowlisted"), ("198.51.100.9", "allowlisted"), ("::1", "loopback"),
])
def test_protected_ips_are_never_blocked(tmp_path, ip, why):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    result = mgr.block_ip(ip, 600, "x")
    assert result.status is FirewallStatus.SKIPPED_PROTECTED, why
    time.sleep(0.05)
    assert netsh.calls == []
    assert mgr.status()["active_rules"] == 0
    mgr.shutdown()


def test_registered_endpoint_ip_is_protected(tmp_path):
    mgr = _manager(tmp_path, protected_ips=lambda: {"192.168.56.1"})
    assert mgr.block_ip("192.168.56.1", 60).status is FirewallStatus.SKIPPED_PROTECTED
    mgr.shutdown()


def test_invalid_ip_fails_without_netsh(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    assert mgr.block_ip("1.2.3.4; del *", 60).status is FirewallStatus.FAILED
    assert netsh.calls == []
    mgr.shutdown()


def test_dry_run_makes_zero_subprocess_calls(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, mode="dry_run", runner=netsh)
    result = mgr.block_ip(ATTACKER, 600, "DoS")
    assert result.status is FirewallStatus.DRY_RUN and result.new
    assert mgr.unblock_ip(ATTACKER).status is FirewallStatus.UNBLOCKED
    mgr.block_ip(ATTACKER, 1, "again")
    time.sleep(0.1)
    mgr.shutdown()
    assert netsh.calls == []


def test_off_mode_is_alert_only(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, mode="off", runner=netsh)
    assert mgr.block_ip(ATTACKER, 600).status is FirewallStatus.ALERT_ONLY
    assert netsh.calls == [] and mgr.list_blocks() == []


def test_not_elevated_fails_without_netsh(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, elevated=False)
    result = mgr.block_ip(ATTACKER, 600, "DoS")
    assert result.status is FirewallStatus.FAILED and result.detail == NOT_ADMIN_REASON
    status = mgr.status()
    assert status["elevated"] is False and status["warning"] == NOT_ADMIN_REASON
    # a flood of packets does not create a record per packet
    for _ in range(50):
        assert mgr.block_ip(ATTACKER, 600, "DoS").status is FirewallStatus.FAILED
    assert len(mgr.list_blocks()) == 1
    time.sleep(0.05)
    mgr.shutdown()
    assert netsh.calls == []


def test_rule_cap(tmp_path):
    mgr = _manager(tmp_path, mode="dry_run", max_rules=2)
    assert mgr.block_ip("203.0.113.1", 60).status is FirewallStatus.DRY_RUN
    assert mgr.block_ip("203.0.113.2", 60).status is FirewallStatus.DRY_RUN
    third = mgr.block_ip("203.0.113.3", 60)
    assert third.status is FirewallStatus.CAP_REACHED
    assert mgr.status()["active_rules"] == 2
    # an already-blocked IP still extends at the cap
    assert mgr.block_ip("203.0.113.1", 60).status is FirewallStatus.DRY_RUN
    mgr.shutdown()


def test_expired_rule_is_removed(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, clock=clock)
    events = []
    mgr.add_listener(events.append)
    mgr.block_ip(ATTACKER, 60, "TEMP")
    assert _wait(lambda: mgr.status()["active_rules"] == 1 and mgr.list_blocks()[0]["status"] == "BLOCKED")
    clock.t += 61
    assert _wait(lambda: mgr.status()["active_rules"] == 0)
    assert netsh.verbs()[-1] == "delete"
    assert f"CHIPI_BLOCK_{ATTACKER}" not in netsh.rules
    assert mgr.list_blocks()[0]["status"] == "EXPIRED"
    assert [e["status"] for e in events] == ["BLOCKED", "EXPIRED"]
    mgr.shutdown()


def test_dry_run_block_expires_without_netsh(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, mode="dry_run", runner=netsh, clock=clock)
    mgr.block_ip(ATTACKER, 60)
    clock.t += 61
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "EXPIRED")
    mgr.shutdown()
    assert netsh.calls == []


def test_restart_reconcile(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, clock=clock)
    mgr.block_ip("203.0.113.10", 60, "short")
    mgr.block_ip("203.0.113.11", 3600, "long")
    assert _wait(lambda: sum(b["status"] == "BLOCKED" for b in mgr.list_blocks()) == 2)
    mgr.shutdown()

    clock.t += 120  # the short block expired while CHIPI was down
    netsh.calls.clear()
    again = _manager(tmp_path, runner=netsh, clock=clock)
    assert _wait(lambda: again.status()["active_rules"] == 1)
    remaining = again.list_blocks(include_history=False)
    assert [b["ip"] for b in remaining] == ["203.0.113.11"]
    assert "CHIPI_BLOCK_203.0.113.10" not in netsh.rules
    assert "CHIPI_BLOCK_203.0.113.11" in netsh.rules
    # the surviving rule was checked with show, not re-added
    assert ["netsh", "advfirewall", "firewall", "show", "rule", "name=CHIPI_BLOCK_203.0.113.11"] in netsh.calls
    assert not any(c[3] == "add" for c in netsh.calls)
    again.shutdown()


def test_restart_recreates_missing_rule(tmp_path):
    clock = Clock()
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, clock=clock)
    mgr.block_ip(ATTACKER, 3600)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    mgr.shutdown()
    netsh.rules.clear()  # someone deleted it in Windows
    again = _manager(tmp_path, runner=netsh, clock=clock)
    assert _wait(lambda: f"CHIPI_BLOCK_{ATTACKER}" in netsh.rules)
    again.shutdown()


def test_worker_never_blocks_caller(tmp_path):
    netsh = FakeNetsh(delay=0.5)
    mgr = _manager(tmp_path, runner=netsh)
    start = time.perf_counter()
    results = [mgr.block_ip(f"203.0.113.{i}", 60) for i in range(1, 6)]
    elapsed = time.perf_counter() - start
    assert elapsed < 0.2, elapsed
    assert all(r.status is FirewallStatus.PENDING for r in results)
    assert threading.current_thread().name != "firewall-worker"
    mgr.shutdown(timeout=0.1)


def test_queue_full_fails_fast(tmp_path):
    netsh = FakeNetsh(delay=0.3)
    mgr = FirewallManager(mode="enforce", db_path=str(tmp_path / "q.db"), runner=netsh,
                          is_elevated=lambda: True, local_ips=lambda: set(), system_ips=lambda: set(),
                          queue_size=1, sweep_interval=0.02)
    results = [mgr.block_ip(f"203.0.113.{i}", 60).status for i in range(1, 8)]
    assert FirewallStatus.FAILED in results
    mgr.shutdown(timeout=0.1)


def test_verification_mismatch_is_failed_and_rule_removed(tmp_path):
    wrong = ("Rule Name:   CHIPI_BLOCK_192.168.56.101\n-----\nEnabled: Yes\nDirection: Out\n"
             "RemoteIP: 192.168.56.101/32\nAction: Block\n")
    netsh = FakeNetsh(show_override=wrong)
    mgr = _manager(tmp_path, runner=netsh)
    mgr.block_ip(ATTACKER, 60)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "FAILED")
    assert "direction" in mgr.list_blocks()[0]["detail"]
    assert netsh.verbs()[-1] == "delete"
    mgr.shutdown()


def test_netsh_add_failure_is_reported(tmp_path):
    mgr = _manager(tmp_path, runner=FakeNetsh(fail_add=True))
    mgr.block_ip(ATTACKER, 60)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "FAILED")
    assert "requires elevation" in mgr.list_blocks()[0]["detail"]
    mgr.shutdown()


def test_unblock_removes_rule(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    mgr.block_ip(ATTACKER, 600)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    assert mgr.unblock_ip(ATTACKER).status is FirewallStatus.PENDING
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "UNBLOCKED")
    assert f"CHIPI_BLOCK_{ATTACKER}" not in netsh.rules
    assert mgr.unblock_ip(ATTACKER).status is FirewallStatus.FAILED  # nothing left
    mgr.shutdown()


def test_cleanup_on_exit_removes_all_rules(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh, cleanup_on_exit=True)
    mgr.block_ip("203.0.113.1", 600)
    mgr.block_ip("203.0.113.2", 600)
    assert _wait(lambda: len(netsh.rules) == 2)
    mgr.shutdown()
    assert netsh.rules == {}
    assert {b["status"] for b in mgr.list_blocks()} == {"UNBLOCKED"}


def test_no_cleanup_on_exit_by_default(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    mgr.block_ip(ATTACKER, 600)
    assert _wait(lambda: len(netsh.rules) == 1)
    mgr.shutdown()
    assert len(netsh.rules) == 1


def test_execute_wrapper_blocks_policy_source_ip(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from policy_engine import PolicyActionType

    mgr = _manager(tmp_path, mode="dry_run")
    monkeypatch.setattr(firewall, "firewall_manager", mgr)
    policy = SimpleNamespace(action=PolicyActionType.BLOCK, duration_seconds=60, reason="r",
                             src_ip=ATTACKER, dst_ip="10.0.0.5", attack_type="DoS")
    assert firewall.execute(policy) is False  # dry run is never "verified"
    assert mgr.list_blocks()[0]["ip"] == ATTACKER  # the SOURCE was targeted
    assert firewall.execute(SimpleNamespace(action=PolicyActionType.NOTIFY)) is False
    assert firewall.execute(SimpleNamespace(action=PolicyActionType.BLOCK, duration_seconds=1)) is False
    mgr.shutdown()


def test_parse_ipconfig_extracts_gateways_dns_and_broadcast():
    text = (
        "Ethernet adapter Ethernet:\n\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.1.20(Preferred) \n"
        "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
        "   Default Gateway . . . . . . . . . : fe80::1%12\n"
        "                                       192.168.1.1\n"
        "   DNS Servers . . . . . . . . . . . : 1.1.1.1\n"
        "                                       9.9.9.9\n"
        "   NetBIOS over Tcpip. . . . . . . . : Enabled\n"
    )
    assert firewall.parse_ipconfig(text) == {"192.168.1.255", "fe80::1", "192.168.1.1", "1.1.1.1", "9.9.9.9"}


def test_unknown_mode_defaults_to_dry_run(tmp_path):
    assert FirewallManager(mode="banana", db_path=str(tmp_path / "x.db")).mode == "dry_run"


@pytest.mark.parametrize("bad", ["fe80::1%eth0", "2001:db8::1%x y", "10.0.0.1 ", "1.2.3", "", None, "a" * 80])
def test_zone_ids_and_garbage_are_rejected(bad):
    assert firewall.canonical_ip(bad) is None or bad == "10.0.0.1 "
    assert firewall.canonical_ip("10.0.0.1 ") == "10.0.0.1"


def test_ipv4_mapped_ipv6_is_unwrapped_and_protected(tmp_path):
    netsh = FakeNetsh()
    mgr = _manager(tmp_path, runner=netsh)
    assert firewall.canonical_ip("::ffff:10.0.0.1") == "10.0.0.1"
    assert mgr.block_ip("::ffff:10.0.0.1", 60).status is FirewallStatus.SKIPPED_PROTECTED  # the gateway
    assert mgr.block_ip("fe80::1%12", 60).status is FirewallStatus.FAILED
    time.sleep(0.05)
    assert netsh.calls == []
    mgr.shutdown()


def test_async_failure_is_not_retried_per_packet(tmp_path):
    netsh = FakeNetsh(fail_add=True)
    mgr = _manager(tmp_path, runner=netsh)
    mgr.block_ip(ATTACKER, 60)
    assert _wait(lambda: mgr.list_blocks() and mgr.list_blocks()[0]["status"] == "FAILED")
    calls = len(netsh.calls)
    for _ in range(100):  # the attack goes on
        assert mgr.block_ip(ATTACKER, 60).status is FirewallStatus.FAILED
    time.sleep(0.1)
    assert len(netsh.calls) == calls and len(mgr.list_blocks()) == 1
    mgr.shutdown()


def test_localised_netsh_output_is_verified_by_name_and_ip(tmp_path):
    german = ("Regelname:                            CHIPI_BLOCK_192.168.56.101\n"
              "----------------------------------------------------------------------\n"
              "Aktiviert:                            Ja\nRichtung:                             Eingehend\n"
              "Remote-IP:                            192.168.56.101/32\nAktion:                               Blockieren\nOK.\n")
    mgr = _manager(tmp_path, runner=FakeNetsh(show_override=german))
    mgr.block_ip(ATTACKER, 60)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    mgr.shutdown()


def test_failed_rule_removal_backs_off(tmp_path):
    clock = Clock()

    class StickyNetsh(FakeNetsh):
        def __call__(self, args):
            if args[3] == "delete" and self.sticky:
                self.calls.append(list(args))
                return False, "", "Access is denied."
            return super().__call__(args)

    netsh = StickyNetsh()
    netsh.sticky = False
    mgr = _manager(tmp_path, runner=netsh, clock=clock)
    mgr.block_ip(ATTACKER, 60)
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "BLOCKED")
    netsh.sticky = True
    clock.t += 61
    assert _wait(lambda: "removal failed" in (mgr.list_blocks()[0]["detail"] or ""))
    deletes = netsh.verbs().count("delete")
    time.sleep(0.3)  # many sweeps, but the retry waits REMOVAL_RETRY_SECONDS
    assert netsh.verbs().count("delete") == deletes
    netsh.sticky = False
    clock.t += firewall.REMOVAL_RETRY_SECONDS + 1
    assert _wait(lambda: mgr.list_blocks()[0]["status"] == "EXPIRED")
    mgr.shutdown()


def test_lazy_start_never_runs_discovery_on_caller(tmp_path):
    seen = []
    mgr = FirewallManager(mode="enforce", db_path=str(tmp_path / "lazy.db"), runner=FakeNetsh(),
                          is_elevated=lambda: True, local_ips=lambda: set(),
                          system_ips=lambda: seen.append(threading.current_thread().name) or {"10.0.0.1"},
                          sweep_interval=0.02)
    netsh = mgr._runner
    first = mgr.block_ip("10.0.0.1", 60)  # the gateway; maybe not known yet on this thread
    if first.status is FirewallStatus.PENDING:  # refused by the worker's re-check instead
        assert _wait(lambda: mgr.list_blocks() and mgr.list_blocks()[0]["status"] == "SKIPPED_PROTECTED")
    else:
        assert first.status is FirewallStatus.SKIPPED_PROTECTED
    assert _wait(lambda: bool(seen))
    assert all(name == "firewall-worker" for name in seen)
    assert "add" not in netsh.verbs()
    mgr.shutdown()
