"""Run the CHIPI dashboard with every side-effecting subsystem mocked.

Development/QA helper only -- never used by the product or the exe build.

What is mocked:
  * packet capture: a FakeSniffer feeds synthetic scapy packets into the REAL
    pipeline (detect -> risk -> incident -> policy -> firewall); no interface
    is opened.
  * firewall: IDPS_FIREWALL_MODE=dry_run (records "would block", runs no
    subprocess). ``--firewall-mode enforce-fake`` exercises the enforce code
    path against an in-memory fake netsh (``--not-admin`` simulates a
    non-elevated process). Any real subprocess mentioning
    netsh/New-NetFirewallRule/advfirewall still raises.
  * SMTP: smtplib.SMTP is replaced with an in-memory outbox; nothing is sent.
  * local identity: a fake protected IP (10.250.0.10) is treated as local.

Attack scenarios (tools/attack_scenarios.py): ``--scenario NAME`` replays one
as soon as capture starts; ``POST /__test__/scenario?name=NAME`` replays one on
demand. Replays run as fast as the pipeline allows while detect.py sees the
scenario's own (simulated) timestamps, so rate-based detectors behave as in a
real attack; afterwards the clock continues monotonically.

All databases, logs and capture files go to an isolated work directory so the
real data/ folder is never touched.

Test-only routes (only in this mock runner):
  GET  /__test__/outbox     captured mails, last verification token, fake netsh calls
  GET  /__test__/fake-endpoint
  POST /__test__/scenario?name=portscan|portscan-repeat|dos|ddos|bruteforce|webattack|benign|
                              dos-repeat|dos-severe|mode-switch

Usage:
    .venv\\Scripts\\python.exe tools\\mock_server.py [--workdir DIR] [--port 5050] [--pps 40]
        [--scenario NAME] [--firewall-mode dry_run|off|enforce-fake] [--not-admin]
"""
from __future__ import annotations

import argparse
import os
import queue
import random
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import attack_scenarios  # noqa: E402

FAKE_PROTECTED_IP = attack_scenarios.PROTECTED
FAKE_INTERFACE = "mock0"


def _prepare_environment(workdir: Path, firewall_mode: str) -> None:
    workdir.mkdir(parents=True, exist_ok=True)
    os.chdir(workdir)
    # Values set here win over .env (python-dotenv never overrides existing vars).
    os.environ.update({
        "IDPS_AUTH_DB": str(workdir / "data" / "idps.db"),
        "IDPS_CAPTURE_DIR": str(workdir / "data"),
        "IDPS_LOG_DIR": str(workdir / "logs"),
        "IDPS_RUNTIME_CONFIG": str(workdir / "data" / "runtime_config.json"),
        "IDPS_AI_MODEL": str(REPO / "best_model.keras"),
        "IDPS_AI_SCALER": str(REPO / "scaler.pkl"),
        "IDPS_ANOMALY_MODEL": str(REPO / "anomaly_isolation_forest.pkl"),
        "IDPS_FLASK_SECRET": secrets.token_hex(32),
        "IDPS_SMTP_HOST": "smtp.mock.invalid",
        "IDPS_SMTP_PORT": "587",
        "IDPS_SMTP_FROM": "chipi@mock.invalid",
        "IDPS_SMTP_PASSWORD": "mock-not-a-secret",
        "IDPS_FIREWALL_MODE": "off" if firewall_mode == "off" else "dry_run",
        "IDPS_FIREWALL_DB": str(workdir / "data" / "firewall.db"),
        "IDPS_FIREWALL_CLEANUP_ON_EXIT": "false",
        "FLASK_DEBUG": "false",
    })
    sys.path.insert(0, str(REPO))


OUTBOX: list[dict] = []
FAKE_NETSH_CALLS: list[list[str]] = []


class FakeSMTP:
    def __init__(self, host=None, port=None, timeout=None, **_):
        self.host = host

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, *a, **k):
        return (220, b"mock")

    def login(self, *a, **k):
        return (235, b"mock")

    def send_message(self, msg):
        payload = msg.get_payload(decode=True) or b""
        body = payload.decode("utf-8", "replace")
        match = re.search(r"code is:\s*\n\s*\n?\s*(\S+)", body)
        OUTBOX.append({
            "to": msg["To"],
            "subject": msg["Subject"],
            "token": match.group(1) if match else None,
            "time": time.time(),
        })
        return {}

    def quit(self):
        return None


class FakeNetsh:
    """In-memory stand-in for netsh advfirewall (enforce-fake mode only)."""

    def __init__(self):
        self.rules: dict[str, str] = {}
        self.lock = threading.Lock()

    def __call__(self, args):
        FAKE_NETSH_CALLS.append(list(args))
        if args[:3] != ["netsh", "advfirewall", "firewall"]:
            return False, "", "fake netsh: unsupported command"
        verb = args[3]
        name = next((a.split("=", 1)[1] for a in args if a.startswith("name=")), "")
        with self.lock:
            if verb == "add":
                self.rules[name] = next(a.split("=", 1)[1] for a in args if a.startswith("remoteip="))
                return True, "Ok.", ""
            if verb == "delete":
                return (True, "Deleted 1 rule(s).", "") if self.rules.pop(name, None) else \
                    (False, "No rules match the specified criteria.", "")
            if verb == "show":
                if name not in self.rules:
                    return False, "No rules match the specified criteria.", ""
                return True, (f"Rule Name: {name}\n----\nEnabled: Yes\nDirection: In\n"
                              f"RemoteIP: {self.rules[name]}/32\nAction: Block\nOk.\n"), ""
        return False, "", "fake netsh: unsupported verb"


def _install_safety_guards() -> None:
    import smtplib

    smtplib.SMTP = FakeSMTP
    smtplib.SMTP_SSL = FakeSMTP

    original_popen = subprocess.Popen

    class GuardedPopen(original_popen):  # type: ignore[misc]
        def __init__(self, args, *a, **k):
            text = " ".join(map(str, args)) if isinstance(args, (list, tuple)) else str(args)
            if re.search(r"netsh|NetFirewall|advfirewall", text, re.I):
                raise RuntimeError(f"mock_server refused firewall command: {text}")
            super().__init__(args, *a, **k)

    subprocess.Popen = GuardedPopen


class SimClock:
    """detect.py's clock: wall time, or a scenario's own timestamps during a replay."""

    def __init__(self):
        self.lock = threading.Lock()
        self.override: float | None = None
        self.skew = 0.0

    def now(self) -> float:
        with self.lock:
            return self.override if self.override is not None else time.time() + self.skew

    def begin(self) -> float:
        with self.lock:
            return time.time() + self.skew

    def set(self, value: float) -> None:
        with self.lock:
            self.override = value

    def end(self) -> None:
        with self.lock:
            if self.override is not None:
                self.skew = max(self.skew, self.override - time.time())  # never goes backwards
            self.override = None


SIM = SimClock()


class FakeSniffer:
    """Drop-in for sniffer.PacketSniffer that never touches a real interface."""

    def __init__(self, interface=None, pps: float = 40.0, scenario: str | None = None, **_):
        self.interface = interface
        self.pps = pps
        self._stop = threading.Event()
        self._thread = None
        self._scenarios: queue.Queue = queue.Queue()
        if scenario:
            self._scenarios.put(scenario)
        self.last_error_type = None
        self.last_error_message = None
        self.replayed: list[dict] = []
        self.actions: dict = {}  # name -> callable, run when a scenario reaches ("action", name)

    @property
    def running(self):
        return bool(self._thread and self._thread.is_alive())

    def start(self, callback):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, args=(callback,), daemon=True, name="fake-sniffer")
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def inject(self, name: str) -> None:
        self._scenarios.put(name)

    def _replay(self, name, callback):
        import policy_engine

        packets = attack_scenarios.build(name)
        settings = attack_scenarios.SCENARIO_SETTINGS.get(name, {})
        saved_risk = policy_engine.PERMANENT_TIERS["risk_score"]
        if "permanent_risk_score" in settings:
            policy_engine.PERMANENT_TIERS["risk_score"] = settings["permanent_risk_score"]
        base = SIM.begin()
        started = time.time()
        try:
            for offset, packet in packets:
                if self._stop.is_set():
                    break
                SIM.set(base + offset)
                try:
                    if isinstance(packet, tuple) and packet[0] == attack_scenarios.ACTION:
                        self.actions[packet[1]]()
                    else:
                        callback(packet)
                except Exception:
                    pass
        finally:
            policy_engine.PERMANENT_TIERS["risk_score"] = saved_risk
            SIM.end()
        self.replayed.append({"name": name, "packets": len(packets),
                              "seconds": round(time.time() - started, 2)})

    def _run(self, callback):
        from scapy.layers.inet import IP, TCP, UDP

        rng = random.Random(1234)
        scan_port = 1
        delay = 1.0 / max(self.pps, 1.0)
        while not self._stop.is_set():
            try:
                self._replay(self._scenarios.get_nowait(), callback)
                continue
            except queue.Empty:
                pass
            if self.pps <= 0:
                self._stop.wait(0.2)
                continue
            roll = rng.random()
            if roll < 0.55:
                pkt = IP(src=f"203.0.113.{rng.randint(2, 40)}", dst=FAKE_PROTECTED_IP) / TCP(
                    sport=rng.randint(1024, 65000), dport=443, flags="A")
            elif roll < 0.80:
                pkt = IP(src=FAKE_PROTECTED_IP, dst=f"93.184.216.{rng.randint(2, 40)}") / TCP(
                    sport=rng.randint(40000, 60000), dport=443, flags="PA")
            elif roll < 0.90:
                pkt = IP(src=f"203.0.113.{rng.randint(2, 40)}", dst=FAKE_PROTECTED_IP) / UDP(
                    sport=53, dport=rng.randint(1024, 65000))
            else:
                pkt = IP(src="198.51.100.7", dst=FAKE_PROTECTED_IP) / TCP(sport=44444, dport=scan_port, flags="S")
                scan_port = scan_port % 1024 + 1
            try:
                callback(pkt)
            except Exception:  # pipeline must never kill the generator
                pass
            self._stop.wait(delay)


def build_app(pps: float, scenario: str | None, firewall_mode: str, not_admin: bool):
    import app as app_module
    import detect
    import network_identity
    from flask import jsonify, request

    import policy_engine
    from types import SimpleNamespace

    # detect.py itself is unchanged; only the clock it is given is simulated.
    detect.classify = lambda packet: detect._classify_at(packet, SIM.now())
    # The policy's offence episodes follow the same (scenario) clock.
    policy_engine.time = SimpleNamespace(time=SIM.now, sleep=time.sleep)

    def switch_to_enforce():
        """mode-switch scenario: dry_run -> enforce, with the in-memory fake netsh."""
        manager = app_module.firewall_manager
        manager._runner = FakeNetsh()
        manager._is_elevated_fn = lambda: not not_admin
        manager._elevated = not not_admin
        manager.mode = "enforce"
        manager.set_mode_source("mock_server mode-switch scenario")

    if firewall_mode == "enforce-fake":
        from firewall import FirewallManager

        manager = FirewallManager(
            mode="enforce", runner=FakeNetsh(), is_elevated=lambda: not not_admin,
            system_ips=lambda: set(), db_path=os.environ["IDPS_FIREWALL_DB"],
        )
        manager.set_protected_ip_provider(app_module.ids_app.endpoint_registry.active_protected_ips)
        manager.add_listener(app_module.on_firewall_change)
        app_module.firewall_manager = manager

    real_local_ips = network_identity.get_local_ips

    def local_ips_with_fake():
        return set(real_local_ips()) | {FAKE_PROTECTED_IP}

    def is_local_with_fake(ip, local_ips=None):
        return ip == FAKE_PROTECTED_IP or network_identity.is_local_ip(ip, local_ips)

    app_module.get_local_ips = local_ips_with_fake
    app_module.get_local_ips_cached = local_ips_with_fake
    import capture_session
    capture_session.get_local_ips_cached = local_ips_with_fake
    app_module.is_local_ip = is_local_with_fake
    app_module.resolve_capture_interface = lambda config, names=None: FAKE_INTERFACE
    def make_sniffer(interface=None):
        sniffer = FakeSniffer(interface, pps=pps, scenario=scenario)
        sniffer.actions["switch-to-enforce"] = switch_to_enforce
        sniffer.actions["unblock-attacker"] = lambda: app_module.firewall_manager.unblock_ip(
            attack_scenarios.ATTACKER)
        return sniffer

    app_module.ids_app.sniffer_factory = make_sniffer
    app_module.ids_app.capture_attributor._local_ips = local_ips_with_fake

    @app_module.app.get("/__test__/outbox")
    def _test_outbox():
        last = next((m["token"] for m in reversed(OUTBOX) if m.get("token")), None)
        sniffer = app_module.ids_app.sniffer
        return jsonify(outbox=OUTBOX[-20:], last_token=last, firewall_calls=len(FAKE_NETSH_CALLS),
                       replayed=getattr(sniffer, "replayed", []))

    @app_module.app.get("/__test__/fake-endpoint")
    def _test_fake_endpoint():
        return jsonify(ip=FAKE_PROTECTED_IP, interface=FAKE_INTERFACE)

    @app_module.app.post("/__test__/scenario")
    def _test_scenario():
        name = request.args.get("name", "")
        if name not in attack_scenarios.SCENARIOS:
            return jsonify(error=f"unknown scenario; one of {sorted(attack_scenarios.SCENARIOS)}"), 400
        sniffer = app_module.ids_app.sniffer
        if not isinstance(sniffer, FakeSniffer):
            return jsonify(error="capture is not running (register the fake endpoint first)"), 409
        sniffer.inject(name)
        return jsonify(queued=name)

    return app_module


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", default=str(REPO / "_ecc_tmp" / "mock_run"))
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--pps", type=float, default=40.0, help="background traffic rate (0 = none)")
    parser.add_argument("--scenario", choices=sorted(attack_scenarios.SCENARIOS))
    parser.add_argument("--firewall-mode", choices=("dry_run", "off", "enforce-fake"), default="dry_run")
    parser.add_argument("--not-admin", action="store_true", help="enforce-fake: simulate a non-elevated process")
    args = parser.parse_args()

    _prepare_environment(Path(args.workdir).resolve(), args.firewall_mode)
    _install_safety_guards()
    app_module = build_app(args.pps, args.scenario, args.firewall_mode, args.not_admin)
    app_module.configure_logging()
    app_module.start_background_services()
    try:
        app_module.app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True)
    finally:
        app_module.ids_app.stop()
        app_module.stop_background_services()


if __name__ == "__main__":
    main()
