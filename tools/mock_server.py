"""Run the CHIPI dashboard with every side-effecting subsystem mocked.

Development/QA helper only -- never used by the product or the exe build.

What is mocked:
  * packet capture: a FakeSniffer feeds synthetic scapy packets into the REAL
    pipeline (detect -> risk -> incident -> policy); no interface is opened.
  * firewall: app.execute / firewall.execute are replaced with a recorder and
    any subprocess call mentioning netsh/New-NetFirewallRule raises.
  * SMTP: smtplib.SMTP is replaced with an in-memory outbox; nothing is sent.
  * local identity: a fake protected IP (10.250.0.10) is treated as local.

All databases, logs and capture files go to an isolated work directory so the
real data/ folder is never touched.

Test-only route: GET /__test__/outbox returns the captured mails and the last
verification token (this route only exists in this mock runner).

Usage:
    .venv\\Scripts\\python.exe tools\\mock_server.py [--workdir DIR] [--port 5050] [--pps 40]
"""
from __future__ import annotations

import argparse
import os
import random
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FAKE_PROTECTED_IP = "10.250.0.10"
FAKE_INTERFACE = "mock0"


def _prepare_environment(workdir: Path) -> None:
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
        "FLASK_DEBUG": "false",
    })
    sys.path.insert(0, str(REPO))


OUTBOX: list[dict] = []
FIREWALL_CALLS: list[str] = []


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


class FakeSniffer:
    """Drop-in for sniffer.PacketSniffer that never touches a real interface."""

    def __init__(self, interface=None, pps: float = 40.0, **_):
        self.interface = interface
        self.pps = pps
        self._stop = threading.Event()
        self._thread = None
        self.last_error_type = None
        self.last_error_message = None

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

    def _run(self, callback):
        from scapy.layers.inet import IP, TCP, UDP

        rng = random.Random(1234)
        scan_port = 1
        delay = 1.0 / max(self.pps, 1.0)
        while not self._stop.is_set():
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


def build_app(pps: float):
    import app as app_module
    import firewall
    import network_identity
    from flask import jsonify

    def fake_execute(policy):
        FIREWALL_CALLS.append(repr(getattr(policy, "action", policy)))
        return True

    app_module.execute = fake_execute
    firewall.execute = fake_execute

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
    app_module.ids_app.sniffer_factory = lambda interface=None: FakeSniffer(interface, pps=pps)
    app_module.ids_app.capture_attributor._local_ips = local_ips_with_fake

    @app_module.app.get("/__test__/outbox")
    def _test_outbox():
        last = next((m["token"] for m in reversed(OUTBOX) if m.get("token")), None)
        return jsonify(outbox=OUTBOX[-20:], last_token=last, firewall_calls=len(FIREWALL_CALLS))

    @app_module.app.get("/__test__/fake-endpoint")
    def _test_fake_endpoint():
        return jsonify(ip=FAKE_PROTECTED_IP, interface=FAKE_INTERFACE)

    return app_module


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", default=str(REPO / "_ecc_tmp" / "mock_run"))
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--pps", type=float, default=40.0)
    args = parser.parse_args()

    _prepare_environment(Path(args.workdir).resolve())
    _install_safety_guards()
    app_module = build_app(args.pps)
    app_module.configure_logging()
    try:
        app_module.app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True)
    finally:
        app_module.ids_app.stop()


if __name__ == "__main__":
    main()
