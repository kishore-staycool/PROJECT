"""Test isolation for the whole suite.

* Runs every test with cwd = tests/.tmp/work so modules that open relative
  paths at import time (data/soc_events.db, data/incidents.db, ...) never touch
  the real data/ folder.
* Forces test values for every IDPS_* path / SMTP variable (these win over
  .env because python-dotenv never overrides variables that already exist).
* Pins IDPS_FIREWALL_MODE=dry_run so no test can create a firewall rule.
* Makes sniffer.PacketSniffer.start a no-op so no test can open a real interface.
* Replaces smtplib.SMTP with a stub that refuses to connect: no test can send
  real e-mail.
* Keeps pytest's tmp_path inside the repository (tests/.tmp/pytest).
"""
from __future__ import annotations

import os
import secrets
import shutil
import smtplib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TMP = REPO / "tests" / ".tmp"
WORK = TMP / "work"


class _RefusingSMTP:
    def __init__(self, *args, **kwargs):
        raise ConnectionRefusedError("SMTP is disabled in the test suite")


def pytest_configure(config):
    if not getattr(config.option, "basetemp", None):
        config.option.basetemp = str(TMP / "pytest")
    shutil.rmtree(WORK, ignore_errors=True)
    (WORK / "data").mkdir(parents=True, exist_ok=True)
    os.environ.update({
        "IDPS_AUTH_DB": str(WORK / "data" / "idps.db"),
        "IDPS_CAPTURE_DIR": str(WORK / "data"),
        "IDPS_LOG_DIR": str(WORK / "logs"),
        "IDPS_RUNTIME_CONFIG": str(WORK / "data" / "runtime_config.json"),
        "IDPS_AI_MODEL": str(REPO / "best_model.keras"),
        "IDPS_AI_SCALER": str(REPO / "scaler.pkl"),
        "IDPS_ANOMALY_MODEL": str(REPO / "anomaly_isolation_forest.pkl"),
        "IDPS_FLASK_SECRET": secrets.token_hex(16),
        "IDPS_SMTP_HOST": "smtp.test.invalid",
        "IDPS_SMTP_PORT": "587",
        "IDPS_SMTP_FROM": "chipi@test.invalid",
        "IDPS_SMTP_PASSWORD": "test-not-a-secret",
        # Never enforce in tests, whatever .env says; isolated block database.
        "IDPS_FIREWALL_MODE": "dry_run",
        "IDPS_FIREWALL_DB": str(WORK / "data" / "firewall.db"),
        "IDPS_FIREWALL_CLEANUP_ON_EXIT": "false",
    })
    smtplib.SMTP = _RefusingSMTP
    smtplib.SMTP_SSL = _RefusingSMTP
    os.chdir(WORK)
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))


@pytest.fixture(autouse=True, scope="session")
def _never_capture_packets():
    """No test may open a real network interface, whatever it registers."""
    import sniffer

    original = sniffer.PacketSniffer.start
    sniffer.PacketSniffer.start = lambda self, callback: False
    yield
    sniffer.PacketSniffer.start = original
