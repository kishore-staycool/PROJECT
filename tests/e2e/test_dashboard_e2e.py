"""End-to-end dashboard flow with Playwright against tools/mock_server.py.

Sniffer, firewall and SMTP are mocked by the mock server; data lives in an
isolated temp work dir. Opt-in because it loads the ML models and a browser:

    set CHIPI_E2E=1 && .venv\\Scripts\\python.exe -m pytest tests/e2e -q

Flow: register -> verify (token taken from the mock outbox the API exposes) ->
login -> dashboard shows live numbers -> logout -> login again -> session is
revoked server-side -> the next poll shows the login panel.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.getenv("CHIPI_E2E") != "1", reason="set CHIPI_E2E=1 to run the browser E2E test")

REPO = Path(__file__).resolve().parents[2]
EMAIL = "e2e.user@example.com"
PASSWORD = "E2e-Passw0rd!long"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = _free_port()
    workdir = tmp_path_factory.mktemp("chipi_e2e")
    log = open(workdir / "server.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(REPO / "tools" / "mock_server.py"), "--port", str(port),
         "--pps", "40", "--workdir", str(workdir)],
        cwd=str(REPO), stdout=log, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 180
    while time.time() < deadline:
        try:
            urllib.request.urlopen(base + "/", timeout=2)
            break
        except Exception:
            if proc.poll() is not None:
                raise RuntimeError("mock server exited early; see " + str(workdir / "server.log"))
            time.sleep(1)
    else:
        proc.kill()
        raise RuntimeError("mock server did not start")
    yield base
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
    log.close()


def _outbox(base):
    with urllib.request.urlopen(base + "/__test__/outbox", timeout=10) as resp:
        return json.loads(resp.read())


def test_register_verify_login_dashboard_logout(server):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        console_errors = []
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        page.goto(server + "/")

        # Not signed in -> login panel.
        expect(page.locator("#auth-screen")).to_be_visible()

        # Register.
        page.click("#tab-register")
        page.fill("#register-email", EMAIL)
        page.fill("#register-password", PASSWORD)
        page.click("#register-form button[type=submit]")
        expect(page.locator("#register-message")).to_contain_text("Verification code sent")
        expect(page.locator("#verification-box")).to_be_visible()

        # Verify with the token the mock SMTP outbox API returns.
        token = _outbox(server)["last_token"]
        assert token
        page.fill("#verification-token", token)
        page.click("#verification-box button.btn-primary")
        expect(page.locator("#verification-message")).to_contain_text("Email verified")

        # Login.
        page.fill("#login-email", EMAIL)
        page.fill("#login-password", PASSWORD)
        page.click("#login-form button[type=submit]")
        expect(page.locator("#app")).to_be_visible()
        expect(page.locator("#topbar-user")).to_have_text(EMAIL)

        # Register the mock protected endpoint (starts the fake sniffer).
        fake = page.request.get(server + "/__test__/fake-endpoint").json()
        resp = page.request.post(server + "/api/endpoints", data={
            "device_name": "e2e", "local_ip": fake["ip"],
            "interface_name": fake["interface"], "interface_type": "ethernet",
        })
        assert resp.status == 201, resp.text()

        # Dashboard shows live, increasing numbers.
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=20000)
        page.wait_for_function(
            "() => Number(document.getElementById('kpi-packets').textContent) > 0", timeout=90000)
        first = int(page.locator("#kpi-packets").text_content())
        page.wait_for_function(
            f"() => Number(document.getElementById('kpi-packets').textContent) > {first}", timeout=30000)
        expect(page.locator("#kpi-endpoints")).to_have_text("1", timeout=15000)

        # Logout via the topbar button -> login panel, polling stopped.
        page.click(".topbar-right button.btn-danger")
        expect(page.locator("#auth-screen")).to_be_visible()
        expect(page.locator("#login-message")).to_contain_text("signed out")
        requests = []
        page.on("request", lambda r: requests.append(r.url) if "/api/" in r.url else None)
        page.wait_for_timeout(7000)
        assert requests == [], f"polling continued after logout: {requests}"

        # Login again, then revoke the session server-side: the next poll must show the login panel.
        page.fill("#login-email", EMAIL)
        page.fill("#login-password", PASSWORD)
        page.click("#login-form button[type=submit]")
        expect(page.locator("#app")).to_be_visible()
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=20000)
        page.request.post(server + "/api/auth/logout")
        expect(page.locator("#auth-screen")).to_be_visible(timeout=15000)
        expect(page.locator("#login-message")).to_contain_text("session has expired")

        assert console_errors == [], console_errors
        browser.close()
