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


def _login(page, server):
    page.goto(server + "/")
    page.fill("#login-email", EMAIL)
    page.fill("#login-password", PASSWORD)
    page.click("#login-form button[type=submit]")


def _ensure_user_and_endpoint(page, server):
    """Works whether or not the first test already ran in this module."""
    before = _outbox(server).get("last_token")
    resp = page.request.post(server + "/api/auth/register", data={"email": EMAIL, "password": PASSWORD})
    token = _outbox(server).get("last_token")
    if resp.status == 201 and token != before:  # a new account (existing ones get the same 201, no mail)
        assert page.request.post(server + "/api/auth/verify-email", data={"token": token}).status == 200
    _login(page, server)
    fake = page.request.get(server + "/__test__/fake-endpoint").json()
    page.request.post(server + "/api/endpoints", data={
        "device_name": "e2e", "local_ip": fake["ip"],
        "interface_name": fake["interface"], "interface_type": "ethernet",
    })


def test_incident_lifecycle_and_firewall_page(server):
    """login -> incidents -> drawer -> resolve -> firewall page -> manual dry-run block -> unblock."""
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 860})
        console_errors = []
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        _ensure_user_and_endpoint(page, server)
        expect(page.locator("#app")).to_be_visible()
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)

        # A DoS flood through the real pipeline (dry_run firewall).
        resp = page.request.post(server + "/__test__/scenario?name=dos")
        assert resp.status == 200, resp.text()

        # Dashboard severity card: Active now / Last 24 h, clickable counts.
        expect(page.locator("#severity-list .sev-head")).to_contain_text("Active now")
        page.wait_for_function(
            "() => [...document.querySelectorAll('#severity-list button[data-day=\"0\"]')]"
            ".some(b => Number(b.textContent) > 0)", timeout=120000)

        # Incidents view: DoS row with BLOCK + DRY-RUN.
        page.click("button.nav-btn[data-view=incidents]")
        row = page.locator("#inc-tbody tr", has_text="DoS").first
        expect(row).to_be_visible(timeout=60000)
        expect(row).to_contain_text("BLOCK")
        expect(row).to_contain_text("DRY-RUN")
        expect(row).to_contain_text("192.168.56.101")

        # Drawer: timeline + actions; resolve.
        row.click()
        drawer = page.locator("#inc-drawer")
        expect(drawer).to_have_class("drawer show")
        expect(drawer).to_contain_text("Policy decision")
        expect(drawer).to_contain_text("DoS (ATTACK) confirmed")
        expect(drawer).to_contain_text("Firewall result")
        incident_id = page.locator("#drawer-title").text_content().split("·")[-1].strip()
        page.click("#drawer-actions button[data-act=resolve]")
        expect(page.locator("#drawer-sub")).to_contain_text("RESOLVED", timeout=15000)
        page.keyboard.press("Escape")
        expect(drawer).not_to_have_class("drawer show")
        page.select_option("#inc-status", "resolved")
        expect(page.locator(f"#inc-tbody tr[data-id='{incident_id}']")).to_contain_text("RESOLVED", timeout=15000)

        # Firewall page: mode banner, the policy's dry-run block, manual block + unblock.
        page.click("button.nav-btn[data-view=firewall]")
        expect(page.locator("#fw-banner")).to_contain_text("DRY-RUN")
        expect(page.locator("#fw-admin")).to_be_hidden()
        expect(page.locator("#fw-active")).to_contain_text("192.168.56.101")
        page.fill("#fw-ip", "203.0.113.99")
        page.select_option("#fw-min", "15")
        page.fill("#fw-reason", "e2e manual block")
        page.click("#fw-submit")
        active_row = page.locator("#fw-active tr", has_text="203.0.113.99")
        expect(active_row).to_contain_text("DRY-RUN", timeout=15000)
        expect(active_row).to_contain_text("e2e manual block")
        # protected IPs are refused with a visible error toast
        page.fill("#fw-ip", "127.0.0.1")
        page.click("#fw-submit")
        expect(page.locator("#toasts")).to_contain_text("Block refused", timeout=10000)
        active_row.locator("button[data-unblock]").click()
        expect(page.locator("#fw-active")).not_to_contain_text("203.0.113.99", timeout=15000)
        expect(page.locator("#fw-history tr", has_text="203.0.113.99")).to_contain_text("UNBLOCKED")

        # Usable at 1024 px: no horizontal page scroll.
        page.set_viewport_size({"width": 1024, "height": 768})
        page.click("button.nav-btn[data-view=incidents]")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")

        assert console_errors == [], console_errors
        browser.close()


def test_risk_chart_markers_and_permanent_block(server):
    """Task 3: risk time-series renders, range switch, block marker, PERMANENT block times."""
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        console_errors = []
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        _ensure_user_and_endpoint(page, server)
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)

        # two floods 5 (simulated) minutes apart: the second one is a repeat offence
        # Let an earlier test's replay finish, then start from a clean detection state:
        # after a long flood history detect.py's adaptive baselines may not flag a
        # further flood (recorded in CHANGES_3.md); /api/detection/reset is the
        # operator's way to clear them.
        page.wait_for_timeout(1000)
        page.wait_for_function(
            "async () => { const j = await (await fetch('/__test__/outbox')).json();"
            " const n = (j.replayed || []).length; await new Promise(r => setTimeout(r, 2500));"
            " const k = await (await fetch('/__test__/outbox')).json(); return (k.replayed || []).length === n; }",
            timeout=120000, polling=1000)
        assert page.request.post(server + "/api/detection/reset").status == 200
        for _ in range(60):  # capture starts asynchronously after endpoint registration
            if page.request.post(server + "/__test__/scenario?name=dos-repeat").status == 200:
                break
            page.wait_for_timeout(1000)
        else:
            raise AssertionError("capture never started")
        page.wait_for_function(
            "async () => { const r = await fetch('/__test__/outbox'); const j = await r.json();"
            " return (j.replayed || []).some(x => x.name === 'dos-repeat'); }", timeout=240000, polling=2000)

        # Risk view: chart drawn, block marker present, accessible summary filled
        page.click("button.nav-btn[data-view=risk-score]")
        page.wait_for_function("() => APP.ts && RC.chart && RC.chart.data.datasets[0].data.length === 90",
                               timeout=30000)
        page.wait_for_function(
            "() => RC.chart.data.datasets[2].data.some(d => d.m.kind === 'block')", timeout=30000)
        expect(page.locator("#rc-overlay")).to_be_hidden()
        expect(page.locator("#rc-stats")).to_contain_text("block")
        expect(page.locator("#rc-summary")).to_contain_text("firewall block")
        expect(page.locator("#rc-legend")).to_contain_text("CRITICAL")
        # range switch
        page.click("#rc-ranges button[data-range='1h']")
        expect(page.locator("#rc-ranges button[data-range='1h']")).to_have_attribute("aria-pressed", "true")
        page.wait_for_function("() => APP.ts && APP.ts.range === '1h' && RC.chart.data.datasets[0].data.length === 60",
                               timeout=30000)
        page.click("#rc2-modes button[data-mode='severity']")
        expect(page.locator("#rc2-sub")).to_contain_text("severity")
        # click a bucket with data -> incidents filtered to that window
        page.evaluate("""() => { const ts = APP.ts; const i = ts.max.findIndex(v => v !== null);
            filterIncidentsWindow(ts.t0 + i * ts.step, ts.t0 + (i + 1) * ts.step); }""")
        expect(page.locator("#inc-since-chip")).to_be_visible()

        # Firewall page: mode source, block times, PERMANENT tag
        page.click("button.nav-btn[data-view=firewall]")
        expect(page.locator("#fw-banner")).to_contain_text("Source:")
        row = page.locator("#fw-active tr", has_text="192.168.56.101")
        expect(row).to_contain_text("PERMANENT", timeout=30000)
        expect(page.locator("#fw-active thead")).to_contain_text("Blocked at")
        expect(page.locator("#fw-active thead")).to_contain_text("Expires at")
        expect(row).to_contain_text("Repeat offender")
        page.click("#fw-active button[data-sort]")  # sortable by remaining time
        expect(page.locator("#fw-active th[aria-sort]")).to_have_attribute("aria-sort", "descending")

        # drawer timeline: detected -> policy -> blocked -> expires
        page.click("button.nav-btn[data-view=incidents]")
        page.select_option("#inc-status", "all")
        drow = page.locator("#inc-tbody tr", has_text="DoS").first
        expect(drow).to_contain_text("PERMANENT", timeout=30000)
        drow.click()
        expect(page.locator("#drawer-body")).to_contain_text("③ Blocked")
        expect(page.locator("#drawer-body")).to_contain_text("Never (permanent")

        assert console_errors == [], console_errors
        browser.close()
