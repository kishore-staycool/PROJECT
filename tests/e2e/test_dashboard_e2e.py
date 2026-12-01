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


def _start_server(tmp_path_factory, name, *extra):
    port = _free_port()
    workdir = tmp_path_factory.mktemp(name)
    log = open(workdir / "server.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(REPO / "tools" / "mock_server.py"), "--port", str(port),
         "--pps", "40", "--workdir", str(workdir), *extra],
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
    return base, proc, log


def _stop_server(proc, log):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
    log.close()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    base, proc, log = _start_server(tmp_path_factory, "chipi_e2e")
    yield base
    _stop_server(proc, log)


@pytest.fixture(scope="module")
def enforce_server(tmp_path_factory):
    """Task 4: the enforce code path against the mock server's in-memory fake netsh."""
    base, proc, log = _start_server(tmp_path_factory, "chipi_e2e_enforce", "--firewall-mode", "enforce-fake")
    yield base
    _stop_server(proc, log)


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
    page.wait_for_selector("#app.visible", timeout=30000)  # signed in before any API call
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
        expect(drawer).to_contain_text("DoS (ATTACK): 1st offence, step 1/5 -- block 1 h")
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
    """Task 3/4: risk time-series, range switch, block marker; a severe DoS flood is PERMANENT at once."""
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        console_errors = []
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        _ensure_user_and_endpoint(page, server)
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)

        # the heaviest flood: risk >= IDPS_PERMANENT_RISK_SCORE -> PERMANENT on the first offence
        # (task 4: repeat floods now climb the 1 h / 2 h / 6 h / 1 day ladder instead).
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
            if page.request.post(server + "/__test__/scenario?name=dos-severe").status == 200:
                break
            page.wait_for_timeout(1000)
        else:
            raise AssertionError("capture never started")
        page.wait_for_function(
            "async () => { const r = await fetch('/__test__/outbox'); const j = await r.json();"
            " return (j.replayed || []).some(x => x.name === 'dos-severe'); }", timeout=240000, polling=2000)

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
        expect(row).to_contain_text("Severe DoS")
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



# --- task 4 --------------------------------------------------------------------------
ATTACKER = "192.168.56.101"


def _replayed(page, server, name):
    return sum(1 for x in page.request.get(server + "/__test__/outbox").json().get("replayed", []) if x["name"] == name)


def _inject_and_wait(page, server, name, timeout=240):
    before = _replayed(page, server, name)
    for _ in range(60):  # capture starts asynchronously after endpoint registration
        if page.request.post(server + f"/__test__/scenario?name={name}").status == 200:
            break
        page.wait_for_timeout(1000)
    else:
        raise AssertionError("capture never started")
    deadline = time.time() + timeout
    while _replayed(page, server, name) <= before:
        assert time.time() < deadline, f"{name} never finished"
        page.wait_for_timeout(1000)
    page.wait_for_timeout(1500)  # the last packets reach incidents / firewall


def _wait_idle(page, server):
    """Let an earlier replay finish and start from a clean detection state."""
    page.wait_for_function(
        "async () => { const j = await (await fetch('/__test__/outbox')).json();"
        " const n = (j.replayed || []).length; await new Promise(r => setTimeout(r, 2500));"
        " const k = await (await fetch('/__test__/outbox')).json(); return (k.replayed || []).length === n; }",
        timeout=120000, polling=1000)
    assert page.request.post(server + "/api/detection/reset").status == 200


def test_bruteforce_high_risk_gets_an_immediate_1h_block(server):
    """Task 4: a brute force (HIGH_RISK, uncorroborated metadata) is step 1 of the ladder: 1 h block."""
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        _ensure_user_and_endpoint(page, server)
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)
        _wait_idle(page, server)
        # earlier tests' DoS block (PERMANENT from dos-severe): the operator removes it first
        unblock = page.request.post(server + "/api/firewall/unblock", data={"ip": ATTACKER})
        assert unblock.status == 200, unblock.text()
        page.wait_for_function(
            "async () => !(await (await fetch('/api/firewall/blocks')).json()).blocks"
            ".some(b => b.ip === '192.168.56.101' && b.active)", timeout=15000)
        _inject_and_wait(page, server, "bruteforce")
        incidents = page.request.get(server + "/api/incidents?status=all&limit=200").json()["incidents"]
        bf = [i for i in incidents if i["attack_type"] == "BruteForce" and i["source_ip"] == ATTACKER]
        assert bf, [(i["attack_type"], i["classification"]) for i in incidents]
        first = min(bf, key=lambda i: i["first_seen"])
        # HIGH_RISK (metadata only) or ATTACK (the AI layer corroborates it): both are ladder step 1
        assert first["classification"] in ("HIGH_RISK", "ATTACK")
        assert first["policy_action"] == "BLOCK", first["policy_reason"]
        assert "1st offence, step 1/5 -- block 1 h" in first["policy_reason"]
        assert first["blocked_at"] and first["firewall_status"] == "DRY_RUN"
        # One Windows rule per IP: the source's block is the longest any family asked for
        # (the synthetic brute force also trips the DoS detector), so it is at least 1 h.
        blocks = page.request.get(server + "/api/firewall/blocks").json()["blocks"]
        (block,) = [b for b in blocks if b["ip"] == ATTACKER and b["active"]]
        assert block["permanent"] or block["duration_seconds"] >= 3600
        browser.close()


def test_blocked_source_makes_no_new_incident_or_mail_and_sound_plays_once(enforce_server):
    """Task 4: enforce mode (fake netsh). A second flood from the BLOCKED attacker creates no
    incident or e-mail (counted as suppressed); the chime fires once per new incident / block."""
    from playwright.sync_api import expect, sync_playwright

    server = enforce_server
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        console_errors = []
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))
        _ensure_user_and_endpoint(page, server)
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)  # signed in
        resp = page.request.put(server + "/api/preferences/notifications", data={"sound_enabled": True})
        assert resp.status == 200 and resp.json()["preferences"]["sound_enabled"] is True
        page.reload()
        expect(page.locator("#conn-status")).to_have_text("Live", timeout=30000)
        expect(page.locator("#sound-toggle")).to_have_attribute("aria-pressed", "true")  # saved per user

        _inject_and_wait(page, server, "dos")
        blocks = page.request.get(server + "/api/firewall/blocks").json()["blocks"]
        (block,) = [b for b in blocks if b["ip"] == ATTACKER and b["active"]]
        assert block["status"] == "BLOCKED" and block["mode"] == "enforce"

        def dos_incidents():
            items = page.request.get(server + "/api/incidents?status=all&limit=200").json()["incidents"]
            return [i for i in items if i["source_ip"] == ATTACKER]

        def attacker_mails():
            return [m for m in page.request.get(server + "/__test__/outbox").json()["outbox"]
                    if "DoS" in (m.get("subject") or "")]

        incidents_before = dos_incidents()
        assert len(incidents_before) == 1
        packets_before = incidents_before[0]["packet_count"]
        page.wait_for_timeout(3000)  # the block e-mail is sent off-thread
        mails_before = attacker_mails()
        assert len(mails_before) >= 1
        suppressed_before = page.request.get(server + "/api/firewall/status").json()["suppressed_already_blocked"]

        # second flood while the block is active: packets still arrive (Windows drops them)
        _inject_and_wait(page, server, "dos")
        incidents_after = dos_incidents()
        assert [i["incident_id"] for i in incidents_after] == [i["incident_id"] for i in incidents_before]
        assert incidents_after[0]["packet_count"] > packets_before  # the existing one is updated quietly
        page.wait_for_timeout(3000)
        assert len(attacker_mails()) == len(mails_before)  # no new e-mail
        status = page.request.get(server + "/api/firewall/status").json()
        assert status["suppressed_already_blocked"] > suppressed_before

        # the Firewall page shows the counter
        page.click("button.nav-btn[data-view=firewall]")
        expect(page.locator("#fw-suppressed")).not_to_have_text("0", timeout=15000)

        # sound: one chime per new incident / block id, never again on later polls
        page.wait_for_function("() => (window.CHIPI_SOUND_LOG || []).length > 0", timeout=30000)
        page.wait_for_timeout(12000)  # several 5 s polls
        log = page.evaluate("() => window.CHIPI_SOUND_LOG")
        page.wait_for_timeout(11000)
        assert page.evaluate("() => window.CHIPI_SOUND_LOG.length") == len(log)  # no repeat on poll ticks
        keys = [k for entry in log for k in entry["keys"]]
        assert len(keys) == len(set(keys))  # each event exactly once
        assert f"inc:{incidents_before[0]['incident_id']}" in keys
        assert f"blk:{block['block_id']}" in keys
        assert all(entry["played"] for entry in log)

        # settings: volume slider + test button, saved server side
        page.click("button.nav-btn[data-view=settings]")
        page.locator("#sound-volume").fill("40")
        page.locator("#sound-volume").dispatch_event("change")
        page.wait_for_function("async () => (await (await fetch('/api/preferences/notifications')).json())"
                               ".preferences.sound_volume === 40", timeout=10000)
        page.click("#sound-test")
        expect(page.locator("#sound-state")).to_contain_text("Played")
        assert console_errors == [], console_errors
        browser.close()
