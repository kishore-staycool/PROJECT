"""Measure dashboard load time, long tasks (>50 ms) and JS heap with Playwright.

Runs against tools/mock_server.py (bench user created by tools/bench_endpoints.py).

Usage:
    .venv\\Scripts\\python.exe tools\\dashboard_perf.py [--base URL] [--minutes 3] [--json-out FILE]
"""
from __future__ import annotations

import argparse
import json
import time

from playwright.sync_api import sync_playwright

INIT = """
window.__lt = {count: 0, total: 0, max: 0};
try {
  new PerformanceObserver(list => {
    for (const e of list.getEntries()) {
      window.__lt.count++; window.__lt.total += e.duration;
      window.__lt.max = Math.max(window.__lt.max, e.duration);
    }
  }).observe({type: 'longtask', buffered: true});
} catch (e) {}
"""

KPI_READY = "() => /\\d/.test(document.getElementById('kpi-packets')?.textContent || '')"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5050")
    parser.add_argument("--minutes", type=float, default=3.0)
    parser.add_argument("--email", default="bench@example.com")
    parser.add_argument("--password", default="Bench-Passw0rd!x")
    parser.add_argument("--cpu-throttle", type=float, default=1.0,
                        help="Chrome CPU throttling rate (4 = 4x slower) to expose render cost")
    parser.add_argument("--view", default="dashboard",
                        help="dashboard view to keep open while polling (dashboard, incidents, firewall, ...)")
    parser.add_argument("--json-out")
    args = parser.parse_args()

    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--enable-precise-memory-info"])
        ctx = browser.new_context()
        page = ctx.new_page()
        page.add_init_script(INIT)
        if args.cpu_throttle > 1:
            ctx.new_cdp_session(page).send("Emulation.setCPUThrottlingRate", {"rate": args.cpu_throttle})
        requests = {"n": 0, "api": 0}

        def on_request(req):
            requests["n"] += 1
            if "/api/" in req.url:
                requests["api"] += 1

        page.on("request", on_request)
        resp = page.request.post(args.base + "/api/auth/login",
                                 data={"email": args.email, "password": args.password})
        assert resp.ok, resp.text()

        t0 = time.perf_counter()
        page.goto(args.base + "/", wait_until="load")
        load_ms = (time.perf_counter() - t0) * 1000
        page.wait_for_function(KPI_READY, timeout=60000)
        ready_ms = (time.perf_counter() - t0) * 1000
        nav = page.evaluate("""() => { const n = performance.getEntriesByType('navigation')[0];
            return {dcl: n.domContentLoadedEventEnd, load: n.loadEventEnd, transfer: n.transferSize}; }""")
        resources = page.evaluate("""() => performance.getEntriesByType('resource')
            .filter(r => !r.name.includes('/api/'))
            .map(r => ({name: r.name.split('/').pop().split('?')[0] || r.name, kb: Math.round((r.transferSize || r.encodedBodySize)/1024), ms: Math.round(r.duration)}))""")
        if args.view != "dashboard":
            page.evaluate("v => navigate(v)", args.view)
            page.wait_for_timeout(3000)
        heap_start = page.evaluate("() => performance.memory ? performance.memory.usedJSHeapSize : null")
        # "max" during polling must not include page-load tasks
        lt_start = page.evaluate("() => { const s = {...window.__lt}; window.__lt.max = 0; return s; }")
        api_start = requests["api"]

        page.wait_for_timeout(args.minutes * 60 * 1000)

        page.evaluate("() => { if (window.gc) window.gc(); }")
        heap_end = page.evaluate("() => performance.memory ? performance.memory.usedJSHeapSize : null")
        lt_end = page.evaluate("() => ({...window.__lt})")
        dom_nodes = page.evaluate("() => document.getElementsByTagName('*').length")
        result = {
            "goto_load_ms": round(load_ms, 1),
            "kpi_ready_ms": round(ready_ms, 1),
            "nav_dcl_ms": round(nav["dcl"], 1),
            "nav_load_ms": round(nav["load"], 1),
            "static_resources": resources,
            "heap_start_mb": round(heap_start / 1048576, 2) if heap_start else None,
            "heap_end_mb": round(heap_end / 1048576, 2) if heap_end else None,
            "longtasks_initial": lt_start,
            "longtasks_total": lt_end,
            "longtasks_during_polling": {
                "count": lt_end["count"] - lt_start["count"],
                "total_ms": round(lt_end["total"] - lt_start["total"], 1),
                "max_ms": round(lt_end["max"], 1),
            },
            "api_requests_during_polling": requests["api"] - api_start,
            "minutes": args.minutes,
            "cpu_throttle": args.cpu_throttle,
            "view": args.view,
            "dom_nodes_end": dom_nodes,
        }
        print(json.dumps(result, indent=1))
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(result, fh, indent=1)
        browser.close()


if __name__ == "__main__":
    main()
