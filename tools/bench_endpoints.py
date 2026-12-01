"""Time the endpoints the dashboard polls, against tools/mock_server.py.

Registers + verifies + logs in a throw-away user (token from the mock outbox),
registers the mock protected endpoint (which starts the FakeSniffer), waits
for traffic to accumulate, then times N calls per endpoint.

Usage:
    .venv\\Scripts\\python.exe tools\\bench_endpoints.py [--base http://127.0.0.1:5050] [--calls 10] [--warm 30]
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import statistics
import time
import urllib.error
import urllib.request

POLLED = [
    "/api/auth/me",
    "/api/runtime/health",
    "/api/snapshot",
    "/api/endpoints",
    "/api/traffic/live?limit=250",
    "/api/incidents",
    "/api/incidents?status=active&limit=500",
    "/api/firewall/status",
    "/api/risk/timeseries?range=15m",
    "/api/risk/timeseries?range=1h",
    "/api/risk/timeseries?range=24h",
    "/api/risk/history?limit=250",
    "/api/firewall/blocks",
    "/api/preferences/notifications",
    "/api/soc/events?limit=200",
    "/api/capture-sessions",
    "/api/capture-sessions/active",
]


class Client:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(req, timeout=30) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw or b"{}"), len(raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}"), len(raw)
            except ValueError:
                return exc.code, {}, len(raw)


def login_fresh_user(c: Client) -> None:
    email = "bench@example.com"
    password = "Bench-Passw0rd!x"
    status, body, _ = c.call("POST", "/api/auth/login", {"email": email, "password": password})
    if status != 200:
        status, body, _ = c.call("POST", "/api/auth/register", {"email": email, "password": password})
        assert status == 201, (status, body)
        _, outbox, _ = c.call("GET", "/__test__/outbox")
        status, body, _ = c.call("POST", "/api/auth/verify-email", {"token": outbox["last_token"]})
        assert status == 200, (status, body)
        status, body, _ = c.call("POST", "/api/auth/login", {"email": email, "password": password})
        assert status == 200, (status, body)
    _, fake, _ = c.call("GET", "/__test__/fake-endpoint")
    status, body, _ = c.call("POST", "/api/endpoints", {
        "device_name": "bench", "local_ip": fake["ip"],
        "interface_name": fake["interface"], "interface_type": "ethernet",
    })
    assert status == 201, (status, body)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5050")
    parser.add_argument("--calls", type=int, default=10)
    parser.add_argument("--warm", type=float, default=30.0)
    parser.add_argument("--json-out")
    args = parser.parse_args()

    c = Client(args.base)
    login_fresh_user(c)
    t0 = time.perf_counter()
    c.call("GET", "/api/runtime/health")
    first_health_ms = round((time.perf_counter() - t0) * 1000, 2)
    print(f"first /api/runtime/health after login (cold model state): {first_health_ms} ms")
    time.sleep(args.warm)
    _, health, _ = c.call("GET", "/api/runtime/health")
    results = {}
    for path in POLLED:
        times, size, status = [], 0, None
        for _ in range(args.calls):
            t0 = time.perf_counter()
            status, _, size = c.call("GET", path)
            times.append((time.perf_counter() - t0) * 1000)
        results[path] = {
            "status": status, "avg_ms": round(statistics.mean(times), 2),
            "median_ms": round(statistics.median(times), 2), "max_ms": round(max(times), 2),
            "bytes": size,
        }
    # The dashboard's 5 s poll fires these 9 concurrently; time one full cycle sequentially too.
    cycle = POLLED[:9]
    t0 = time.perf_counter()
    for path in cycle:
        c.call("GET", path)
    cycle_ms = round((time.perf_counter() - t0) * 1000, 2)

    print(f"packets_received={health.get('packets_received')} processed={health.get('packets_processed')} "
          f"failures={health.get('packet_processing_failures')}")
    print(f"{'endpoint':40s} {'status':>6s} {'avg':>9s} {'median':>9s} {'max':>9s} {'bytes':>9s}")
    for path, r in results.items():
        print(f"{path:40s} {r['status']:>6} {r['avg_ms']:>9.2f} {r['median_ms']:>9.2f} {r['max_ms']:>9.2f} {r['bytes']:>9}")
    print(f"sequential 9-call dashboard cycle: {cycle_ms} ms")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"health": health, "results": results, "cycle_ms": cycle_ms,
                       "first_health_ms": first_health_ms}, fh, indent=1)


if __name__ == "__main__":
    main()
