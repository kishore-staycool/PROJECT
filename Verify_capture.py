"""Live capture verification for a RUNNING CHIPI-IDPS server (run it on the same machine).

    set CHIPI_EMAIL=you@example.com
    set CHIPI_PASSWORD=...
    python tools/verify_capture.py --base http://127.0.0.1:5050

It logs in, reports the interface/IP state the backend currently sees, starts a
capture, generates ordinary traffic (DNS + HTTPS requests to --url), checks the
packet count rises WHILE ACTIVE, stops, and then measures: SQLite packet count,
PCAP size and record count (parsed from the file), DOCX/XLSX existence, and the
download endpoints.  Nothing is simulated; every number is read back from the
server or the files on disk.  Exit code is 1 if any check fails.

Run it once, disconnect/reconnect Wi-Fi (so DHCP changes the address), then run it
again: the second report shows the new detected IP and that packets are still persisted.
"""
import argparse, http.cookiejar, json, os, socket, struct, sys, time, urllib.error, urllib.request

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return ok


class Api:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"} if data else {})
        try:
            with self.opener.open(req, timeout=60) as resp:
                payload = resp.read()
                return resp.status, (payload if raw else (json.loads(payload) if payload else {}))
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            try:
                return exc.code, json.loads(payload)
            except Exception:
                return exc.code, {"error": payload[:200].decode("utf-8", "replace")}


def count_pcap_records(path):
    with open(path, "rb") as fh:
        header = fh.read(24)
        if len(header) < 24 or struct.unpack("<I", header[:4])[0] != 0xA1B2C3D4:
            raise ValueError("not a valid classic pcap")
        n = 0
        while True:
            rh = fh.read(16)
            if not rh:
                return n, struct.unpack("<I", header[20:24])[0]
            if len(rh) < 16:
                raise ValueError("truncated record header")
            incl = struct.unpack("<IIII", rh)[2]
            if len(fh.read(incl)) < incl:
                raise ValueError("truncated record body")
            n += 1


def generate_traffic(url, rounds):
    host = url.split("//", 1)[-1].split("/", 1)[0]
    for _ in range(rounds):
        try:
            socket.getaddrinfo(host, 443)
            urllib.request.urlopen(url, timeout=10).read(2048)
        except Exception as exc:  # traffic generation errors are reported, not hidden
            print(f"   traffic request failed: {exc}")
        time.sleep(0.3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5050")
    ap.add_argument("--url", default="https://example.com")
    ap.add_argument("--rounds", type=int, default=8)
    args = ap.parse_args()

    email, password = os.getenv("CHIPI_EMAIL"), os.getenv("CHIPI_PASSWORD")
    if not email or not password:
        sys.exit("Set CHIPI_EMAIL and CHIPI_PASSWORD first.")
    api = Api(args.base)

    status, body = api.call("POST", "/api/auth/login", {"email": email, "password": password})
    if not check("login", status == 200, f"HTTP {status} {body.get('error', '')}"):
        sys.exit(1)

    status, detect = api.call("GET", "/api/endpoints/detect")
    print("\nDetected interfaces (live):")
    for i in detect.get("interfaces", []):
        print(f"   {i['name']:<24} {i['ipv4']}")
    status, eps = api.call("GET", "/api/endpoints")
    print("Registered endpoints:")
    for e in eps.get("endpoints", []):
        print(f"   id={e['id']} stored_ip={e['local_ip']} interface={e.get('interface_name')} "
              f"stale={e.get('ip_stale')} current_ips={e.get('current_ips')}")
    missing = [e for e in eps.get("endpoints", []) if e.get("interface_missing")]
    check("registered endpoint interfaces exist with a usable address", not missing,
          "missing: " + ", ".join(f"{e['interface_name']} (stored {e['local_ip']})" for e in missing) if missing else "")
    stale = [e for e in eps.get("endpoints", []) if e.get("ip_stale")]
    check("registered endpoint IPs match the interface's current address", not stale,
          "stale: " + ", ".join(f"{e['local_ip']} -> {e.get('current_ips')}" for e in stale) if stale else "")

    status, body = api.call("GET", "/api/runtime/health")
    print(f"Runtime: state={body.get('state')} sniffer_running={body.get('sniffer_running')} "
          f"interface={body.get('selected_interface')} packets_received={body.get('packets_received')}\n")

    status, started = api.call("POST", "/api/capture-sessions/start")
    if not check("start capture", status == 201, f"HTTP {status} {started.get('error', '')}"):
        sys.exit(1)
    for w in started.get("warnings", []):
        print("   WARNING from server:", w)
    sid = started["session"]["session_id"]

    generate_traffic(args.url, args.rounds)
    time.sleep(2)
    status, active = api.call("GET", f"/api/capture-sessions/{sid}")
    live = active["session"]["packet_count"]
    check("packet count > 0 while session is ACTIVE", active["session"]["status"] == "ACTIVE" and live > 0,
          f"live packet_count={live}")

    status, stopped = api.call("POST", "/api/capture-sessions/stop")
    check("stop capture returns HTTP 200", status == 200, f"HTTP {status} {stopped.get('error', '')}")
    s = stopped.get("session", {})
    print("   export:", stopped.get("export"))

    status, again = api.call("POST", "/api/capture-sessions/stop")
    check("second stop is a harmless 404 (idempotent)", status == 404, f"HTTP {status}")

    status, full = api.call("GET", f"/api/capture-sessions/{sid}")
    s = full["session"]
    check("session status COMPLETED", s["status"] == "COMPLETED", s["status"])
    check("database packet count > 0", s["packet_count"] > 0, f"sqlite packets={s['packet_count']}")

    pcap = s.get("pcap_path")
    pcap_size = os.path.getsize(pcap) if pcap and os.path.isfile(pcap) else None
    check("capture.pcap size > 24 bytes", pcap_size is not None and pcap_size > 24, f"size={pcap_size}")
    if pcap_size:
        n, linktype = count_pcap_records(pcap)
        expected = s["packet_count"] - s.get("pcap_skipped_count", 0)
        check("PCAP records == persisted packets (minus documented serialization skips)",
              n == expected, f"pcap_records={n} sqlite={s['packet_count']} skipped={s.get('pcap_skipped_count', 0)} linktype={linktype}")
    for kind in ("docx", "xlsx"):
        path = s.get(f"{kind}_path")
        ok = bool(path) and os.path.isfile(path) and os.path.getsize(path) > 0
        check(f"{kind.upper()} exists", ok, path or (s.get(f"{kind}_error") or "not generated"))
    for kind in ("pcap", "docx", "xlsx"):
        status, blob = api.call("GET", f"/api/capture-sessions/{sid}/download/{kind}", raw=True)
        check(f"download {kind.upper()} via API", status == 200 and len(blob) > 0, f"HTTP {status}, {len(blob) if status == 200 else 0} bytes")

    status, pk = api.call("GET", f"/api/capture-sessions/{sid}/packets?limit=3")
    print("\nFirst persisted packets:")
    for p in pk.get("packets", []):
        print(f"   {p['direction']:<8} {p['src_ip']}:{p['src_port']} -> {p['dst_ip']}:{p['dst_port']} proto={p['protocol']} len={p['length']} detection={p['detection_status']}")

    failed = [r for r in results if not r[1]]
    print(f"\nSession {sid}: {len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()