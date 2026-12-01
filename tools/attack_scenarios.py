"""Synthetic attack scenarios for the mock runner and the response-matrix tests.

Each scenario is a list of ``(offset_seconds, scapy_packet)`` sorted by time.
Packets go from the lab attacker to the (fake) protected endpoint, exactly as
the sniffer would deliver inbound traffic. Nothing here touches a real
interface; the packets are only handed to app.process_packet().

QA helper only -- never used by the product or the exe build.
"""
from __future__ import annotations

import random
from typing import Callable

ATTACKER = "192.168.56.101"
PROTECTED = "10.250.0.10"

Scenario = list[tuple[float, object]]


def _layers():
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw

    return IP, TCP, UDP, Raw


def portscan(start: float = 0.0, src: str = ATTACKER, ports: range = range(1, 301), rate: float = 60.0) -> Scenario:
    """SYN probes to many ports (nmap -sS style)."""
    IP, TCP, _, _ = _layers()
    rng = random.Random(7)
    return [
        (start + i / rate, IP(src=src, dst=PROTECTED) / TCP(sport=rng.randint(30000, 60000), dport=port, flags="S"))
        for i, port in enumerate(ports)
    ]


def portscan_repeat() -> Scenario:
    """The same source scans again and again (3 scans, ~70 s apart)."""
    return portscan(0.0) + portscan(70.0, ports=range(301, 601)) + portscan(140.0, ports=range(601, 901))


def dos(seconds: float = 10.0, pps: float = 500.0, src: str = ATTACKER) -> Scenario:
    """Single-source SYN flood to port 80 (reaches ATTACK/DoS from a cold start after ~4 s)."""
    IP, TCP, _, _ = _layers()
    rng = random.Random(11)
    count = int(seconds * pps)
    return [
        (i / pps, IP(src=src, dst=PROTECTED) / TCP(sport=rng.randint(1024, 65000), dport=80, flags="S"))
        for i in range(count)
    ]


def ddos(quiet_seconds: float = 0.0, flood_seconds: float = 4.5, sources: int = 25,
         flood_pps: float = 2500.0, quiet_pps: float = 40.0) -> Scenario:
    """Many sources (>= 20, detect.py's DDOS_MIN_SOURCES) SYN-flooding one victim.

    At 2500 pps from 25 sources detect.py reaches ATTACK/DDoS after ~3 s.
    An optional quiet lead-in (quiet_seconds) is available for experiments;
    with it the 10 s destination window averages the flood down and the
    verdict stays below ATTACK (recorded in CHANGES_2.md).
    """
    IP, TCP, _, _ = _layers()
    rng = random.Random(13)
    srcs = [f"198.18.{i // 200}.{i % 200 + 10}" for i in range(sources)]
    out: Scenario = []
    for i in range(int(quiet_seconds * quiet_pps)):
        out.append((i / quiet_pps, IP(src=srcs[i % sources], dst=PROTECTED) /
                    TCP(sport=40000 + i % 7, dport=80, flags="A")))
    for i in range(int(flood_seconds * flood_pps)):
        out.append((quiet_seconds + i / flood_pps, IP(src=srcs[i % sources], dst=PROTECTED) /
                    TCP(sport=rng.randint(1024, 65000), dport=80, flags="S")))
    return out


def bruteforce(seconds: float = 100.0, attempts_per_second: float = 2.0) -> Scenario:
    """Repeated short SSH logins (SYN, ACK, a few PSH, FIN) from one source."""
    IP, TCP, _, Raw = _layers()
    rng = random.Random(17)
    out: Scenario = []
    attempts = int(seconds * attempts_per_second)
    for n in range(attempts):
        t = n / attempts_per_second
        sport = rng.randint(30000, 60000)
        base = IP(src=ATTACKER, dst=PROTECTED)
        out.append((t, base / TCP(sport=sport, dport=22, flags="S")))
        out.append((t + 0.01, base / TCP(sport=sport, dport=22, flags="A")))
        for k in range(3):
            out.append((t + 0.02 + k * 0.01, base / TCP(sport=sport, dport=22, flags="PA") /
                        Raw(load=b"SSH-2.0-OpenSSH_8.9 attempt" + bytes([65 + k]))))
        out.append((t + 0.08, base / TCP(sport=sport, dport=22, flags="FA")))
    return out


def webattack(requests: int = 120, rate: float = 4.0) -> Scenario:
    """HTTP requests with SQL-injection / XSS payloads on keep-alive connections."""
    IP, TCP, _, Raw = _layers()
    payloads = [
        b"GET /item.php?id=1%27%20OR%20%271%27=%271 HTTP/1.1\r\nHost: victim\r\n\r\n",
        b"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: victim\r\n\r\n",
        b"POST /login HTTP/1.1\r\nHost: victim\r\nContent-Length: 33\r\n\r\nuser=admin'--&pass=x' UNION SELECT",
    ]
    out: Scenario = []
    for n in range(requests):
        t = n / rate
        sport = 40000 + n // 10  # 10 requests per connection
        base = IP(src=ATTACKER, dst=PROTECTED)
        out.append((t, base / TCP(sport=sport, dport=80, flags="PA") / Raw(load=payloads[n % len(payloads)])))
    return out


def benign(seconds: float = 20.0, pps: float = 15.0) -> Scenario:
    """Ordinary inbound traffic from a few hosts."""
    IP, TCP, UDP, Raw = _layers()
    rng = random.Random(23)
    count = int(seconds * pps)
    out: Scenario = []
    for i in range(count):
        src = f"203.0.113.{rng.randint(2, 6)}"
        if rng.random() < 0.8:
            pkt = IP(src=src, dst=PROTECTED) / TCP(sport=rng.choice((50000, 50001, 50002)), dport=443, flags="PA") / \
                Raw(load=b"x" * rng.randint(40, 400))
        else:
            pkt = IP(src=src, dst=PROTECTED) / UDP(sport=rng.choice((50100, 50101)), dport=5353) / Raw(load=b"q")
        out.append((i / pps, pkt))
    return out


def wire(scenario: Scenario) -> Scenario:
    """Re-dissect each packet from its bytes, like packets from the sniffer.

    Scapy then serves len()/bytes() from its cache instead of rebuilding the
    synthetic packet for every consumer in the pipeline. Actions pass through.
    """
    IP, _, _, _ = _layers()
    return [(t, p if isinstance(p, tuple) else IP(bytes(p))) for t, p in scenario]


def build(name: str) -> Scenario:
    return wire(SCENARIOS[name]())


SCENARIOS: dict[str, Callable[[], Scenario]] = {
    "portscan": portscan,
    "portscan-repeat": portscan_repeat,
    "dos": dos,
    "ddos": ddos,
    "bruteforce": bruteforce,
    "webattack": webattack,
    "benign": benign,
}

# What the response matrix should do for each scenario, IF detect.py labels it
# as intended (see tests/test_response_matrix_e2e.py and CHANGES_2.md).
EXPECTED: dict[str, dict] = {
    "portscan": {"attack_type": "PortScan", "classification": "RECONNAISSANCE", "action": "NOTIFY",
                 "firewall": "ALERT_ONLY"},
    "portscan-repeat": {"attack_type": "PortScan", "classification": "RECONNAISSANCE", "action": "TEMP_BLOCK",
                        "firewall": "DRY_RUN"},
    "dos": {"attack_type": "DoS", "classification": "ATTACK", "action": "BLOCK", "firewall": "DRY_RUN"},
    "ddos": {"attack_type": "DDoS", "classification": "ATTACK", "action": "BLOCK", "firewall": "DRY_RUN"},
    "bruteforce": {"attack_type": "BruteForce", "classification": "HIGH_RISK", "action": "BLOCK",
                   "firewall": "DRY_RUN"},
    "webattack": {"attack_type": "WebAttack", "action": "NOTIFY", "firewall": "ALERT_ONLY"},
    "benign": {"incidents": 0, "blocks": 0},
}


# ---------------------------------------------------------------------------
# Task 3 scenarios. Items may also be (offset, ("action", name)): the replayer
# runs the named action at that moment (e.g. switching the firewall mode).
# ---------------------------------------------------------------------------
ACTION = "action"


def _shift(scenario: Scenario, by: float) -> Scenario:
    return [(t + by, p) for t, p in scenario]


def dos_repeat(gap: float = 300.0) -> Scenario:
    """Two DoS floods from one source, 5 min apart, the operator unblocking it in
    between: the 2nd flood is the 2nd offence -> ladder step 2 (2 h). A manual
    unblock never lowers the offence count."""
    first = dos()
    unblock_at = first[-1][0] + gap / 2
    return first + [(unblock_at, (ACTION, "unblock-attacker"))] + _shift(dos(), first[-1][0] + gap)


def dos_severe() -> Scenario:
    """The heaviest single-source flood. Synthetic SYN floods top out at a detect.py
    fusion risk of ~90 (risk_engine ~87) without the AI layer, and ~77 with the AI layer
    warm (the browser E2E server), never the product default of 95. To exercise the
    severe override deterministically, the mock runner and the tests lower
    IDPS_PERMANENT_RISK_SCORE to 75 for this scenario only (SCENARIO_SETTINGS)."""
    return dos(seconds=15.0, pps=1500.0)


def mode_switch() -> Scenario:
    """A DoS in dry_run, the firewall switched to enforce mid-flood, the flood goes on:
    the stale DRY_RUN record must become a real block (same offence, not permanent)."""
    first = dos(seconds=10.0)
    switch_at = first[-1][0] + 0.5
    return first + [(switch_at, (ACTION, "switch-to-enforce"))] + _shift(dos(seconds=5.0), switch_at + 0.5)


SCENARIOS.update({"dos-repeat": dos_repeat, "dos-severe": dos_severe, "mode-switch": mode_switch})

# Policy overrides a scenario needs while it replays (restored afterwards).
SCENARIO_SETTINGS: dict[str, dict] = {"dos-severe": {"permanent_risk_score": 75.0}}

EXPECTED.update({
    "dos-repeat": {"attack_type": "DoS", "first_seconds": 3600, "second_seconds": 7200,
                   "reason": "DoS (ATTACK): 2nd offence, step 2/5 -- block 2 h"},
    "dos-severe": {"attack_type": "DoS", "permanent": True, "reason": "Severe DoS: risk"},
    "mode-switch": {"attack_type": "DoS", "before": "DRY_RUN", "after": "BLOCKED", "permanent": False},
})
