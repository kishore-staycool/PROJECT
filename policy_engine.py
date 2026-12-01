"""Response policy: decide LOG / NOTIFY (alert) / TEMP_BLOCK / BLOCK per detection.

The decision is table-driven: ``RESPONSE_MATRIX`` below is the single source of
truth (it is also what CHANGES_2.md and the dashboard document). Durations are
overridable through environment variables. ``NOTIFY`` is the alert action
(incident + e-mail); the dashboard labels it "ALERT".

Escalation counters (per source IP, sliding window) live here, guarded by a
lock and capped in size. Each call to ``evaluate`` counts as one event; the
caller decides what an event is (app.py calls it once per new detect.py alert
for reconnaissance and HIGH_RISK detections, and per packet for ATTACKs).

Escalation ladder (task 4): DoS and BruteForce share ONE mechanism, keyed
per (source IP, attack family). Each offence of a family moves the source one
step up ``LADDERS`` (1 h, 2 h, 6 h, 1 day, then PERMANENT). An offence is one
attack episode: a new one starts after ``offence_gap_seconds`` of quiet, never
one per packet. Offences are counted in ``OffenceLog`` (locked, size-capped,
persisted in the firewall database so it survives restarts). A source with no
offence of that family for ``reset_seconds`` (30 days) starts again at step 1.
A manual unblock never removes an offence. A severe DoS (risk score >=
``IDPS_PERMANENT_RISK_SCORE``) jumps straight to PERMANENT. DDoS never enters
the ladder and is never made permanent per source (spoofed sources would
permanently block innocents); nor is a source shielded by the multi-source
spoofing guard (temporary step-1 block, ladder not advanced).

The policy never changes what detect.py or risk_engine.py produce.
"""

from __future__ import annotations

import atexit
import contextlib
import logging
import os
import queue
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

from risk_engine import RiskAssessment, RiskLevel

logger = logging.getLogger(__name__)


class PolicyActionType(str, Enum):
    LOG = "LOG"
    NOTIFY = "NOTIFY"
    TEMP_BLOCK = "TEMP_BLOCK"
    BLOCK = "BLOCK"
    UNKNOWN = "UNKNOWN"


BLOCK_ACTIONS = (PolicyActionType.BLOCK, PolicyActionType.TEMP_BLOCK)


def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return float(default)
    return value if value > 0 else float(default)


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Escalation ladder (task 4) + severe-DoS override. "Severe" uses the higher of
# risk_engine's score and detect.py's own fusion score (0-100): risk_engine
# caps at 94 for the default MEDIUM asset criticality, so a 95 threshold would
# otherwise never fire.
# ---------------------------------------------------------------------------
PERMANENT_TIERS: dict[str, Any] = {
    "risk_score": _env_seconds("IDPS_PERMANENT_RISK_SCORE", 95.0),
    # A new offence starts when the source attacks again after this much quiet
    # (same as detect.py's alert event gap). Packets keep reaching the sniffer
    # while a source is blocked, so "blocked or not" cannot delimit offences.
    "offence_gap_seconds": _env_seconds("IDPS_OFFENCE_GAP_SECONDS", 120.0),
    # No offence of a family for this long: the source's ladder restarts at step 1.
    "reset_seconds": _env_seconds("IDPS_OFFENCE_RESET_SECONDS", 30 * 86400.0),
}

_LADDER_DEFAULTS = (3600.0, 7200.0, 21600.0, 86400.0)  # then PERMANENT (step 5)


def _ladder(prefix: str, legacy_step1: str) -> list[float]:
    """Steps 1-4 in seconds; step 5+ is PERMANENT. ``legacy_step1`` (the task 2
    single-duration variable) still sets step 1 when the new one is unset."""
    steps = []
    for i, default in enumerate(_LADDER_DEFAULTS, start=1):
        if i == 1 and os.getenv(f"{prefix}_STEP1_SECONDS") is None:
            default = _env_seconds(legacy_step1, default)
        steps.append(_env_seconds(f"{prefix}_STEP{i}_SECONDS", default))
    return steps


LADDERS: dict[str, list[float]] = {
    "DoS": _ladder("IDPS_DOS", "IDPS_BLOCK_DOS_SECONDS"),
    "BruteForce": _ladder("IDPS_BRUTEFORCE", "IDPS_BLOCK_BRUTEFORCE_SECONDS"),
}
PERMANENT_STEP = len(_LADDER_DEFAULTS) + 1
# false: a HIGH_RISK (metadata-only) BruteForce goes back to alert-only + escalation
BLOCK_HIGH_RISK_BRUTEFORCE = _env_bool("IDPS_BLOCK_HIGH_RISK_BRUTEFORCE", True)


# ---------------------------------------------------------------------------
# The response matrix (one config object). Rows are evaluated in order; the
# first row whose ``match`` applies decides.
# ---------------------------------------------------------------------------
RESPONSE_MATRIX: dict[str, dict[str, Any]] = {
    "legitimate_response": {
        "describe": "Legitimate response on a locally-initiated flow",
        "action": PolicyActionType.LOG,
    },
    "anomaly_only": {
        "describe": "Anomaly detector only (no rule/behaviour/AI agreement)",
        "action": PolicyActionType.LOG,
        "alert_at_or_above": RiskLevel.MEDIUM,   # NOTIFY when risk >= MEDIUM, never block
    },
    "reconnaissance": {
        "describe": "PortScan (RECONNAISSANCE)",
        "attack_types": {"PortScan"},
        "action": PolicyActionType.NOTIFY,
        "escalate": {
            "count": 3, "window_seconds": 600.0, "action": PolicyActionType.TEMP_BLOCK,
            "seconds": _env_seconds("IDPS_BLOCK_RECON_SECONDS", 600.0),
        },
    },
    "dos": {
        "describe": "DoS (ATTACK)",
        "attack_types": {"DoS"}, "classification": "ATTACK",
        "action": PolicyActionType.BLOCK,
        "seconds": LADDERS["DoS"][0],
        # escalation ladder; a severe DoS (risk score) jumps to PERMANENT
        "ladder": "DoS", "severe": True,
    },
    "ddos": {
        "describe": "DDoS (ATTACK): each offending source, subject to the rule cap",
        "attack_types": {"DDoS"}, "classification": "ATTACK",
        "action": PolicyActionType.BLOCK,
        "seconds": _env_seconds("IDPS_BLOCK_DDOS_SECONDS", 1800.0),
    },
    "bruteforce": {
        "describe": "BruteForce (ATTACK)",
        "attack_types": {"BruteForce"}, "classification": "ATTACK",
        "action": PolicyActionType.BLOCK,
        "seconds": LADDERS["BruteForce"][0],
        "ladder": "BruteForce", "severe": False,
    },
    "bruteforce_high_risk": {
        "describe": "BruteForce HIGH_RISK (metadata-only, capped at 0.72)",
        "attack_types": {"BruteForce"}, "classification": "HIGH_RISK",
        "action": PolicyActionType.BLOCK,
        "seconds": LADDERS["BruteForce"][0],
        # the same ladder and counter as BruteForce ATTACK (task 4) ...
        "ladder": "BruteForce", "severe": False,
        # ... unless IDPS_BLOCK_HIGH_RISK_BRUTEFORCE=false: alert, block on the 2nd event in 10 min
        "fallback_action": PolicyActionType.NOTIFY,
        "escalate": {
            "count": 2, "window_seconds": 600.0, "action": PolicyActionType.TEMP_BLOCK,
            "seconds": _env_seconds("IDPS_BLOCK_BRUTEFORCE_ESCALATED_SECONDS", 900.0),
        },
    },
    "corroborated_ai": {
        "describe": "WebAttack / Bot / Infiltration",
        "attack_types": {"WebAttack", "Bot", "Infiltration"},
        "action": PolicyActionType.NOTIFY,
        "corroborated_block": {
            "min_ai_confidence": 0.90,
            "non_ai_sources": {"rule", "behavior", "behaviour", "anomaly"},
            "action": PolicyActionType.TEMP_BLOCK,
            "seconds": _env_seconds("IDPS_BLOCK_CORROBORATED_SECONDS", 900.0),
        },
    },
    "default": {
        "describe": "Any other detection: MEDIUM or above alerts, LOW/INFO logs",
        "action": PolicyActionType.LOG,
        "alert_at_or_above": RiskLevel.MEDIUM,
    },
}

_LEVEL_RANK = {
    RiskLevel.UNKNOWN: 0, RiskLevel.INFO: 1, RiskLevel.LOW: 2,
    RiskLevel.MEDIUM: 3, RiskLevel.HIGH: 4, RiskLevel.CRITICAL: 5,
}
# detect.py severity -> the risk level it implies on its own.
_DETECT_SEVERITY_LEVEL = {
    "NORMAL": RiskLevel.INFO, "SUSPICIOUS": RiskLevel.LOW,
    "HIGH_RISK": RiskLevel.MEDIUM, "ATTACK": RiskLevel.HIGH,
}
MAX_TRACKED_SOURCES = 10_000


@dataclass
class PolicyDecision:
    action: PolicyActionType
    duration_seconds: float
    reason: str
    detection_method: str
    anomaly_score: Optional[float] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    attack_type: Optional[str] = None
    classification: Optional[str] = None
    escalated: bool = False
    rule: Optional[str] = None
    permanent: bool = False
    # this decision starts a new offence: app.py records it once the block is applied
    new_offence: bool = False
    # the row's temporary duration (fallback when the permanent-rule cap is reached)
    temporary_seconds: float = 0.0

    @property
    def is_block(self) -> bool:
        return self.action in BLOCK_ACTIONS

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "duration_seconds": self.duration_seconds,
            "reason": self.reason,
            "detection_method": self.detection_method,
            "anomaly_score": self.anomaly_score,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "attack_type": self.attack_type,
            "classification": self.classification,
            "escalated": self.escalated,
            "rule": self.rule,
            "permanent": self.permanent,
            "new_offence": self.new_offence,
        }


class EscalationTracker:
    """Per-(rule, source IP) event timestamps in a sliding window."""

    def __init__(self, max_sources: int = MAX_TRACKED_SOURCES):
        self._lock = threading.Lock()
        self._events: OrderedDict[tuple[str, str], deque] = OrderedDict()
        self._max = int(max_sources)

    def record(self, rule: str, source_ip: str, window: float, now: float) -> int:
        """Record one event and return how many fall inside the window."""
        key = (rule, str(source_ip))
        with self._lock:
            events = self._events.get(key)
            if events is None:
                events = deque(maxlen=64)
                self._events[key] = events
            else:
                self._events.move_to_end(key)
            events.append(now)
            while events and now - events[0] > window:
                events.popleft()
            while len(self._events) > self._max:
                self._events.popitem(last=False)
            return len(events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)


_tracker = EscalationTracker()

OFFENCE_KINDS = ("DoS", "BruteForce")
_OFFENCE_TABLE_SQL = "CREATE TABLE IF NOT EXISTS policy_offences (kind TEXT NOT NULL, ip TEXT NOT NULL, ts REAL NOT NULL)"


class OffenceLog:
    """Per-(kind, source IP) block offences, persisted in the firewall database.

    An offence is recorded once per NEW block (app.py), never per packet.
    Reads are in-memory; writes go to SQLite on a background thread.
    """

    def __init__(self, db_path: str | None = None, max_sources: int = MAX_TRACKED_SOURCES):
        self._lock = threading.Lock()
        self._events: OrderedDict[tuple[str, str], deque] = OrderedDict()
        self._max = int(max_sources)
        self._db_path = db_path
        self._loaded = False
        self._queue: queue.Queue = queue.Queue(maxsize=1000)
        self._writer: threading.Thread | None = None
        self._writer_lock = threading.Lock()

    def _path(self) -> str | None:
        return self._db_path if self._db_path is not None else os.getenv("IDPS_FIREWALL_DB", "data/firewall.db")

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(self._path(), timeout=10)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _ensure_loaded(self, now: float) -> None:
        if self._loaded:
            return
        self._loaded = True
        path = self._path()
        if not path:
            return
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute(_OFFENCE_TABLE_SQL)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_offences_ts ON policy_offences(ts)")
                # reaching step 5 needs at most 4 earlier offences, each <= reset apart
                keep = now - PERMANENT_STEP * PERMANENT_TIERS["reset_seconds"]
                conn.execute("DELETE FROM policy_offences WHERE ts < ?", (keep,))
                rows = conn.execute("SELECT kind, ip, ts FROM policy_offences WHERE ts >= ? ORDER BY ts",
                                    (keep,)).fetchall()
            for kind, ip, ts in rows:
                self._append(kind, ip, ts)
        except (sqlite3.Error, OSError):
            logger.exception("Offence history unavailable at %s; counting in memory only", path)
            self._db_path = ""

    def _append(self, kind: str, ip: str, ts: float) -> None:
        key = (str(kind), str(ip))
        events = self._events.get(key)
        if events is None:
            events = self._events[key] = deque(maxlen=32)
        else:
            self._events.move_to_end(key)
        events.append(float(ts))
        while len(self._events) > self._max:
            self._events.popitem(last=False)

    def latest(self, kind: str, ip: str, now: float) -> float | None:
        """Time of the newest persisted offence for (kind, ip), if any."""
        with self._lock:
            self._ensure_loaded(now)
            events = self._events.get((str(kind), str(ip)))
            return events[-1] if events else None

    def preload(self) -> None:
        """Load persisted offences now (app start-up) instead of on the packet thread."""
        with self._lock:
            self._ensure_loaded(time.time())

    def count(self, kind: str, ip: str, now: float, window: float) -> int:
        with self._lock:
            self._ensure_loaded(now)
            events = self._events.get((str(kind), str(ip)))
            return sum(1 for ts in events if now - ts <= window) if events else 0

    def chain_length(self, kind: str, ip: str, now: float, reset: float) -> int:
        """Offences in the current run for (kind, ip): consecutive offences with
        no gap longer than ``reset``, the newest no more than ``reset`` ago."""
        with self._lock:
            self._ensure_loaded(now)
            events = self._events.get((str(kind), str(ip)))
            n, later = 0, now
            for ts in reversed(events or ()):
                if later - ts > reset:
                    break
                n, later = n + 1, ts
            return n

    def record(self, kind: str, ip: str, now: float) -> None:
        with self._lock:
            self._ensure_loaded(now)
            self._append(kind, ip, now)
            if self._path():
                with contextlib.suppress(queue.Full):
                    self._queue.put_nowait((str(kind), str(ip), float(now)))
                with self._writer_lock:
                    if self._writer is None:
                        self._writer = threading.Thread(target=self._write_loop, name="offence-writer", daemon=True)
                        self._writer.start()

    def _write_loop(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=1)
            except queue.Empty:
                with self._writer_lock:  # no lost write: re-check under the lock record() uses
                    if self._queue.empty():
                        self._writer = None
                        return
                continue
            self._write(item)

    def _write(self, item) -> None:
        if item:
            try:
                Path(self._path()).parent.mkdir(parents=True, exist_ok=True)
                with self._connect() as conn:
                    conn.execute(_OFFENCE_TABLE_SQL)
                    conn.execute("INSERT INTO policy_offences (kind, ip, ts) VALUES (?,?,?)", item)
            except (sqlite3.Error, OSError):
                logger.exception("Failed to persist offence %s", item)

    def flush(self, timeout: float = 5.0) -> None:
        """Write every queued offence now (tests / shutdown)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            self._write(item)
        time.sleep(0.05)  # let a running writer finish its current row

    def clear(self, reload: bool = False) -> None:
        with self._lock:
            self._events.clear()
            self._loaded = not reload

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)


offence_log = OffenceLog()
atexit.register(lambda: offence_log.flush(timeout=2))  # queued offences reach the database
# (kind, ip) -> time of the last block decision, to delimit offences (episodes)
_last_decision: OrderedDict[tuple[str, str], float] = OrderedDict()
_last_decision_lock = threading.Lock()


def _new_offence(kind: str, ip: str, now: float) -> bool:
    """True when this decision starts a new offence for (kind, ip). Check-and-set is
    atomic, so two threads can never both open the same offence."""
    key = (str(kind), str(ip))
    with _last_decision_lock:
        last = _last_decision.get(key)
        if last is None:
            # After a restart (or eviction) an ongoing attack continues the newest
            # persisted offence instead of opening a second one.
            last = offence_log.latest(kind, ip, now)
        _last_decision[key] = now
        _last_decision.move_to_end(key)
        while len(_last_decision) > MAX_TRACKED_SOURCES:
            _last_decision.popitem(last=False)
    return last is None or now - last > PERMANENT_TIERS["offence_gap_seconds"]


def forget_episode(kind: str, ip: str) -> None:
    """The block for a new offence was not applied (refused, failed, cap): forget the
    episode start so the next packet of the attack opens the offence again, instead of
    the whole episode being lost."""
    with _last_decision_lock:
        _last_decision.pop((str(kind), str(ip)), None)


def record_offence(kind: str, ip: str, now: Optional[float] = None) -> None:
    """Called by app.py once per NEW offence of a DoS / BruteForce source, after its block
    was applied. Unblocking never removes an offence."""
    if kind in OFFENCE_KINDS and ip:
        offence_log.record(kind, ip, time.time() if now is None else float(now))


def _ordinal(n: int) -> str:
    return f"{n}{'th' if 10 <= n % 100 <= 20 else {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')}"


def _duration_text(seconds: float) -> str:
    if seconds % 86400 == 0:
        days = int(seconds // 86400)
        return f"{days} day" + ("s" if days != 1 else "")
    if seconds % 3600 == 0:
        return f"{int(seconds // 3600)} h"
    if seconds >= 60:
        return f"{seconds / 60:.0f} min"
    return f"{seconds:.0f} s"


def _ladder_step(rule: str, src_ip: Optional[str], risk: RiskAssessment, detection, now: float,
                 context: dict) -> tuple[float, bool, str, int]:
    """(seconds, permanent, reason, step) for a DoS / BruteForce block on the ladder."""
    row = RESPONSE_MATRIX[rule]
    family = row["ladder"]
    steps = LADDERS[family]
    if not src_ip or context.get("multi_source_flood"):
        # several sources hit this target: spoofable, so temporary and the ladder stays put
        return steps[0], False, (f"{row['describe']}: multi-source flood, temporary block "
                                 f"{_duration_text(steps[0])} (escalation ladder not advanced)"), 1
    prior = offence_log.chain_length(family, src_ip, now, PERMANENT_TIERS["reset_seconds"])
    new = _new_offence(family, src_ip, now)
    context["new_offence"] = new  # recorded by app.py only if the block is applied
    n = max(1, prior + 1 if new else prior)
    if row.get("severe"):
        score = max(float(risk.risk_score or 0.0), float(getattr(detection, "risk_score", 0.0) or 0.0) * 100.0)
        if score >= PERMANENT_TIERS["risk_score"]:
            return 0.0, True, f"Severe {family}: risk {score:.0f} >= {PERMANENT_TIERS['risk_score']:.0f}", n
    if n >= PERMANENT_STEP:
        return 0.0, True, (f"Repeat offender: {_ordinal(n)} {family} offence "
                           f"(step {PERMANENT_STEP}/{PERMANENT_STEP})"), n
    seconds = steps[n - 1]
    return seconds, False, (f"{row['describe']}: {_ordinal(n)} offence, step {n}/{PERMANENT_STEP} "
                            f"-- block {_duration_text(seconds)}"), n


def _classification(detection) -> str:
    classification = str(getattr(detection, "classification", "") or "").upper()
    if classification in ("ATTACK", "RECONNAISSANCE"):
        return classification
    severity = str(getattr(detection, "severity", "") or "").upper()
    if severity in ("HIGH_RISK", "SUSPICIOUS"):
        return severity
    return "NORMAL"


def _attack_type(detection) -> Optional[str]:
    return getattr(detection, "attack_type", None) or getattr(detection, "suspected_attack_type", None)


def _effective_level(risk: RiskAssessment, detection) -> RiskLevel:
    level = risk.risk_level if isinstance(risk.risk_level, RiskLevel) else RiskLevel.UNKNOWN
    implied = _DETECT_SEVERITY_LEVEL.get(str(getattr(detection, "severity", "") or "").upper())
    if implied is not None and _LEVEL_RANK[implied] > _LEVEL_RANK[level]:
        return implied
    return level


def _sources(detection) -> set[str]:
    return {str(s).lower() for s in (getattr(detection, "detected_by", None) or [])}


def evaluate(
    risk: RiskAssessment,
    detection: Optional[Any] = None,
    now: Optional[float] = None,
    context: Optional[dict] = None,
) -> Optional[PolicyDecision]:
    """Decide the response for one detection event (see RESPONSE_MATRIX).

    ``context`` (from app.py): ``active_block`` -- the source is blocked right
    now; ``multi_source_flood`` -- several sources were blocked for flooding
    this target recently (spoofing guard).
    """
    if risk is None:
        return None
    now = time.time() if now is None else float(now)
    context = dict(context or {})
    m = RESPONSE_MATRIX
    classification = _classification(detection) if detection is not None else "NORMAL"
    attack_type = _attack_type(detection) if detection is not None else None
    src_ip = getattr(detection, "src_ip", None) if detection is not None else None
    level = _effective_level(risk, detection)
    sources = _sources(detection) if detection is not None else set()

    def decide(rule: str, action: PolicyActionType, seconds: float, reason: str,
               escalated: bool = False, permanent: bool = False) -> PolicyDecision:
        row_seconds = float(RESPONSE_MATRIX.get(rule, {}).get("seconds", seconds) or seconds)
        return PolicyDecision(
            new_offence=bool(context.get("new_offence")) and action in BLOCK_ACTIONS,
            temporary_seconds=row_seconds,
            action=action,
            duration_seconds=0.0 if permanent else float(seconds if action in BLOCK_ACTIONS else 0.0),
            reason=reason, detection_method=risk.detection_method, anomaly_score=risk.anomaly_score,
            src_ip=src_ip, dst_ip=getattr(detection, "dst_ip", None) if detection is not None else None,
            attack_type=attack_type, classification=classification, escalated=escalated, rule=rule,
            permanent=permanent,
        )

    def alert_or_log(rule: str, label: str) -> PolicyDecision:
        threshold = m[rule]["alert_at_or_above"]
        if _LEVEL_RANK[level] >= _LEVEL_RANK[threshold]:
            return decide(rule, PolicyActionType.NOTIFY, 0, f"{label}: {level.value} risk, alert")
        return decide(rule, PolicyActionType.LOG, 0, f"{label}: {level.value} risk, log only")

    def escalating(rule: str) -> PolicyDecision:
        row = m[rule]
        esc = row["escalate"]
        count = _tracker.record(rule, src_ip or "?", esc["window_seconds"], now)
        window_min = int(esc["window_seconds"] // 60)
        if count >= esc["count"]:
            return decide(rule, esc["action"], esc["seconds"],
                          f"{row['describe']}: {count} events from {src_ip} within {window_min} min "
                          f"(>= {esc['count']}) -- temporary block", escalated=True)
        return decide(rule, row.get("fallback_action", row["action"]), 0,
                      f"{row['describe']}: alert ({count}/{esc['count']} events within {window_min} min)")

    if detection is not None and getattr(detection, "is_legitimate_response", False):
        return decide("legitimate_response", PolicyActionType.LOG, 0, m["legitimate_response"]["describe"])

    if (sources and sources <= {"anomaly"}) or attack_type == "Anomaly":
        return alert_or_log("anomaly_only", "Anomaly only, never blocked")

    for rule in ("reconnaissance", "dos", "ddos", "bruteforce", "bruteforce_high_risk", "corroborated_ai"):
        row = m[rule]
        if attack_type not in row["attack_types"]:
            continue
        if "classification" in row and row["classification"] != classification:
            continue
        if "ladder" in row and (rule != "bruteforce_high_risk" or BLOCK_HIGH_RISK_BRUTEFORCE):
            seconds, permanent, why, step = _ladder_step(rule, src_ip, risk, detection, now, context)
            if permanent:
                return decide(rule, row["action"], 0, f"{why} -- permanent block", escalated=True, permanent=True)
            return decide(rule, row["action"], seconds, why, escalated=step > 1)
        if "escalate" in row:
            return escalating(rule)
        if "corroborated_block" in row:
            gate = row["corroborated_block"]
            ai = float(getattr(detection, "ai_score", 0.0) or 0.0)
            agreeing = sorted(sources & gate["non_ai_sources"])
            if ai >= gate["min_ai_confidence"] and agreeing:
                return decide(rule, gate["action"], gate["seconds"],
                              f"{attack_type}: AI confidence {ai:.2f} >= {gate['min_ai_confidence']:.2f} "
                              f"corroborated by {', '.join(agreeing)} -- temporary block")
            why = (f"AI confidence {ai:.2f} < {gate['min_ai_confidence']:.2f}" if ai < gate["min_ai_confidence"]
                   else "no non-AI source agrees")
            return decide(rule, row["action"], 0, f"{attack_type}: alert only ({why})")
        minutes = int(row["seconds"] // 60)
        return decide(rule, row["action"], row["seconds"], f"{row['describe']} confirmed -- block {minutes} min")

    return alert_or_log("default", f"{attack_type or 'Detection'} ({classification})")


def reset_escalation() -> None:
    """Forget all escalation counters and offences in memory (tests / operator reset)."""
    _tracker.clear()
    offence_log.clear()
    with _last_decision_lock:
        _last_decision.clear()


class _PolicyEngine:
    """``policy_engine.evaluate(...)`` reaches the module-level evaluate()."""

    matrix = RESPONSE_MATRIX

    @staticmethod
    def evaluate(risk: RiskAssessment, detection: Optional[Any] = None,
                 now: Optional[float] = None, context: Optional[dict] = None) -> Optional[PolicyDecision]:
        return evaluate(risk, detection=detection, now=now, context=context)

    @staticmethod
    def record_offence(kind: str, ip: str, now: Optional[float] = None) -> None:
        record_offence(kind, ip, now)

    @staticmethod
    def forget_episode(kind: str, ip: str) -> None:
        forget_episode(kind, ip)

    @staticmethod
    def reset() -> None:
        reset_escalation()


policy_engine = _PolicyEngine()
