"""Incident grouping, lifecycle and alert deduplication for the IDS/IPS.

This module groups repeated detections into incidents without making security
or firewall decisions. A detector/policy result remains authoritative.

Lifecycle
---------
* An incident is ACTIVE while detections keep arriving for its fingerprint.
* It becomes RESOLVED automatically once it has seen no new detection for
  ``idle_seconds`` (``IDPS_INCIDENT_IDLE_SECONDS``, default 900). This runs on
  a background timer (``start_lifecycle``), never on the packet path.
* One incident lives at most ``max_lifetime_seconds``
  (``IDPS_INCIDENT_MAX_SECONDS``, default 3600). Activity after that resolves
  it and opens a NEW incident linked through ``previous_incident_id``.
* Activity on a fingerprint whose incident is RESOLVED opens a new incident.
* On start-up, persisted ACTIVE incidents whose last activity is older than
  the idle window are migrated to RESOLVED.
* Pruning at ``max_incidents`` removes the oldest RESOLVED incidents first and
  never removes ACTIVE ones.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

logger = logging.getLogger(__name__)
_ATTACK_FAMILY = {"DoS": "FLOOD", "DDoS": "FLOOD"}

STATUS_ACTIVE = "ACTIVE"
STATUS_RESOLVED = "RESOLVED"

MAX_INCIDENTS = 1000
DEFAULT_DB_PATH = "data/incidents.db"
LIFECYCLE_INTERVAL_SECONDS = 30.0
FLUSH_INTERVAL_SECONDS = 2.0
# An alert e-mail that was attempted but not delivered may be retried after this.
ALERT_RETRY_SECONDS = 300.0
_MAX_ALERT_ATTEMPTS = 5000
# Firewall results reported by the firewall worker; a later PENDING never replaces them.
_FINAL_FIREWALL_STATES = ("BLOCKED", "FAILED", "SKIPPED_PROTECTED", "CAP_REACHED")
CAP_WARNING_INTERVAL_SECONDS = 60.0


def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


DEFAULT_IDLE_SECONDS = _env_seconds("IDPS_INCIDENT_IDLE_SECONDS", 900.0)
DEFAULT_MAX_LIFETIME_SECONDS = _env_seconds("IDPS_INCIDENT_MAX_SECONDS", 3600.0)
# Kept for callers that imported the old name; it is now the idle window.
DEFAULT_DEDUP_WINDOW_SECONDS = DEFAULT_IDLE_SECONDS


@dataclass
class Incident:
    incident_id: str
    source_ip: str
    attack_type: str
    first_seen: float
    last_seen: float
    severity: str = "UNKNOWN"
    risk_score: float | None = None
    ai_confidence: float | None = None
    packet_count: int = 0
    flow_count: int = 0
    status: str = STATUS_ACTIVE
    policy_action: str | None = None
    firewall_status: str | None = None
    detection_methods: set[str] = field(default_factory=set)
    destination_ip: str | None = None
    protocol: int | str | None = None
    destination_port: int | None = None
    alert_sent: bool = False
    alert_sent_severity: str | None = None
    anomaly_score: float | None = None
    detection_method: str = "none"
    # The registered protected-asset IP this incident concerns, resolved by the
    # caller from ProtectedEndpointRegistry.match_packet()/match_endpoint().
    protected_ip: str | None = None
    # --- lifecycle / response fields (task 2) ---
    classification: str | None = None
    previous_incident_id: str | None = None
    resolved_at: float | None = None
    resolution: str | None = None
    reopened_at: float | None = None
    blocked_until: float | None = None
    firewall_detail: str | None = None
    policy_reason: str | None = None
    escalated: bool = False
    block_alert_sent: bool = False
    # --- block times (task 3) ---
    blocked_at: float | None = None
    block_permanent: bool = False
    block_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        data["detection_methods"] = sorted(self.detection_methods)
        # API view of the block: expires_at is null when permanent.
        live = self.firewall_status in ("BLOCKED", "DRY_RUN", "PENDING")
        data["permanent"] = bool(self.block_permanent) and live
        data["expires_at"] = None if self.block_permanent else self.blocked_until
        if self.block_permanent or not live or not self.blocked_until:
            data["remaining_seconds"] = None
        else:
            data["remaining_seconds"] = max(0.0, self.blocked_until - time.time())
        return data

    def copy(self) -> "Incident":
        return Incident(**{**self.__dict__, "detection_methods": set(self.detection_methods)})

    def last_activity(self) -> float:
        """Latest of last detection and manual reopen (drives idle resolution)."""
        return max(self.last_seen, self.reopened_at or 0.0)


_COLUMNS = (
    "incident_id", "source_ip", "attack_type", "first_seen", "last_seen", "severity",
    "risk_score", "ai_confidence", "packet_count", "flow_count", "status", "policy_action",
    "firewall_status", "detection_methods_json", "destination_ip", "protocol",
    "destination_port", "alert_sent", "alert_sent_severity", "anomaly_score", "detection_method",
    "protected_ip", "classification", "previous_incident_id", "resolved_at", "resolution",
    "reopened_at", "blocked_until", "firewall_detail", "policy_reason", "escalated",
    "block_alert_sent", "blocked_at", "block_permanent", "block_reason",
)
# Columns added after the first schema; ALTER TABLE adds any that are missing.
_ADDED_COLUMNS = {
    "anomaly_score": "REAL", "detection_method": "TEXT", "protected_ip": "TEXT",
    "classification": "TEXT", "previous_incident_id": "TEXT", "resolved_at": "REAL",
    "resolution": "TEXT", "reopened_at": "REAL", "blocked_until": "REAL",
    "firewall_detail": "TEXT", "policy_reason": "TEXT", "escalated": "INTEGER",
    "block_alert_sent": "INTEGER", "blocked_at": "REAL", "block_permanent": "INTEGER", "block_reason": "TEXT",
}
_UPSERT_SQL = (
    f"INSERT INTO incidents ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))}) "
    "ON CONFLICT(incident_id) DO UPDATE SET "
    + ", ".join(f"{c}=excluded.{c}" for c in _COLUMNS if c != "incident_id")
)


def _row_values(incident: Incident) -> tuple:
    return (
        incident.incident_id, incident.source_ip, incident.attack_type, incident.first_seen,
        incident.last_seen, incident.severity, incident.risk_score, incident.ai_confidence,
        incident.packet_count, incident.flow_count, incident.status, incident.policy_action,
        incident.firewall_status, json.dumps(sorted(incident.detection_methods)),
        incident.destination_ip, str(incident.protocol) if incident.protocol is not None else None,
        incident.destination_port, int(incident.alert_sent), incident.alert_sent_severity,
        incident.anomaly_score, incident.detection_method, incident.protected_ip,
        incident.classification, incident.previous_incident_id, incident.resolved_at,
        incident.resolution, incident.reopened_at, incident.blocked_until,
        incident.firewall_detail, incident.policy_reason, int(bool(incident.escalated)),
        int(bool(incident.block_alert_sent)), incident.blocked_at, int(bool(incident.block_permanent)),
        incident.block_reason,
    )


def _incident_from_row(data: dict[str, Any]) -> Incident:
    return Incident(
        incident_id=data["incident_id"], source_ip=data["source_ip"], attack_type=data["attack_type"],
        first_seen=data["first_seen"], last_seen=data["last_seen"], severity=data["severity"],
        risk_score=data["risk_score"], ai_confidence=data["ai_confidence"],
        packet_count=data["packet_count"], flow_count=data["flow_count"], status=data["status"],
        policy_action=data["policy_action"], firewall_status=data["firewall_status"],
        detection_methods=set(json.loads(data["detection_methods_json"] or "[]")),
        destination_ip=data["destination_ip"], protocol=data["protocol"],
        destination_port=data["destination_port"], alert_sent=bool(data["alert_sent"]),
        alert_sent_severity=data["alert_sent_severity"], anomaly_score=data.get("anomaly_score"),
        detection_method=data.get("detection_method") or "none", protected_ip=data.get("protected_ip"),
        classification=data.get("classification"), previous_incident_id=data.get("previous_incident_id"),
        resolved_at=data.get("resolved_at"), resolution=data.get("resolution"),
        reopened_at=data.get("reopened_at"), blocked_until=data.get("blocked_until"),
        firewall_detail=data.get("firewall_detail"), policy_reason=data.get("policy_reason"),
        escalated=bool(data.get("escalated")), block_alert_sent=bool(data.get("block_alert_sent")),
        blocked_at=data.get("blocked_at"), block_permanent=bool(data.get("block_permanent")),
        block_reason=data.get("block_reason"),
    )


class IncidentManager:
    """Thread-safe incident correlator with an ACTIVE -> RESOLVED lifecycle.

    Repeated detections are correlated by a deterministic fingerprint made
    from stable network/detection identity fields. Volatile values such as
    timestamps, packet counts, and AI confidence are deliberately excluded.

    Persistence (db_path) is optional; ``None`` keeps everything in memory.
    Every write is write-behind: changes only mark the incident dirty, and
    ``flush()`` (lifecycle timer every ``FLUSH_INTERVAL_SECONDS``, and right
    after operator actions such as resolve/reopen/archive) writes them. So the
    packet thread never does SQLite I/O, and never while holding the lock.
    ``flush()`` is serialised by ``_db_lock`` and snapshots under the incident
    lock, so an older snapshot can never overwrite a newer one.
    """

    def __init__(self, dedup_window_seconds: float | None = None,
                 max_incidents: int = MAX_INCIDENTS, db_path: str | None = None, *,
                 idle_seconds: float | None = None, max_lifetime_seconds: float | None = None,
                 clock: Callable[[], float] = time.time):
        if idle_seconds is None:
            idle_seconds = dedup_window_seconds if dedup_window_seconds is not None else DEFAULT_IDLE_SECONDS
        if max_lifetime_seconds is None:
            max_lifetime_seconds = DEFAULT_MAX_LIFETIME_SECONDS
        if idle_seconds <= 0:
            raise ValueError("idle_seconds must be positive")
        if max_lifetime_seconds <= 0:
            raise ValueError("max_lifetime_seconds must be positive")
        if max_incidents <= 0:
            raise ValueError("max_incidents must be positive")
        self.idle_seconds = float(idle_seconds)
        self.max_lifetime_seconds = float(max_lifetime_seconds)
        self.max_incidents = int(max_incidents)
        self.db_path = db_path
        self._clock = clock
        self._lock = threading.RLock()
        self._incidents: dict[str, Incident] = {}
        self._open_index: dict[tuple[str, str, str, str, str], str] = {}
        self._dirty: set[str] = set()
        self._pending_deletes: set[str] = set()
        self._db_lock = threading.Lock()
        self._last_cap_warning = 0.0
        # incident_id -> (severity rank, time) of the last alert e-mail attempt
        self._alert_attempts: dict[str, tuple[int, float]] = {}
        self._timer: threading.Thread | None = None
        self._timer_stop = threading.Event()
        if self.db_path is not None:
            self._init_persistence()

    @property
    def dedup_window_seconds(self) -> float:
        """Backward-compatible alias: the old dedup window is now the idle window."""
        return self.idle_seconds

    # ------------------------------------------------------------------
    # Persistence (only active when db_path was provided)
    # ------------------------------------------------------------------
    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_persistence(self) -> None:
        try:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            try:
                with contextlib.closing(sqlite3.connect(self.db_path, timeout=10)) as conn:
                    conn.execute("PRAGMA journal_mode=WAL")  # readers never block the writer
            except sqlite3.Error:
                logger.warning("WAL journal mode unavailable for %s", self.db_path)
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                        incident_id TEXT PRIMARY KEY,
                        source_ip TEXT NOT NULL,
                        attack_type TEXT NOT NULL,
                        first_seen REAL NOT NULL,
                        last_seen REAL NOT NULL,
                        severity TEXT NOT NULL,
                        risk_score REAL,
                        ai_confidence REAL,
                        packet_count INTEGER NOT NULL,
                        flow_count INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        policy_action TEXT,
                        firewall_status TEXT,
                        detection_methods_json TEXT NOT NULL,
                        destination_ip TEXT,
                        protocol TEXT,
                        destination_port INTEGER,
                        alert_sent INTEGER NOT NULL,
                        alert_sent_severity TEXT
                    )
                    """
                )
                existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}
                for column, sql_type in _ADDED_COLUMNS.items():
                    if column not in existing_columns:
                        conn.execute(f"ALTER TABLE incidents ADD COLUMN {column} {sql_type}")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen)")
            self._load_from_disk()
        except (sqlite3.Error, OSError):
            # Persistence must never prevent the live detection pipeline from
            # working: log and continue in pure in-memory mode.
            logger.exception("Incident persistence unavailable at %s; continuing in-memory only", self.db_path)
            self.db_path = None

    def _load_from_disk(self) -> None:
        """Load the newest incidents and migrate stale ACTIVE ones to RESOLVED."""
        now = self._clock()
        with self._connect() as conn:
            # ACTIVE incidents first so none is left out by the cap.
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY (status = ?) DESC, last_seen DESC LIMIT ?",
                (STATUS_ACTIVE, self.max_incidents),
            ).fetchall()
        migrated: list[Incident] = []
        restored_active = 0
        # Newest first: the newest ACTIVE incident of a fingerprint owns the
        # open index. Older ACTIVE duplicates (left behind by the previous
        # 60 s dedup window) are superseded and resolved. (Before, rows were
        # iterated newest-first and each overwrote the index, so the OLDEST
        # duplicate ended up receiving new detections.)
        for row in sorted(rows, key=lambda r: r["last_seen"] or 0, reverse=True):
            try:
                incident = _incident_from_row(dict(row))
            except (ValueError, TypeError, KeyError):
                # One corrupt row must not stop the app from starting.
                logger.warning("Skipping unreadable persisted incident %r", dict(row).get("incident_id"))
                continue
            self._incidents[incident.incident_id] = incident
            if incident.status != STATUS_ACTIVE:
                continue
            key = self._key_of(incident)
            if now - incident.last_activity() > self.idle_seconds:
                self._mark_resolved(incident, now, "startup_migration")
                migrated.append(incident)
            elif key in self._open_index:
                self._mark_resolved(incident, now, "superseded")
                migrated.append(incident)
            else:
                self._open_index[key] = incident.incident_id
                restored_active += 1
        if migrated:
            self._write_many(migrated)
        if rows:
            logger.info(
                "Restored %d incidents from %s (%d active, %d migrated to RESOLVED)",
                len(rows), self.db_path, restored_active, len(migrated),
            )

    def _write_many(self, incidents: list[Incident]) -> None:
        if self.db_path is None or not incidents:
            return
        try:
            with self._connect() as conn:
                conn.executemany(_UPSERT_SQL, [_row_values(i) for i in incidents])
        except sqlite3.Error:
            # A write failure must not break live incident correlation; the
            # records stay dirty in memory and the next flush retries them.
            logger.exception("Failed to persist %d incident(s)", len(incidents))
            with self._lock:
                self._dirty.update(i.incident_id for i in incidents)

    def _persist(self, incident: Incident) -> None:
        """Mark an incident for the next flush (no I/O on the caller's thread)."""
        if self.db_path is not None:
            self._dirty.add(incident.incident_id)

    _persist_later = _persist

    def flush(self) -> int:
        """Write every changed incident and pending deletion. Returns the write count."""
        if self.db_path is None:
            return 0
        with self._db_lock:
            with self._lock:
                ids, self._dirty = self._dirty, set()
                deletes, self._pending_deletes = self._pending_deletes, set()
                snapshot = [self._incidents[i].copy() for i in ids if i in self._incidents]
            self._write_many(snapshot)
            if deletes:
                try:
                    with self._connect() as conn:
                        conn.executemany("DELETE FROM incidents WHERE incident_id = ?", [(i,) for i in deletes])
                except sqlite3.Error:
                    logger.exception("Failed to delete %d persisted incident(s)", len(deletes))
                    with self._lock:
                        self._pending_deletes.update(deletes)
        return len(snapshot)

    def _persist_delete(self, incident_ids: list[str]) -> None:
        if self.db_path is not None and incident_ids:
            self._pending_deletes.update(incident_ids)

    # ------------------------------------------------------------------
    # Fingerprint
    # ------------------------------------------------------------------
    @staticmethod
    def _fingerprint(
        source_ip: str,
        attack_type: str,
        destination_ip: str | None,
        protocol: int | str | None,
        destination_port: int | None,
    ) -> tuple[str, str, str, str, str]:
        family = _ATTACK_FAMILY.get(str(attack_type), str(attack_type))
        return (
            str(source_ip),
            family,
            str(destination_ip or ""),
            str(protocol if protocol is not None else ""),
            str(destination_port if destination_port is not None else ""),
        )

    def _key_of(self, incident: Incident):
        return self._fingerprint(
            incident.source_ip, incident.attack_type, incident.destination_ip,
            incident.protocol, incident.destination_port,
        )

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------
    def ingest_detection(
        self,
        *,
        source_ip: str,
        attack_type: str,
        timestamp: float | None = None,
        severity: str = "UNKNOWN",
        risk_score: float | None = None,
        ai_confidence: float | None = None,
        flow_id: str | None = None,
        detection_methods: list[str] | set[str] | None = None,
        destination_ip: str | None = None,
        protocol: int | str | None = None,
        destination_port: int | None = None,
        anomaly_score: float | None = None,
        detection_method: str = "none",
        protected_ip: str | None = None,
        classification: str | None = None,
    ) -> tuple[Incident, bool]:
        now = self._clock() if timestamp is None else float(timestamp)
        key = self._fingerprint(source_ip, attack_type, destination_ip, protocol, destination_port)

        with self._lock:
            incident_id = self._open_index.get(key)
            incident = self._incidents.get(incident_id) if incident_id else None
            previous_id = None

            if incident is not None and incident.status == STATUS_ACTIVE:
                if now - incident.last_activity() > self.idle_seconds:
                    # The timer has not resolved it yet; do it now.
                    self._resolve_locked(incident, now, "idle")
                    incident = None
                elif now - max(incident.first_seen, incident.reopened_at or 0.0) > self.max_lifetime_seconds:
                    self._resolve_locked(incident, now, "max_lifetime")
                    previous_id = incident.incident_id
                    incident = None

            if incident is not None and incident.status == STATUS_ACTIVE:
                incident.last_seen = max(incident.last_seen, now)
                incident.packet_count += 1
                incident.severity = self._highest_severity(incident.severity, severity)
                if risk_score is not None:
                    incident.risk_score = max(incident.risk_score or 0.0, float(risk_score))
                if ai_confidence is not None:
                    incident.ai_confidence = max(incident.ai_confidence or 0.0, float(ai_confidence))
                if flow_id:
                    incident.flow_count += 1
                if detection_methods:
                    incident.detection_methods.update(map(str, detection_methods))
                if anomaly_score is not None:
                    incident.anomaly_score = max(incident.anomaly_score or 0.0, float(anomaly_score))
                if detection_method and detection_method != "none":
                    incident.detection_method = detection_method
                if classification and incident.classification != "ATTACK":
                    incident.classification = classification
                # Backfill protected_ip on a later detection that resolves one,
                # but never overwrite a known value with None.
                if protected_ip is not None:
                    incident.protected_ip = protected_ip
                self._persist_later(incident)
                return incident, False

            incident = Incident(
                incident_id=f"INC-{uuid.uuid4().hex[:10].upper()}",
                source_ip=str(source_ip),
                attack_type=str(attack_type),
                first_seen=now,
                last_seen=now,
                severity=str(severity),
                risk_score=float(risk_score) if risk_score is not None else None,
                ai_confidence=float(ai_confidence) if ai_confidence is not None else None,
                packet_count=1,
                flow_count=1 if flow_id else 0,
                detection_methods=set(map(str, detection_methods or [])),
                destination_ip=str(destination_ip) if destination_ip is not None else None,
                protocol=protocol,
                destination_port=int(destination_port) if destination_port is not None else None,
                anomaly_score=float(anomaly_score) if anomaly_score is not None else None,
                detection_method=detection_method,
                protected_ip=protected_ip,
                classification=classification,
                previous_incident_id=previous_id,
            )
            self._incidents[incident.incident_id] = incident
            self._open_index[key] = incident.incident_id
            self._persist(incident)
            self._prune()
            return incident, True

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def mark_alert_sent(self, incident_id: str) -> bool:
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return False
            incident.alert_sent = True
            incident.alert_sent_severity = incident.severity
            self._persist(incident)
            return True

    def should_send_alert(self, incident_id: str) -> bool:
        """At most one e-mail per incident per severity (only when it rises)."""
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return False
            if not incident.alert_sent:
                return True
            return self._severity_rank(incident.severity) > self._severity_rank(
                incident.alert_sent_severity or "UNKNOWN"
            )

    def claim_alert(self, incident_id: str, now: float | None = None) -> bool:
        """Atomically reserve the alert e-mail for the incident's current severity.

        At most one attempt per incident per severity. If that attempt was not
        delivered (mark_alert_sent never ran), one retry is allowed after
        ALERT_RETRY_SECONDS -- never one attempt per packet.
        """
        now = self._clock() if now is None else float(now)
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or not self.should_send_alert(incident_id):
                return False
            rank = self._severity_rank(incident.severity)
            previous = self._alert_attempts.get(incident_id)
            if previous is not None and previous[0] >= rank and now - previous[1] < ALERT_RETRY_SECONDS:
                return False
            self._alert_attempts[incident_id] = (rank, now)
            if len(self._alert_attempts) > _MAX_ALERT_ATTEMPTS:
                for key in list(self._alert_attempts)[: _MAX_ALERT_ATTEMPTS // 5]:
                    self._alert_attempts.pop(key, None)
            return True

    def claim_block_alert(self, incident_id: str) -> bool:
        """True exactly once per incident: the e-mail sent when a block happens."""
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.block_alert_sent:
                return False
            incident.block_alert_sent = True
            self._persist(incident)
            return True

    def touch(self, incident_id: str | None, *, timestamp: float | None = None,
              detection_methods: list[str] | set[str] | None = None) -> bool:
        """Quietly count one more packet on an existing ACTIVE incident.

        Used for packets from a source that is already actively blocked:
        packet_count, last_seen and detection methods stay accurate, but no
        incident is created or reopened and nothing else changes.
        """
        if not incident_id:
            return False
        now = self._clock() if timestamp is None else float(timestamp)
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None or incident.status != STATUS_ACTIVE:
                return False
            incident.last_seen = max(incident.last_seen, now)
            incident.packet_count += 1
            if detection_methods:
                incident.detection_methods.update(map(str, detection_methods))
            self._persist_later(incident)
            return True

    # ------------------------------------------------------------------
    # Outcome / manual lifecycle
    # ------------------------------------------------------------------
    def update_outcome(self, incident_id: str, *, severity: str | None = None,
                       risk_score: float | None = None, policy_action: str | None = None,
                       firewall_status: str | None = None, status: str | None = None,
                       blocked_until: float | None = None, firewall_detail: str | None = None,
                       policy_reason: str | None = None, escalated: bool | None = None,
                       classification: str | None = None, blocked_at: float | None = None,
                       block_permanent: bool | None = None, block_reason: str | None = None,
                       new_block: bool = False) -> bool:
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return False
            if severity is not None:
                incident.severity = self._highest_severity(incident.severity, severity)
            if risk_score is not None:
                incident.risk_score = max(incident.risk_score or 0.0, float(risk_score))
            if policy_action is not None:
                incident.policy_action = str(policy_action)
            if policy_reason is not None:
                incident.policy_reason = str(policy_reason)
            if firewall_status is not None and not (
                # The packet thread's PENDING may arrive after the firewall
                # worker already reported the final result; never go back.
                str(firewall_status) == "PENDING" and incident.firewall_status in _FINAL_FIREWALL_STATES
            ):
                incident.firewall_status = str(firewall_status)
            if firewall_detail is not None:
                incident.firewall_detail = str(firewall_detail) or None
            if blocked_until is not None:
                incident.blocked_until = float(blocked_until)
            if new_block:
                # a new block replaces the previous one's times (e.g. after an unblock)
                incident.blocked_at = float(blocked_at) if blocked_at is not None else None
                incident.block_permanent = bool(block_permanent)
                incident.block_reason = str(block_reason)[:300] if block_reason else None
                if not block_permanent and blocked_until is not None:
                    incident.blocked_until = float(blocked_until)
            else:
                if blocked_at is not None and incident.blocked_at is None:
                    incident.blocked_at = float(blocked_at)
                if block_permanent:
                    incident.block_permanent = True
                if block_reason:
                    incident.block_reason = str(block_reason)[:300]
            if escalated:
                incident.escalated = True
            if classification and incident.classification != "ATTACK":
                incident.classification = classification
            if status is not None and str(status) not in (STATUS_ACTIVE, STATUS_RESOLVED):
                raise ValueError(f"unknown incident status {status!r}")
            if status is not None and str(status) != incident.status:
                if str(status) == STATUS_RESOLVED:
                    self._resolve_locked(incident, self._clock(), "manual")
                else:
                    incident.status = str(status)
                    if incident.status != STATUS_ACTIVE:
                        self._remove_open_index_for_incident(incident_id)
            self._persist(incident)
            return True

    def resolve(self, incident_id: str, reason: str = "manual") -> dict[str, Any] | None:
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return None
            if incident.status == STATUS_ACTIVE:
                self._resolve_locked(incident, self._clock(), reason)
            result = incident.to_dict()
        self.flush()  # operator action: durable now (outside the lock)
        return result

    def reopen(self, incident_id: str) -> tuple[dict[str, Any] | None, str | None]:
        """Reopen a RESOLVED incident. Returns (incident, error)."""
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return None, "not_found"
            if incident.status == STATUS_ACTIVE:
                return incident.to_dict(), None
            key = self._key_of(incident)
            other = self._open_index.get(key)
            if other and other != incident_id and other in self._incidents:
                return None, f"incident {other} is already active for this source and target"
            incident.status = STATUS_ACTIVE
            incident.reopened_at = self._clock()
            incident.resolved_at = None
            incident.resolution = None
            self._open_index[key] = incident_id
            self._persist(incident)
            result = incident.to_dict()
        self.flush()
        return result, None

    def _mark_resolved(self, incident: Incident, now: float, reason: str) -> None:
        incident.status = STATUS_RESOLVED
        incident.resolved_at = now
        incident.resolution = reason

    def _resolve_locked(self, incident: Incident, now: float, reason: str) -> None:
        self._mark_resolved(incident, now, reason)
        self._remove_open_index_for_incident(incident.incident_id)
        self._persist(incident)

    def resolve_idle(self, now: float | None = None) -> list[str]:
        """Resolve every ACTIVE incident idle for longer than ``idle_seconds``."""
        now = self._clock() if now is None else float(now)
        with self._lock:
            stale = [
                i for i in self._incidents.values()
                if i.status == STATUS_ACTIVE and now - i.last_activity() > self.idle_seconds
            ]
            for incident in stale:
                self._mark_resolved(incident, now, "idle")
                self._remove_open_index_for_incident(incident.incident_id)
                self._persist(incident)
        if stale:
            self.flush()
            logger.info("Resolved %d idle incident(s)", len(stale))
        return [i.incident_id for i in stale]

    def archive_resolved(self, older_than_days: float = 7.0, now: float | None = None,
                         predicate: Callable[[dict[str, Any]], bool] | None = None) -> int:
        """Delete RESOLVED incidents whose last activity is older than N days.

        ``predicate(incident_dict)`` limits the deletion (e.g. to one tenant).
        """
        now = self._clock() if now is None else float(now)
        cutoff = now - float(older_than_days) * 86400.0
        with self._lock:
            doomed = [
                i.incident_id for i in self._incidents.values()
                if i.status == STATUS_RESOLVED and i.last_activity() < cutoff
                and (predicate is None or predicate(i.to_dict()))
            ]
            for incident_id in doomed:
                self._incidents.pop(incident_id, None)
                self._dirty.discard(incident_id)
                self._alert_attempts.pop(incident_id, None)
            self._persist_delete(doomed)
        self.flush()
        return len(doomed)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def get(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            incident = self._incidents.get(incident_id)
            return incident.to_dict() if incident else None

    def list_active(self) -> list[dict[str, Any]]:
        with self._lock:
            return [i.to_dict() for i in self._incidents.values() if i.status == STATUS_ACTIVE]

    def list_incidents(self, status: str = "active", since: float | None = None,
                       limit: int | None = None) -> list[dict[str, Any]]:
        """Incidents, most recent activity first. status: active | resolved | all."""
        wanted = str(status or "active").lower()
        if wanted not in ("active", "resolved", "all"):
            raise ValueError("status must be active, resolved or all")
        with self._lock:
            items = [
                i for i in self._incidents.values()
                if (wanted == "all" or i.status.lower() == wanted)
                and (since is None or i.last_activity() >= since)
            ]
            items.sort(key=lambda i: i.last_activity(), reverse=True)
            if limit is not None:
                items = items[: max(0, int(limit))]
            return [i.to_dict() for i in items]

    # ------------------------------------------------------------------
    # Background lifecycle timer
    # ------------------------------------------------------------------
    def start_lifecycle(self, interval: float = LIFECYCLE_INTERVAL_SECONDS,
                        flush_interval: float = FLUSH_INTERVAL_SECONDS) -> threading.Thread:
        """Start the daemon that resolves idle incidents and flushes writes."""
        with self._lock:
            if self._timer is not None and self._timer.is_alive():
                return self._timer
            self._timer_stop.clear()

            def run():
                next_resolve = 0.0
                while not self._timer_stop.wait(flush_interval):
                    try:
                        self.flush()
                        if time.monotonic() >= next_resolve:
                            next_resolve = time.monotonic() + interval
                            self.resolve_idle()
                    except Exception:
                        logger.exception("Incident lifecycle tick failed")

            self._timer = threading.Thread(target=run, name="incident-lifecycle", daemon=True)
            self._timer.start()
            return self._timer

    def stop_lifecycle(self, timeout: float = 5.0) -> None:
        self._timer_stop.set()
        timer = self._timer
        if timer is not None:
            timer.join(timeout)
        self._timer = None
        self.flush()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(
            str(severity).upper(), 0
        )

    @classmethod
    def _highest_severity(cls, current: str, candidate: str) -> str:
        return current if cls._severity_rank(current) >= cls._severity_rank(candidate) else str(candidate)

    def _remove_open_index_for_incident(self, incident_id: str) -> None:
        for key, value in list(self._open_index.items()):
            if value == incident_id:
                self._open_index.pop(key, None)

    def _prune(self) -> None:
        """Keep at most max_incidents: drop the oldest RESOLVED, never ACTIVE."""
        excess = len(self._incidents) - self.max_incidents
        if excess <= 0:
            return
        resolved = sorted(
            (i for i in self._incidents.values() if i.status != STATUS_ACTIVE),
            key=lambda i: i.last_activity(),
        )
        removed = [i.incident_id for i in resolved[:excess]]
        for incident_id in removed:
            self._incidents.pop(incident_id, None)
            self._dirty.discard(incident_id)
            self._alert_attempts.pop(incident_id, None)
        self._persist_delete(removed)
        now = time.monotonic()
        if len(removed) < excess and now - self._last_cap_warning >= CAP_WARNING_INTERVAL_SECONDS:
            self._last_cap_warning = now
            logger.warning(
                "Incident cap %d exceeded by ACTIVE incidents (%d held); ACTIVE incidents are never pruned",
                self.max_incidents, len(self._incidents),
            )


incident_manager = IncidentManager(db_path=DEFAULT_DB_PATH)
