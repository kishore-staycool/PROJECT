"""Incident grouping and alert deduplication for the IDS/IPS.

This module groups repeated detections into incidents without making security
or firewall decisions. A detector/policy result remains authoritative.
"""

from __future__ import annotations

import contextlib
import json
import logging
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

logger = logging.getLogger(__name__)
_ATTACK_FAMILY = {"DoS": "FLOOD", "DDoS": "FLOOD"}

DEFAULT_DEDUP_WINDOW_SECONDS = 60.0
MAX_INCIDENTS = 1000
DEFAULT_DB_PATH = "data/incidents.db"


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
    status: str = "ACTIVE"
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
    # Added: the registered protected-asset IP this incident concerns, if
    # any. This is set by the caller (AIIDPSApplication.process_packet)
    # from ProtectedEndpointRegistry.match_packet() -- NOT re-derived here
    # from destination_ip, because match_packet() already resolved which
    # side (source or destination) is the actual protected asset, and
    # that resolution must not be duplicated/guessed a second time.
    # Without this field, the incident had no way to record which
    # protected asset it belonged to, so downstream consumers (e.g. the
    # email notifier) could only ever guess using destination_ip, which
    # is wrong for outbound-attack cases and is why incidents were
    # previously logged as "no protected endpoint; email skipped" even
    # when protected-endpoint matching had already succeeded upstream.
    protected_ip: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        data["detection_methods"] = sorted(self.detection_methods)
        return data


class IncidentManager:
    """Thread-safe incident correlator.

    Repeated detections are correlated by a deterministic fingerprint made
    from stable network/detection identity fields. Volatile values such as
    timestamps, packet counts, and AI confidence are deliberately excluded.

    Persistence (db_path): decision made in this audit -- incidents used to
    be purely in-memory, so a process restart silently lost every active
    incident's dedup/escalation state even though the underlying SOC event
    log (soc_store.py) survived restart just fine, an inconsistency flagged
    but left open in an earlier pass. Resolved by adding optional SQLite
    persistence, following the exact same pattern (and the same
    always-close-the-connection fix) already used by auth_service.py and
    soc_store.py.

    db_path defaults to None (pure in-memory, zero behavior change) so
    every existing caller -- including every test that constructs a bare
    IncidentManager() for isolation -- is completely unaffected. Only the
    module-level `incident_manager` singleton below opts into persistence,
    matching how auth_store/soc_event_store/asset_inventory are already
    persistent by default.
    """

    def __init__(self, dedup_window_seconds: float = DEFAULT_DEDUP_WINDOW_SECONDS,
                 max_incidents: int = MAX_INCIDENTS, db_path: str | None = None):
        if dedup_window_seconds <= 0:
            raise ValueError("dedup_window_seconds must be positive")
        if max_incidents <= 0:
            raise ValueError("max_incidents must be positive")
        self.dedup_window_seconds = float(dedup_window_seconds)
        self.max_incidents = int(max_incidents)
        self.db_path = db_path
        self._lock = threading.RLock()
        self._incidents: dict[str, Incident] = {}
        self._open_index: dict[tuple[str, str, str, str, str], str] = {}
        if self.db_path is not None:
            self._init_persistence()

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
                        alert_sent_severity TEXT,
                        anomaly_score REAL,
                        detection_method TEXT,
                        protected_ip TEXT
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)")
                # Backward compatibility: an existing incidents.db created
                # before these columns existed won't have them yet --
                # CREATE TABLE IF NOT EXISTS is a no-op against an
                # existing table, so add them explicitly if missing rather
                # than failing every subsequent read/write against an
                # older database file.
                existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}
                if "anomaly_score" not in existing_columns:
                    conn.execute("ALTER TABLE incidents ADD COLUMN anomaly_score REAL")
                if "detection_method" not in existing_columns:
                    conn.execute("ALTER TABLE incidents ADD COLUMN detection_method TEXT")
                if "protected_ip" not in existing_columns:
                    conn.execute("ALTER TABLE incidents ADD COLUMN protected_ip TEXT")
            self._load_from_disk()
        except (sqlite3.Error, OSError):
            # Persistence must never prevent the live detection pipeline
            # from working: log and continue in pure in-memory mode rather
            # than raising out of __init__. Catches both sqlite3 errors
            # (e.g. corrupt/locked DB) and OSError (e.g. mkdir failing
            # because a path component isn't actually a directory, or
            # permission denied) -- an earlier version of this only caught
            # sqlite3.Error, so a bad path would crash __init__ instead of
            # gracefully falling back, caught by this file's own
            # test_persistence_failure_does_not_crash_ingestion.
            logger.exception("Incident persistence unavailable at %s; continuing in-memory only", self.db_path)
            self.db_path = None

    def _load_from_disk(self) -> None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?", (self.max_incidents,)
            ).fetchall()
        restored_active = 0
        for row in rows:
            data = dict(row)
            methods = data.pop("detection_methods_json")
            incident = Incident(
                incident_id=data["incident_id"], source_ip=data["source_ip"], attack_type=data["attack_type"],
                first_seen=data["first_seen"], last_seen=data["last_seen"], severity=data["severity"],
                risk_score=data["risk_score"], ai_confidence=data["ai_confidence"],
                packet_count=data["packet_count"], flow_count=data["flow_count"], status=data["status"],
                policy_action=data["policy_action"], firewall_status=data["firewall_status"],
                detection_methods=set(json.loads(methods)), destination_ip=data["destination_ip"],
                protocol=data["protocol"], destination_port=data["destination_port"],
                alert_sent=bool(data["alert_sent"]), alert_sent_severity=data["alert_sent_severity"],
                anomaly_score=data.get("anomaly_score"), detection_method=data.get("detection_method") or "none",
                protected_ip=data.get("protected_ip"),
            )
            self._incidents[incident.incident_id] = incident
            if incident.status == "ACTIVE":
                key = self._fingerprint(
                    incident.source_ip, incident.attack_type, incident.destination_ip,
                    incident.protocol, incident.destination_port,
                )
                self._open_index[key] = incident.incident_id
                restored_active += 1
        if rows:
            logger.info(
                "Restored %d incidents from %s (%d active)", len(rows), self.db_path, restored_active
            )

    def _persist(self, incident: Incident) -> None:
        if self.db_path is None:
            return
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, source_ip, attack_type, first_seen, last_seen, severity,
                        risk_score, ai_confidence, packet_count, flow_count, status, policy_action,
                        firewall_status, detection_methods_json, destination_ip, protocol,
                        destination_port, alert_sent, alert_sent_severity, anomaly_score, detection_method,
                        protected_ip
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        last_seen=excluded.last_seen, severity=excluded.severity,
                        risk_score=excluded.risk_score, ai_confidence=excluded.ai_confidence,
                        packet_count=excluded.packet_count, flow_count=excluded.flow_count,
                        status=excluded.status, policy_action=excluded.policy_action,
                        firewall_status=excluded.firewall_status,
                        detection_methods_json=excluded.detection_methods_json,
                        alert_sent=excluded.alert_sent, alert_sent_severity=excluded.alert_sent_severity,
                        anomaly_score=excluded.anomaly_score, detection_method=excluded.detection_method,
                        protected_ip=excluded.protected_ip
                    """,
                    (
                        incident.incident_id, incident.source_ip, incident.attack_type, incident.first_seen,
                        incident.last_seen, incident.severity, incident.risk_score, incident.ai_confidence,
                        incident.packet_count, incident.flow_count, incident.status, incident.policy_action,
                        incident.firewall_status, json.dumps(sorted(incident.detection_methods)),
                        incident.destination_ip, str(incident.protocol) if incident.protocol is not None else None,
                        incident.destination_port, int(incident.alert_sent), incident.alert_sent_severity,
                        incident.anomaly_score, incident.detection_method, incident.protected_ip,
                    ),
                )
        except sqlite3.Error:
            # A write failure here must not break live incident correlation
            # or detection processing -- log and keep operating in-memory;
            # the next successful write will catch this record back up.
            logger.exception("Failed to persist incident %s", incident.incident_id)

    def _persist_delete(self, incident_id: str) -> None:
        if self.db_path is None:
            return
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM incidents WHERE incident_id = ?", (incident_id,))
        except sqlite3.Error:
            logger.exception("Failed to delete persisted incident %s", incident_id)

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
    ) -> tuple[Incident, bool]:
        now = time.time() if timestamp is None else float(timestamp)
        key = self._fingerprint(
            source_ip, attack_type, destination_ip, protocol, destination_port
        )

        with self._lock:
            incident_id = self._open_index.get(key)
            incident = self._incidents.get(incident_id) if incident_id else None

            if (
                incident is not None
                and incident.status == "ACTIVE"
                and now - incident.last_seen <= self.dedup_window_seconds
            ):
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
                # An incident already open for this fingerprint may not
                # have had a protected_ip recorded yet (e.g. the endpoint
                # was registered after the first detection). Backfill it
                # on any later detection that does resolve one, but never
                # overwrite an already-known protected_ip with None.
                if protected_ip is not None:
                    incident.protected_ip = protected_ip
                self._persist(incident)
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
            )
            self._incidents[incident.incident_id] = incident
            self._open_index[key] = incident.incident_id
            self._persist(incident)
            self._prune(now)
            return incident, True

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
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                return False
            if not incident.alert_sent:
                return True
            return self._severity_rank(incident.severity) > self._severity_rank(
                incident.alert_sent_severity or "UNKNOWN"
            )

    def update_outcome(self, incident_id: str, *, severity: str | None = None,
                       risk_score: float | None = None, policy_action: str | None = None,
                       firewall_status: str | None = None, status: str | None = None) -> bool:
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
            if firewall_status is not None:
                incident.firewall_status = str(firewall_status)
            if status is not None:
                incident.status = str(status)
                if incident.status != "ACTIVE":
                    self._remove_open_index_for_incident(incident_id)
            self._persist(incident)
            return True

    def get(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            incident = self._incidents.get(incident_id)
            return incident.to_dict() if incident else None

    def list_active(self) -> list[dict[str, Any]]:
        with self._lock:
            return [i.to_dict() for i in self._incidents.values() if i.status == "ACTIVE"]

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

    def _prune(self, now: float) -> None:
        if len(self._incidents) <= self.max_incidents:
            return
        oldest = sorted(self._incidents.values(), key=lambda item: item.last_seen)
        for incident in oldest[: len(self._incidents) - self.max_incidents]:
            self._incidents.pop(incident.incident_id, None)
            self._remove_open_index_for_incident(incident.incident_id)
            self._persist_delete(incident.incident_id)


incident_manager = IncidentManager(db_path=DEFAULT_DB_PATH)