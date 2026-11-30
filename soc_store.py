"""Persistent local SOC/SIEM-style event store.

SQLite provides a searchable event history plus analyst case management.
Security decisions remain outside this module; this module persists and
retrieves SOC state with bounded queries and audit records.
"""
from __future__ import annotations

import atexit
import contextlib
import json
import logging
import os
import queue
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


# Growth limits for the events table (P5): rows older than the retention window
# and rows beyond the newest MAX_EVENTS are purged by the background writer.
RETENTION_DAYS = _env_number("IDPS_SOC_RETENTION_DAYS", 30)
MAX_EVENTS = int(_env_number("IDPS_SOC_MAX_EVENTS", 200_000))
WRITE_QUEUE_SIZE = 10_000
WRITE_BATCH_SIZE = 500
PURGE_EVERY_ROWS = 2_000
PURGE_EVERY_SECONDS = 600


def _like_escape(text: str) -> str:
    """Escape LIKE wildcards so a search for '50%' or 'a_b' is literal."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_TEXT_SEARCH_CLAUSE = (
    r"(event_type LIKE ? ESCAPE '\' OR attack_type LIKE ? ESCAPE '\' OR payload_json LIKE ? ESCAPE '\')"
)

DEFAULT_DB_PATH = "data/soc_events.db"
CASE_STATUSES = {"OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"}
CASE_PRIORITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


class SOCEventStore:
    def __init__(self, db_path: str = DEFAULT_DB_PATH, *, retention_days: float = RETENTION_DAYS,
                 max_events: int = MAX_EVENTS):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.retention_days = retention_days
        self.max_events = max_events
        # Async write path (P4): events published on the packet thread are
        # queued and inserted in batches by one background writer.
        self._queue: queue.Queue = queue.Queue(maxsize=WRITE_QUEUE_SIZE)
        self._writer: threading.Thread | None = None
        self._writer_lock = threading.Lock()
        self.dropped_events = 0
        self._initialize()

    @contextlib.contextmanager
    def _connect(self):
        """Yield a connection, guaranteeing it is closed afterward.

        Bug fixed here: this used to `return sqlite3.connect(...)` directly,
        and every call site does `with self._connect() as conn:`. A raw
        sqlite3.Connection's own __exit__ only commits/rolls back the
        current transaction -- it does NOT close the connection. Unlike
        AuthStore, this store uses SQLite's default (non-autocommit)
        isolation level, so the commit/rollback-on-exception behavior of
        `with conn:` is real and must be preserved -- hence wrapping with
        an inner `with conn:` here, not just closing.
        """
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize(self):
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    event_type TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    protocol TEXT,
                    attack_type TEXT,
                    severity TEXT,
                    risk_score REAL,
                    action TEXT,
                    incident_id TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_events_destination_ip ON events(destination_ip);
                CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
                CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
                CREATE INDEX IF NOT EXISTS idx_events_incident ON events(incident_id);
                CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events(timestamp DESC, id DESC);
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    priority TEXT NOT NULL DEFAULT 'MEDIUM',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    owner TEXT,
                    notes TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS case_incidents (
                    case_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    linked_at REAL NOT NULL,
                    linked_by TEXT,
                    PRIMARY KEY(case_id, incident_id)
                );
                CREATE INDEX IF NOT EXISTS idx_case_incidents_incident ON case_incidents(incident_id);
                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    actor_id TEXT,
                    actor_email TEXT,
                    action TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
                CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id);
                CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
                CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_type, target_id);
                """
            )

    @staticmethod
    def _field(payload: dict[str, Any], *names):
        for name in names:
            if payload.get(name) is not None:
                return payload[name]
        return None

    _INSERT_SQL = """INSERT INTO events(
                        event_id,event_type,timestamp,source_ip,destination_ip,protocol,
                        attack_type,severity,risk_score,action,incident_id,payload_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"""

    def _event_row(self, event) -> tuple:
        payload = dict(event.payload)
        return (
            event.event_id, event.event_type, float(event.timestamp),
            self._field(payload, "source_ip", "src_ip"),
            self._field(payload, "destination_ip", "dst_ip"),
            str(self._field(payload, "protocol") or ""),
            self._field(payload, "attack_type"),
            self._field(payload, "severity", "risk_level"),
            self._field(payload, "risk_score"),
            self._field(payload, "action", "policy_action"),
            self._field(payload, "incident_id"),
            json.dumps(payload, default=str, separators=(",", ":")),
        )

    def append_event(self, event) -> bool:
        """Synchronous insert. Returns False for a duplicate event_id."""
        row = self._event_row(event)
        with self._lock, self._connect() as conn:
            try:
                conn.execute(self._INSERT_SQL, row)
                return True
            except sqlite3.IntegrityError:
                return False

    # ---- asynchronous write path (used by the event bus) -------------------
    def enqueue_event(self, event) -> bool:
        """Queue an event for the background writer; never blocks the caller.

        The payload is serialised here (on the publisher's thread) so later
        mutation of the payload by the caller cannot change what is stored.
        Returns False if the queue is full and the event was dropped.
        """
        try:
            row = self._event_row(event)
        except Exception:
            logger.exception("Failed to serialise SOC event %s", getattr(event, "event_id", "?"))
            return False
        self._ensure_writer()
        try:
            self._queue.put_nowait(row)
            return True
        except queue.Full:
            self.dropped_events += 1
            if self.dropped_events == 1 or self.dropped_events % 1000 == 0:
                logger.warning("SOC event queue full; %d events dropped so far", self.dropped_events)
            return False

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until every queued event is written (or timeout). For tests/shutdown."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return True

    def _ensure_writer(self) -> None:
        if self._writer is not None and self._writer.is_alive():
            return
        with self._writer_lock:
            if self._writer is None or not self._writer.is_alive():
                self._writer = threading.Thread(target=self._writer_loop, name="soc-event-writer", daemon=True)
                self._writer.start()

    def _writer_loop(self) -> None:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.execute("PRAGMA synchronous=NORMAL")  # WAL + NORMAL: durable on app crash, fast commits
        written_since_purge = 0
        last_purge = 0.0
        try:
            while True:
                batch = [self._queue.get()]
                try:
                    while len(batch) < WRITE_BATCH_SIZE:
                        batch.append(self._queue.get_nowait())
                except queue.Empty:
                    pass
                try:
                    with self._lock, conn:
                        # OR IGNORE: duplicate event_ids are skipped, as append_event() does.
                        conn.executemany(self._INSERT_SQL.replace("INSERT INTO", "INSERT OR IGNORE INTO", 1), batch)
                    written_since_purge += len(batch)
                    now = time.monotonic()
                    if written_since_purge >= PURGE_EVERY_ROWS or now - last_purge >= PURGE_EVERY_SECONDS:
                        self._purge(conn)
                        written_since_purge, last_purge = 0, now
                except Exception:
                    logger.exception("Failed to persist %d SOC events", len(batch))
                finally:
                    for _ in batch:
                        self._queue.task_done()
        finally:
            conn.close()

    def _purge(self, conn: sqlite3.Connection) -> int:
        removed = 0
        with self._lock, conn:
            if self.retention_days and self.retention_days > 0:
                cutoff = time.time() - self.retention_days * 86400
                removed += conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
            if self.max_events and self.max_events > 0:
                # keep the newest max_events rows by event time (uses idx_events_ts_id)
                removed += conn.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events "
                    "ORDER BY timestamp DESC, id DESC LIMIT -1 OFFSET ?)",
                    (self.max_events,),
                ).rowcount
        if removed:
            logger.info("SOC event retention removed %d rows", removed)
        return removed

    def purge_expired(self) -> int:
        """Apply the retention window / row cap now. Returns rows removed."""
        with self._connect() as conn:
            return self._purge(conn)

    def search(self, *, query: str = "", source_ip: str | None = None,
               severity: str | None = None, event_type: str | None = None,
               incident_id: str | None = None, since: float | None = None,
               until: float | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        clauses = []
        args: list[Any] = []
        if source_ip:
            clauses.append("source_ip = ?"); args.append(source_ip)
        if severity:
            clauses.append("severity = ?"); args.append(severity.upper())
        if event_type:
            clauses.append("event_type = ?"); args.append(event_type)
        if incident_id:
            clauses.append("incident_id = ?"); args.append(incident_id)
        if since is not None:
            clauses.append("timestamp >= ?"); args.append(float(since))
        if until is not None:
            clauses.append("timestamp <= ?"); args.append(float(until))
        if query:
            clauses.append(_TEXT_SEARCH_CLAUSE)
            needle = f"%{_like_escape(query)}%"; args.extend([needle, needle, needle])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        args.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM events{where} ORDER BY timestamp DESC LIMIT ?", args).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try: item["payload"] = json.loads(item.pop("payload_json"))
            except json.JSONDecodeError: item["payload"] = item.pop("payload_json")
            result.append(item)
        return result

    def search_for_tenant(self, *, user_id, protected_ips, query: str = "",
                          severity: str | None = None, event_type: str | None = None,
                          limit: int = 200) -> list[dict[str, Any]]:
        """Return recent events visible to one user only.

        Visibility mirrors incident_visible_to_user(): an event with an
        owner_user_id is visible only to that owner; an event without one is
        visible only if its source/destination/protected IP is one of the
        user's registered endpoint IPs. System events with neither (e.g.
        runtime.started) are never returned.
        """
        limit = max(1, min(int(limit), 500))
        ips = [str(ip) for ip in (protected_ips or []) if ip]
        uid = str(user_id)
        clauses: list[str] = []
        args: list[Any] = []
        if severity:
            clauses.append("severity = ?"); args.append(severity.upper())
        if event_type:
            clauses.append("event_type = ?"); args.append(event_type)
        if query:
            clauses.append(_TEXT_SEARCH_CLAUSE)
            needle = f"%{_like_escape(query)}%"; args.extend([needle, needle, needle])
        scope = []
        if ips:
            marks = ",".join("?" * len(ips))
            scope.append(f"source_ip IN ({marks})"); args.extend(ips)
            scope.append(f"destination_ip IN ({marks})"); args.extend(ips)
        scope.append("payload_json LIKE ?"); args.append(f'%"owner_user_id":{json.dumps(uid)[1:-1]}%')
        clauses.append("(" + " OR ".join(scope) + ")")
        where = " WHERE " + " AND ".join(clauses)
        out: list[dict[str, Any]] = []
        offset = 0
        with self._lock, self._connect() as conn:
            # Over-fetch then apply the exact ownership rule in Python so a
            # coarse SQL match can never leak another user's event.
            while len(out) < limit and offset < 5000:
                rows = conn.execute(
                    f"SELECT * FROM events{where} ORDER BY timestamp DESC, id DESC LIMIT 500 OFFSET ?",
                    [*args, offset],
                ).fetchall()
                if not rows:
                    break
                offset += len(rows)
                for row in rows:
                    item = dict(row)
                    try: item["payload"] = json.loads(item.pop("payload_json"))
                    except json.JSONDecodeError: item["payload"] = item.pop("payload_json")
                    payload = item["payload"] if isinstance(item["payload"], dict) else {}
                    owner = payload.get("owner_user_id")
                    if owner is not None:
                        visible = str(owner) == uid
                    else:
                        visible = any(v in ips for v in (item.get("source_ip"), item.get("destination_ip"), payload.get("protected_ip")) if v)
                    if visible:
                        out.append(item)
                        if len(out) >= limit:
                            break
        return out

    def incident_timeline(self, incident_id: str, limit: int = 500) -> list[dict[str, Any]]:
        incident_id = str(incident_id).strip()
        if not incident_id:
            return []
        limit = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE incident_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?",
                (incident_id, limit),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try: item["payload"] = json.loads(item.pop("payload_json"))
            except json.JSONDecodeError: item["payload"] = item.pop("payload_json")
            result.append(item)
        return result

    def summary(self, since: float | None = None) -> dict[str, Any]:
        since = float(since) if since is not None else 0.0
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (since,)).fetchone()[0]
            attacks = conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ? AND event_type='detection.attack'", (since,)).fetchone()[0]
            critical = conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ? AND severity='CRITICAL'", (since,)).fetchone()[0]
            top_ips = conn.execute("SELECT source_ip, COUNT(*) count FROM events WHERE timestamp >= ? AND source_ip IS NOT NULL GROUP BY source_ip ORDER BY count DESC LIMIT 10", (since,)).fetchall()
        return {"events": total, "attacks": attacks, "critical": critical, "top_source_ips": [dict(r) for r in top_ips]}

    @staticmethod
    def _validate_case_fields(title: str | None = None, status: str | None = None, priority: str | None = None):
        if title is not None and not str(title).strip():
            raise ValueError("title is required")
        if title is not None and len(str(title).strip()) > 200:
            raise ValueError("title must be 200 characters or fewer")
        if status is not None and str(status).upper() not in CASE_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(CASE_STATUSES))}")
        if priority is not None and str(priority).upper() not in CASE_PRIORITIES:
            raise ValueError(f"priority must be one of: {', '.join(sorted(CASE_PRIORITIES))}")

    def create_case(self, title: str, priority: str = "MEDIUM", owner: str | None = None,
                    notes: str = "") -> dict[str, Any]:
        import uuid
        self._validate_case_fields(title=title, priority=priority)
        now = time.time()
        case = {
            "case_id": f"CASE-{uuid.uuid4().hex[:10].upper()}",
            "title": title.strip(), "status": "OPEN", "priority": priority.upper(),
            "created_at": now, "updated_at": now,
            "owner": str(owner).strip()[:200] if owner else None,
            "notes": str(notes)[:10000],
        }
        with self._lock, self._connect() as conn:
            conn.execute("INSERT INTO cases(case_id,title,status,priority,created_at,updated_at,owner,notes) VALUES(?,?,?,?,?,?,?,?)", tuple(case.values()))
        return case

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        case_id = str(case_id).strip()
        if not case_id:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if row is None:
                return None
            case = dict(row)
            links = conn.execute("SELECT incident_id, linked_at, linked_by FROM case_incidents WHERE case_id = ? ORDER BY linked_at ASC", (case_id,)).fetchall()
        case["incident_ids"] = [dict(r) for r in links]
        return case

    def update_case(self, case_id: str, *, title: str | None = None, status: str | None = None,
                    priority: str | None = None, owner: str | None = None,
                    notes: str | None = None) -> dict[str, Any] | None:
        case_id = str(case_id).strip()
        if not case_id:
            return None
        self._validate_case_fields(title=title, status=status, priority=priority)
        fields = []
        values: list[Any] = []
        if title is not None: fields.append("title = ?"); values.append(str(title).strip())
        if status is not None: fields.append("status = ?"); values.append(str(status).upper())
        if priority is not None: fields.append("priority = ?"); values.append(str(priority).upper())
        if owner is not None: fields.append("owner = ?"); values.append(str(owner).strip()[:200] or None)
        if notes is not None: fields.append("notes = ?"); values.append(str(notes)[:10000])
        if not fields:
            return self.get_case(case_id)
        fields.append("updated_at = ?"); values.append(time.time()); values.append(case_id)
        with self._lock, self._connect() as conn:
            cursor = conn.execute(f"UPDATE cases SET {', '.join(fields)} WHERE case_id = ?", values)
            if cursor.rowcount == 0:
                return None
        return self.get_case(case_id)

    def list_cases(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if status is not None:
            self._validate_case_fields(status=status)
        sql = "SELECT * FROM cases"; args: list[Any] = []
        if status: sql += " WHERE status = ?"; args.append(status.upper())
        sql += " ORDER BY updated_at DESC LIMIT ?"; args.append(max(1, min(int(limit), 500)))
        with self._lock, self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]

    def link_case_incident(self, case_id: str, incident_id: str, linked_by: str | None = None) -> bool:
        case_id, incident_id = str(case_id).strip(), str(incident_id).strip()
        if not case_id or not incident_id:
            raise ValueError("case_id and incident_id are required")
        with self._lock, self._connect() as conn:
            if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
                return False
            conn.execute("INSERT OR IGNORE INTO case_incidents(case_id,incident_id,linked_at,linked_by) VALUES(?,?,?,?)", (case_id, incident_id, time.time(), linked_by))
        return True

    def record_audit(self, *, actor_id: str | None, actor_email: str | None,
                     action: str, target_type: str, target_id: str | None = None,
                     details: dict[str, Any] | None = None) -> dict[str, Any]:
        action, target_type = str(action).strip(), str(target_type).strip()
        if not action or not target_type:
            raise ValueError("action and target_type are required")
        details = details or {}
        now = time.time()
        with self._lock, self._connect() as conn:
            cursor = conn.execute("INSERT INTO audit_log(timestamp,actor_id,actor_email,action,target_type,target_id,details_json) VALUES(?,?,?,?,?,?,?)", (now, str(actor_id) if actor_id is not None else None, str(actor_email) if actor_email is not None else None, action, target_type, str(target_id) if target_id is not None else None, json.dumps(details, default=str, separators=(",", ":"))))
            audit_id = int(cursor.lastrowid)
        return {"audit_id": audit_id, "timestamp": now, "actor_id": actor_id, "actor_email": actor_email, "action": action, "target_type": target_type, "target_id": target_id, "details": details}

    def list_audit(self, *, actor_id: str | None = None, action: str | None = None,
                   target_type: str | None = None, target_id: str | None = None,
                   since: float | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500)); clauses = []; args: list[Any] = []
        if actor_id: clauses.append("actor_id = ?"); args.append(str(actor_id))
        if action: clauses.append("action = ?"); args.append(str(action))
        if target_type: clauses.append("target_type = ?"); args.append(str(target_type))
        if target_id: clauses.append("target_id = ?"); args.append(str(target_id))
        if since is not None: clauses.append("timestamp >= ?"); args.append(float(since))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""; args.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM audit_log{where} ORDER BY timestamp DESC, audit_id DESC LIMIT ?", args).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try: item["details"] = json.loads(item.pop("details_json"))
            except json.JSONDecodeError: item["details"] = item.pop("details_json")
            result.append(item)
        return result


soc_event_store = SOCEventStore()
atexit.register(soc_event_store.flush, 2.0)