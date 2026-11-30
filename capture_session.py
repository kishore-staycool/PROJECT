"""capture_session.py

Persistent capture-session recording built on top of the packet-processing
pipeline (app.py's AIIDPSApplication.process_packet). This module does not
sniff packets, run detection, or track flows itself -- it records what the
pipeline observed, per user-started capture session:

    OBSERVED PACKET
          |
          +----> SQLite packet row   (searchable metadata, authoritative counts)
          |
          +----> session PCAP        (original packet bytes)

Design guarantees (see tests/test_capture_session_regression.py):

* A packet is recorded whether or not detection ran on it.  Detection fields
  are NULL / "NOT_EVALUATED" when detection did not run; nothing is invented.
* Counts shown for ACTIVE sessions are computed live from SQLite, never from
  a counter that only updates at stop time.
* stop_session() finalizes the PCAP and the database FIRST.  DOCX/XLSX
  generation happens afterwards and can never undo, roll back, or raise out of
  the stop; each export reports an explicit status/error and can be retried
  with regenerate_exports().
* Packet recording and stop are serialized per session, so every SQLite row
  written before stop has a matching PCAP record, except packets that could
  not be serialized (counted in pcap_skipped_count and logged).
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import sqlite3
import struct
import threading
import time
import uuid
from pathlib import Path

from network_identity import get_local_ips_cached

logger = logging.getLogger(__name__)

_DB_LOCK = threading.RLock()
_SESSION_DIR_NAME = "capture_sessions"
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_PCAP_MAGIC = 0xA1B2C3D4
_PCAP_HEADER_LEN = 24
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101


def _data_root() -> Path:
    root = Path(os.getenv("IDPS_CAPTURE_DIR", "data")) / _SESSION_DIR_NAME
    root.mkdir(parents=True, exist_ok=True)
    return root


_prepared_db_paths: set[Path] = set()


def _db_path() -> Path:
    root = Path(os.getenv("IDPS_CAPTURE_DIR", "data")) / _SESSION_DIR_NAME
    path = root / "sessions.db"
    if path not in _prepared_db_paths:
        root.mkdir(parents=True, exist_ok=True)
    return path


def _connect() -> sqlite3.Connection:
    # Several DB calls happen per captured packet while a session is active.
    # The directory mkdir and journal_mode=WAL (persistent in the DB file)
    # are done once per database path instead of on every connection.
    path = _db_path()
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    if path not in _prepared_db_paths:
        conn.execute("PRAGMA journal_mode=WAL")
        _prepared_db_paths.add(path)
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextlib.contextmanager
def _db():
    """One unit of work on a connection that is always closed afterwards.

    sqlite3.Connection's own context manager only commits/rolls back; it does
    not close the connection, and record_packet() opens one per packet.
    """
    conn = _connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _ensure_columns(conn: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    for name, ddl in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def _init_db() -> None:
    with _DB_LOCK, _db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                started_at REAL NOT NULL,
                ended_at REAL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                packet_count INTEGER NOT NULL DEFAULT 0,
                legitimate_count INTEGER NOT NULL DEFAULT 0,
                suspicious_count INTEGER NOT NULL DEFAULT 0,
                attack_count INTEGER NOT NULL DEFAULT 0,
                pcap_path TEXT,
                docx_path TEXT,
                xlsx_path TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS packets (
                packet_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(session_id),
                timestamp REAL NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol INTEGER,
                length INTEGER,
                tcp_flags INTEGER,
                flow_id TEXT,
                direction TEXT,
                verification_status TEXT NOT NULL,
                detection_status TEXT NOT NULL,
                detection_source TEXT,
                risk_score REAL,
                attack_type TEXT,
                incident_id TEXT
            )
            """
        )
        # Additive migrations for databases created by earlier versions.
        _ensure_columns(conn, "packets", {
            "ai_score": "REAL",
            "anomaly_score": "REAL",
            "protected_ip": "TEXT",
        })
        _ensure_columns(conn, "sessions", {
            "pcap_packet_count": "INTEGER",
            "pcap_skipped_count": "INTEGER NOT NULL DEFAULT 0",
            "export_status": "TEXT",
            "docx_error": "TEXT",
            "xlsx_error": "TEXT",
        })
        conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id)")
        conn.commit()


_init_db()


# ---------------------------------------------------------------------
# PCAP (libpcap classic) writer and verifier
# ---------------------------------------------------------------------
class _PcapWriter:
    """Writes real packet bytes only; never fabricates content.

    The link type follows the first packet written: Ethernet frames
    (LINKTYPE_ETHERNET) when the captured packet carries an Ether layer,
    otherwise raw IP (LINKTYPE_RAW).  A packet whose type differs from the
    file's locked link type, or that cannot be serialized, is NOT written and
    is counted in ``skipped`` so the discrepancy is explicit.
    """

    def __init__(self, path: Path, linktype: int = LINKTYPE_RAW):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._closed = False
        self._locked = False
        self.linktype = linktype
        self.records = 0
        self.skipped = 0
        self._fh = open(self.path, "wb")
        self._fh.write(struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535, linktype))
        self._fh.flush()

    def write_packet(self, raw_bytes: bytes, ts: float, linktype: int | None = None) -> bool:
        """Return True if a record was written.  Raises ValueError if closed."""
        with self._lock:
            if self._closed:
                raise ValueError("pcap writer is closed")
            if not raw_bytes:
                self.skipped += 1
                return False
            lt = linktype if linktype is not None else self.linktype
            if not self._locked:
                if lt != self.linktype:
                    self._fh.seek(20)
                    self._fh.write(struct.pack("<I", lt))
                    self._fh.seek(0, os.SEEK_END)
                    self.linktype = lt
                self._locked = True
            elif lt != self.linktype:
                self.skipped += 1
                return False
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            n = len(raw_bytes)
            self._fh.write(struct.pack("<IIII", sec, usec, n, n))
            self._fh.write(raw_bytes)
            self._fh.flush()
            self.records += 1
            return True

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._fh.close()


def count_pcap_records(path) -> tuple[int, int]:
    """Parse a classic PCAP file and return (record_count, linktype).

    Raises ValueError if the file is not a valid/complete PCAP.
    """
    with open(path, "rb") as fh:
        header = fh.read(_PCAP_HEADER_LEN)
        if len(header) < _PCAP_HEADER_LEN:
            raise ValueError("pcap is shorter than its 24-byte global header")
        if struct.unpack("<I", header[:4])[0] != _PCAP_MAGIC:
            raise ValueError("pcap magic number is not 0xA1B2C3D4")
        linktype = struct.unpack("<I", header[20:24])[0]
        count = 0
        while True:
            record_header = fh.read(16)
            if not record_header:
                break
            if len(record_header) < 16:
                raise ValueError("pcap ends inside a record header")
            included = struct.unpack("<IIII", record_header)[2]
            if len(fh.read(included)) < included:
                raise ValueError("pcap ends inside a record body")
            count += 1
    return count, linktype


_active_sessions: dict[str, dict] = {}
_active_lock = threading.Lock()


def _has_layer(packet, name: str) -> bool:
    check = getattr(packet, "haslayer", None)
    if not callable(check):
        return False
    try:
        return bool(check(name))
    except Exception:
        return False


def _packet_wire(packet) -> tuple[bytes, int | None]:
    """Original captured bytes and their link type; (b"", None) if unavailable.

    Never fabricates data: a packet that cannot be serialized yields no bytes
    (the SQLite row is still written and the miss is counted/logged).
    """
    try:
        raw = bytes(packet)
    except Exception:
        return b"", None
    if not raw:
        return b"", None
    return raw, (LINKTYPE_ETHERNET if _has_layer(packet, "Ether") else LINKTYPE_RAW)


# ---------------------------------------------------------------------
# Session lifecycle
# ---------------------------------------------------------------------
def start_session(user_id: int, context: dict | None = None) -> dict:
    """Start a capture session.  ``context`` (capture interface, current
    interface IPs, sniffer state) is supplied by the application for logging.

    One active session per user; a second start raises ValueError.
    """
    with _active_lock:
        for sess in _active_sessions.values():
            if sess["user_id"] == user_id:
                raise ValueError("a capture session is already active for this user")

        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"
        started_at = time.time()
        session_dir = _data_root() / str(user_id) / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        pcap_path = session_dir / "capture.pcap"

        # Open the PCAP first: if that fails no ACTIVE row is left behind that
        # only start-up recovery would clean up.
        pcap_writer = _PcapWriter(pcap_path)
        try:
            with _DB_LOCK, _db() as conn:
                conn.execute(
                    "INSERT INTO sessions (session_id, user_id, started_at, status, pcap_path) "
                    "VALUES (?, ?, ?, 'ACTIVE', ?)",
                    (session_id, user_id, started_at, str(pcap_path)),
                )
                conn.commit()
        except Exception:
            pcap_writer.close()
            raise

        _active_sessions[session_id] = {
            "user_id": user_id,
            "pcap_writer": pcap_writer,
            "lock": threading.RLock(),
            "closed": False,
            "seen": 0,
        }

    ctx = context or {}
    logger.info(
        "capture.session.start session_id=%s user_id=%s pcap=%s capture_interface=%s "
        "interface_ips=%s sniffer_running=%s",
        session_id, user_id, pcap_path, ctx.get("capture_interface"),
        ctx.get("interface_ips"), ctx.get("sniffer_running"),
    )
    return {"session_id": session_id, "user_id": user_id, "started_at": started_at, "status": "ACTIVE"}


def get_active_session_id(user_id: int) -> str | None:
    with _active_lock:
        for session_id, sess in _active_sessions.items():
            if sess["user_id"] == user_id:
                return session_id
    return None


def active_user_ids() -> set[int]:
    """User ids that currently have an ACTIVE in-memory capture session."""
    with _active_lock:
        return {sess["user_id"] for sess in _active_sessions.values()}


# ---------------------------------------------------------------------
# Packet recording
# ---------------------------------------------------------------------
def _num(value):
    try:
        return None if value is None else float(value)
    except (TypeError, ValueError):
        return None


def _derive_verification_status(detection, direction: str | None = None) -> str:
    """Descriptive label only; never influences detection or enforcement.

    * No detection ran: our own OUTBOUND traffic is LEGITIMATE; anything else
      is UNKNOWN (it was not evaluated, so it is not called suspicious).
    * Detection ran: outbound or a reply on a locally initiated flow is
      LEGITIMATE, otherwise SUSPICIOUS_UNREQUESTED.
    """
    if direction == "OUTBOUND":
        return "LEGITIMATE"
    if detection is None:
        return "UNKNOWN"
    src_ip = getattr(detection, "src_ip", None)
    try:
        local_ips = get_local_ips_cached()
    except Exception:
        local_ips = set()
    if src_ip in local_ips:
        return "LEGITIMATE"
    if getattr(detection, "is_self_initiated_reply", False):
        return "LEGITIMATE"
    return "SUSPICIOUS_UNREQUESTED"


def _detection_fields(detection) -> dict:
    """Detection columns.  NULL / NOT_EVALUATED when detection did not run."""
    if detection is None:
        return {
            "detection_status": "NOT_EVALUATED",
            "attack_type": None,
            "detection_source": None,
            "ai_score": None,
            "anomaly_score": None,
        }
    is_attack = bool(getattr(detection, "is_attack", False))
    return {
        "detection_status": "ATTACK" if is_attack else "BENIGN",
        "attack_type": getattr(detection, "attack_type", None) if is_attack else None,
        "detection_source": getattr(detection, "detection_method", None) if is_attack else None,
        "ai_score": _num(getattr(detection, "ai_score", None)),
        "anomaly_score": _num(getattr(detection, "anomaly_score", None)),
    }


def record_packet(
    session_id: str,
    packet,
    detection=None,
    *,
    src_port=None,
    dst_port=None,
    tcp_flags=None,
    src_ip=None,
    dst_ip=None,
    protocol=None,
    length=None,
    direction=None,
    protected_ip=None,
) -> int | None:
    """Persist one observed packet into an active session.

    ``detection`` is optional.  Explicit keyword fields describe the packet
    itself; when a detection object is given its src/dst/protocol/size win
    (previous behaviour).  Returns the new packet_id, or None when the session
    is not active (a normal no-op, never an error into the packet pipeline).
    """
    with _active_lock:
        sess = _active_sessions.get(session_id)
    if sess is None:
        logger.debug("capture.packet.skipped reason=session_not_active session_id=%s", session_id)
        return None

    ts = time.time()
    src_ip = getattr(detection, "src_ip", None) or src_ip
    dst_ip = getattr(detection, "dst_ip", None) or dst_ip
    protocol = getattr(detection, "protocol", None) if getattr(detection, "protocol", None) is not None else protocol
    raw, linktype = _packet_wire(packet)
    length = getattr(detection, "packet_size", None) or length or (len(raw) or None)

    if direction is None:
        try:
            local_ips = get_local_ips_cached()
        except Exception:
            local_ips = set()
        direction = "OUTBOUND" if src_ip in local_ips else ("INBOUND" if dst_ip in local_ips else "UNKNOWN")

    fields = _detection_fields(detection)
    verification_status = _derive_verification_status(detection, direction)
    flow_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}/{protocol}" if src_ip and dst_ip else None

    with sess["lock"]:
        if sess["closed"]:
            logger.debug("capture.packet.skipped reason=session_closing session_id=%s", session_id)
            return None

        sess["seen"] += 1
        logger.debug(
            "capture.packet.observed session_id=%s src=%s:%s dst=%s:%s proto=%s len=%s direction=%s",
            session_id, src_ip, src_port, dst_ip, dst_port, protocol, length, direction,
        )
        try:
            with _DB_LOCK, _db() as conn:
                cur = conn.execute(
                    "INSERT INTO packets (session_id, timestamp, src_ip, dst_ip, src_port, dst_port, "
                    "protocol, length, tcp_flags, flow_id, direction, verification_status, "
                    "detection_status, detection_source, attack_type, ai_score, anomaly_score, protected_ip) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        session_id, ts, src_ip, dst_ip, src_port, dst_port,
                        protocol, length, tcp_flags, flow_id, direction, verification_status,
                        fields["detection_status"], fields["detection_source"], fields["attack_type"],
                        fields["ai_score"], fields["anomaly_score"], protected_ip,
                    ),
                )
                packet_id = cur.lastrowid
                conn.commit()
        except Exception:
            logger.exception("capture.packet.skipped reason=sqlite_insert_failed session_id=%s", session_id)
            return None

        wrote = False
        try:
            wrote = sess["pcap_writer"].write_packet(raw, ts, linktype)
        except ValueError:
            wrote = False
        except OSError:
            logger.exception("capture.pcap.write_failed session_id=%s packet_id=%s", session_id, packet_id)
        if not wrote:
            logger.warning(
                "capture.pcap.not_written session_id=%s packet_id=%s reason=%s (SQLite row kept)",
                session_id, packet_id, "not_serializable" if not raw else "linktype_mismatch_or_closed",
            )

        seen = sess["seen"]
        level = logging.INFO if (seen == 1 or seen % 500 == 0) else logging.DEBUG
        logger.log(
            level,
            "capture.packet.persisted session_id=%s packet_id=%s persisted_so_far=%s pcap_written=%s",
            session_id, packet_id, seen, wrote,
        )
    return packet_id


_UPDATABLE_PACKET_COLUMNS = frozenset({
    "detection_status", "attack_type", "detection_source", "ai_score", "anomaly_score",
    "risk_score", "incident_id", "verification_status", "direction", "protected_ip",
})


def update_packet(packet_id: int | None, **fields) -> None:
    """Enrich an already-persisted packet row (detection, risk, incident)."""
    if packet_id is None or not fields:
        return
    unknown = set(fields) - _UPDATABLE_PACKET_COLUMNS
    if unknown:
        raise ValueError(f"cannot update packet columns: {sorted(unknown)}")
    assignments = ", ".join(f"{name}=?" for name in fields)
    with _DB_LOCK, _db() as conn:
        conn.execute(
            f"UPDATE packets SET {assignments} WHERE packet_id = ?",
            (*fields.values(), packet_id),
        )
        conn.commit()


def apply_detection(packet_id: int | None, detection, *, direction=None, protected_ip=None) -> None:
    """Attach the real detection result to an already-persisted packet."""
    if packet_id is None or detection is None:
        return
    fields = _detection_fields(detection)
    fields["verification_status"] = _derive_verification_status(detection, direction)
    if direction is not None:
        fields["direction"] = direction
    if protected_ip is not None:
        fields["protected_ip"] = protected_ip
    update_packet(packet_id, **fields)


def attach_incident(packet_id: int | None, *, incident_id: str | None = None, risk_score: float | None = None) -> None:
    """Attach incident/risk correlation to an already-recorded packet row."""
    fields = {}
    if incident_id is not None:
        fields["incident_id"] = incident_id
    if risk_score is not None:
        fields["risk_score"] = _num(risk_score)
    update_packet(packet_id, **fields)


# ---------------------------------------------------------------------
# Counts and session dicts
# ---------------------------------------------------------------------
def _counts(conn: sqlite3.Connection, session_id: str) -> dict:
    row = conn.execute(
        "SELECT COUNT(*) AS total, "
        "SUM(verification_status = 'LEGITIMATE') AS legit, "
        "SUM(verification_status = 'SUSPICIOUS_UNREQUESTED') AS suspicious, "
        "SUM(detection_status = 'ATTACK') AS attacks "
        "FROM packets WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    return {
        "packet_count": row["total"] or 0,
        "legitimate_count": row["legit"] or 0,
        "suspicious_count": row["suspicious"] or 0,
        "attack_count": row["attacks"] or 0,
    }


def _file_state(path, error=None) -> dict:
    if path and Path(path).is_file():
        return {"status": "AVAILABLE", "path": path, "size_bytes": Path(path).stat().st_size, "error": None}
    if error:
        return {"status": "FAILED", "path": None, "size_bytes": None, "error": error}
    return {"status": "NOT_GENERATED", "path": None, "size_bytes": None, "error": None}


def _session_row_to_dict(row: sqlite3.Row, conn: sqlite3.Connection | None = None) -> dict:
    keys = set(row.keys())

    def col(name, default=None):
        return row[name] if name in keys else default

    duration = None
    if row["ended_at"] is not None:
        duration = round(row["ended_at"] - row["started_at"], 3)

    counts = {
        "packet_count": row["packet_count"],
        "legitimate_count": row["legitimate_count"],
        "suspicious_count": row["suspicious_count"],
        "attack_count": row["attack_count"],
    }
    if row["status"] == "ACTIVE":
        # Live, authoritative counts from SQLite; the stored columns are only
        # written when a session is finalized.
        if conn is not None:
            counts = _counts(conn, row["session_id"])
        else:
            with _DB_LOCK, _db() as own:
                counts = _counts(own, row["session_id"])

    return {
        "session_id": row["session_id"],
        "user_id": row["user_id"],
        "started_at": row["started_at"],
        "ended_at": row["ended_at"],
        "duration_seconds": duration,
        "status": row["status"],
        **counts,
        "pcap_path": row["pcap_path"],
        "docx_path": row["docx_path"],
        "xlsx_path": row["xlsx_path"],
        "pcap_packet_count": col("pcap_packet_count"),
        "pcap_skipped_count": col("pcap_skipped_count", 0) or 0,
        "export_status": col("export_status"),
        "docx_error": col("docx_error"),
        "xlsx_error": col("xlsx_error"),
        "exports": {
            "pcap": _file_state(row["pcap_path"]),
            "docx": _file_state(row["docx_path"], col("docx_error")),
            "xlsx": _file_state(row["xlsx_path"], col("xlsx_error")),
        },
    }


# ---------------------------------------------------------------------
# Stop (transactionally safe) and exports
# ---------------------------------------------------------------------
def stop_session(user_id: int, session_id: str | None = None) -> dict | None:
    """Finalize an active session owned by *user_id*.

    Order matters and is deliberate:
      1. remove the session from the active map (no new packets are accepted),
      2. wait for any in-flight record_packet() call, then close the PCAP,
      3. commit COMPLETED + authoritative counts to SQLite,
      4. only then generate DOCX/XLSX; failures there are recorded per export
         and NEVER raise, roll back, or lose packets.

    Returns the session record (with ``exports`` status), or ``None`` when
    there is no active session for that user (so calling it twice is safe).
    """
    if session_id is None:
        session_id = get_active_session_id(user_id)
        if session_id is None:
            return None
    if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
        return None

    with _active_lock:
        sess = _active_sessions.get(session_id)
        if sess is None or sess["user_id"] != user_id:
            return None
        _active_sessions.pop(session_id, None)

    writer = sess["pcap_writer"]
    with sess["lock"]:  # waits for an in-flight record_packet()
        sess["closed"] = True
        try:
            writer.close()
        except Exception:
            logger.exception("capture.session.pcap_close_failed session_id=%s", session_id)

    pcap_records = writer.records
    try:
        disk_records, linktype = count_pcap_records(writer.path)
        if disk_records != writer.records:
            logger.error(
                "capture.pcap.count_mismatch session_id=%s written=%s on_disk=%s",
                session_id, writer.records, disk_records,
            )
        pcap_records = disk_records
    except (OSError, ValueError):
        logger.exception("capture.pcap.verify_failed session_id=%s", session_id)
        linktype = None

    ended_at = time.time()
    with _DB_LOCK, _db() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ? AND user_id = ?", (session_id, user_id)
        ).fetchone()
        if row is None:
            logger.error("capture.session.stop_missing_row session_id=%s", session_id)
            return None
        counts = _counts(conn, session_id)
        conn.execute(
            "UPDATE sessions SET ended_at=?, status='COMPLETED', packet_count=?, legitimate_count=?, "
            "suspicious_count=?, attack_count=?, pcap_packet_count=?, pcap_skipped_count=?, "
            "export_status='PENDING' WHERE session_id=?",
            (
                ended_at, counts["packet_count"], counts["legitimate_count"],
                counts["suspicious_count"], counts["attack_count"],
                pcap_records, writer.skipped, session_id,
            ),
        )
        conn.commit()

    try:
        pcap_bytes = writer.path.stat().st_size
    except OSError:
        pcap_bytes = None
    logger.info(
        "capture.session.stop session_id=%s user_id=%s sqlite_packets=%s pcap_records=%s "
        "pcap_skipped=%s pcap_bytes=%s pcap_linktype=%s duration_s=%.3f",
        session_id, user_id, counts["packet_count"], pcap_records, writer.skipped,
        pcap_bytes, linktype, ended_at - row["started_at"],
    )

    _run_exports(user_id, session_id)
    return get_session(user_id, session_id)


_EXPORT_PACKAGES = {"docx": "python-docx", "openpyxl": "openpyxl"}


def _export_error_text(exc: Exception) -> str:
    if isinstance(exc, ImportError):
        name = getattr(exc, "name", None) or "a required package"
        package = _EXPORT_PACKAGES.get(name, name)
        return f"missing dependency '{name}': run `pip install {package}` and use Retry exports"
    return f"{type(exc).__name__}: {exc}"


def _run_exports(user_id: int, session_id: str) -> dict | None:
    """Generate DOCX and XLSX independently.  Never raises."""
    session = get_session(user_id, session_id)
    if session is None:
        return None

    outcome: dict[str, tuple[str | None, str | None]] = {}
    for kind, generator in (("docx", _generate_docx), ("xlsx", _generate_xlsx)):
        previous = session.get(f"{kind}_path")
        try:
            path = Path(generator(session))
            if not path.is_file() or path.stat().st_size == 0:
                raise RuntimeError("export file is missing or empty after generation")
            outcome[kind] = (str(path), None)
            logger.info(
                "capture.export.ok session_id=%s kind=%s path=%s bytes=%s",
                session_id, kind, path, path.stat().st_size,
            )
        except Exception as exc:
            kept = previous if previous and Path(previous).is_file() else None
            outcome[kind] = (kept, _export_error_text(exc))
            logger.error(
                "capture.export.failed session_id=%s kind=%s error=%s",
                session_id, kind, outcome[kind][1], exc_info=not isinstance(exc, ImportError),
            )

    available = [k for k, (path, error) in outcome.items() if path and not error]
    status = "OK" if len(available) == 2 else ("PARTIAL" if available else "FAILED")
    with _DB_LOCK, _db() as conn:
        conn.execute(
            "UPDATE sessions SET docx_path=?, xlsx_path=?, docx_error=?, xlsx_error=?, export_status=? "
            "WHERE session_id=?",
            (
                outcome["docx"][0], outcome["xlsx"][0], outcome["docx"][1], outcome["xlsx"][1],
                status, session_id,
            ),
        )
        conn.commit()
    logger.info(
        "capture.export.summary session_id=%s status=%s docx=%s xlsx=%s",
        session_id, status, outcome["docx"][0], outcome["xlsx"][0],
    )
    return {"status": status, **{k: {"path": p, "error": e} for k, (p, e) in outcome.items()}}


def regenerate_exports(user_id: int, session_id: str) -> dict | None:
    """Retry DOCX/XLSX for a finished session (e.g. after installing a
    missing package).  Returns the updated session, or None if not found.
    Raises ValueError for a still-active session."""
    if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
        return None
    session = get_session(user_id, session_id)
    if session is None:
        return None
    if session["status"] == "ACTIVE":
        raise ValueError("cannot export an active session; stop it first")
    _run_exports(user_id, session_id)
    return get_session(user_id, session_id)


def list_sessions(user_id: int) -> list[dict]:
    with _DB_LOCK, _db() as conn:
        rows = conn.execute(
            "SELECT * FROM sessions WHERE user_id = ? ORDER BY started_at DESC", (user_id,)
        ).fetchall()
        return [_session_row_to_dict(r, conn) for r in rows]


def get_session(user_id: int, session_id: str) -> dict | None:
    if not _SESSION_ID_RE.match(session_id or ""):
        return None
    with _DB_LOCK, _db() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ? AND user_id = ?", (session_id, user_id)
        ).fetchone()
        return _session_row_to_dict(row, conn) if row else None


def get_flow_summary(user_id: int, session_id: str) -> list[dict]:
    """Aggregate this session's persisted packet records into flows.

    Derived entirely from the packets table already written by
    record_packet() -- no separate/duplicate flow tracker.
    """
    if get_session(user_id, session_id) is None:
        return []
    with _DB_LOCK, _db() as conn:
        rows = conn.execute(
            """
            SELECT flow_id, src_ip, dst_ip, protocol, src_port, dst_port,
                   direction,
                   COUNT(*) AS packet_count,
                   COALESCE(SUM(length), 0) AS byte_count,
                   MIN(timestamp) AS first_seen,
                   MAX(timestamp) AS last_seen,
                   MAX(verification_status) AS verification_status,
                   MAX(CASE WHEN detection_status='ATTACK' THEN 'ATTACK' ELSE 'BENIGN' END) AS detection_status
            FROM packets
            WHERE session_id = ? AND flow_id IS NOT NULL
            GROUP BY flow_id
            ORDER BY first_seen ASC
            """,
            (session_id,),
        ).fetchall()
    flows = []
    for r in rows:
        d = dict(r)
        d["duration_seconds"] = round(d["last_seen"] - d["first_seen"], 3)
        flows.append(d)
    return flows


def get_packets(user_id: int, session_id: str, limit: int = 500, offset: int = 0) -> list[dict]:
    if get_session(user_id, session_id) is None:
        return []
    with _DB_LOCK, _db() as conn:
        rows = conn.execute(
            "SELECT * FROM packets WHERE session_id = ? ORDER BY packet_id ASC LIMIT ? OFFSET ?",
            (session_id, limit, offset),
        ).fetchall()
    return [dict(r) for r in rows]


def delete_session(user_id: int, session_id: str) -> bool:
    """Delete a session's DB rows and generated files. Cross-user safe:
    only deletes when the session belongs to user_id, and session_id is
    validated against a strict allowlist pattern before ever being used
    to build a filesystem path, so it can never be used for traversal."""
    session = get_session(user_id, session_id)
    if session is None:
        return False
    with _active_lock:
        if session_id in _active_sessions:
            raise ValueError("cannot delete an active session; stop it first")

    for key in ("pcap_path", "docx_path", "xlsx_path"):
        path = session.get(key)
        if path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass
    session_dir = _data_root() / str(user_id) / session_id
    try:
        if session_dir.is_dir():
            for child in session_dir.iterdir():
                child.unlink(missing_ok=True)
            session_dir.rmdir()
    except OSError:
        pass

    with _DB_LOCK, _db() as conn:
        conn.execute("DELETE FROM packets WHERE session_id = ?", (session_id,))
        conn.execute("DELETE FROM sessions WHERE session_id = ? AND user_id = ?", (session_id, user_id))
        conn.commit()
    return True


def resolve_download_path(user_id: int, session_id: str, kind: str) -> Path | None:
    """Safely resolve a (user_id, session_id, kind) triple to a real path.

    kind must be one of 'pcap', 'docx', 'xlsx'. Never trusts a client-
    supplied filesystem path directly -- only ever returns a path already
    recorded in this user's own session row.
    """
    if kind not in ("pcap", "docx", "xlsx"):
        return None
    session = get_session(user_id, session_id)
    if session is None:
        return None
    path_str = session.get(f"{kind}_path")
    if not path_str:
        return None
    path = Path(path_str)
    return path if path.is_file() else None




# ---------------------------------------------------------------------
# DOCX / XLSX generation (from persisted SQLite rows only)
# ---------------------------------------------------------------------
def _session_stats(session: dict) -> dict:
    """Aggregate statistics computed from the packets actually persisted."""
    sid = session["session_id"]
    with _DB_LOCK, _db() as conn:
        def grouped(column: str, limit: int = 20) -> list[tuple]:
            return [
                (r[0], r[1], r[2] or 0)
                for r in conn.execute(
                    f"SELECT {column}, COUNT(*), SUM(length) FROM packets WHERE session_id = ? "
                    f"GROUP BY {column} ORDER BY COUNT(*) DESC LIMIT {int(limit)}",
                    (sid,),
                )
            ]

        span = conn.execute(
            "SELECT MIN(timestamp), MAX(timestamp), COALESCE(SUM(length), 0) FROM packets WHERE session_id = ?",
            (sid,),
        ).fetchone()
        return {
            "first_packet": span[0],
            "last_packet": span[1],
            "total_bytes": span[2],
            "protocols": grouped("protocol"),
            "directions": grouped("direction"),
            "detection": grouped("detection_status"),
            "verification": grouped("verification_status"),
            "top_sources": grouped("src_ip", 10),
            "top_destinations": grouped("dst_ip", 10),
        }


def _atomic_target(out_path: Path) -> Path:
    return out_path.with_name(f"{out_path.stem}.tmp{out_path.suffix}")


def _generate_docx(session: dict) -> Path:
    from docx import Document

    session_dir = Path(session["pcap_path"]).parent
    out_path = session_dir / "report.docx"
    tmp_path = _atomic_target(out_path)
    stats = _session_stats(session)

    doc = Document()
    doc.add_heading("CHIPI-IDPS Capture Session Report", level=1)

    doc.add_heading("Session", level=2)
    table = doc.add_table(rows=0, cols=2)
    fields = [
        ("Session ID", session["session_id"]),
        ("Status", session["status"]),
        ("Started", _fmt_ts(session["started_at"])),
        ("Ended", _fmt_ts(session["ended_at"])),
        ("Duration", _fmt_duration(session["duration_seconds"])),
        ("Total packets (SQLite)", session["packet_count"]),
        ("Packet records in PCAP", session.get("pcap_packet_count")),
        ("Packets not written to PCAP (serialization)", session.get("pcap_skipped_count", 0)),
        ("Total bytes (IP length)", stats["total_bytes"]),
        ("Legitimate packets", session["legitimate_count"]),
        ("Suspicious/unrequested packets", session["suspicious_count"]),
        ("Attack packets", session["attack_count"]),
    ]
    for label, value in fields:
        row = table.add_row().cells
        row[0].text = str(label)
        row[1].text = "-" if value is None else str(value)

    if session["packet_count"] == 0:
        doc.add_paragraph("No packets were observed during this session.")
    else:
        for title, key in (
            ("Protocols (IP protocol number)", "protocols"),
            ("Direction", "directions"),
            ("Detection status", "detection"),
            ("Verification status", "verification"),
            ("Top source addresses", "top_sources"),
            ("Top destination addresses", "top_destinations"),
        ):
            doc.add_heading(title, level=2)
            t = doc.add_table(rows=1, cols=3)
            for i, label in enumerate(["Value", "Packets", "Bytes"]):
                t.rows[0].cells[i].text = label
            for value, count, size in stats[key]:
                cells = t.add_row().cells
                cells[0].text = "-" if value is None else str(value)
                cells[1].text = str(count)
                cells[2].text = str(size)

    flows = get_flow_summary(session["user_id"], session["session_id"])
    doc.add_heading(f"Flow summary ({len(flows)} flows)", level=2)
    if flows:
        ftable = doc.add_table(rows=1, cols=7)
        hdr = ftable.rows[0].cells
        for i, label in enumerate(["Src", "Dst", "Proto", "Packets", "Bytes", "Duration (s)", "Status"]):
            hdr[i].text = label
        for f in flows[:500]:  # bounded for readability; the XLSX has every packet
            row = ftable.add_row().cells
            row[0].text = f"{f['src_ip']}:{f['src_port']}"
            row[1].text = f"{f['dst_ip']}:{f['dst_port']}"
            row[2].text = str(f["protocol"])
            row[3].text = str(f["packet_count"])
            row[4].text = str(f["byte_count"])
            row[5].text = str(f["duration_seconds"])
            row[6].text = f["verification_status"]
    else:
        doc.add_paragraph("No flows recorded for this session.")

    doc.save(tmp_path)
    os.replace(tmp_path, out_path)
    return out_path


def _generate_xlsx(session: dict) -> Path:
    from openpyxl import Workbook

    session_dir = Path(session["pcap_path"]).parent
    out_path = session_dir / "packets.xlsx"
    tmp_path = _atomic_target(out_path)

    wb = Workbook()
    ws = wb.active
    ws.title = "Packets"
    ws.append([
        "Packet ID", "Timestamp", "Source IP", "Destination IP", "Source Port",
        "Destination Port", "Protocol", "Length", "TCP Flags", "Flow ID",
        "Direction", "Protected IP", "Verification Status", "Detection Status",
        "Attack Type", "AI Score", "Anomaly Score", "Risk Score", "Detection Source",
        "Incident ID",
    ])

    written = 0
    offset = 0
    page = 2000
    while True:
        rows = get_packets(session["user_id"], session["session_id"], limit=page, offset=offset)
        if not rows:
            break
        for r in rows:
            ws.append([
                r["packet_id"], _fmt_ts(r["timestamp"]), r["src_ip"], r["dst_ip"],
                r["src_port"], r["dst_port"], r["protocol"], r["length"], r["tcp_flags"],
                r["flow_id"], r["direction"], r.get("protected_ip"), r["verification_status"],
                r["detection_status"], r["attack_type"], r.get("ai_score"), r.get("anomaly_score"),
                r["risk_score"], r["detection_source"], r["incident_id"],
            ])
            written += 1
        offset += page
        if len(rows) < page:
            break

    summary = wb.create_sheet("Summary")
    for label, value in (
        ("Session ID", session["session_id"]),
        ("Status", session["status"]),
        ("Started", _fmt_ts(session["started_at"])),
        ("Ended", _fmt_ts(session["ended_at"])),
        ("Packet rows (this sheet)", written),
        ("Packets recorded (SQLite)", session["packet_count"]),
        ("Packet records in PCAP", session.get("pcap_packet_count")),
        ("Packets not written to PCAP", session.get("pcap_skipped_count", 0)),
    ):
        summary.append([label, value])

    wb.save(tmp_path)
    os.replace(tmp_path, out_path)
    return out_path


def _fmt_ts(ts) -> str:
    if ts is None:
        return "-"
    import datetime

    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_duration(seconds) -> str:
    if seconds is None:
        return "-"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m}m {s}s" if h else (f"{m}m {s}s" if m else f"{s}s")


def recover_incomplete_sessions() -> int:
    """Startup recovery for sessions left ACTIVE by a process that never
    called stop_session() (crash, kill, forced restart).

    Packets already written to SQLite/PCAP remain intact (each PCAP write is
    flushed).  Such a session is marked INCOMPLETE (not COMPLETED, because it
    never finalized normally), its counts are recomputed from SQLite, and
    DOCX/XLSX are generated from what was actually persisted.  Export failures
    are recorded per export and never crash startup.  Returns the number of
    sessions recovered.
    """
    with _DB_LOCK, _db() as conn:
        rows = conn.execute("SELECT * FROM sessions WHERE status = 'ACTIVE'").fetchall()
    recovered = 0
    for row in rows:
        session_id, user_id = row["session_id"], row["user_id"]
        with _active_lock:
            if session_id in _active_sessions:
                continue  # genuinely active in this process
        try:
            with _DB_LOCK, _db() as conn:
                counts = _counts(conn, session_id)
                last = conn.execute(
                    "SELECT MAX(timestamp) FROM packets WHERE session_id = ?", (session_id,)
                ).fetchone()[0]
                try:
                    pcap_records, _ = count_pcap_records(row["pcap_path"])
                except (OSError, ValueError, TypeError):
                    pcap_records = None
                conn.execute(
                    "UPDATE sessions SET status='INCOMPLETE', ended_at=?, packet_count=?, legitimate_count=?, "
                    "suspicious_count=?, attack_count=?, pcap_packet_count=?, export_status='PENDING' "
                    "WHERE session_id=?",
                    (
                        last or row["started_at"], counts["packet_count"], counts["legitimate_count"],
                        counts["suspicious_count"], counts["attack_count"], pcap_records, session_id,
                    ),
                )
                conn.commit()
            logger.warning(
                "capture.session.recovered session_id=%s sqlite_packets=%s pcap_records=%s",
                session_id, counts["packet_count"], pcap_records,
            )
            _run_exports(user_id, session_id)
        except Exception:
            logger.exception("capture.session.recovery_failed session_id=%s", session_id)
        recovered += 1
    return recovered


def _reset_for_tests() -> None:
    """Test-only: drop and recreate tables, clear in-memory session state."""
    with _active_lock:
        for sess in _active_sessions.values():
            try:
                sess["pcap_writer"].close()
            except Exception:
                pass
        _active_sessions.clear()
    with _DB_LOCK, _db() as conn:
        conn.execute("DROP TABLE IF EXISTS packets")
        conn.execute("DROP TABLE IF EXISTS sessions")
        conn.commit()
    _init_db()