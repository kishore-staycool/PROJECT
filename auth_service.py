"""Secure local account, endpoint ownership, and notification preferences.

This module keeps authentication/data ownership separate from IDS detection.
Passwords are never stored in plaintext; verification/reset/session tokens are
stored only as SHA-256 digests.
"""
from __future__ import annotations

import contextlib
import hashlib
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterator

from werkzeug.security import check_password_hash, generate_password_hash

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
MIN_PASSWORD_LENGTH = 8
TOKEN_TTL_SECONDS = 3600
SESSION_TTL_SECONDS = 12 * 3600
# register_user() raises ValueError(EMAIL_TAKEN); app.py answers it exactly like a
# successful registration so the response cannot be used to enumerate accounts (S14).
EMAIL_TAKEN = "email already registered"

DEFAULT_NOTIFICATION_PREFERENCES = {
    "critical_enabled": True,
    "high_enabled": True,
    "medium_enabled": True,
    "low_enabled": True,
    "firewall_enabled": True,
    "system_enabled": True,
}
# Dashboard alert sound (task 4): per user, stored with the notification preferences.
DEFAULT_SOUND_PREFERENCES = {"sound_enabled": False, "sound_volume": 80}


def validate_email(email: str) -> str:
    value = str(email).strip().lower()
    if not EMAIL_RE.fullmatch(value):
        raise ValueError("invalid email address")
    return value


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError("password must be at least 8 characters")
    if not any(ch.isupper() for ch in password):
        raise ValueError("password must contain an uppercase letter")
    if not any(ch.islower() for ch in password):
        raise ValueError("password must contain a lowercase letter")
    if not any(ch.isdigit() for ch in password):
        raise ValueError("password must contain a number")
    if not any(not ch.isalnum() for ch in password):
        raise ValueError("password must contain a special character")


_DUMMY_HASH: str | None = None


def _dummy_password_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))
    return _DUMMY_HASH


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AuthStore:
    # Expired / used tokens (sessions, verification codes) older than this are
    # deleted at start-up and at most once per TOKEN_PURGE_INTERVAL_SECONDS.
    TOKEN_RETENTION_SECONDS = 24 * 3600
    TOKEN_PURGE_INTERVAL_SECONDS = 3600

    def __init__(self, db_path: str | Path = "data/idps.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_token_purge = 0.0
        self.initialize()
        self.purge_stale_tokens()

    @staticmethod
    @contextlib.contextmanager
    def _transaction(db: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE ... COMMIT on an autocommit connection (write lock up front)."""
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        db.execute("COMMIT")

    def purge_stale_tokens(self, now: float | None = None) -> int:
        """Delete tokens that expired or were used more than a day ago (growth limit)."""
        now = time.time() if now is None else now
        cutoff = now - self.TOKEN_RETENTION_SECONDS
        with self._connect() as db:
            removed = db.execute(
                "DELETE FROM user_tokens WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)",
                (cutoff, cutoff),
            ).rowcount
        self._last_token_purge = now
        return removed

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection, guaranteeing it is closed afterward.

        Bug fixed here: this used to `return sqlite3.connect(...)` directly,
        and every call site does `with self._connect() as db:`. A raw
        sqlite3.Connection's own __exit__ only commits/rolls back the
        current transaction -- it does NOT close the connection (isolation_level=None
        here means autocommit, so there was never anything to commit either).
        The result: every single AuthStore call opened a brand-new SQLite
        connection/file handle that was never explicitly closed, left to
        CPython's refcounting GC to eventually reclaim -- not a guaranteed or
        deterministic close, and a real handle leak under sustained load.
        """
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            yield db
        finally:
            db.close()

    def initialize(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    email_verified INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at REAL NOT NULL,
                    last_login REAL
                );
                CREATE TABLE IF NOT EXISTS user_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    token_digest TEXT NOT NULL UNIQUE,
                    purpose TEXT NOT NULL CHECK(purpose IN ('VERIFY_EMAIL','RESET_PASSWORD','SESSION')),
                    expires_at REAL NOT NULL,
                    used_at REAL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS endpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    device_name TEXT NOT NULL,
                    interface_name TEXT,
                    interface_type TEXT,
                    local_ip TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at REAL NOT NULL,
                    last_seen REAL,
                    UNIQUE(user_id, local_ip),
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS protected_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id INTEGER NOT NULL UNIQUE,
                    ip_address TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS notification_preferences (
                    user_id INTEGER PRIMARY KEY,
                    critical_enabled INTEGER NOT NULL DEFAULT 1,
                    high_enabled INTEGER NOT NULL DEFAULT 1,
                    medium_enabled INTEGER NOT NULL DEFAULT 1,
                    low_enabled INTEGER NOT NULL DEFAULT 1,
                    firewall_enabled INTEGER NOT NULL DEFAULT 1,
                    system_enabled INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_tokens_digest ON user_tokens(token_digest);
                CREATE INDEX IF NOT EXISTS idx_endpoints_user ON endpoints(user_id);
                CREATE INDEX IF NOT EXISTS idx_endpoints_local_ip ON endpoints(local_ip);
                CREATE INDEX IF NOT EXISTS idx_protected_ips_ip ON protected_ips(ip_address, is_active);
                CREATE INDEX IF NOT EXISTS idx_tokens_user_purpose ON user_tokens(user_id, purpose);
                """
            )
            columns = {row[1] for row in db.execute("PRAGMA table_info(notification_preferences)")}
            if "sound_enabled" not in columns:
                db.execute("ALTER TABLE notification_preferences ADD COLUMN sound_enabled INTEGER NOT NULL DEFAULT 0")
            if "sound_volume" not in columns:
                db.execute("ALTER TABLE notification_preferences ADD COLUMN sound_volume INTEGER NOT NULL DEFAULT 80")

    def register_user(self, email: str, password: str) -> tuple[int, str]:
        email = validate_email(email)
        validate_password(password)
        now = time.time()
        raw_token = secrets.token_urlsafe(32)
        try:
            with self._connect() as db:
                cur = db.execute(
                    "INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                    (email, generate_password_hash(password), now),
                )
                user_id = int(cur.lastrowid)
                db.execute("INSERT INTO notification_preferences(user_id) VALUES(?)", (user_id,))
                db.execute(
                    "INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) VALUES(?,?,?,?,?)",
                    (user_id, _token_digest(raw_token), "VERIFY_EMAIL", now + TOKEN_TTL_SECONDS, now),
                )
                return user_id, raw_token
        except sqlite3.IntegrityError as exc:
            raise ValueError(EMAIL_TAKEN) from exc

    def verify_email(self, token: str) -> bool:
        return self._consume_token(token, "VERIFY_EMAIL", "UPDATE users SET email_verified=1 WHERE id=?")

    # Minimum gap between resend requests for the same account, to limit
    # verification-code send abuse (spec: "prevent verification-code
    # abuse/rate abuse where the existing architecture supports it").
    # This SQLite-backed store has no separate rate-limit infrastructure,
    # so this reuses the token table's own created_at timestamps rather
    # than introducing a new subsystem.
    RESEND_COOLDOWN_SECONDS = 30

    def resend_verification(self, email: str) -> tuple[int, str] | None:
        """Issue a new VERIFY_EMAIL token for an existing, unverified user.

        Invalidates any previously issued, still-unused VERIFY_EMAIL
        token for this user first, so only the newest code is ever
        usable ("old code becomes invalid when appropriate").

        Returns (user_id, raw_token) on success. Returns None if:
        - no account exists for this email (never reveals which case to
          the caller -- app.py returns the same generic response either
          way, so this can't be used to enumerate registered emails)
        - the account is already verified
        - a resend was already requested within RESEND_COOLDOWN_SECONDS

        Raises ValueError only for the cooldown case, so the caller can
        surface that one specifically (it's not an enumeration risk --
        it just tells an already-identified requester to wait).
        """
        email = validate_email(email)
        now = time.time()
        with self._connect() as db:
            row = db.execute("SELECT id,email_verified FROM users WHERE email=?", (email,)).fetchone()
            if row is None or row["email_verified"]:
                return None
            user_id = row["id"]
            last = db.execute(
                "SELECT created_at FROM user_tokens WHERE user_id=? AND purpose='VERIFY_EMAIL' "
                "ORDER BY created_at DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            if last is not None and now - float(last["created_at"]) < self.RESEND_COOLDOWN_SECONDS:
                raise ValueError("please wait before requesting another verification code")
            db.execute(
                "UPDATE user_tokens SET used_at=? WHERE user_id=? AND purpose='VERIFY_EMAIL' AND used_at IS NULL",
                (now, user_id),
            )
            raw_token = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) VALUES(?,?,?,?,?)",
                (user_id, _token_digest(raw_token), "VERIFY_EMAIL", now + TOKEN_TTL_SECONDS, now),
            )
            return user_id, raw_token

    def delete_unverified_user(self, user_id: int) -> None:
        """Compensating action for registration when the verification
        email fails to send: remove the just-created account rather than
        leaving an unverifiable, permanently-stuck record behind.

        Scoped to email_verified=0 in the WHERE clause as a safety rail
        -- this can never delete a real, verified account no matter how
        it's called.
        """
        with self._connect() as db:
            db.execute("DELETE FROM user_tokens WHERE user_id=?", (user_id,))
            db.execute("DELETE FROM notification_preferences WHERE user_id=?", (user_id,))
            db.execute("DELETE FROM users WHERE id=? AND email_verified=0", (user_id,))

    def request_password_reset(self, email: str) -> str | None:
        email = validate_email(email)
        now = time.time()
        raw_token = secrets.token_urlsafe(32)
        with self._connect() as db:
            row = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if row is None:
                return None
            db.execute(
                "INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) VALUES(?,?,?,?,?)",
                (row["id"], _token_digest(raw_token), "RESET_PASSWORD", now + TOKEN_TTL_SECONDS, now),
            )
        return raw_token

    def reset_password(self, token: str, new_password: str) -> bool:
        validate_password(new_password)
        now = time.time()
        digest = _token_digest(token)
        with self._connect() as db:
            row = db.execute(
                "SELECT id,user_id FROM user_tokens WHERE token_digest=? AND purpose='RESET_PASSWORD' AND used_at IS NULL AND expires_at>?",
                (digest, now),
            ).fetchone()
            if row is None:
                return False
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), row["user_id"]))
            db.execute("UPDATE user_tokens SET used_at=? WHERE id=?", (now, row["id"]))
            return True

    def authenticate(self, email: str, password: str) -> str | None:
        email = validate_email(email)
        now = time.time()
        if now - self._last_token_purge > self.TOKEN_PURGE_INTERVAL_SECONDS:
            self.purge_stale_tokens(now)
        with self._connect() as db:
            row = db.execute("SELECT * FROM users WHERE email=? AND status='ACTIVE'", (email,)).fetchone()
            if row is None:
                # Same hashing cost as a real account, so response time does
                # not reveal whether the e-mail is registered.
                check_password_hash(_dummy_password_hash(), str(password))
                return None
            if not check_password_hash(row["password_hash"], password):
                return None
            if not row["email_verified"]:
                return None
            raw_token = secrets.token_urlsafe(32)
            db.execute("UPDATE users SET last_login=? WHERE id=?", (now, row["id"]))
            db.execute(
                "INSERT INTO user_tokens(user_id,token_digest,purpose,expires_at,created_at) VALUES(?,?,?,?,?)",
                (row["id"], _token_digest(raw_token), "SESSION", now + SESSION_TTL_SECONDS, now),
            )
            return raw_token

    def resolve_session(self, session_token: str) -> dict[str, Any] | None:
        now = time.time()
        with self._connect() as db:
            row = db.execute(
                "SELECT u.id AS user_id, u.email, u.email_verified, u.status FROM user_tokens t JOIN users u ON u.id=t.user_id "
                "WHERE t.token_digest=? AND t.purpose='SESSION' AND t.used_at IS NULL AND t.expires_at>? AND u.status='ACTIVE'",
                (_token_digest(session_token), now),
            ).fetchone()
            return dict(row) if row else None

    def logout(self, session_token: str) -> None:
        with self._connect() as db:
            db.execute(
                "UPDATE user_tokens SET used_at=? WHERE token_digest=? AND purpose='SESSION'",
                (time.time(), _token_digest(session_token)),
            )

    def register_endpoint(
        self,
        user_id: int,
        device_name: str,
        local_ip: str,
        interface_name: str | None = None,
        interface_type: str | None = None,
    ) -> int:
        now = time.time()
        # One IMMEDIATE transaction: the cross-tenant conflict check and the
        # upserts can no longer interleave with a concurrent registration of
        # the same IP by another user, and a failure leaves no half-written rows.
        with self._connect() as db, self._transaction(db):
            # An active protected IP must not be silently claimed by two
            # different tenants -- reject clearly if another user already
            # has this IP as an active protected endpoint. A user
            # re-registering their OWN previously-registered IP is not a
            # conflict (falls through to the upsert below, which is the
            # existing intended reactivation/idempotent behavior).
            conflict = db.execute(
                "SELECT e.user_id FROM protected_ips p JOIN endpoints e ON e.id=p.endpoint_id "
                "WHERE p.ip_address=? AND p.is_active=1 AND e.user_id!=?",
                (local_ip, user_id),
            ).fetchone()
            if conflict is not None:
                raise ValueError(
                    f"{local_ip} is already registered as an active protected endpoint "
                    f"under a different account. Each protected IP can only be actively "
                    f"owned by one account at a time."
                )
            db.execute(
                "INSERT INTO endpoints(user_id,device_name,interface_name,interface_type,local_ip,created_at,last_seen) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(user_id,local_ip) DO UPDATE SET device_name=excluded.device_name, interface_name=excluded.interface_name, interface_type=excluded.interface_type, last_seen=excluded.last_seen",
                (user_id, device_name, interface_name, interface_type, local_ip, now, now),
            )
            row = db.execute("SELECT id FROM endpoints WHERE user_id=? AND local_ip=?", (user_id, local_ip)).fetchone()
            endpoint_id = int(row["id"])
            db.execute(
                "INSERT INTO protected_ips(endpoint_id,ip_address,created_at) VALUES(?,?,?) ON CONFLICT(endpoint_id) DO UPDATE SET ip_address=excluded.ip_address,is_active=1",
                (endpoint_id, local_ip, now),
            )
            return endpoint_id

    def distinct_active_interface_names(self) -> set[str]:
        """Distinct, non-empty interface_name values across all active,
        currently-protected endpoints (any user) -- used by the runtime
        to bind packet capture to the interface a registered endpoint
        actually named, instead of only ever relying on global runtime
        config or blind OS-level auto-detection (spec: "runtime must use
        the registered endpoint/interface context").

        Deliberately global (not scoped to one user_id): this is a
        single shared physical packet-capture runtime for the whole
        deployment (see AIIDPSApplication), so which interface it binds
        is inherently a cross-tenant question, not a per-user one.
        """
        with self._connect() as db:
            rows = db.execute(
                "SELECT DISTINCT e.interface_name FROM endpoints e "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "WHERE p.is_active=1 AND e.interface_name IS NOT NULL AND e.interface_name<>''"
            ).fetchall()
            return {row["interface_name"] for row in rows}

    def list_endpoints(self, user_id: int) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT e.id,e.device_name,e.interface_name,e.interface_type,e.local_ip,e.status,e.created_at,e.last_seen,p.is_active "
                "FROM endpoints e LEFT JOIN protected_ips p ON p.endpoint_id=e.id WHERE e.user_id=? ORDER BY e.id",
                (user_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def update_endpoint(
        self,
        user_id: int,
        endpoint_id: int,
        device_name: str | None = None,
        interface_name: str | None = None,
        interface_type: str | None = None,
        status: str | None = None,
    ) -> bool:
        """Update fields on an endpoint owned by user_id.

        Ownership is enforced in the WHERE clause (not accepted from the
        caller) so this can never touch another tenant's row -- it returns
        False rather than raising when the id/user_id pair doesn't match,
        matching the ownership model in the backend schema doc.
        """
        fields, values = [], []
        for column, value in (
            ("device_name", device_name),
            ("interface_name", interface_name),
            ("interface_type", interface_type),
            ("status", status),
        ):
            if value is not None:
                fields.append(f"{column}=?")
                values.append(value)
        if not fields:
            return False
        with self._connect() as db:
            values.extend([time.time(), endpoint_id, user_id])
            cursor = db.execute(
                f"UPDATE endpoints SET {', '.join(fields)}, last_seen=? WHERE id=? AND user_id=?",
                values,
            )
            return cursor.rowcount > 0

    def remove_endpoint(self, user_id: int, endpoint_id: int) -> bool:
        """Delete an endpoint (and its protected_ips row) owned by user_id."""
        with self._connect() as db:
            row = db.execute(
                "SELECT id FROM endpoints WHERE id=? AND user_id=?", (endpoint_id, user_id)
            ).fetchone()
            if row is None:
                return False
            db.execute("DELETE FROM protected_ips WHERE endpoint_id=?", (endpoint_id,))
            db.execute("DELETE FROM endpoints WHERE id=? AND user_id=?", (endpoint_id, user_id))
            return True

    def get_setting(self, key: str) -> str | None:
        """Install-wide setting (e.g. the mail server), stored in this database."""
        with self._connect() as db:
            row = db.execute("SELECT value FROM app_settings WHERE key=?", (str(key),)).fetchone()
            return str(row["value"]) if row else None

    def set_setting(self, key: str, value: str | None) -> None:
        with self._connect() as db:
            if value is None:
                db.execute("DELETE FROM app_settings WHERE key=?", (str(key),))
            else:
                db.execute("INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?) "
                           "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                           (str(key), str(value), time.time()))

    def user_count(self) -> int:
        with self._connect() as db:
            return int(db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"])

    def admin_user_id(self) -> int | None:
        """The default administrator (S8): the first verified account, fixed the first
        time it is resolved (app_settings "admin_user_id"), so it can never move to an
        older account that verifies later. Re-resolved only if that account is gone or
        no longer active and verified."""
        stored = self.get_setting("admin_user_id")
        if stored is not None:
            with self._connect() as db:
                row = db.execute("SELECT 1 FROM users WHERE id=? AND email_verified=1 AND status='ACTIVE'",
                                 (int(stored),)).fetchone()
            if row is not None:
                return int(stored)
        first = self.first_user_id()
        if first is not None:
            self.set_setting("admin_user_id", str(first))
        return first

    def first_user_id(self) -> int | None:
        """The earliest verified, active account (the default CHIPI administrator, S8)."""
        with self._connect() as db:
            row = db.execute("SELECT MIN(id) AS id FROM users WHERE email_verified=1 AND status='ACTIVE'").fetchone()
            return int(row["id"]) if row and row["id"] is not None else None

    def get_notification_preferences(self, user_id: int) -> dict[str, Any]:
        """E-mail booleans plus the dashboard sound settings (sound_enabled, sound_volume 0-100)."""
        with self._connect() as db:
            row = db.execute("SELECT * FROM notification_preferences WHERE user_id=?", (user_id,)).fetchone()
            if row is None:
                return {**DEFAULT_NOTIFICATION_PREFERENCES, **DEFAULT_SOUND_PREFERENCES}
            prefs: dict[str, Any] = {key: bool(row[key]) for key in DEFAULT_NOTIFICATION_PREFERENCES}
            prefs["sound_enabled"] = bool(row["sound_enabled"])
            prefs["sound_volume"] = max(0, min(100, int(row["sound_volume"])))
            return prefs

    def update_notification_preferences(self, user_id: int, values: dict[str, bool]) -> None:
        """Only real JSON booleans are accepted (``bool("false")`` is True); unknown keys are ignored."""
        if not isinstance(values, dict):
            raise ValueError("preferences must be a JSON object")
        current = self.get_notification_preferences(user_id)
        for key, value in values.items():
            if key == "sound_volume":
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
                    raise ValueError("sound_volume must be a whole number from 0 to 100")
                current[key] = value
            elif key in current:
                if not isinstance(value, bool):
                    raise ValueError(f"{key} must be true or false")
                current[key] = value
        columns = list(DEFAULT_NOTIFICATION_PREFERENCES) + list(DEFAULT_SOUND_PREFERENCES)
        with self._connect() as db:
            db.execute(
                "UPDATE notification_preferences SET " + ",".join(f"{c}=?" for c in columns) + " WHERE user_id=?",
                [int(current[c]) for c in columns] + [user_id],
            )

    def get_incident_recipient(self, protected_ip: str, severity: str) -> dict[str, Any] | None:
        """Resolve a verified user who owns the protected endpoint receiving traffic.

        The lookup is intentionally keyed by the registered protected IP rather
        than by a client-supplied user ID, so incident delivery cannot be
        redirected to another account.
        """
        severity_key = str(severity).lower()
        preference_key = f"{severity_key}_enabled"
        if preference_key not in DEFAULT_NOTIFICATION_PREFERENCES:
            preference_key = "system_enabled"
        with self._connect() as db:
            row = db.execute(
                "SELECT u.id,u.email,e.local_ip,p.is_active,np.* "
                "FROM endpoints e "
                "JOIN users u ON u.id=e.user_id "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "JOIN notification_preferences np ON np.user_id=u.id "
                "WHERE e.local_ip=? AND p.is_active=1 AND e.status='ACTIVE' "
                "AND u.status='ACTIVE' AND u.email_verified=1",
                (str(protected_ip),),
            ).fetchone()
            if row is None or not bool(row[preference_key]):
                return None
            return {"user_id": int(row["id"]), "email": row["email"], "protected_ip": row["local_ip"]}

    def find_endpoint_owner_id(self, ip: str) -> int | None:
        """Return the user_id that owns ip as an active protected endpoint,
        or None. Mirrors is_protected_ip's gating exactly (active endpoint,
        active protected_ips row, active+verified owner) but returns the
        owner instead of a boolean, so a capture session started by that
        user can be attributed the packets that touch their own asset.
        """
        with self._connect() as db:
            row = db.execute(
                "SELECT e.user_id FROM endpoints e "
                "JOIN users u ON u.id=e.user_id "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "WHERE e.local_ip=? AND p.is_active=1 AND e.status='ACTIVE' "
                "AND u.status='ACTIVE' AND u.email_verified=1 ORDER BY e.id",
                (str(ip),),
            ).fetchone()
            return int(row["user_id"]) if row else None

    def find_endpoint_match(self, ip: str) -> dict[str, Any] | None:
        """The active protected endpoint for ``ip``: {endpoint_id, user_id, protected_ip}.

        Same gating as find_endpoint_owner_id (P30: callers looked this method up
        but it did not exist, so endpoint_id was always None).
        """
        with self._connect() as db:
            row = db.execute(
                "SELECT e.id AS endpoint_id, e.user_id FROM endpoints e "
                "JOIN users u ON u.id=e.user_id "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "WHERE e.local_ip=? AND p.is_active=1 AND e.status='ACTIVE' "
                "AND u.status='ACTIVE' AND u.email_verified=1 ORDER BY e.id",
                (str(ip),),
            ).fetchone()
            if row is None:
                return None
            return {"endpoint_id": int(row["endpoint_id"]), "user_id": int(row["user_id"]), "protected_ip": str(ip)}

    def is_protected_ip(self, ip: str) -> bool:
        """Whether ip belongs to an active endpoint, with an active protected_ips
        row, owned by an active and verified user.

        This is the runtime gate used to decide whether traffic touching this
        address should be treated as touching a protected asset. It deliberately
        ignores per-severity notification preferences (unlike
        get_incident_recipient), since those govern email delivery, not whether
        the endpoint is protected at all.
        """
        with self._connect() as db:
            row = db.execute(
                "SELECT 1 FROM endpoints e "
                "JOIN users u ON u.id=e.user_id "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "WHERE e.local_ip=? AND p.is_active=1 AND e.status='ACTIVE' "
                "AND u.status='ACTIVE' AND u.email_verified=1",
                (str(ip),),
            ).fetchone()
            return row is not None

    def list_active_protected_ips(self) -> tuple[str, ...]:
        """All local IPs currently protected by an active, verified owner."""
        with self._connect() as db:
            rows = db.execute(
                "SELECT e.local_ip FROM endpoints e "
                "JOIN users u ON u.id=e.user_id "
                "JOIN protected_ips p ON p.endpoint_id=e.id "
                "WHERE p.is_active=1 AND e.status='ACTIVE' "
                "AND u.status='ACTIVE' AND u.email_verified=1"
            ).fetchall()
            return tuple(dict.fromkeys(row["local_ip"] for row in rows))

    def _consume_token(self, token: str, purpose: str, update_sql: str) -> bool:
        now = time.time()
        with self._connect() as db, self._transaction(db):
            row = db.execute(
                "SELECT id,user_id FROM user_tokens WHERE token_digest=? AND purpose=? AND used_at IS NULL AND expires_at>?",
                (_token_digest(token), purpose, now),
            ).fetchone()
            if row is None:
                return False
            # Claim the token first; only the caller that flips used_at wins
            # (two concurrent redemptions used to both succeed).
            claimed = db.execute(
                "UPDATE user_tokens SET used_at=? WHERE id=? AND used_at IS NULL", (now, row["id"])
            ).rowcount
            if claimed != 1:
                return False
            db.execute(update_sql, (row["user_id"],))
            return True