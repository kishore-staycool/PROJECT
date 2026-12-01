"""Windows Firewall enforcement for CHIPI.

Public API
----------
``block_ip(ip, duration_seconds, reason, incident_id)``, ``unblock_ip(ip)``,
``list_blocks()``, ``status()`` on the module singleton ``firewall_manager``
(module-level functions with the same names delegate to it). ``execute(policy)``
is kept as a thin compatibility wrapper.

Rules
-----
One inbound rule per attacker IP::

    netsh advfirewall firewall add rule name=CHIPI_BLOCK_<ip> dir=in
          action=block remoteip=<ip> enable=yes profile=any

and verified with ONE ``show rule`` call whose output is parsed (exists,
enabled, Block, In, remote IP). Re-blocking an already-blocked IP only extends
its expiry.

Safety
------
* Mode (``IDPS_FIREWALL_MODE``): ``enforce`` | ``dry_run`` (default) | ``off``.
  dry_run records "would block" and never runs a subprocess.
* Never blocks local, loopback, link-local, multicast, broadcast, unspecified
  addresses, default gateways, DNS servers, protected endpoint IPs or anything
  in ``IDPS_FIREWALL_ALLOWLIST`` (status SKIPPED_PROTECTED).
* enforce without Administrator rights fails fast (status FAILED) and never
  calls netsh.
* All netsh work runs on ONE background worker thread fed by a bounded queue;
  callers (the packet thread) never wait for netsh and never see its errors.
* Rule cap ``IDPS_FIREWALL_MAX_RULES`` (default 100): beyond it, CAP_REACHED.
* Blocks are persisted in SQLite and reconciled on start-up; a sweep removes
  expired rules. ``IDPS_FIREWALL_CLEANUP_ON_EXIT`` removes every CHIPI rule on
  clean shutdown.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import queue
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from policy_engine import PolicyActionType

logger = logging.getLogger(__name__)

RULE_PREFIX = "CHIPI_BLOCK_"
_RULE_PREFIX = RULE_PREFIX  # backward-compatible name

MODE_ENFORCE = "enforce"
MODE_DRY_RUN = "dry_run"
MODE_OFF = "off"
_MODES = (MODE_ENFORCE, MODE_DRY_RUN, MODE_OFF)

NOT_ADMIN_REASON = "CHIPI is not running as Administrator"
HISTORY_LIMIT = 200
RETENTION_DAYS = 30
SYSTEM_IPS_REFRESH_SECONDS = 300.0
# Refusals/failures for one IP are reused for this long (no per-packet records).
RECENT_OUTCOME_SECONDS = 30.0
# A rule that could not be removed is retried after this (not every sweep).
REMOVAL_RETRY_SECONDS = 60.0
# Internal expiry of a PERMANENT block (year 3000). Never shown: the API reports
# expires_at=None and permanent=True.
PERMANENT_EXPIRES = 32503680000.0


def is_permanent_duration(duration) -> bool:
    """duration_seconds 0 or the string "permanent" means a permanent block."""
    if isinstance(duration, str):
        return duration.strip().lower() == "permanent"
    try:
        return float(duration) == 0.0
    except (TypeError, ValueError):
        return False


class FirewallStatus(str, Enum):
    BLOCKED = "BLOCKED"
    DRY_RUN = "DRY_RUN"
    ALERT_ONLY = "ALERT_ONLY"
    SKIPPED_PROTECTED = "SKIPPED_PROTECTED"
    CAP_REACHED = "CAP_REACHED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    UNBLOCKED = "UNBLOCKED"
    # Transient: queued for the worker (enforce mode), becomes BLOCKED/FAILED.
    PENDING = "PENDING"


# Records in these states hold (or will hold) a rule slot.
_ACTIVE_STATES = (FirewallStatus.BLOCKED, FirewallStatus.DRY_RUN, FirewallStatus.PENDING)


@dataclass
class BlockRecord:
    block_id: str
    ip: str
    reason: str
    incident_id: str | None
    attack_type: str | None
    created_at: float
    expires_at: float
    status: FirewallStatus
    mode: str
    detail: str | None = None
    updated_at: float = 0.0
    duration_seconds: float = 0.0
    pending_unblock: bool = False
    retry_at: float = 0.0
    protected_ip: str | None = None
    created_by: str | None = None
    permanent: bool = False

    def to_dict(self, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        active = self.status in _ACTIVE_STATES
        if self.permanent:
            expires, remaining = None, None
        else:
            expires = self.expires_at
            remaining = max(0.0, self.expires_at - now) if active else 0.0
        return {
            "block_id": self.block_id,
            "ip": self.ip,
            "reason": self.reason,
            "incident_id": self.incident_id,
            "attack_type": self.attack_type,
            "created_at": self.created_at,
            "blocked_at": self.created_at,
            "expires_at": expires,
            "permanent": self.permanent,
            "status": self.status.value,
            "mode": self.mode,
            "detail": self.detail,
            "updated_at": self.updated_at,
            "duration_seconds": 0.0 if self.permanent else self.duration_seconds,
            "active": active,
            "remaining_seconds": remaining,
            "rule_name": rule_name(self.ip),
            "protected_ip": self.protected_ip,
            "created_by": self.created_by,
        }


@dataclass
class BlockResult:
    status: FirewallStatus
    ip: str
    detail: str = ""
    expires_at: float | None = None
    new: bool = False
    block_id: str | None = None
    mode: str = MODE_DRY_RUN
    permanent: bool = False
    blocked_at: float | None = None
    # An existing block was changed in place (temporary -> permanent).
    upgraded: bool = False

    @property
    def applied(self) -> bool:
        """The IP is (or will be, or would be in dry_run) blocked."""
        return self.status in _ACTIVE_STATES

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "ip": self.ip,
            "detail": self.detail,
            "expires_at": self.expires_at,
            "new": self.new,
            "block_id": self.block_id,
            "mode": self.mode,
            "permanent": self.permanent,
            "blocked_at": self.blocked_at,
            "upgraded": self.upgraded,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def rule_name(ip: str) -> str:
    return f"{RULE_PREFIX}{ip}"


def canonical_ip(value) -> str | None:
    """Canonical text of a plain IP address, or None.

    Rejects IPv6 zone ids (``fe80::1%eth0``): ipaddress accepts them and
    keeps the suffix, which would reach netsh arguments and defeat the
    protected-IP comparison. IPv4-mapped IPv6 addresses become IPv4.
    """
    text = str(value if value is not None else "").strip()
    if not text or "%" in text or len(text) > 45:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def _canonical_set(values) -> set[str]:
    """Canonical IPs from a provider (zone ids stripped for comparison only)."""
    out = set()
    for value in values or ():
        ip = canonical_ip(str(value).split("%", 1)[0])
        if ip:
            out.add(ip)
    return out


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


def _normalise_mode(value: str | None) -> str:
    mode = (value or MODE_DRY_RUN).strip().lower().replace("-", "_")
    if mode not in _MODES:
        logger.warning("Unknown IDPS_FIREWALL_MODE=%r; using %s", value, MODE_DRY_RUN)
        return MODE_DRY_RUN
    return mode


def parse_allowlist(value: str | None) -> list[ipaddress._BaseNetwork]:
    networks = []
    for item in (value or "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid IDPS_FIREWALL_ALLOWLIST entry %r", item)
    return networks


def is_process_elevated() -> bool:
    """True when running as Administrator (Windows) or root (elsewhere)."""
    try:
        if sys.platform == "win32":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def run_command(args: list[str], timeout: float = 15.0) -> tuple[bool, str, str]:
    """Run a command without a shell; returns (success, stdout, stderr)."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return result.returncode == 0, result.stdout or "", result.stderr or ""
    except subprocess.TimeoutExpired:
        logger.error("Command timed out: %s", args[:5])
        return False, "", "timeout"
    except Exception as exc:  # never propagate into callers
        logger.exception("Command failed: %s", args[:5])
        return False, "", str(exc)


_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
# "   Default Gateway . . . . . . . . . : 192.168.1.1" (label, dot leaders, colon)
_IPCONFIG_LABEL = re.compile(r"^\s*(?P<label>[A-Za-z][^.:]*?)\s*(?:\.\s*)+:\s?(?P<value>.*)$")
_LISTED = ("default gateway", "dns servers")


def _addresses_in(text: str) -> list[str]:
    found = []
    for token in re.split(r"[\s,]+", text or ""):
        token = token.split("%")[0].strip("()")
        if not token:
            continue
        with contextlib.suppress(ValueError):
            found.append(str(ipaddress.ip_address(token)))
    return found


def parse_ipconfig(text: str) -> set[str]:
    """Default gateways, DNS servers and subnet broadcasts from ``ipconfig /all``."""
    found: set[str] = set()
    current = None
    address = None
    for raw in (text or "").splitlines():
        match = _IPCONFIG_LABEL.match(raw)
        if match:
            current = match.group("label").strip().lower()
            value = match.group("value")
        elif raw.startswith(" ") and raw.strip() and current in _LISTED:
            value = raw  # continuation line of a multi-valued field
        else:
            if not raw.strip():
                address = None
            current = None
            continue
        if current in _LISTED:
            found.update(_addresses_in(value))
        elif current.startswith("ipv4 address"):
            ips = _IPV4.findall(value)
            address = ips[0] if ips else None
        elif current == "subnet mask" and address:
            ips = _IPV4.findall(value)
            if ips:
                with contextlib.suppress(ValueError):
                    net = ipaddress.ip_network(f"{address}/{ips[0]}", strict=False)
                    if net.prefixlen < 31:
                        found.add(str(net.broadcast_address))
            address = None
    return found


def discover_system_ips(runner: Callable[[list[str]], tuple[bool, str, str]] = run_command) -> set[str]:
    """Gateways, DNS servers and subnet broadcasts of this machine (read-only)."""
    if sys.platform != "win32":
        return set()
    ok, stdout, _ = runner(["ipconfig", "/all"])
    return parse_ipconfig(stdout) if ok or stdout else set()


def parse_rule_output(text: str) -> list[dict[str, str]]:
    """Parse ``netsh advfirewall firewall show rule`` output into rule dicts."""
    rules: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw in (text or "").splitlines():
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "rule name":
            current = {"rule name": value}
            rules.append(current)
        elif current is not None and key:
            current[key] = value
    return rules


def rule_matches(text: str, ip: str) -> tuple[bool, str]:
    """(ok, problem) for a CHIPI inbound block rule on ``ip``.

    English netsh output is parsed field by field. On a non-English Windows
    the labels are localised; then the rule is accepted when the exact rule
    name and the remote IP both appear (``show rule`` already succeeded).
    """
    parsed = parse_rule_output(text)
    rules = [r for r in parsed if r.get("rule name", "").lower() == rule_name(ip).lower()]
    if not rules:
        lowered = (text or "").lower()
        if not parsed and rule_name(ip).lower() in lowered and ip.lower() in lowered:
            return True, ""
        return False, "rule not found"
    problems = []
    for rule in rules:
        remote = {part.strip().split("/")[0].lower() for part in rule.get("remoteip", "").split(",")}
        checks = {
            "enabled": rule.get("enabled", "").lower() == "yes",
            "action": rule.get("action", "").lower() == "block",
            "direction": rule.get("direction", "").lower() == "in",
            "remote ip": ip.lower() in remote,
        }
        bad = [name for name, ok in checks.items() if not ok]
        if not bad:
            return True, ""
        problems.append(", ".join(bad))
    return False, "rule mismatch: " + "; ".join(problems)


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------
class FirewallManager:
    def __init__(
        self,
        *,
        mode: str | None = None,
        db_path: str | None = None,
        max_rules: int | None = None,
        allowlist: str | Iterable[str] | None = None,
        cleanup_on_exit: bool | None = None,
        keep_permanent_on_exit: bool | None = None,
        max_permanent: int | None = None,
        runner: Callable[[list[str]], tuple[bool, str, str]] | None = None,
        is_elevated: Callable[[], bool] | None = None,
        local_ips: Callable[[], Iterable[str]] | None = None,
        protected_ips: Callable[[], Iterable[str]] | None = None,
        system_ips: Callable[[], Iterable[str]] | None = None,
        clock: Callable[[], float] = time.time,
        queue_size: int = 256,
        sweep_interval: float = 1.0,
        adopt_orphans: bool = False,
    ):
        self.mode = _normalise_mode(mode if mode is not None else os.getenv("IDPS_FIREWALL_MODE"))
        # Where the mode came from; app.py refines "os-env" into "os-env" vs ".env at <path>".
        if mode is not None:
            self.mode_source = "explicit"
        elif os.getenv("IDPS_FIREWALL_MODE"):
            self.mode_source = "os-env"
        else:
            self.mode_source = "default"
        self.db_path = db_path if db_path is not None else os.getenv("IDPS_FIREWALL_DB", "data/firewall.db")
        self.max_rules = max_rules if max_rules is not None else _env_int("IDPS_FIREWALL_MAX_RULES", 100)
        # Permanent rules never expire: bound them separately so (spoofed or
        # manual) permanent blocks can never fill the whole rule cap.
        self.max_permanent = (max_permanent if max_permanent is not None
                              else _env_int("IDPS_FIREWALL_MAX_PERMANENT", max(1, self.max_rules // 4)))
        if allowlist is None:
            allowlist = os.getenv("IDPS_FIREWALL_ALLOWLIST", "")
        if not isinstance(allowlist, str):
            allowlist = ",".join(allowlist)
        self.allowlist = parse_allowlist(allowlist)
        self.cleanup_on_exit = (
            cleanup_on_exit if cleanup_on_exit is not None
            else _env_bool("IDPS_FIREWALL_CLEANUP_ON_EXIT", False)
        )
        self.keep_permanent_on_exit = (
            keep_permanent_on_exit if keep_permanent_on_exit is not None
            else _env_bool("IDPS_FIREWALL_KEEP_PERMANENT_ON_EXIT", True)
        )
        self._runner = runner or run_command
        self._is_elevated_fn = is_elevated or is_process_elevated
        self._local_ips_fn = local_ips or _default_local_ips
        self._protected_ips_fn = protected_ips
        self._system_ips_fn = system_ips or (lambda: discover_system_ips(self._runner))
        self._clock = clock
        self._sweep_interval = float(sweep_interval)
        # Look for CHIPI_BLOCK_* rules missing from the database at start-up (enforce only).
        self.adopt_orphans = bool(adopt_orphans)

        self._lock = threading.RLock()
        self._start_lock = threading.Lock()
        self._active: dict[str, BlockRecord] = {}
        self._history: list[BlockRecord] = []
        self._dirty: dict[str, BlockRecord] = {}
        self._recent: dict[str, tuple[BlockResult, float]] = {}
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._started = False
        self._elevated: bool | None = None
        self._system_ips: set[str] = set()
        self._system_ips_at = 0.0
        self._system_ips_ready = threading.Event()
        self.last_error: str | None = None
        self.netsh_calls = 0

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self, discover: bool = True) -> None:
        """Load persisted blocks, reconcile, and start the worker (idempotent).

        ``discover`` reads gateways / DNS servers (ipconfig) synchronously; the
        lazy start from block_ip passes False so the packet thread never runs
        ipconfig -- the worker discovers first and re-checks every IP before
        any netsh call.
        """
        with self._start_lock:
            if self._started:
                return
            self._elevated = bool(self._safe_call(self._is_elevated_fn, False))
            if self.mode == MODE_ENFORCE and not self._elevated:
                logger.warning("Firewall mode is enforce but %s: no rule will be created", NOT_ADMIN_REASON)
            if discover and self.mode == MODE_ENFORCE:
                self._refresh_system_ips(force=True)
            self._init_db()
            self._reconcile()
            if self.adopt_orphans and self.mode == MODE_ENFORCE and self._elevated:
                with contextlib.suppress(queue.Full):
                    self._queue.put_nowait(("discover", None))  # CHIPI rules missing from the DB
            self._stop.clear()
            self._worker = threading.Thread(target=self._run, name="firewall-worker", daemon=True)
            self._worker.start()
            self._started = True
            with self._lock:
                active = len(self._active)
        logger.info(
            "Firewall mode=%s (source: %s), elevated=%s, allowlist=%d entries, active_blocks=%d",
            self.mode, self.mode_source, self._elevated, len(self.allowlist), active,
        )

    def _ensure_started(self) -> None:
        if not self._started:
            self.start(discover=False)

    def shutdown(self, timeout: float = 30.0) -> None:
        """Stop the worker; optionally remove every CHIPI rule first."""
        if not self._started:
            return
        if self.cleanup_on_exit and self.mode == MODE_ENFORCE and self._elevated:
            with contextlib.suppress(queue.Full):
                self._queue.put(("cleanup", None), timeout=timeout)
        with contextlib.suppress(queue.Full):
            self._queue.put(("stop", None), timeout=timeout)
        worker = self._worker
        if worker is not None:
            worker.join(timeout)
        self._stop.set()
        self._flush()
        with self._lock:
            self._started = False
            self._worker = None

    def add_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """``callback(record_dict)`` on every asynchronous status change."""
        self._listeners.append(callback)

    def set_mode_source(self, source: str) -> None:
        self.mode_source = str(source)

    def set_protected_ip_provider(self, provider: Callable[[], Iterable[str]]) -> None:
        self._protected_ips_fn = provider

    @property
    def elevated(self) -> bool:
        if self._elevated is None:
            self._elevated = bool(self._safe_call(self._is_elevated_fn, False))
        return self._elevated

    # ------------------------------------------------------------------
    # Safety
    # ------------------------------------------------------------------
    def protected_reason(self, ip: str) -> str | None:
        """Why ``ip`` must never be blocked, or None when it may be."""
        text = canonical_ip(ip)
        if text is None:
            return "invalid IP address"
        addr = ipaddress.ip_address(text)
        if addr.is_unspecified:
            return "unspecified address"
        if addr.is_loopback:
            return "loopback address"
        if addr.is_link_local:
            return "link-local address"
        if addr.is_multicast:
            return "multicast address"
        if addr.version == 4 and (str(addr) == "255.255.255.255" or addr.is_reserved):
            return "broadcast/reserved address"
        if text in _canonical_set(self._safe_call(self._local_ips_fn, set())):
            return "local IP of this machine"
        if self._protected_ips_fn is not None and text in _canonical_set(
            self._safe_call(self._protected_ips_fn, set())
        ):
            return "registered protected endpoint"
        if text in self._system_ips:
            return "default gateway / DNS server / broadcast"
        for net in self.allowlist:
            if addr.version == net.version and addr in net:
                return f"allowlisted ({net})"
        return None

    def _refresh_system_ips(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._system_ips_at < SYSTEM_IPS_REFRESH_SECONDS:
            return
        self._system_ips_at = now
        ips = self._safe_call(self._system_ips_fn, None)
        if ips is not None:
            self._system_ips = _canonical_set(ips)
        self._system_ips_ready.set()

    @staticmethod
    def _safe_call(fn, default):
        try:
            return fn()
        except Exception:
            logger.exception("Firewall helper %s failed", getattr(fn, "__name__", fn))
            return default

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def block_ip(self, ip: str, duration_seconds, reason: str = "",
                 incident_id: str | None = None, attack_type: str | None = None, *,
                 protected_ip: str | None = None, created_by: str | None = None,
                 permanent: bool = False, fallback_seconds: float = 3600.0) -> BlockResult:
        """Block ``ip`` inbound for ``duration_seconds`` (0 or "permanent" = permanent).

        Never raises, never waits on netsh. Permanent blocks go through every
        protection check and the rule cap exactly like temporary ones.
        """
        try:
            permanent = bool(permanent) or is_permanent_duration(duration_seconds)
            if permanent and self._permanent_cap_reached(ip):
                logger.warning("Permanent-rule cap %d reached: temporary block for %s", self.max_permanent, ip)
                reason = f"{reason} [permanent cap {self.max_permanent} reached: temporary block]"
                permanent, duration_seconds = False, fallback_seconds
            return self._block_ip(ip, 0 if permanent else duration_seconds, reason, incident_id, attack_type,
                                  protected_ip, created_by, permanent)
        except Exception as exc:  # firewall errors must never break packet processing
            logger.exception("block_ip failed for %s", ip)
            return BlockResult(FirewallStatus.FAILED, str(ip), detail=f"internal error: {exc}", mode=self.mode)

    def _block_ip(self, ip, duration_seconds, reason, incident_id, attack_type,
                  protected_ip=None, created_by=None, permanent=False) -> BlockResult:
        canonical = canonical_ip(ip)
        if canonical is None:
            return BlockResult(FirewallStatus.FAILED, str(ip)[:64], detail="invalid IP address", mode=self.mode)
        ip = canonical
        if self.mode == MODE_OFF:
            return BlockResult(FirewallStatus.ALERT_ONLY, ip, detail="firewall mode is off", mode=self.mode)
        self._ensure_started()
        now = self._clock()
        with self._lock:
            if ip not in self._active:
                cached = self._recent.get(ip)
                if cached is not None and cached[1] > now:
                    # Same refusal/failure moments ago: no new record, no log spam.
                    return BlockResult(**{**cached[0].__dict__, "new": False})
        protected = self.protected_reason(ip)
        if protected:
            logger.warning("Refusing to block %s: %s", ip, protected)
            return self._remember(BlockResult(FirewallStatus.SKIPPED_PROTECTED, ip, detail=protected,
                                              mode=self.mode, new=True), now)

        duration = 0.0 if permanent else max(1.0, float(duration_seconds or 0))
        expires = PERMANENT_EXPIRES if permanent else now + duration
        with self._lock:
            record = self._active.get(ip)
            if record is not None and self.mode == MODE_ENFORCE and record.mode != MODE_ENFORCE:
                # A record made in another mode (e.g. DRY_RUN before switching to
                # enforce) is never reused: apply the real block to the same record.
                if permanent:
                    record.permanent = True
                return self._upgrade_locked(record, now, expires, duration, reason, incident_id, attack_type)
            if record is not None and permanent and not record.permanent:
                # Escalation of a running block: the same rule now never expires.
                record.permanent = True
                record.expires_at = PERMANENT_EXPIRES
                record.reason = str(reason or record.reason)[:300]
                record.incident_id = incident_id or record.incident_id
                record.updated_at = now
                self._dirty[record.block_id] = record
                result = self._result(record)
                result.upgraded = True
                return result
            if record is not None:
                step_up = not record.permanent and not permanent and duration > record.duration_seconds
                if expires > record.expires_at:
                    record.expires_at = expires
                    record.duration_seconds = max(record.duration_seconds, duration)
                    record.updated_at = now
                    if step_up:  # escalation ladder: a longer step on a running block
                        record.reason = str(reason or record.reason)[:300]
                        record.incident_id = incident_id or record.incident_id
                    self._dirty[record.block_id] = record
                result = self._result(record)
                result.upgraded = step_up and expires >= record.expires_at
                return result
            if len(self._active) >= self.max_rules:
                logger.warning("Firewall rule cap %d reached; not blocking %s", self.max_rules, ip)
                return self._remember(BlockResult(FirewallStatus.CAP_REACHED, ip, new=True,
                                                  detail=f"rule cap {self.max_rules} reached", mode=self.mode), now)
            if self.mode == MODE_ENFORCE and not self.elevated:
                record = self._new_record(ip, reason, incident_id, attack_type, now, expires, duration,
                                          FirewallStatus.FAILED, NOT_ADMIN_REASON, protected_ip, created_by)
                record.permanent = bool(permanent)
                self._finish(record)
                self.last_error = NOT_ADMIN_REASON
                return self._remember(self._result(record, new=True), now)
            status = FirewallStatus.DRY_RUN if self.mode == MODE_DRY_RUN else FirewallStatus.PENDING
            detail = "dry run: would block inbound traffic" if status is FirewallStatus.DRY_RUN else "queued"
            record = self._new_record(ip, reason, incident_id, attack_type, now, expires, duration, status, detail,
                                      protected_ip, created_by)
            record.permanent = bool(permanent)
            if status is FirewallStatus.PENDING:
                try:
                    self._queue.put_nowait(("block", ip))
                except queue.Full:
                    record.status = FirewallStatus.FAILED
                    record.detail = "firewall worker queue full"
                    self._finish(record)
                    return self._remember(self._result(record, new=True), now)
            self._active[ip] = record
            return self._result(record, new=True)

    def _upgrade_locked(self, record, now, expires, duration, reason, incident_id, attack_type) -> BlockResult:
        """Turn an active record from another mode into a real (enforce) block."""
        previous = record.mode
        record.mode = MODE_ENFORCE
        record.expires_at = max(record.expires_at, expires)
        record.duration_seconds = max(record.duration_seconds, duration)
        record.updated_at = now
        if reason:
            record.reason = str(reason)[:300]
        record.incident_id = incident_id or record.incident_id
        record.attack_type = attack_type or record.attack_type
        if not self.elevated:
            record.status, record.detail = FirewallStatus.FAILED, NOT_ADMIN_REASON
            self._finish(record)
            self.last_error = NOT_ADMIN_REASON
            return self._remember(self._result(record, new=True), now)
        record.status = FirewallStatus.PENDING
        record.detail = f"upgraded from {previous} record: queued"
        try:
            self._queue.put_nowait(("block", record.ip))
        except queue.Full:
            record.status, record.detail = FirewallStatus.FAILED, "firewall worker queue full"
            self._finish(record)
            return self._remember(self._result(record, new=True), now)
        self._dirty[record.block_id] = record
        logger.info("Upgrading %s block for %s to a real firewall rule", previous, record.ip)
        result = self._result(record, new=True)
        result.upgraded = True  # same offence, now enforced
        return result

    def unblock_ip(self, ip: str) -> BlockResult:
        canonical = canonical_ip(ip)
        if canonical is None:
            return BlockResult(FirewallStatus.FAILED, str(ip)[:64], detail="invalid IP address", mode=self.mode)
        ip = canonical
        finished = None
        with self._lock:
            self._recent.pop(ip, None)
            record = self._active.get(ip)
            if record is None:
                return BlockResult(FirewallStatus.FAILED, ip, detail="no active block for this IP", mode=self.mode)
            if record.mode != MODE_ENFORCE or record.status is FirewallStatus.DRY_RUN:
                self._active.pop(ip, None)
                record.status = FirewallStatus.UNBLOCKED
                record.detail = "unblocked manually"
                record.updated_at = self._clock()
                self._finish(record)
                finished = record
        if finished is not None:
            self._notify(finished)  # outside the lock
            return self._result(finished)
        with self._lock:
            record = self._active.get(ip)
            if record is None:
                return BlockResult(FirewallStatus.FAILED, ip, detail="no active block for this IP", mode=self.mode)
            if not self.elevated or self.mode != MODE_ENFORCE:
                return BlockResult(FirewallStatus.FAILED, ip, detail=NOT_ADMIN_REASON if not self.elevated
                                   else f"firewall mode is {self.mode}; rule cannot be removed",
                                   block_id=record.block_id, mode=record.mode)
            self._ensure_started()
            try:
                self._queue.put_nowait(("unblock", ip))
            except queue.Full:
                return BlockResult(FirewallStatus.FAILED, ip, detail="firewall worker queue full", mode=record.mode)
            record.pending_unblock = True
            return BlockResult(FirewallStatus.PENDING, ip, detail="removal queued", block_id=record.block_id,
                               expires_at=None if record.permanent else record.expires_at, mode=record.mode,
                               permanent=record.permanent, blocked_at=record.created_at)

    def list_blocks(self, include_history: bool = True) -> list[dict[str, Any]]:
        now = self._clock()
        with self._lock:
            items = list(self._active.values())
            if include_history:
                items += self._history
            items = sorted(items, key=lambda r: r.updated_at or r.created_at, reverse=True)
            return [r.to_dict(now) for r in items]

    def _permanent_cap_reached(self, ip: str) -> bool:
        with self._lock:
            record = self._active.get(canonical_ip(ip) or ip)
            if record is not None and record.permanent:
                return False  # already permanent: nothing new
            return sum(1 for r in self._active.values() if r.permanent) >= self.max_permanent

    def permanent_count(self, created_by: str | None = None) -> int:
        with self._lock:
            return sum(1 for r in self._active.values()
                       if r.permanent and (created_by is None or r.created_by == str(created_by)))

    def is_active(self, ip: str | None) -> bool:
        """True while ``ip`` holds an active (or pending / dry-run) block."""
        if not ip:
            return False
        with self._lock:
            return ip in self._active

    def status_for(self, ip: str | None) -> str | None:
        """Read-only: the state of ``ip``'s current block, or None when it has none.

        "PERMANENT" for an active permanent real (BLOCKED) block; otherwise the
        record's status (BLOCKED, PENDING, DRY_RUN, ...). A block past its expiry
        that the sweeper has not closed yet reads as EXPIRED, one being removed
        as UNBLOCKED.
        """
        canonical = canonical_ip(ip) if ip else None
        if canonical is None:
            return None
        now = self._clock()
        with self._lock:
            record = self._active.get(canonical)
            if record is None:
                return None
            if record.pending_unblock:
                return FirewallStatus.UNBLOCKED.value
            if not record.permanent and record.expires_at <= now:
                return FirewallStatus.EXPIRED.value
            if record.permanent and record.status is FirewallStatus.BLOCKED:
                return "PERMANENT"
            return record.status.value

    def active_block(self, ip: str | None) -> dict[str, Any] | None:
        """Read-only copy of ``ip``'s active block record, if any."""
        canonical = canonical_ip(ip) if ip else None
        with self._lock:
            record = self._active.get(canonical) if canonical else None
            return record.to_dict(self._clock()) if record is not None else None

    def active_ips(self) -> set[str]:
        with self._lock:
            return set(self._active)

    def status(self) -> dict[str, Any]:
        with self._lock:
            active = len(self._active)
        return {
            "mode": self.mode,
            "mode_source": self.mode_source,
            "elevated": self.elevated,
            "active_rules": active,
            "cap": self.max_rules,
            "cleanup_on_exit": self.cleanup_on_exit,
            "keep_permanent_on_exit": self.keep_permanent_on_exit,
            "max_permanent": self.max_permanent,
            "active_permanent": sum(1 for r in list(self._active.values()) if r.permanent),
            "allowlist": [str(n) for n in self.allowlist],
            "queue_depth": self._queue.qsize(),
            "worker_alive": bool(self._worker and self._worker.is_alive()),
            "warning": NOT_ADMIN_REASON if self.mode == MODE_ENFORCE and not self.elevated else None,
            "last_error": self.last_error,
        }

    # ------------------------------------------------------------------
    # Records
    # ------------------------------------------------------------------
    def _new_record(self, ip, reason, incident_id, attack_type, now, expires, duration, status, detail,
                    protected_ip=None, created_by=None):
        record = BlockRecord(
            block_id=f"FW-{uuid.uuid4().hex[:12].upper()}", ip=ip, reason=str(reason or "")[:300],
            incident_id=incident_id, attack_type=attack_type, created_at=now, expires_at=expires,
            status=status, mode=self.mode, detail=detail, updated_at=now, duration_seconds=duration,
            protected_ip=protected_ip, created_by=str(created_by) if created_by is not None else None,
        )
        self._dirty[record.block_id] = record
        return record

    def _finish(self, record: BlockRecord) -> None:
        """Move a record out of the active set into the bounded history."""
        with self._lock:
            if self._active.get(record.ip) is record:
                self._active.pop(record.ip, None)
            self._history.insert(0, record)
            del self._history[HISTORY_LIMIT:]
            self._dirty[record.block_id] = record

    def _remember(self, result: BlockResult, now: float) -> BlockResult:
        """Cache a refusal/failure for RECENT_OUTCOME_SECONDS (bounded)."""
        with self._lock:
            self._recent[result.ip] = (result, now + RECENT_OUTCOME_SECONDS)
            if len(self._recent) > 4096:
                for key in list(self._recent)[:1024]:
                    self._recent.pop(key, None)
        return result

    @staticmethod
    def _result(record: BlockRecord, new: bool = False) -> BlockResult:
        return BlockResult(record.status, record.ip, detail=record.detail or "",
                           expires_at=None if record.permanent else record.expires_at,
                           new=new, block_id=record.block_id, mode=record.mode,
                           permanent=record.permanent, blocked_at=record.created_at)

    def _notify(self, record: BlockRecord) -> None:
        payload = record.to_dict(self._clock())
        for callback in list(self._listeners):
            try:
                callback(payload)
            except Exception:
                logger.exception("Firewall listener failed")

    # ------------------------------------------------------------------
    # Worker (the only thread that runs netsh)
    # ------------------------------------------------------------------
    def _run(self) -> None:
        if self.mode == MODE_ENFORCE and not self._system_ips_ready.is_set():
            self._refresh_system_ips(force=True)
        next_sweep = 0.0
        while not self._stop.is_set():
            try:
                job = self._queue.get(timeout=self._sweep_interval)
            except queue.Empty:
                job = None
            try:
                if job is not None:
                    kind, arg = job
                    if kind == "stop":
                        break
                    self._handle(kind, arg)
                if time.monotonic() >= next_sweep:
                    next_sweep = time.monotonic() + self._sweep_interval
                    self._sweep()
                    self._refresh_system_ips()
                self._flush()
            except Exception:
                logger.exception("Firewall worker iteration failed")
        self._flush()

    def _netsh(self, *args: str) -> tuple[bool, str, str]:
        self.netsh_calls += 1
        return self._runner(["netsh", "advfirewall", "firewall", *args])

    def _add_and_verify(self, ip: str) -> tuple[bool, str]:
        name = rule_name(ip)
        self._netsh("delete", "rule", f"name={name}")  # dedup: never two rules per IP
        ok, _, err = self._netsh(
            "add", "rule", f"name={name}", "dir=in", "action=block",
            f"remoteip={ip}", "enable=yes", "profile=any",
        )
        if not ok:
            return False, f"netsh add failed: {(err or '').strip()[:200] or 'unknown error'}"
        ok, out, err = self._netsh("show", "rule", f"name={name}")
        if not ok:
            return False, f"verification failed: {(err or out or '').strip()[:200]}"
        matched, problem = rule_matches(out, ip)
        if not matched:
            self._netsh("delete", "rule", f"name={name}")
            return False, f"verification failed: {problem}"
        return True, ""

    _ORPHAN_RE = re.compile(re.escape(RULE_PREFIX) + r"([0-9A-Fa-f:.]+)")

    def _adopt_orphan_rules(self) -> int:
        """CHIPI_BLOCK_* rules present in Windows Firewall but unknown to the database
        (e.g. after deleting firewall.db) become visible PERMANENT records, so the
        operator can see and unblock them; one on a now-protected IP is removed.
        The rule-name regex works on localised netsh output too."""
        ok, out, err = self._netsh("show", "rule", "name=all", "dir=in")
        if not ok:
            logger.debug("Orphan rule discovery skipped: %s", (err or out or "").strip()[:200])
            return 0
        adopted = 0
        now = self._clock()
        for raw in dict.fromkeys(self._ORPHAN_RE.findall(out or "")):
            ip = canonical_ip(raw)
            if ip is None or rule_name(ip) != f"{RULE_PREFIX}{raw}":
                continue
            with self._lock:
                known = ip in self._active
            if known:
                continue
            protected = self.protected_reason(ip)
            if protected:
                self._netsh("delete", "rule", f"name={rule_name(ip)}")
                logger.warning("Removed orphan rule %s: %s", rule_name(ip), protected)
                continue
            with self._lock:
                if ip in self._active:  # blocked meanwhile by the policy: keep that record
                    continue
                record = self._new_record(
                    ip, "Found in Windows Firewall but not in firewall.db (adopted)", None, None, now,
                    PERMANENT_EXPIRES, 0.0, FirewallStatus.BLOCKED, "existing rule adopted at start-up")
                record.permanent = True
                self._active[ip] = record
            adopted += 1
            self._notify(record)
        if adopted:
            logger.warning("Adopted %d CHIPI rule(s) that were not in %s; unblock them on the Firewall page "
                           "if they are not wanted", adopted, self.db_path)
        return adopted

    def _handle(self, kind: str, ip: str | None) -> None:
        if kind == "cleanup":
            self._cleanup_all()
            return
        if kind == "discover":
            self._adopt_orphan_rules()
            return
        with self._lock:
            record = self._active.get(ip) if ip else None
        if record is None:
            return
        if kind == "block":
            if record.status is not FirewallStatus.PENDING:
                return
            # Re-check: gateway/DNS discovery may have completed after the request.
            protected = self.protected_reason(ip)
            if protected:
                record.status, record.detail = FirewallStatus.SKIPPED_PROTECTED, protected
            elif not self.elevated:
                record.status, record.detail = FirewallStatus.FAILED, NOT_ADMIN_REASON
            else:
                ok, problem = self._add_and_verify(ip)
                if ok:
                    record.status, record.detail = FirewallStatus.BLOCKED, "inbound rule verified"
                else:
                    record.status, record.detail = FirewallStatus.FAILED, problem
                    self.last_error = problem
            record.updated_at = self._clock()
            if record.status is not FirewallStatus.BLOCKED:
                self._finish(record)
                # Same IP again within RECENT_OUTCOME_SECONDS reuses this result:
                # a failing netsh is not retried for every attack packet.
                self._remember(self._result(record), record.updated_at)
            else:
                with self._lock:
                    self._dirty[record.block_id] = record
            self._notify(record)
        elif kind == "unblock":
            self._remove(record, FirewallStatus.UNBLOCKED, "unblocked manually")
        elif kind == "ensure":
            if self.protected_reason(ip):
                record.expires_at = self._clock()  # protected now: remove it on the next sweep
                return
            ok, out, _ = self._netsh("show", "rule", f"name={rule_name(ip)}")
            if not (ok and rule_matches(out, ip)[0]):
                ok, problem = self._add_and_verify(ip)
                record.status = FirewallStatus.BLOCKED if ok else FirewallStatus.FAILED
                record.detail = "rule re-created after restart" if ok else problem
                record.updated_at = self._clock()
                if not ok:
                    self._finish(record)
                    self._remember(self._result(record), record.updated_at)
                with self._lock:
                    self._dirty[record.block_id] = record
                self._notify(record)

    def _remove(self, record: BlockRecord, final: FirewallStatus, detail: str) -> bool:
        """Delete the Windows rule (enforce records) and finish the record."""
        if record.mode == MODE_ENFORCE and record.status in (FirewallStatus.BLOCKED, FirewallStatus.PENDING):
            if self.mode != MODE_ENFORCE or not self.elevated:
                note = "rule kept: removal needs enforce mode and Administrator"
                if record.detail != note:
                    record.detail = note
                    with self._lock:
                        self._dirty[record.block_id] = record
                return False
            ok, out, err = self._netsh("delete", "rule", f"name={rule_name(record.ip)}")
            # A failed delete is fine when the rule is gone (exit code of show,
            # not its localised text, decides).
            if not ok and self._netsh("show", "rule", f"name={rule_name(record.ip)}")[0]:
                problem = f"rule removal failed: {(err or out).strip()[:200]}"
                record.retry_at = self._clock() + REMOVAL_RETRY_SECONDS
                record.pending_unblock = False
                self.last_error = problem
                if record.detail != problem:
                    record.detail = problem
                    with self._lock:
                        self._dirty[record.block_id] = record
                    self._notify(record)
                return False
        record.status = final
        record.detail = detail
        record.updated_at = self._clock()
        record.pending_unblock = False
        self._finish(record)
        self._notify(record)
        return True

    def _sweep(self) -> None:
        now = self._clock()
        with self._lock:
            due = [r for r in self._active.values()
                   if not r.permanent and r.expires_at <= now
                   and r.status is not FirewallStatus.PENDING and r.retry_at <= now]
        for record in due:
            self._remove(record, FirewallStatus.EXPIRED, "block expired")

    def _cleanup_all(self) -> None:
        with self._lock:
            records = [r for r in self._active.values() if r.mode == MODE_ENFORCE
                       and not (r.permanent and self.keep_permanent_on_exit)]
        for record in records:
            self._remove(record, FirewallStatus.UNBLOCKED, "removed on clean shutdown")

    # ------------------------------------------------------------------
    # Persistence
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

    def _init_db(self) -> None:
        if not self.db_path:
            return
        try:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS firewall_blocks (
                        block_id TEXT PRIMARY KEY, ip TEXT NOT NULL, reason TEXT,
                        incident_id TEXT, attack_type TEXT, created_at REAL NOT NULL,
                        expires_at REAL NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
                        detail TEXT, updated_at REAL, duration_seconds REAL,
                        protected_ip TEXT, created_by TEXT, permanent INTEGER NOT NULL DEFAULT 0)"""
                )
                columns = {row[1] for row in conn.execute("PRAGMA table_info(firewall_blocks)")}
                for column in ("protected_ip", "created_by"):
                    if column not in columns:
                        conn.execute(f"ALTER TABLE firewall_blocks ADD COLUMN {column} TEXT")
                if "permanent" not in columns:  # databases from before task 3: default 0
                    conn.execute("ALTER TABLE firewall_blocks ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_fw_status ON firewall_blocks(status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_fw_updated ON firewall_blocks(updated_at)")
                cutoff = self._clock() - RETENTION_DAYS * 86400
                conn.execute(
                    "DELETE FROM firewall_blocks WHERE status NOT IN (?,?,?) AND COALESCE(updated_at, created_at) < ?",
                    (*[s.value for s in _ACTIVE_STATES], cutoff),
                )
        except (sqlite3.Error, OSError):
            logger.exception("Firewall block persistence unavailable at %s; in-memory only", self.db_path)
            self.db_path = None

    def _flush(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            pending = list(self._dirty.values())
            rows = [
                (r.block_id, r.ip, r.reason, r.incident_id, r.attack_type, r.created_at, r.expires_at,
                 r.status.value, r.mode, r.detail, r.updated_at, r.duration_seconds, r.protected_ip, r.created_by,
                 int(bool(r.permanent)))
                for r in self._dirty.values()
            ]
            self._dirty = {}
        if not self.db_path:
            return
        try:
            with self._connect() as conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO firewall_blocks (block_id, ip, reason, incident_id, attack_type, "
                    "created_at, expires_at, status, mode, detail, updated_at, duration_seconds, "
                    "protected_ip, created_by, permanent) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    rows,
                )
        except sqlite3.Error:
            logger.exception("Failed to persist %d firewall block record(s)", len(rows))
            with self._lock:
                for record in pending:
                    self._dirty.setdefault(record.block_id, record)

    def _reconcile(self) -> None:
        """Restore persisted blocks; expired ones are removed by the first sweep."""
        if not self.db_path:
            return
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM firewall_blocks ORDER BY COALESCE(updated_at, created_at) DESC LIMIT ?",
                    (HISTORY_LIMIT + self.max_rules * 2,),
                ).fetchall()
        except sqlite3.Error:
            logger.exception("Failed to load persisted firewall blocks")
            return
        restored = 0
        with self._lock:
            for row in rows:
                data = dict(row)
                try:
                    status = FirewallStatus(data["status"])
                except ValueError:
                    continue
                record = BlockRecord(
                    block_id=data["block_id"], ip=data["ip"], reason=data["reason"] or "",
                    incident_id=data["incident_id"], attack_type=data["attack_type"],
                    created_at=data["created_at"], expires_at=data["expires_at"], status=status,
                    mode=data["mode"], detail=data["detail"], updated_at=data["updated_at"] or data["created_at"],
                    duration_seconds=data["duration_seconds"] or 0.0,
                    protected_ip=data.get("protected_ip"), created_by=data.get("created_by"),
                    permanent=bool(data.get("permanent")),
                )
                if status in _ACTIVE_STATES and canonical_ip(record.ip) != record.ip:
                    logger.warning("Ignoring persisted block with invalid IP %r", record.ip[:64])
                    continue
                if status in _ACTIVE_STATES and record.ip in self._active:
                    record.status = FirewallStatus.EXPIRED  # duplicate row for the same IP
                    record.detail = "duplicate record superseded"
                    self._dirty[record.block_id] = record
                    continue
                if (status is FirewallStatus.DRY_RUN and self.mode == MODE_ENFORCE
                        and record.mode != MODE_ENFORCE):
                    # Switched to enforce: a dry-run block still in its window is
                    # applied for real (the worker re-checks protection and
                    # elevation); an expired one is closed.
                    if record.expires_at <= self._clock():
                        record.status = FirewallStatus.EXPIRED
                        record.detail = "dry-run block closed on switch to enforce"
                        self._dirty[record.block_id] = record
                        if len(self._history) < HISTORY_LIMIT:
                            self._history.append(record)
                        continue
                    record.mode = MODE_ENFORCE
                    record.status = FirewallStatus.PENDING
                    record.detail = "dry-run block re-applied in enforce mode: queued"
                    self._dirty[record.block_id] = record
                    self._active[record.ip] = record
                    restored += 1
                    with contextlib.suppress(queue.Full):
                        self._queue.put_nowait(("block", record.ip))
                    continue
                if status in _ACTIVE_STATES and record.ip not in self._active:
                    if status is FirewallStatus.PENDING:
                        record.status = FirewallStatus.BLOCKED  # may exist; "ensure" verifies it
                    self._active[record.ip] = record
                    restored += 1
                    if (record.mode == MODE_ENFORCE and self.mode == MODE_ENFORCE and self.elevated
                            and record.expires_at > self._clock()):
                        with contextlib.suppress(queue.Full):
                            self._queue.put_nowait(("ensure", record.ip))
                elif status not in _ACTIVE_STATES and len(self._history) < HISTORY_LIMIT:
                    self._history.append(record)
        if restored:
            logger.info("Restored %d firewall block(s) from %s", restored, self.db_path)


def _default_local_ips() -> set[str]:
    from network_identity import get_local_ips_cached

    return get_local_ips_cached()


firewall_manager = FirewallManager(adopt_orphans=True)


# ---------------------------------------------------------------------------
# Module-level API
# ---------------------------------------------------------------------------
def block_ip(ip: str, duration_seconds: float, reason: str = "", incident_id: str | None = None,
             attack_type: str | None = None, **kwargs) -> BlockResult:
    return firewall_manager.block_ip(ip, duration_seconds, reason, incident_id, attack_type, **kwargs)


def unblock_ip(ip: str) -> BlockResult:
    return firewall_manager.unblock_ip(ip)


def list_blocks() -> list[dict[str, Any]]:
    return firewall_manager.list_blocks()


def status() -> dict[str, Any]:
    return firewall_manager.status()


def execute(policy) -> bool:
    """Compatibility wrapper: block ``policy.src_ip`` for BLOCK/TEMP_BLOCK.

    Returns True only when an inbound rule for the attacker is verified
    (BLOCKED). The real rule work is asynchronous in enforce mode, so new
    callers should use ``block_ip`` and its status instead.
    """
    if getattr(policy, "action", None) not in (PolicyActionType.BLOCK, PolicyActionType.TEMP_BLOCK):
        return False
    ip = getattr(policy, "src_ip", None)
    if not ip:
        logger.warning("Cannot create firewall block: policy has no attacker (source) IP")
        return False
    result = block_ip(
        ip, getattr(policy, "duration_seconds", 0) or 0, getattr(policy, "reason", ""),
        getattr(policy, "incident_id", None), getattr(policy, "attack_type", None),
    )
    return result.status is FirewallStatus.BLOCKED


def remove_block(src_ip: str, dst_ip: str | None = None) -> bool:
    """Compatibility wrapper for the old (src, dst) API: unblocks ``src_ip``."""
    return unblock_ip(src_ip).status in (FirewallStatus.UNBLOCKED, FirewallStatus.PENDING)
