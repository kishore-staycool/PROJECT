"""Flask dashboard, authentication APIs, and IDPS orchestration entry point.

This is the final corrected app.py that:
  - Uses user_id consistently from auth_store.resolve_session().
  - Registers protected endpoints per authenticated user.
  - Gates packet processing on registered protected endpoints BEFORE detection.
  - Treats legitimate responses to locally-initiated flows as NORMAL.
  - Filters all dashboard data by the logged-in user's protected IPs.
"""

from __future__ import annotations

import ipaddress
import logging
import logging.handlers
import os
import sqlite3
import sys
import threading
import time
from collections import OrderedDict
from enum import Enum
from functools import wraps
from types import SimpleNamespace

from dotenv import dotenv_values, find_dotenv, load_dotenv

# BUG FIX: this MUST run before any of this project's own modules are imported
# below. Several of them (detect.py's DOS_PPS_FLOOR/DOS_MIN_PACKETS/etc.,
# risk_engine.py's thresholds, and others) read os.environ at MODULE IMPORT
# TIME to set their top-level constants. load_dotenv() was previously called
# at the bottom of this import block (after `import detect`, `import
# risk_engine`, etc. had already executed and already locked in their
# defaults) -- so every IDPS_* value in .env was silently ignored by those
# modules no matter what the file said or how many times the process was
# restarted. Moving this call to the top, before any project import, is the
# only way .env actually reaches them.
_ENV_BEFORE_DOTENV = frozenset(os.environ)
DOTENV_PATH = find_dotenv(usecwd=True) or None
load_dotenv(DOTENV_PATH)

# Task 4 / Problem 7: the exe ships no .env. Without a configured secret, a
# local config with a fresh random IDPS_FLASK_SECRET is created once (next to
# the exe) and loaded; it never overrides anything already set.
import first_run  # noqa: E402  (standard library only)

LOCAL_CONFIG_PATH = None
_ENV_FROM_LOCAL: frozenset = frozenset()
if not os.getenv("IDPS_FLASK_SECRET", "").strip():
    try:
        first_run.ensure_runtime_folders()
        LOCAL_CONFIG_PATH = first_run.ensure_local_config()
        # fills only missing or EMPTY values (a .env copied from .env.example has
        # "IDPS_FLASK_SECRET=", which load_dotenv would not override)
        # only the session secret is ever taken from it: a planted file must not be
        # able to set other options (model paths, admin e-mails, allowed hosts)
        _filled = [key for key, value in dotenv_values(LOCAL_CONFIG_PATH).items()
                   if key == "IDPS_FLASK_SECRET" and value and not os.getenv(key, "").strip()]
        for _key in _filled:
            os.environ[_key] = dotenv_values(LOCAL_CONFIG_PATH)[_key]
        _ENV_FROM_LOCAL = frozenset(_filled)
    except OSError:
        LOCAL_CONFIG_PATH = None  # read-only folder: create_app() falls back to a per-process secret


def setting_source(name: str) -> str:
    """Where a setting came from: os-env, '.env at <path>' or default."""
    if name in _ENV_FROM_LOCAL and LOCAL_CONFIG_PATH:  # filled in for an unset or empty value
        return f"local config at {LOCAL_CONFIG_PATH}"
    if name in _ENV_BEFORE_DOTENV:
        return "os-env"
    if name in os.environ and DOTENV_PATH:
        return f".env at {DOTENV_PATH}"
    return "default"


def unloaded_dotenv_files() -> list[str]:
    """.env files in the working directory or next to the app that were NOT loaded."""
    app_dir = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
    loaded = os.path.normcase(os.path.abspath(DOTENV_PATH)) if DOTENV_PATH else None
    found = []
    for folder in dict.fromkeys((os.getcwd(), app_dir)):
        candidate = os.path.join(folder, ".env")
        if os.path.isfile(candidate) and os.path.normcase(os.path.abspath(candidate)) != loaded:
            found.append(candidate)
    return found

from flask import Flask, g, jsonify, render_template, request, session

import secret_store
from auth_service import EMAIL_TAKEN, AuthStore, validate_email
from mail_settings import MailSettings
import email_verification
from email_verification import (
    send_resend_verification_email,
    send_verification_email,
    verification_email_configured,
)
from dashboard_state import (
    get_dashboard_snapshot,
    get_live_traffic,
    get_risk_history,
    get_risk_timeseries,
    RISK_RANGES,
    record_firewall_marker,
    record_block,
    record_detection,
    record_incident as record_dashboard_incident,
    record_live_traffic,
    record_policy,
    record_reconnaissance,
    record_risk_entry,
)
from event_bus import event_bus
from incident_manager import incident_manager
from notification_service import AsyncAlertDispatcher, IncidentEmailNotifier
from sniffer import PacketSniffer
from interface_selection import select_interface
from network_identity import get_interfaces, get_local_ips, get_local_ips_cached, is_local_ip
from runtime_config import ignored_settings, load_config
from runtime_observer_api import create_runtime_observer_blueprint
from settings_api import create_settings_blueprint
from capture_session_api import create_capture_session_blueprint

import detect
import model_integrity
import risk_engine
from policy_engine import PolicyActionType, policy_engine
from firewall import FirewallStatus, canonical_ip, firewall_manager
from asset_inventory import asset_inventory
from protected_endpoint_registry import ProtectedEndpointRegistry
from connection_tracker import connection_tracker
import capture_session
from capture_attribution import CaptureAttributor

logger = logging.getLogger(__name__)
_SEVERITY_TO_RISK_LEVEL = {
    "NORMAL": "NORMAL",
    "SUSPICIOUS": "LOW",
    "HIGH_RISK": "MEDIUM",
    "ATTACK": "HIGH",
}


def _dashboard_severity(detect_severity: str) -> str:
    """Translate detect.py's own severity vocabulary into the
    NORMAL/LOW/MEDIUM/HIGH/CRITICAL buckets the dashboard expects,
    so scan/attack rows stop landing in UNCLASSIFIED."""
    return _SEVERITY_TO_RISK_LEVEL.get(str(detect_severity), "LOW")


# Strength of a policy action; an incident keeps its strongest action.
_POLICY_RANK = {"LOG": 0, "MONITOR": 0, "NOTIFY": 1, "TEMP_BLOCK": 2, "BLOCK": 3}
FIREWALL_ALERT_ONLY = FirewallStatus.ALERT_ONLY.value
DDOS_NOTE = (
    "DDoS sources are blocked one IP at a time (30 min each, subject to the rule cap). "
    "Spoofed source addresses make per-IP blocking only partially effective."
)


def _detection_level_risk(detection):
    """Risk object for detections that never reach risk_engine.assess()
    (reconnaissance and HIGH_RISK): the level comes from detect.py's own
    severity and the score is detect.py's 0-1 fusion score on the 0-100 scale
    used everywhere else. risk_engine itself is not called or changed."""
    level = _dashboard_severity(getattr(detection, "severity", ""))
    try:
        risk_level = risk_engine.RiskLevel(level)
    except ValueError:
        risk_level = risk_engine.RiskLevel.INFO
    return risk_engine.RiskAssessment(
        risk_score=round((getattr(detection, "risk_score", 0.0) or 0.0) * 100.0, 3),
        risk_level=risk_level,
        threat_intel_score=0.0,
        behavior_score=float(getattr(detection, "behavior_score", 0.0) or 0.0),
        asset_criticality="MEDIUM",
        detection_method=getattr(detection, "detection_method", "none") or "none",
        anomaly_score=getattr(detection, "anomaly_score", None),
    )

MODELS_LOADING_MESSAGE = "AI models loading"
_model_warmup_lock = threading.Lock()
_model_warmup_thread: threading.Thread | None = None
_model_warmup_done = threading.Event()


def models_ready() -> bool:
    """True once the background warm-up has finished loading detect.py's models."""
    return _model_warmup_done.is_set()


# P31: detect.py unpickles model files; verify them before the first load.
model_integrity.guard_detect_models(detect)


def warm_up_models_async() -> threading.Thread:
    """Load detect.py's AI + anomaly models once, on a background thread.

    detect.ai_status() loads both models on first call; doing that here keeps
    the (multi-second) TensorFlow import off HTTP request threads.
    """
    global _model_warmup_thread
    with _model_warmup_lock:
        if _model_warmup_thread is None:
            def _run():
                try:
                    status = detect.ai_status()
                    logger.info("AI engine: mode=%s available=%s model=%s error=%s",
                                status.get("ai_mode"), status.get("ai_available"),
                                status.get("model_path"), status.get("ai_error"))
                    import ai_selftest  # task 5: opt-in, IDPS_AI_SELFTEST=true
                    if ai_selftest.enabled():
                        ai_selftest.run(detect)
                except Exception:
                    logger.exception("AI model warm-up failed")
                finally:
                    _model_warmup_done.set()

            _model_warmup_thread = threading.Thread(target=_run, name="model-warmup", daemon=True)
            _model_warmup_thread.start()
        return _model_warmup_thread


auth_store = AuthStore(os.getenv("IDPS_AUTH_DB", "data/idps.db"))
incident_email_notifier = IncidentEmailNotifier(auth_store)
# Incident e-mails are delivered off the packet thread (see AsyncAlertDispatcher).
alert_dispatcher = AsyncAlertDispatcher()


def create_app() -> Flask:
    application = Flask(__name__)

    secret = os.getenv("IDPS_FLASK_SECRET", "").strip()
    if not secret:
        import secrets as _secrets
        secret = _secrets.token_hex(32)
        logger.warning(
            "IDPS_FLASK_SECRET is not set or blank; generated a random session secret for this process. "
            "Sessions will not persist across restarts."
        )

    application.config["SECRET_KEY"] = secret
    application.config["SESSION_COOKIE_HTTPONLY"] = True
    application.config["SESSION_COOKIE_SECURE"] = os.getenv(
        "IDPS_COOKIE_SECURE", "false"
    ).lower() == "true"
    application.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    return application


app = create_app()


@app.errorhandler(500)
def handle_unexpected_error(exc):
    app.logger.exception("Unhandled exception on %s %s", request.method, request.path)
    return jsonify(error="internal server error"), 500


# --- Local-only request guard (DNS rebinding / cross-site requests) ---------
# The dashboard binds to 127.0.0.1. Browsers treat every localhost port as
# "same-site", so the Lax session cookie alone does not stop another local
# web page from sending state-changing requests, and DNS rebinding lets a
# remote page reach 127.0.0.1 under a foreign Host name.
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _hostname(netloc: str) -> str:
    netloc = (netloc or "").strip().lower()
    if netloc.startswith("["):
        return netloc[1:netloc.find("]")] if "]" in netloc else netloc
    return netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc


def _allowed_hosts() -> set[str]:
    extra = {h.strip().lower() for h in os.getenv("IDPS_ALLOWED_HOSTS", "").split(",") if h.strip()}
    return _LOOPBACK_HOSTS | extra


@app.before_request
def enforce_local_requests():
    if _hostname(request.host) not in _allowed_hosts():
        return jsonify(error="host not allowed"), 421
    if request.method not in _SAFE_METHODS:
        origin = request.headers.get("Origin")
        if origin is not None:
            origin_netloc = origin.split("://", 1)[-1].split("/", 1)[0].lower()
            if origin == "null" or origin_netloc != request.host.lower():
                return jsonify(error="cross-origin request rejected"), 403
    return None


# --- Brute-force / mail-bombing limits for the auth endpoints ---------------
class SlidingWindowLimiter:
    """In-memory per-key event counter over a sliding time window."""

    def __init__(self, limit: int, window_seconds: float, max_keys: int = 10_000):
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self._events: dict = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        events = [t for t in self._events.get(key, ()) if now - t < self.window]
        if events:
            self._events[key] = events
        else:
            self._events.pop(key, None)
        return events

    def blocked(self, key) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def record(self, key) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._events) >= self.max_keys and key not in self._events:
                self._events.pop(next(iter(self._events)))
            self._recent(key, now)
            self._events.setdefault(key, []).append(now)

    def reset(self, key) -> None:
        with self._lock:
            self._events.pop(key, None)


login_failures = SlidingWindowLimiter(limit=10, window_seconds=300)
verification_mail_limiter = SlidingWindowLimiter(limit=5, window_seconds=600)


def _too_many(message: str):
    return jsonify(error=message), 429


def json_body(payload) -> dict:
    if request.get_json(silent=True):
        return payload if isinstance(payload, dict) else {}
    return {}


def auth_user(session_token):
    # Looks up the module-global at call time (tests can still swap
    # ``app.auth_store``). The previous ``import app`` here re-executed this
    # whole module on the first request when started as ``python app.py``
    # (module name ``__main__``), creating a second Flask app, runtime and
    # AuthStore.
    if not session_token:
        return None
    return auth_store.resolve_session(session_token)


def current_user_protected_ips():
    return [
        row["local_ip"]
        for row in auth_store.list_endpoints(g.current_user["user_id"])
    ]


def incident_visible_to_user(incident: dict, protected_ips, user_id) -> bool:
    owner_user_id = incident.get("owner_user_id")
    if owner_user_id is not None:
        return str(owner_user_id) == str(user_id)
    return (
        incident.get("protected_ip") in protected_ips
        or incident.get("destination_ip") in protected_ips
        or incident.get("source_ip") in protected_ips
    )


def require_auth(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = auth_user(session.get("session_token"))
        if user is None:
            return jsonify(error="authentication required"), 401
        g.current_user = user
        return view(*args, **kwargs)
    return wrapper


def is_admin(user) -> bool:
    """S8: who may start/stop the shared capture runtime or reset detection state.

    The accounts in IDPS_ADMIN_EMAILS (comma-separated) when set; otherwise the
    first verified account on this install (lowest user id): the person who set
    CHIPI up. Every other user still sees everything about their own endpoints.
    """
    if not user:
        return False
    configured = {e.strip().lower() for e in os.getenv("IDPS_ADMIN_EMAILS", "").split(",") if e.strip()}
    if configured:
        return str(user.get("email", "")).strip().lower() in configured
    try:
        return int(user.get("user_id")) == auth_store.admin_user_id()
    except (TypeError, ValueError, sqlite3.Error):
        return False


def require_admin(view):
    @wraps(view)
    def admin_only(*args, **kwargs):
        if not is_admin(g.current_user):
            return jsonify(error="only the CHIPI administrator can do this (IDPS_ADMIN_EMAILS)"), 403
        return view(*args, **kwargs)
    return require_auth(admin_only)


def _first_run_bootstrap_allowed() -> bool:
    """Task 4 / Problem 7: a fresh install has no .env, hence no mail server, and the
    mail server is set on the Settings page by the administrator: the very first
    account may therefore be created without e-mail verification -- only while no
    account exists at all, and only from this machine (CHIPI listens on 127.0.0.1)."""
    try:
        loopback = ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        loopback = False
    return loopback and auth_store.user_count() == 0


_BOOTSTRAP_LOCK = threading.Lock()


def _register_first_account(payload):
    unavailable = (jsonify(error="Email verification is not available right now. Please try again later."), 503)
    with _BOOTSTRAP_LOCK:  # two simultaneous first registrations: only one wins
        if auth_store.user_count() != 0:
            return unavailable
        try:
            email = validate_email(payload.get("email"))
            user_id, token = auth_store.register_user(payload.get("email"), payload.get("password"))
        except (TypeError, ValueError) as exc:
            return jsonify(error=str(exc)), 400
        try:
            verified = auth_store.verify_email(token)
        except sqlite3.Error:
            verified = False
        if not verified:
            auth_store.delete_unverified_user(user_id)
            return unavailable
        auth_store.admin_user_id()  # fix this account as the administrator now
    app.logger.warning("First account %s created without e-mail verification (no mail server configured yet); "
                       "it is the CHIPI administrator", email)
    return jsonify(email=email, verified=True,
                   message="Administrator account created. Sign in, then set up the mail server in Settings."), 201


@app.post("/api/auth/register")
def api_register():
    payload = json_body(request.get_json(silent=True))
    client_key = ("mail", request.remote_addr)
    if verification_mail_limiter.blocked(client_key):
        return _too_many("Too many verification e-mails requested. Please wait a few minutes and try again.")
    if not verification_email_configured() and _first_run_bootstrap_allowed():
        return _register_first_account(payload)
    if not verification_email_configured():
        app.logger.error("Registration attempted but SMTP is not configured.")
        return jsonify(
            error="Email verification is not available right now. Please try again later."
        ), 503

    generic = dict(message="Verification code sent to your email address.")
    try:
        email = validate_email(payload.get("email"))
        user_id, verification_token = auth_store.register_user(
            payload.get("email"),
            payload.get("password"),
        )
    except (TypeError, ValueError) as exc:
        if str(exc) == EMAIL_TAKEN:
            # Same answer as a new registration (S14): the response must not reveal
            # that the address has an account. No e-mail is sent for it.
            verification_mail_limiter.record(client_key)
            app.logger.info("Registration attempt for an existing account; generic response returned")
            return jsonify(email=email, **generic), 201
        return jsonify(error=str(exc)), 400

    verification_mail_limiter.record(client_key)
    delivered = send_verification_email(email, verification_token)
    if not delivered:
        auth_store.delete_unverified_user(user_id)
        app.logger.error("Verification email delivery failed; account rolled back.")
        return jsonify(
            error="Failed to send the verification email. Please try registering again."
        ), 502

    return jsonify(email=email, **generic), 201


@app.post("/api/auth/resend-verification")
def api_resend_verification():
    payload = json_body(request.get_json(silent=True))
    try:
        email = validate_email(payload.get("email"))
    except (TypeError, ValueError) as exc:
        return jsonify(error=str(exc)), 400

    if not verification_email_configured():
        return jsonify(
            error="Email verification is not available right now. Please try again later."
        ), 503

    client_key = ("mail", request.remote_addr)
    if verification_mail_limiter.blocked(client_key):
        return _too_many("Too many verification e-mails requested. Please wait a few minutes and try again.")
    try:
        result = auth_store.resend_verification(email)
    except ValueError:
        # cooldown: answered like every other case so it does not reveal that an
        # unverified account exists for this address (S14)
        result = None

    if result is not None:
        user_id, verification_token = result
        verification_mail_limiter.record(client_key)
        delivered = send_resend_verification_email(email, verification_token)
        if not delivered:
            app.logger.error("Resend verification email delivery failed for user_id=%s", user_id)
            return jsonify(
                error="Failed to send the verification email. Please try again later."
            ), 502

    return jsonify(
        message="If an unverified account exists for that email, a new code has been sent."
    ), 200


@app.post("/api/auth/verify-email")
def api_verify_email():
    payload = json_body(request.get_json(silent=True))
    token = str(payload.get("token", ""))
    if not token:
        return jsonify(error="verification token required"), 400
    try:
        success = auth_store.verify_email(token)
    except sqlite3.Error:
        # a database problem is not a bad token (P29): say so, so the user retries
        app.logger.exception("Database error during e-mail verification")
        return jsonify(error="Verification is temporarily unavailable. Please try again shortly."), 503
    if not success:
        return jsonify(error="invalid or expired verification token"), 400
    return jsonify(verified=True)


@app.post("/api/auth/login")
def api_login():
    payload = json_body(request.get_json(silent=True))
    failure_key = (request.remote_addr, str(payload.get("email", "")).strip().lower())
    if login_failures.blocked(failure_key):
        return _too_many("Too many failed sign-in attempts. Please wait a few minutes and try again.")
    try:
        token = auth_store.authenticate(
            payload.get("email", ""), payload.get("password", "")
        )
    except (TypeError, ValueError) as exc:
        return jsonify(error=str(exc)), 400
    if token is None:
        login_failures.record(failure_key)
        return jsonify(error="invalid credentials or email not verified"), 403
    login_failures.reset(failure_key)
    session.clear()
    session["session_token"] = token
    return jsonify(authenticated=True)


@app.post("/api/auth/logout")
def api_logout():
    token = session.pop("session_token", None)
    if token:
        auth_store.logout(token)
    session.clear()
    return jsonify(authenticated=False)


@app.get("/api/auth/me")
def api_me():
    user = auth_user(session.get("session_token"))
    if user is None:
        return jsonify(error="authentication required"), 401
    return jsonify(
        id=user["user_id"],
        email=user["email"],
        email_verified=bool(user.get("email_verified", False)),
        is_admin=is_admin(user),
    )


@app.get("/")
def dashboard():
    try:
        return render_template(
            "index.html",
            total_packets=0,
            total_attacks=0,
            normal_traffic_pct=100.0,
            active_blocks=[],
            active_incidents=[],
        )
    except Exception:
        app.logger.exception("Failed to render dashboard shell")
        return "Dashboard unavailable: see the CHIPI log for details.", 503


@app.get("/api/snapshot")
@require_auth
def api_snapshot():
    try:
        protected_ips = current_user_protected_ips()
        user_id = g.current_user["user_id"]
        snapshot = get_dashboard_snapshot(protected_ips=protected_ips)
        snapshot["active_incidents"] = [
            incident
            for incident in incident_manager.list_active()
            if incident_visible_to_user(incident, protected_ips, user_id)
        ]
        return jsonify(snapshot)
    except Exception:
        app.logger.exception("Failed to build snapshot")
        return jsonify(error="snapshot unavailable"), 503


@app.get("/api/traffic/live")
@require_auth
def api_live_traffic():
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        return jsonify(error="limit must be an integer"), 400
    if limit <= 0 or limit > 500:
        return jsonify(error="limit must be between 0 and 500"), 400

    try:
        protected_ips = current_user_protected_ips()
        return jsonify(traffic=get_live_traffic(limit, protected_ips=protected_ips))
    except Exception:
        app.logger.exception("Failed to build live traffic feed")
        return jsonify(error="live traffic unavailable"), 503


_INCIDENT_STATUSES = ("active", "resolved", "all")
_SEVERITY_KEYS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_INCIDENT_LIST_MAX = 1000


def _severity_counts(items) -> dict:
    counts = {key: 0 for key in _SEVERITY_KEYS}
    for item in items:
        key = str(item.get("severity") or "").upper()
        if key in counts:
            counts[key] += 1
    return counts


def _incident_query_args():
    """(status, since, limit) from the query string, or an error response."""
    status = (request.args.get("status") or "active").strip().lower()
    if status not in _INCIDENT_STATUSES:
        return None, (jsonify(error="status must be active, resolved or all"), 400)
    since = None
    if request.args.get("since") not in (None, ""):
        try:
            since = float(request.args["since"])
        except ValueError:
            return None, (jsonify(error="since must be an epoch timestamp"), 400)
        if since != since or since in (float("inf"), float("-inf")):
            return None, (jsonify(error="since must be an epoch timestamp"), 400)
    try:
        limit = int(request.args.get("limit", 500))
    except ValueError:
        return None, (jsonify(error="limit must be an integer"), 400)
    if not 1 <= limit <= _INCIDENT_LIST_MAX:
        return None, (jsonify(error=f"limit must be between 1 and {_INCIDENT_LIST_MAX}"), 400)
    return (status, since, limit), None


@app.get("/api/incidents")
@require_auth
def api_incidents():
    try:
        protected_ips = current_user_protected_ips()
        user_id = g.current_user["user_id"]
        if not any(key in request.args for key in ("status", "since", "limit")):
            # Unchanged contract for existing callers: ACTIVE incidents only.
            incidents = [
                incident
                for incident in incident_manager.list_active()
                if incident_visible_to_user(incident, protected_ips, user_id)
            ]
            return jsonify(incidents=incidents)

        args, error = _incident_query_args()
        if error:
            return error
        status, since, limit = args
        visible = [
            incident
            for incident in incident_manager.list_incidents("all")
            if incident_visible_to_user(incident, protected_ips, user_id)
        ]
        incidents = [
            incident for incident in visible
            if (status == "all" or incident["status"].lower() == status)
            and (since is None or max(incident["last_seen"], incident.get("reopened_at") or 0) >= since)
        ][:limit]
        day_ago = time.time() - 86400
        active = [incident for incident in visible if incident["status"] == "ACTIVE"]
        last_day = [incident for incident in visible if incident["last_seen"] >= day_ago]
        summary = {
            "active": _severity_counts(active),
            "last_24h": _severity_counts(last_day),
            "active_total": len(active),
            "last_24h_total": len(last_day),
            "resolved_total": sum(1 for incident in visible if incident["status"] == "RESOLVED"),
        }
        return jsonify(incidents=incidents, summary=summary, status=status)
    except Exception:
        app.logger.exception("Failed to list incidents")
        return jsonify(error="incidents unavailable"), 503


def _visible_incident(incident_id: str):
    incident = incident_manager.get(incident_id)
    if incident is None or not incident_visible_to_user(
        incident, current_user_protected_ips(), g.current_user["user_id"]
    ):
        return None
    return incident


@app.post("/api/incidents/<incident_id>/resolve")
@require_auth
def api_incident_resolve(incident_id):
    try:
        return _api_incident_resolve(incident_id)
    except Exception:
        app.logger.exception("api_incident_resolve failed")
        return jsonify(error="request failed"), 503


def _api_incident_resolve(incident_id):
    if _visible_incident(incident_id) is None:
        return jsonify(error="incident not found"), 404
    incident = incident_manager.resolve(incident_id)
    record_dashboard_incident(incident)
    AIIDPSApplication.publish_event("incident.resolved", **incident)
    return jsonify(incident=incident)


@app.post("/api/incidents/<incident_id>/reopen")
@require_auth
def api_incident_reopen(incident_id):
    try:
        return _api_incident_reopen(incident_id)
    except Exception:
        app.logger.exception("api_incident_reopen failed")
        return jsonify(error="request failed"), 503


def _api_incident_reopen(incident_id):
    if _visible_incident(incident_id) is None:
        return jsonify(error="incident not found"), 404
    incident, error = incident_manager.reopen(incident_id)
    if error:
        return jsonify(error=error), 409
    record_dashboard_incident(incident)
    AIIDPSApplication.publish_event("incident.reopened", **incident)
    return jsonify(incident=incident)


@app.post("/api/incidents/archive-resolved")
@require_auth
def api_incidents_archive_resolved():
    try:
        return _api_incidents_archive_resolved()
    except Exception:
        app.logger.exception("api_incidents_archive_resolved failed")
        return jsonify(error="request failed"), 503


def _api_incidents_archive_resolved():
    payload = json_body(request.get_json(silent=True))
    raw_days = payload.get("days", request.args.get("days", 7))
    try:
        days = float(raw_days)
    except (TypeError, ValueError):
        return jsonify(error="days must be a number"), 400
    if not 0 <= days <= 3650:
        return jsonify(error="days must be between 0 and 3650"), 400
    protected_ips = current_user_protected_ips()
    user_id = g.current_user["user_id"]
    archived = incident_manager.archive_resolved(
        days, predicate=lambda incident: incident_visible_to_user(incident, protected_ips, user_id)
    )
    return jsonify(archived=archived, days=days)


INTERFACE_CACHE_TTL_SECONDS = 10.0
_interface_cache_lock = threading.Lock()
_interface_cache: tuple[float, list] | None = None


def usable_interface_addresses(max_age: float = INTERFACE_CACHE_TTL_SECONDS):
    """Usable IPv4 addresses per non-loopback interface.

    Interface enumeration (Scapy conf.ifaces + psutil) costs ~200 ms and
    GET /api/endpoints is polled by the dashboard, so results are reused for
    ``max_age`` seconds. /api/endpoints/detect passes max_age=0 (always live).
    """
    global _interface_cache
    with _interface_cache_lock:
        cached = _interface_cache
        if cached is not None and time.monotonic() - cached[0] < max_age:
            return [dict(entry) for entry in cached[1]]
    usable = _read_usable_interface_addresses()
    with _interface_cache_lock:
        _interface_cache = (time.monotonic(), usable)
    return [dict(entry) for entry in usable]


def _read_usable_interface_addresses():
    """Current usable IPv4 addresses per non-loopback interface (read live)."""
    usable = []
    for iface in get_interfaces():
        if iface.loopback:
            continue
        for address in iface.addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if parsed.version != 4:
                continue
            if parsed.is_link_local:
                continue
            usable.append({
                "name": iface.name,
                "type": iface.kind or "unknown",
                "ipv4": address,
                "usable": True,
                "description": iface.description or "",
            })
    return usable


_endpoint_stale_state: dict = {}


def annotate_endpoints_with_current_addresses(endpoints):
    """Add live address state to endpoint rows WITHOUT modifying stored data.

    Adds ``current_ips`` (IPv4 addresses the endpoint's bound interface has
    right now), ``interface_present`` and ``ip_stale`` (stored local_ip is no
    longer assigned to that interface).  When an interface has several
    addresses no single one is chosen.
    """
    try:
        by_name: dict = {}
        for entry in usable_interface_addresses():
            by_name.setdefault(entry["name"], []).append(entry["ipv4"])
    except Exception:
        logger.exception("endpoint.reconcile.interface_detection_failed")
        return [
            dict(row, current_ips=None, interface_present=None, ip_stale=None)
            for row in endpoints
        ]

    annotated = []
    for endpoint in endpoints:
        row = dict(endpoint)
        name = row.get("interface_name")
        if name:
            ips = by_name.get(name)
            row["interface_present"] = ips is not None
            row["interface_missing"] = ips is None
            row["current_ips"] = ips or []
            row["ip_stale"] = bool(ips) and row.get("local_ip") not in ips
        else:
            row["interface_present"] = None
            row["interface_missing"] = None
            row["current_ips"] = None
            row["ip_stale"] = None

        state = (row.get("local_ip"), tuple(row["current_ips"] or ()), row["ip_stale"], row["interface_missing"])
        if _endpoint_stale_state.get(row.get("id")) != state:
            _endpoint_stale_state[row.get("id")] = state
            if row["interface_missing"]:
                logger.warning(
                    "endpoint.reconcile.interface_missing endpoint_id=%s interface=%s stored_ip=%s "
                    "(registered interface has no usable address on this machine; re-register the "
                    "endpoint against a detected interface -- no substitute is chosen automatically)",
                    row.get("id"), name, row.get("local_ip"),
                )
            elif row["ip_stale"]:
                logger.warning(
                    "endpoint.reconcile.stale endpoint_id=%s interface=%s stored_ip=%s current_ips=%s "
                    "(stored endpoint IP is no longer assigned to its interface)",
                    row.get("id"), name, row.get("local_ip"), row["current_ips"],
                )
            else:
                logger.info(
                    "endpoint.reconcile.state endpoint_id=%s interface=%s stored_ip=%s current_ips=%s stale=%s",
                    row.get("id"), name, row.get("local_ip"), row["current_ips"], row["ip_stale"],
                )
        annotated.append(row)
    return annotated


@app.get("/api/endpoints/detect")
@require_auth
def api_endpoints_detect():
    try:
        usable = usable_interface_addresses(max_age=0)
    except Exception:
        app.logger.exception("Interface detection failed")
        return jsonify(error="Interface detection failed (see the CHIPI log)"), 503

    recommended_ip = usable[0]["ipv4"] if len(usable) == 1 else None
    return jsonify(
        interfaces=usable,
        recommended_ip=recommended_ip,
        ambiguous=(len(usable) != 1),
    )


@app.route("/api/detection/reset", methods=["POST"])
@require_admin
def api_detection_reset():
    """Clear the behavioral engine's in-memory state (per-host adaptive
    baselines, 1-second buckets, alert dedup table) for this process.

    Added so a demo/test run can start from a clean adaptive baseline without
    restarting the whole app -- repeated attack tests against the same
    attacker IP slowly raise that host's learned "normal" packet rate (see
    detect.py's _Baseline), which can make a later, equally real attack score
    lower than an earlier identical one. This does not affect incidents,
    firewall rules, or anything already recorded -- only detect.py's live
    adaptive state.
    """
    try:
        detect.reset_state()
    except Exception:
        app.logger.exception("Failed to reset detection state")
        return jsonify(error="detection reset failed (see the CHIPI log)"), 500
    return jsonify(reset=True), 200


ENDPOINT_STATUSES = ("ACTIVE", "INACTIVE")
ASSET_CRITICALITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ENDPOINT_TEXT_MAX = 128


def _endpoint_text(payload: dict, key: str, required: bool = False):
    """(value, error): an optional, stripped string field of at most ENDPOINT_TEXT_MAX characters."""
    value = payload.get(key)
    if value is None:
        return None, (f"{key} is required" if required else None)
    if not isinstance(value, str):
        return None, f"{key} must be a string"
    value = value.strip()
    if len(value) > ENDPOINT_TEXT_MAX:
        return None, f"{key} is too long (at most {ENDPOINT_TEXT_MAX} characters)"
    if required and not value:
        return None, f"{key} is required"
    return value or None, None


@app.route("/api/endpoints", methods=["GET", "POST"])
@require_auth
def api_endpoints():
    if request.method == "GET":
        return jsonify(
            endpoints=annotate_endpoints_with_current_addresses(
                auth_store.list_endpoints(g.current_user["user_id"])
            )
        )

    payload = json_body(request.get_json(silent=True))
    fields = {}
    for key, required in (("device_name", True), ("local_ip", True), ("interface_name", False),
                          ("interface_type", False)):
        fields[key], problem = _endpoint_text(payload, key, required)
        if problem:
            return jsonify(error=problem if "required" not in problem
                           else "device_name and local_ip are required"), 400
    device_name, local_ip = fields["device_name"], fields["local_ip"]
    criticality = str(payload.get("criticality") or "MEDIUM").upper()
    if criticality not in ASSET_CRITICALITIES:
        return jsonify(error=f"criticality must be one of {', '.join(ASSET_CRITICALITIES)}"), 400

    try:
        local_ip = str(ipaddress.ip_address(local_ip))
    except ValueError:
        return jsonify(error="local_ip must be a valid IPv4 or IPv6 address"), 400

    if not is_local_ip(local_ip):
        return jsonify(
            error=(
                "local_ip is not one of this machine's own network addresses. "
                "A protected endpoint must be a local IP."
            )
        ), 400

    try:
        endpoint_id = auth_store.register_endpoint(
            g.current_user["user_id"],
            device_name,
            local_ip,
            fields["interface_name"],
            fields["interface_type"],
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Failed to register endpoint")
        return jsonify(error="endpoint could not be registered (see the CHIPI log)"), 400

    try:
        asset_inventory.upsert(
            local_ip,
            name=device_name,
            criticality=criticality,
            status="PROTECTED",
        )
    except Exception:
        app.logger.exception("Failed to sync protected asset for endpoint %s", endpoint_id)

    try:
        ids_app.reconcile_after_endpoint_change()
    except Exception:
        app.logger.exception("Failed to reconcile IDPS runtime after endpoint registration")

    return jsonify(endpoint_id=endpoint_id), 201


@app.route("/api/endpoints/<int:endpoint_id>", methods=["PUT", "DELETE"])
@require_auth
def api_endpoint_detail(endpoint_id: int):
    user_id = g.current_user["user_id"]

    if request.method == "DELETE":
        removed = auth_store.remove_endpoint(user_id, endpoint_id)
        if not removed:
            return jsonify(error="endpoint not found"), 404

        try:
            ids_app.reconcile_after_endpoint_change()
        except Exception:
            app.logger.exception("Failed to reconcile IDPS runtime after endpoint deletion")

        return jsonify(deleted=True)

    payload = json_body(request.get_json(silent=True))
    values = {}
    for key in ("interface_name", "interface_type", "device_name", "status"):
        values[key], problem = _endpoint_text(payload, key)
        if problem:
            return jsonify(error=problem), 400
    interface_name, interface_type = values["interface_name"], values["interface_type"]
    device_name, status = values["device_name"], values["status"]

    if "device_name" in payload and not device_name:
        return jsonify(error="device_name cannot be empty"), 400
    if status is not None:
        status = status.upper()
        if status not in ENDPOINT_STATUSES:
            return jsonify(error=f"status must be one of {', '.join(ENDPOINT_STATUSES)}"), 400

    updated = auth_store.update_endpoint(
        user_id,
        endpoint_id,
        device_name=device_name,
        interface_name=interface_name,
        interface_type=interface_type,
        status=status,
    )

    if not updated:
        return jsonify(error="endpoint not found or no fields to update"), 404

    endpoints = auth_store.list_endpoints(user_id)
    endpoint = next((e for e in endpoints if e["id"] == endpoint_id), None)

    try:
        ids_app.reconcile_after_endpoint_change()
    except Exception:
        app.logger.exception("Failed to reconcile IDPS runtime after endpoint update")

    return jsonify(endpoint=endpoint)


@app.get("/api/soc/events")
@require_auth
def api_soc_events():
    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        return jsonify(error="limit must be an integer"), 400
    if limit <= 0 or limit > 500:
        return jsonify(error="limit must be between 1 and 500"), 400
    try:
        from soc_store import soc_event_store
        events = soc_event_store.search_for_tenant(
            user_id=g.current_user["user_id"],
            protected_ips=current_user_protected_ips(),
            query=request.args.get("q", "").strip()[:100],
            severity=request.args.get("severity") or None,
            event_type=request.args.get("event_type") or None,
            limit=limit,
        )
        return jsonify(events=events)
    except Exception:
        app.logger.exception("Failed to list SOC events")
        return jsonify(error="soc events unavailable"), 503


@app.get("/api/risk/history")
@require_auth
def api_risk_history():
    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        limit = 200

    try:
        protected_ips = current_user_protected_ips()
        return jsonify(risk_history=get_risk_history(limit, protected_ips=protected_ips))
    except Exception:
        app.logger.exception("Failed to build risk history")
        return jsonify(error="risk history unavailable"), 503


def _block_visible_to_user(block: dict, protected_ips, user_id) -> bool:
    if block.get("created_by") is not None:
        return str(block["created_by"]) == str(user_id)
    owner_ip = block.get("protected_ip")
    if not owner_ip or owner_ip not in ids_app.endpoint_registry.active_protected_ips():
        # orphan: its endpoint is gone; any signed-in user may see and remove it
        incident = incident_manager.get(block["incident_id"]) if block.get("incident_id") else None
        if incident is None or not incident.get("protected_ip"):
            return True
    if block.get("protected_ip") in protected_ips:
        return True
    incident = incident_manager.get(block["incident_id"]) if block.get("incident_id") else None
    return bool(incident and incident_visible_to_user(incident, protected_ips, user_id))


def _block_view(block: dict) -> dict:
    """Firewall-manager record plus the keys /api/firewall/blocks always had."""
    view = dict(block)
    status = block["status"]
    view.update(
        timestamp=block["created_at"],
        source_ip=block["ip"],
        destination_ip=block.get("protected_ip"),
        action="MANUAL_BLOCK" if block.get("created_by") is not None else "BLOCK",
        firewall_status=status,
        verified=status == FirewallStatus.BLOCKED.value,
        error=block.get("detail") if status == FirewallStatus.FAILED.value else None,
        suppressed=ids_app.suppressed_count(block.get("block_id")),
    )
    return view


def _visible_blocks():
    protected_ips = current_user_protected_ips()
    user_id = g.current_user["user_id"]
    return [
        _block_view(block)
        for block in firewall_manager.list_blocks()
        if _block_visible_to_user(block, protected_ips, user_id)
    ]


def risk_thresholds() -> dict:
    """Risk band boundaries, read from risk_engine (never duplicated in the UI).

    risk_engine maps >= 50 to MEDIUM with a literal; HIGH and CRITICAL come
    from IDPS_BLOCK_THRESHOLD / IDPS_CRITICAL_THRESHOLD via its module constants.
    """
    high = float(getattr(risk_engine, "_HIGH_THRESHOLD", 75.0))
    critical = float(getattr(risk_engine, "_CRITICAL_THRESHOLD", 90.0))
    medium = 50.0
    while medium > 0 and risk_engine._risk_level_from_score(medium - 0.5) == risk_engine.RiskLevel.MEDIUM:
        medium -= 0.5
    return {"medium": medium, "high": high, "critical": critical}


_TIMESERIES_CACHE_SECONDS = 2.0
_timeseries_cache: dict = {}
_timeseries_lock = threading.Lock()


@app.get("/api/risk/timeseries")
@require_auth
def api_risk_timeseries():
    range_name = request.args.get("range", "15m")
    if range_name not in RISK_RANGES:
        return jsonify(error=f"range must be one of {', '.join(RISK_RANGES)}"), 400
    try:
        protected_ips = frozenset(current_user_protected_ips())
        key = (range_name, protected_ips)
        now = time.time()
        with _timeseries_lock:
            cached = _timeseries_cache.get(key)
            if cached and now - cached[0] < _TIMESERIES_CACHE_SECONDS:
                return jsonify(cached[1])
        payload = get_risk_timeseries(range_name, protected_ips=protected_ips, now=now)
        payload["thresholds"] = risk_thresholds()
        with _timeseries_lock:
            if len(_timeseries_cache) > 256:
                _timeseries_cache.clear()
            _timeseries_cache[key] = (now, payload)
        return jsonify(payload)
    except Exception:
        app.logger.exception("Failed to build risk time series")
        return jsonify(error="risk time series unavailable"), 503


@app.get("/api/firewall/blocks")
@require_auth
def api_firewall_blocks():
    try:
        return jsonify(blocks=_visible_blocks())
    except Exception:
        app.logger.exception("Failed to list firewall blocks")
        return jsonify(error="firewall blocks unavailable"), 503


@app.get("/api/firewall/status")
@require_auth
def api_firewall_status():
    try:
        status = firewall_manager.status()
        status["ddos_note"] = DDOS_NOTE
        status["suppressed_already_blocked"] = ids_app.suppressed_total
        return jsonify(status)
    except Exception:
        app.logger.exception("Failed to read firewall status")
        return jsonify(error="firewall status unavailable"), 503


def _payload_ip(payload):
    """Canonical plain IP from the JSON body; IPv6 zone ids are refused."""
    return canonical_ip(payload.get("ip"))


@app.post("/api/firewall/unblock")
@require_auth
def api_firewall_unblock():
    try:
        return _api_firewall_unblock()
    except Exception:
        app.logger.exception("api_firewall_unblock failed")
        return jsonify(error="request failed"), 503


def _api_firewall_unblock():
    ip = _payload_ip(json_body(request.get_json(silent=True)))
    if ip is None:
        return jsonify(error="a valid ip is required"), 400
    if not any(b["ip"] == ip and b["active"] for b in _visible_blocks()):
        return jsonify(error="no active block for this IP"), 404
    result = firewall_manager.unblock_ip(ip)
    if result.status not in (FirewallStatus.UNBLOCKED, FirewallStatus.PENDING):
        return jsonify(error=result.detail, result=result.to_dict()), 409
    return jsonify(result=result.to_dict())


MANUAL_BLOCK_MAX_MINUTES = 24 * 60
# Manual blocks share the global rule cap with automatic ones: bound each user.
MANUAL_BLOCK_QUOTA = 10
MANUAL_PERMANENT_QUOTA = 3  # within the global IDPS_FIREWALL_MAX_PERMANENT sub-cap
manual_block_limiter = SlidingWindowLimiter(limit=20, window_seconds=600)


@app.post("/api/firewall/block")
@require_auth
def api_firewall_block():
    try:
        return _api_firewall_block()
    except Exception:
        app.logger.exception("api_firewall_block failed")
        return jsonify(error="request failed"), 503


def _api_firewall_block():
    payload = json_body(request.get_json(silent=True))
    ip = _payload_ip(payload)
    if ip is None:
        return jsonify(error="a valid ip is required"), 400
    permanent = payload.get("permanent") is True
    try:
        minutes = int(payload.get("minutes", 60))
    except (TypeError, ValueError, OverflowError):
        return jsonify(error="minutes must be an integer"), 400
    if not permanent and not 1 <= minutes <= MANUAL_BLOCK_MAX_MINUTES:
        return jsonify(error=f"minutes must be between 1 and {MANUAL_BLOCK_MAX_MINUTES}"), 400
    user_id = g.current_user["user_id"]
    limiter_key = f"manual-block:{user_id}"
    if manual_block_limiter.blocked(limiter_key):
        return _too_many("Too many manual block requests; try again later.")
    manual_block_limiter.record(limiter_key)
    reason = str(payload.get("reason") or "manual block").strip()[:200]
    incident_id = payload.get("incident_id")
    incident = _visible_incident(str(incident_id)) if incident_id else None
    blocks = firewall_manager.list_blocks()
    if any(b["ip"] == ip and b["active"] for b in blocks) and not any(
        b["ip"] == ip and b["active"] for b in _visible_blocks()
    ):
        return jsonify(error="this IP is already blocked by another rule"), 409
    own_active = sum(1 for b in blocks if b["active"] and str(b.get("created_by")) == str(user_id))
    if permanent and firewall_manager.permanent_count(created_by=user_id) >= MANUAL_PERMANENT_QUOTA:
        return jsonify(error=f"manual permanent block quota reached ({MANUAL_PERMANENT_QUOTA} per user)"), 409
    if own_active >= MANUAL_BLOCK_QUOTA and not any(b["ip"] == ip and b["active"] for b in blocks):
        return jsonify(error=f"manual block quota reached ({MANUAL_BLOCK_QUOTA} active per user)"), 409
    result = firewall_manager.block_ip(
        ip, 0 if permanent else minutes * 60, f"Manual block: {reason}",
        incident_id=incident["incident_id"] if incident else None,
        attack_type=incident.get("attack_type") if incident else None,
        created_by=user_id,
        permanent=permanent,
    )
    if incident and result.applied:
        incident_manager.update_outcome(
            incident["incident_id"], firewall_status=result.status.value,
            blocked_until=result.expires_at, firewall_detail=result.detail,
            blocked_at=result.blocked_at, block_permanent=result.permanent,
            block_reason=f"Manual block: {reason}",
        )
    if result.applied and result.new:
        own_ips = current_user_protected_ips()
        record_firewall_marker(
            "block", ip=ip, attack_type=incident.get("attack_type") if incident else "Manual",
            permanent=result.permanent, duration_seconds=None if permanent else minutes * 60,
            reason=f"Manual block: {reason}",
            protected_ip=(incident or {}).get("protected_ip") or (own_ips[0] if own_ips else None),
        )
    AIIDPSApplication.publish_event(
        "firewall.manual_block", source_ip=ip, status=result.status.value, detail=result.detail,
        minutes=None if permanent else minutes, permanent=permanent, owner_user_id=user_id,
    )
    if not result.applied:
        return jsonify(error=result.detail or result.status.value, result=result.to_dict()), 409
    return jsonify(result=result.to_dict())


mail_settings = MailSettings(lambda: auth_store, validate_email)
email_verification.set_settings_provider(mail_settings.effective)


@app.get("/api/settings/mail")
@require_auth
def api_mail_settings():
    """Mail server settings (never the password) and whether this user may edit them."""
    view = mail_settings.public_view()
    view.update(source=email_verification.smtp_source(), editable=is_admin(g.current_user))
    return jsonify(view)


@app.put("/api/settings/mail")
@require_admin
def api_mail_settings_save():
    try:
        view = mail_settings.save(request.get_json(silent=True))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except secret_store.SecretStoreUnavailable as exc:
        return jsonify(error=str(exc)), 400
    view.update(source=email_verification.smtp_source(), editable=True)
    return jsonify(view)


mail_test_limiter = SlidingWindowLimiter(limit=5, window_seconds=300)


@app.post("/api/settings/mail/test")
@require_admin
def api_mail_settings_test():
    """Send one test e-mail to the signed-in administrator (at most 5 per 5 minutes)."""
    if not verification_email_configured():
        return jsonify(error="no mail server configured"), 400
    key = ("mail-test", g.current_user["user_id"])
    if mail_test_limiter.blocked(key):
        return _too_many("Too many test e-mails. Please wait a few minutes.")
    mail_test_limiter.record(key)
    try:
        sent = email_verification.smtp_send(
            g.current_user["email"], "CHIPI-IDPS test e-mail",
            "This is a test e-mail from CHIPI-IDPS. The mail server settings work.\n")
    except Exception as exc:  # noqa: BLE001 - reported generically, details in the log
        app.logger.warning("Test e-mail failed: %s", type(exc).__name__)
        return jsonify(error="sending failed; check host, port, user name and password"), 502
    return jsonify(sent=bool(sent), to=g.current_user["email"])


@app.route("/api/preferences/notifications", methods=["GET", "PUT"])
@require_auth
def api_notification_preferences():
    user_id = g.current_user["user_id"]
    if request.method == "GET":
        return jsonify(preferences=auth_store.get_notification_preferences(user_id))

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="request body must be a JSON object"), 400
    try:
        auth_store.update_notification_preferences(user_id, payload)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(preferences=auth_store.get_notification_preferences(user_id))


def resolve_capture_interface(config, registered_interface_names=None):
    interfaces = get_interfaces()
    available_names = ", ".join(iface.name for iface in interfaces) or "none detected"

    effective_interface = getattr(config, "capture_interface", None)

    if not effective_interface and registered_interface_names:
        distinct = {name for name in registered_interface_names if name}
        if len(distinct) == 1:
            effective_interface = next(iter(distinct))
            logger.info(
                "No explicit capture_interface configured; using %s from registered endpoints",
                effective_interface,
            )

    selected = select_interface(interfaces, effective_interface) if effective_interface else None

    if effective_interface and selected is None:
        raise RuntimeError(
            f"Configured capture interface '{effective_interface}' not found or unavailable. "
            f"Available interfaces: {available_names}."
        )

    if getattr(config, "auto_detect_interface", False):
        if selected is None:
            raise RuntimeError(
                "Automatic capture-interface selection is ambiguous or unavailable "
                f"(found zero or more than one usable adapter). Available interfaces: {available_names}. "
                "Specify 'capture_interface' explicitly instead."
            )
        return selected.name

    if selected is None:
        raise RuntimeError(
            "No capture interface configured and automatic detection is disabled. "
            f"Available interfaces: {available_names}. Set 'capture_interface' or enable 'auto_detect_interface'."
        )

    return selected.name



class RuntimeState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    FAILED = "FAILED"


class AIIDPSApplication:
    """Orchestrates capture -> detection -> incident -> risk -> policy -> enforcement."""

    def __init__(
        self,
        config_path=None,
        sniffer_factory=PacketSniffer,
        endpoint_registry=None,
    ):
        self._state = RuntimeState.STOPPED
        self.state_lock = threading.RLock()
        self.metrics_lock = threading.Lock()

        self.config_path = config_path or os.getenv(
            "IDPS_RUNTIME_CONFIG", "data/runtime_config.json"
        )

        self.endpoint_registry = (
            endpoint_registry
            if endpoint_registry is not None
            else ProtectedEndpointRegistry(auth_store)
        )

        self.sniffer_factory = sniffer_factory
        self.sniffer = None
        self.selected_interface = None

        self.packets_received = 0
        self.packets_processed = 0
        self.packet_processing_failures = 0
        self.detections_produced = 0
        self.incidents_created = 0
        self.incidents_updated = 0
        self._flood_sources: dict = {}
        # Detections from an already-blocked source that created no incident / alert
        # (task 4, Problem 3): total and per block record.
        self.suppressed_total = 0
        self._suppressed: OrderedDict = OrderedDict()
        # S19: an operator's explicit stop is remembered; endpoint changes never restart it.
        self.user_stopped = False
        # S18: one full traceback per exception type per FAILURE_LOG_INTERVAL seconds.
        self._failure_log_at: dict[str, float] = {}
        self._failure_log_skipped: dict[str, int] = {}

        self.last_packet_timestamp = None
        self.last_processing_error_timestamp = None
        self.last_processing_error_type = None
        self.last_processing_error_message = None

        # Decides which users' ACTIVE capture sessions a packet belongs to.
        # Independent of the registered-IP owner lookup so a changed DHCP
        # address cannot silently drop packets (see capture_attribution.py).
        self.capture_attributor = CaptureAttributor(
            scope_loader=self._capture_scope_for_user,
            local_ips=get_local_ips,
            selected_interface=lambda: self.selected_interface,
        )

    @property
    def state(self):
        with self.state_lock:
            return self._state

    @state.setter
    def state(self, value):
        with self.state_lock:
            self._state = value

    @property
    def running(self):
        with self.state_lock:
            return (
                self._state is RuntimeState.RUNNING
                and bool(self.sniffer)
                and self.sniffer.running
            )

    @property
    def health(self):
        with self.state_lock:
            state = self._state.value
            interface = self.selected_interface
            sniffer = self.sniffer
            sniffer_running = bool(sniffer and sniffer.running)

            with self.metrics_lock:
                metrics = {
                    "state": state,
                    "user_stopped": self.user_stopped,
                    "sniffer_running": sniffer_running,
                    "selected_interface": interface,
                    "packets_received": self.packets_received,
                    "packets_processed": self.packets_processed,
                    "packet_processing_failures": self.packet_processing_failures,
                    "detections_produced": self.detections_produced,
                    "incidents_created": self.incidents_created,
                    "incidents_updated": self.incidents_updated,
                    "last_packet_timestamp": self.last_packet_timestamp,
                    "last_processing_error_timestamp": self.last_processing_error_timestamp,
                    "last_processing_error_type": self.last_processing_error_type,
                    "last_processing_error_message": self.last_processing_error_message,
                }

        # Read AI status OUTSIDE state_lock and never load models in the request:
        # detect.ai_status() lazily imports TensorFlow + loads the model on a cold
        # process (19-30+ s measured), which used to block this request and every
        # start()/stop()/running caller waiting on state_lock.
        if not models_ready():
            warm_up_models_async()
            metrics["ai_available"] = False
            metrics["ai_error"] = MODELS_LOADING_MESSAGE
            metrics["anomaly_available"] = False
            metrics["anomaly_error"] = MODELS_LOADING_MESSAGE
            return metrics
        try:
            ai_state = detect.ai_status()
            metrics["ai_available"] = ai_state.get("ai_available", False)
            metrics["ai_error"] = ai_state.get("ai_error")
            metrics["anomaly_available"] = ai_state.get("anomaly_available", False)
            metrics["anomaly_error"] = ai_state.get("anomaly_error")
        except Exception:
            logger.exception("Failed to read AI model status")
            metrics["ai_available"] = False
            metrics["ai_error"] = "status check failed"

        return metrics

    def record_packet_received(self):
        with self.metrics_lock:
            self.packets_received += 1
            self.last_packet_timestamp = time.time()

    def record_packet_processed(self):
        with self.metrics_lock:
            self.packets_processed += 1

    FAILURE_LOG_INTERVAL = 60.0

    def record_processing_failure(self, exc):
        now = time.time()
        kind = type(exc).__name__
        with self.metrics_lock:
            self.packet_processing_failures += 1
            self.last_processing_error_timestamp = now
            self.last_processing_error_type = kind
            self.last_processing_error_message = str(exc)
            full = now - self._failure_log_at.get(kind, 0.0) >= self.FAILURE_LOG_INTERVAL
            if full:
                self._failure_log_at[kind] = now
                skipped = self._failure_log_skipped.pop(kind, 0)
            else:
                self._failure_log_skipped[kind] = self._failure_log_skipped.get(kind, 0) + 1

        # S18: a failing packet stream must not flood the rotating log with tracebacks.
        if full:
            logger.error("Packet processing failed: %s: %s (%d more %s failure(s) in the last %.0f s not logged)",
                         kind, exc, skipped, kind, self.FAILURE_LOG_INTERVAL, exc_info=True)
        else:
            logger.debug("Packet processing failed: %s: %s", kind, exc)

    def record_detection(self):
        with self.metrics_lock:
            self.detections_produced += 1

    def record_incident(self, created):
        with self.metrics_lock:
            if created:
                self.incidents_created += 1
            else:
                self.incidents_updated += 1

    def start(self):
        with self.state_lock:
            if self.state is RuntimeState.RUNNING:
                return True
            if self.state in (RuntimeState.STARTING, RuntimeState.STOPPING):
                return False
            self.state = RuntimeState.STARTING
            logger.info("IDPS runtime starting...")
            interface = None

            try:
                config = load_config(self.config_path)
                interface = resolve_capture_interface(
                    config, auth_store.distinct_active_interface_names()
                )
                logger.info("Resolved capture interface: %s", interface)

                sniffer = self.sniffer_factory(interface=interface)

                with self.state_lock:
                    self.sniffer = sniffer
                    self.selected_interface = interface

                if not sniffer.start(self.process_packet):
                    sniffer_error_type = getattr(sniffer, "last_error_type", None) or "SnifferStartFailed"
                    sniffer_error_message = getattr(sniffer, "last_error_message", None) or "no further detail"
                    raise RuntimeError(
                        f"Packet sniffer failed to start on interface '{interface}': "
                        f"{sniffer_error_type} -- {sniffer_error_message}"
                    )

            except Exception as exc:
                with self.state_lock:
                    sniffer = self.sniffer
                    self.sniffer = None
                    self.selected_interface = None
                    self.state = RuntimeState.FAILED

                if sniffer is not None:
                    try:
                        sniffer.stop()
                    except Exception:
                        logger.error("Failed to clean up sniffer after startup failure")

                logger.error(
                    "IDPS runtime startup failed: capture_interface=%s, exception_type=%s, reasons=%s",
                    interface,
                    type(exc).__name__,
                    exc,
                    exc_info=True,
                )

                self.publish_event(
                    "runtime.failed",
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                    capture_interface=interface,
                )
                return False

            self.set_state(RuntimeState.RUNNING)
            logger.info("IDPS is running.")
            self.publish_event("runtime.started", interface=self.selected_interface)
            return True

    def reconcile_after_endpoint_change(self):
        invalidate = getattr(self.endpoint_registry, "invalidate", None)
        if callable(invalidate):
            invalidate()
        with self.state_lock:
            state = self.state
            current_interface = self.selected_interface

            if state in (RuntimeState.STOPPED, RuntimeState.FAILED):
                if self.user_stopped:
                    logger.info("Runtime was stopped by the operator: not restarting it after an endpoint change")
                    return
                self.start()
                return

            if state is RuntimeState.RUNNING and current_interface is not None:
                try:
                    config = load_config(self.config_path)
                except Exception:
                    return

                if getattr(config, "capture_interface", None):
                    return

                if not self.endpoint_registry.active_protected_ips():
                    logger.info(
                        "No protected endpoints remain; stopping capture on %s",
                        current_interface,
                    )
                    self.stop()

    def set_state(self, state):
        with self.state_lock:
            previous = self.state
            self.state = state
            if previous is not state:
                logger.info("IDPS runtime state: %s -> %s", previous.value, state.value)

    def stop(self):
        with self.state_lock:
            if self.state is RuntimeState.STOPPED and self.sniffer is None:
                return
            if self.state is RuntimeState.STOPPING:
                return

            self.state = RuntimeState.STOPPING
            logger.info("Stopping AI-IDPS...")

            sniffer = self.sniffer

            try:
                if sniffer is not None:
                    try:
                        sniffer.stop()
                    except Exception:
                        logger.error("Packet sniffer shutdown failed")
            finally:
                with self.state_lock:
                    self.sniffer = None
                    self.selected_interface = None
                    self.state = RuntimeState.STOPPED

            logger.info("Shutdown complete.")
            self.publish_event("runtime.stopped")

    @staticmethod
    def publish_event(event_type, **payload):
        try:
            event_bus.publish(event_type, payload if payload else None)
        except Exception:
            logger.exception("Failed to publish IDPS event: %s", event_type)

    @staticmethod
    def packet_ports_and_flags(packet):
        try:
            from scapy.layers.inet import TCP, UDP
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                return int(tcp.sport), int(tcp.dport), int(tcp.flags)
            if packet.haslayer(UDP):
                udp = packet[UDP]
                return int(udp.sport), int(udp.dport), None
        except Exception:
            pass
        return None, None, None

    @staticmethod
    def _capture_scope_for_user(user_id):
        ips, interfaces = set(), set()
        for row in auth_store.list_endpoints(user_id):
            row = dict(row)
            if str(row.get("status") or "ACTIVE").upper() != "ACTIVE":
                continue
            if row.get("local_ip"):
                ips.add(str(row["local_ip"]))
            if row.get("interface_name"):
                interfaces.add(str(row["interface_name"]))
        return {"ips": ips, "interfaces": interfaces}

    def capture_context(self):
        """Live runtime facts for capture-session start logging/warnings."""
        interface = self.selected_interface
        try:
            interface_ips = [e["ipv4"] for e in usable_interface_addresses() if e["name"] == interface]
        except Exception:
            logger.exception("capture.context.interface_ips_unavailable")
            interface_ips = None
        sniffer = self.sniffer
        return {
            "capture_interface": interface,
            "interface_ips": interface_ips,
            "sniffer_running": bool(sniffer and sniffer.running),
        }

    def capture_observed_packet(
        self, packet, *, src_ip, dst_ip, src_port, dst_port, proto, tcp_flags=None, detection=None,
    ):
        """Persist this packet into every ACTIVE capture session it belongs to.

        Called for every IP packet the sniffer delivers, BEFORE the protected-
        endpoint gate and with or without a detection result, so a packet is
        never dropped because a registered IP is stale or detection did not
        run.  Returns {user_id: packet_id}.  Never raises into the pipeline.
        """
        try:
            active = capture_session.active_user_ids()
            if not active:
                return {}
            try:
                length = len(packet)
            except Exception:
                length = None
            results = {}
            for attribution in self.capture_attributor.attribute(src_ip, dst_ip, active):
                session_id = capture_session.get_active_session_id(attribution.user_id)
                if session_id is None:
                    continue
                try:
                    packet_id = capture_session.record_packet(
                        session_id,
                        packet,
                        detection,
                        src_port=src_port,
                        dst_port=dst_port,
                        tcp_flags=tcp_flags,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        protocol=proto,
                        length=length,
                        direction=attribution.direction,
                        protected_ip=attribution.protected_ip,
                    )
                except Exception:
                    logger.exception("capture.packet.record_failed session_id=%s", session_id)
                    continue
                if packet_id is not None:
                    results[attribution.user_id] = packet_id
            return results
        except Exception:
            logger.exception("capture.observe.failed")
            return {}

    @staticmethod
    def update_capture_rows(capture_ids, **fields):
        for packet_id in (capture_ids or {}).values():
            try:
                capture_session.update_packet(packet_id, **fields)
            except Exception:
                logger.exception("capture.packet.update_failed packet_id=%s", packet_id)

    @staticmethod
    def apply_detection_to_capture(capture_ids, detection, direction, protected_ip):
        for packet_id in (capture_ids or {}).values():
            try:
                capture_session.apply_detection(
                    packet_id, detection, direction=direction, protected_ip=protected_ip
                )
            except Exception:
                logger.exception("capture.packet.detection_update_failed packet_id=%s", packet_id)

    @staticmethod
    def attach_capture_correlation(capture_ids, *, incident_id=None, risk_score=None):
        for packet_id in (capture_ids or {}).values():
            try:
                capture_session.attach_incident(packet_id, incident_id=incident_id, risk_score=risk_score)
            except Exception:
                logger.exception("capture.packet.correlation_failed packet_id=%s", packet_id)

    def resolve_protected_match(self, source_ip, destination_ip):
        registry = self.endpoint_registry
        match_endpoint = getattr(registry, "match_endpoint", None)
        if callable(match_endpoint):
            return match_endpoint(source_ip, destination_ip)

        protected_ip = registry.match_packet(source_ip, destination_ip)
        if protected_ip is None:
            return None

        owner_user_id = None
        endpoint_id = None
        finder = getattr(auth_store, "find_endpoint_match", None)
        if callable(finder):
            found = finder(str(protected_ip))
            if found:
                endpoint_id = found.get("endpoint_id")
                owner_user_id = found.get("user_id")
        else:
            owner_finder = getattr(auth_store, "find_endpoint_owner_id", None)
            if callable(owner_finder):
                owner_user_id = owner_finder(str(protected_ip))

        return SimpleNamespace(
            endpoint_id=endpoint_id,
            protected_ip=str(protected_ip),
            owner_user_id=owner_user_id,
            side="unknown",
        )

    def record_visibility_only(
        self, packet, *, src_ip, src_port, dst_ip, dst_port, proto,
        protected_ip, direction, packet_size, is_legitimate_response,
    ):
        """Record an endpoint-touching packet that is NOT sent to detection.

        Feeds Live Traffic / Network Flows.  Capture-session persistence is done
        separately (capture_observed_packet) so it never depends on this gate.
        Must never raise into the packet pipeline.
        """
        protocol_name = {6: "TCP", 17: "UDP"}.get(proto, str(proto))
        try:
            record_live_traffic({
                "source_ip": src_ip,
                "source_port": src_port,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "protocol": protocol_name,
                "direction": direction,
                "protected_ip": protected_ip,
                "is_attack": False,
                "classification": "NORMAL",
                "severity": "NORMAL",
                "detection_method": "traffic_visibility",
                "is_legitimate_response": is_legitimate_response,
                "packet_size": packet_size,
            })
        except Exception:
            logger.exception("Live traffic recording failed")

    def handle_reconnaissance(self, detection, detection_record, protected_ip):
        """Surface a RECONNAISSANCE detection (e.g. a port scan).

        Live Traffic rows already carry classification=RECONNAISSANCE. Here the scan event is
        kept up to date on the dashboard (one entry per scan), and once per event
        (detection.new_alert) a risk-history entry and a ``detection.reconnaissance`` event are
        published, an email is sent, and a real incident is created/updated via
        incident_manager -- so PortScan now shows up in Incidents/Alerts exactly like a
        confirmed attack, while still triggering no policy evaluation or firewall action
        (policy_action is always reported as MONITOR, firewall_status as NOT_APPLICABLE).
        Must never raise into the packet pipeline.
        """
        try:
            record_reconnaissance(detection_record)
            if not getattr(detection, "new_alert", False):
                return
            if self.suppress_if_blocked(detection):
                return

            match = self.resolve_protected_match(detection.src_ip, detection.dst_ip)
            owner_user_id = getattr(match, "owner_user_id", None)
            behavior = (getattr(detection, "evidence", None) or {}).get("behavior") or {}

            dashboard_severity = _dashboard_severity(detection.severity)
            scaled_risk_score = round((detection.risk_score or 0.0) * 100.0, 3)

            record_risk_entry(
                source_ip=str(detection.src_ip or ""),
                destination_ip=str(detection.dst_ip or ""),
                # detection.risk_score is detect.py's internal 0-1 fusion score;
                # scale to the same 0-100 range confirmed attacks use (risk_engine.assess())
                # so the Risk Score table/timeline is comparable across both.
                risk_score=scaled_risk_score,
                # translate detect.py's NORMAL/SUSPICIOUS/HIGH_RISK/ATTACK into the
                # same NORMAL/LOW/MEDIUM/HIGH bucket vocabulary used everywhere else
                risk_level=dashboard_severity,
                protected_ip=protected_ip,
                attack_type=detection.attack_type,
                classification="RECONNAISSANCE",
            )
            self.publish_event(
                "detection.reconnaissance",
                alert_id=detection.alert_id,
                source_ip=detection.src_ip,
                destination_ip=detection.dst_ip,
                attack_type=detection.attack_type,
                classification="RECONNAISSANCE",
                severity=detection.severity,
                risk_score=detection.risk_score,
                confidence=detection.confidence,
                scan_type=behavior.get("scan_type"),
                unique_dst_ports=behavior.get("unique_dst_ports"),
                syn_count=behavior.get("syn_count"),
                reasons=list(detection.reasons or []),
                protected_ip=protected_ip,
                owner_user_id=owner_user_id,
            )

            # Create/update a real incident for this scan, same mechanism
            # confirmed attacks use, so it appears in /api/incidents (the
            # Incidents and Alerts pages both read from there). Scans never
            # go through risk_engine/policy_engine, so policy_action is
            # reported as a fixed "MONITOR" and firewall_status as
            # "NOT_APPLICABLE" -- a scan never results in a block.
            incident, created = incident_manager.ingest_detection(
                source_ip=detection.src_ip,
                attack_type=detection.attack_type or "PortScan",
                destination_ip=detection.dst_ip,
                protocol=getattr(detection, "protocol", None),
                # A scan probes a different port with every alert: keying the
                # incident on the probed port opened one incident per port
                # (hundreds of MEDIUM incidents per scan). One scanner ->
                # target pair is one incident.
                destination_port=None,
                severity=dashboard_severity,
                risk_score=scaled_risk_score,
                ai_confidence=getattr(detection, "ai_score", None),
                detection_methods=getattr(detection, "detected_by", None),
                anomaly_score=getattr(detection, "anomaly_score", None),
                detection_method=getattr(detection, "detection_method", "none"),
                protected_ip=protected_ip,
                classification="RECONNAISSANCE",
            )
            self.record_incident(created)
            incident_dict = incident_manager.get(incident.incident_id) or incident.to_dict()
            record_dashboard_incident(incident_dict)
            self.publish_event(
                "incident.created" if created else "incident.updated",
                **incident_dict,
            )

            # One policy event per new detect.py alert (detection.new_alert):
            # alert, and a temporary block after repeated scans (see
            # policy_engine.RESPONSE_MATRIX["reconnaissance"]).
            self.respond(
                detection,
                _detection_level_risk(detection),
                incident,
                severity=dashboard_severity,
                protected_ip=protected_ip,
                owner_user_id=owner_user_id,
                alert_event=dict(
                    incident_id=incident.incident_id,
                    source_ip=detection.src_ip,
                    destination_ip=detection.dst_ip,
                    severity=dashboard_severity,
                    attack_type=detection.attack_type,
                    classification="RECONNAISSANCE",
                    owner_user_id=owner_user_id,
                ),
            )
        except Exception:
            logger.exception("Reconnaissance handling failed")

    def handle_high_risk(self, detection, protected_ip):
        """Surface a HIGH_RISK detection (not ATTACK, not reconnaissance).

        detect.py reports these with attack_type=None and the label in
        suspected_attack_type; nothing about the detection is changed here.
        Like reconnaissance, one incident/policy event is produced per new
        detect.py alert (detection.new_alert), not per packet. Must never
        raise into the packet pipeline.
        """
        try:
            if not getattr(detection, "new_alert", False):
                return
            if self.suppress_if_blocked(detection):
                return
            match = self.resolve_protected_match(detection.src_ip, detection.dst_ip)
            owner_user_id = getattr(match, "owner_user_id", None)
            protected_ip = getattr(match, "protected_ip", None) or protected_ip
            risk = _detection_level_risk(detection)
            severity = risk.risk_level.value
            attack_type = getattr(detection, "suspected_attack_type", None) or "Suspicious"
            record_risk_entry(
                source_ip=str(detection.src_ip or ""),
                destination_ip=str(detection.dst_ip or ""),
                risk_score=risk.risk_score,
                risk_level=severity,
                protected_ip=protected_ip,
                attack_type=attack_type,
                classification="HIGH_RISK",
            )
            incident, created = incident_manager.ingest_detection(
                source_ip=detection.src_ip,
                attack_type=attack_type,
                destination_ip=detection.dst_ip,
                protocol=getattr(detection, "protocol", None),
                destination_port=getattr(detection, "dst_port", None),
                severity=severity,
                risk_score=risk.risk_score,
                ai_confidence=getattr(detection, "ai_score", None),
                detection_methods=getattr(detection, "detected_by", None),
                anomaly_score=getattr(detection, "anomaly_score", None),
                detection_method=getattr(detection, "detection_method", "none"),
                protected_ip=protected_ip,
                classification="HIGH_RISK",
            )
            self.record_incident(created)
            incident_dict = incident_manager.get(incident.incident_id) or incident.to_dict()
            record_dashboard_incident(incident_dict)
            self.publish_event(
                "incident.created" if created else "incident.updated",
                **incident_dict,
            )
            self.respond(
                detection,
                risk,
                incident,
                severity=severity,
                protected_ip=protected_ip,
                owner_user_id=owner_user_id,
                alert_event=dict(
                    incident_id=incident.incident_id,
                    source_ip=detection.src_ip,
                    destination_ip=detection.dst_ip,
                    severity=severity,
                    attack_type=attack_type,
                    classification="HIGH_RISK",
                    owner_user_id=owner_user_id,
                ),
            )
        except Exception:
            logger.exception("High-risk detection handling failed")

    def respond(self, detection, risk, incident, *, severity, protected_ip, owner_user_id, alert_event):
        """Policy -> firewall -> incident outcome -> e-mail, for one detection event.

        Shared by confirmed attacks, reconnaissance and HIGH_RISK detections.
        Firewall work is queued (firewall_manager never waits on netsh) and
        e-mail is sent off-thread. E-mail: at most one per incident per
        severity, plus one when a block happens. Returns (policy, fw_result).
        """
        incident_id = incident.incident_id
        src = getattr(detection, "src_ip", None)
        context = {
            "active_block": firewall_manager.is_active(src),
            "multi_source_flood": self.multi_source_flood(detection),
        }
        policy = policy_engine.evaluate(risk, detection=detection, context=context)
        if policy is None:
            return None, None
        policy_action = policy.action.value
        try:
            record_policy(detection.to_dict(), risk.to_dict(), policy.to_dict())
        except Exception:
            logger.exception("Policy recording failed")

        self.publish_event(
            "policy.evaluated",
            incident_id=incident_id,
            source_ip=getattr(detection, "src_ip", None),
            destination_ip=getattr(detection, "dst_ip", None),
            action=policy_action,
            duration_seconds=policy.duration_seconds,
            reason=policy.reason,
            attack_type=policy.attack_type,
            classification=policy.classification,
            escalated=policy.escalated,
            detection_method=getattr(detection, "detection_method", "none"),
            anomaly_score=getattr(detection, "anomaly_score", None),
            owner_user_id=owner_user_id,
        )

        fw = None
        if policy.is_block and policy.src_ip:
            fw = firewall_manager.block_ip(
                policy.src_ip, policy.duration_seconds, policy.reason,
                incident_id=incident_id, attack_type=policy.attack_type, protected_ip=protected_ip,
                permanent=policy.permanent, fallback_seconds=policy.temporary_seconds or 3600.0,
            )
            firewall_status = fw.status.value
            if policy.classification == "ATTACK":
                # every source the policy wanted to block for flooding (spoofing guard)
                self.note_flood_source(detection, policy.attack_type)
            if policy.new_offence and fw.applied:
                # one offence per attack episode, only when the block was applied
                policy_engine.record_offence(policy.attack_type, policy.src_ip)
            elif policy.new_offence:
                # not applied: the next packet of this episode tries again
                policy_engine.forget_episode(policy.attack_type, policy.src_ip)
        elif policy.src_ip in firewall_manager.active_ips():
            firewall_status = None  # still blocked by an earlier decision: keep that state
        else:
            firewall_status = FIREWALL_ALERT_ONLY

        current = incident_manager.get(incident_id) or {}
        weaker = _POLICY_RANK.get(policy_action, 0) < _POLICY_RANK.get(current.get("policy_action") or "LOG", 0)
        incident_manager.update_outcome(
            incident_id,
            severity=severity,
            risk_score=getattr(risk, "risk_score", None),
            policy_action=None if weaker else policy_action,
            policy_reason=None if weaker else policy.reason,
            firewall_status=firewall_status,
            firewall_detail=fw.detail if fw is not None else None,
            blocked_until=fw.expires_at if fw is not None and fw.applied else None,
            escalated=policy.escalated,
            classification=policy.classification,
            blocked_at=fw.blocked_at if fw is not None and fw.applied else None,
            block_permanent=bool(fw is not None and fw.applied and fw.permanent),
            block_reason=policy.reason if fw is not None and fw.applied else None,
            new_block=bool(fw is not None and fw.applied and (fw.new or fw.upgraded)),
        )
        incident_dict = incident_manager.get(incident_id) or incident.to_dict()
        record_dashboard_incident(incident_dict)

        if fw is not None and (fw.new or fw.upgraded):
            self.publish_event(
                "firewall.action",
                incident_id=incident_id,
                source_ip=policy.src_ip,
                destination_ip=getattr(detection, "dst_ip", None),
                action=policy_action,
                status=fw.status.value,
                executed=fw.status is FirewallStatus.BLOCKED,
                detail=fw.detail,
                expires_at=fw.expires_at,
                permanent=fw.permanent,
                reason=policy.reason,
                mode=fw.mode,
                detection_method=getattr(detection, "detection_method", "none"),
                anomaly_score=getattr(detection, "anomaly_score", None),
                owner_user_id=owner_user_id,
            )
            if fw.applied:
                record_firewall_marker(
                    "block", ip=policy.src_ip, attack_type=policy.attack_type, permanent=fw.permanent,
                    duration_seconds=policy.duration_seconds, reason=policy.reason, protected_ip=protected_ip,
                )
            block_detection = dict(detection.to_dict(), protected_ip=protected_ip)
            record_block(
                block_detection, policy.to_dict(), firewall_status=fw.status.value,
                verified=fw.status is FirewallStatus.BLOCKED,
                error=fw.detail if fw.status is FirewallStatus.FAILED else None,
            )

        notify = dict(
            protected_ip=protected_ip,
            severity=severity,
            incident=incident_dict,
            policy_action=incident_dict.get("policy_action") or policy_action,
            firewall_status=incident_dict.get("firewall_status") or FIREWALL_ALERT_ONLY,
        )
        try:
            block_done = fw is not None and fw.status in (FirewallStatus.BLOCKED, FirewallStatus.DRY_RUN)
            if block_done and incident_manager.claim_block_alert(incident_id):
                self.dispatch_alert(incident_id, "BLOCK", notify, alert_event)
            elif policy.action is not PolicyActionType.LOG and incident_manager.claim_alert(incident_id):
                self.dispatch_alert(incident_id, severity, notify, alert_event)
        except Exception:
            logger.exception("Incident e-mail dispatch failed")
        return policy, fw

    def process_packet(self, packet):
        self.record_packet_received()

        try:
            from scapy.layers.inet import IP, TCP, UDP

            if not packet.haslayer(IP):
                self.record_packet_processed()
                return

            ip = packet[IP]
            src_ip = ip.src
            dst_ip = ip.dst

            src_port = None
            dst_port = None
            tcp_flags = None
            proto = int(getattr(packet, "proto", 6))

            if packet.haslayer(TCP):
                tcp = packet[TCP]
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
                tcp_flags = int(tcp.flags)
                proto = 6
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                src_port = int(udp.sport)
                dst_port = int(udp.dport)
                proto = 17

            # --- CAPTURE PERSISTENCE (before any gate) ---
            # Every IP packet the sniffer delivers is persisted to the active
            # capture session(s) it belongs to, whether or not a registered
            # endpoint IP matches and whether or not detection later runs.
            capture_ids = self.capture_observed_packet(
                packet,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                tcp_flags=tcp_flags,
            )

            # --- PROTECTED ENDPOINT VISIBILITY GATE ---
            # Any packet touching a registered endpoint (either direction) is
            # VISIBLE (Live Traffic, Network Flows, capture sessions).
            # Only inbound, non-legitimate packets proceed to detection and
            # enforcement.
            protected_ips = self.endpoint_registry.active_protected_ips()
            if not protected_ips:
                self.record_packet_processed()
                return

            inbound = dst_ip in protected_ips
            outbound = src_ip in protected_ips
            if not (inbound or outbound):
                self.record_packet_processed()
                return

            # If both ends are protected, treat as inbound so it is inspected.
            protected_ip = dst_ip if inbound else src_ip
            direction = "INBOUND" if inbound else "OUTBOUND"
            packet_size = len(packet)
            local_ips = get_local_ips_cached()

            # Track every endpoint-touching packet so locally-initiated flows
            # are known before their inbound replies arrive.
            connection_tracker.record_packet(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto=proto,
                local_ips=local_ips,
            )

            is_legit = inbound and connection_tracker.is_legitimate_response(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto=proto,
                local_ips=local_ips,
            )

            if not inbound or is_legit:
                # Visibility only: no detection, no risk, no policy, no counters.
                logger.debug(
                    "Visibility-only %s packet: %s:%s -> %s:%s proto=%s legit_response=%s",
                    direction, src_ip, src_port, dst_ip, dst_port, proto, is_legit,
                )
                self.record_visibility_only(
                    packet,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    proto=proto,
                    protected_ip=protected_ip,
                    direction=direction,
                    packet_size=packet_size,
                    is_legitimate_response=bool(is_legit),
                )
                self.update_capture_rows(
                    capture_ids,
                    direction=direction,
                    protected_ip=protected_ip,
                    **({"verification_status": "LEGITIMATE"} if (not inbound or is_legit) else {}),
                )
                self.record_packet_processed()
                return

            detection = detect.classify(packet)
            if detection is None:
                self.record_packet_processed()
                return

            self.record_detection()
            detection_record = detection.to_dict()
            detection_record["direction"] = direction
            detection_record["protected_ip"] = protected_ip
            detection_record["severity"] = _dashboard_severity(detection.severity)
            for key, value in (
                ("source_port", src_port),
                ("destination_port", dst_port),
                ("packet_size", packet_size),
            ):
                if detection_record.get(key) is None:
                    detection_record[key] = value
            record_detection(detection_record)
            record_live_traffic(detection_record)

            self.apply_detection_to_capture(capture_ids, detection, direction, protected_ip)

            if not detection.is_attack:
                # Reconnaissance (port scan) is neither NORMAL nor a confirmed attack: show it on
                # the dashboard, but do not run risk/policy/firewall for it.
                if getattr(detection, "is_reconnaissance", False):
                    self.handle_reconnaissance(detection, detection_record, protected_ip)
                elif str(getattr(detection, "severity", "")) == "HIGH_RISK":
                    self.handle_high_risk(detection, protected_ip)
                self.record_packet_processed()
                return

            detection.is_legitimate_response = False

            source_ip = getattr(detection, "src_ip", None)
            destination_ip = getattr(detection, "dst_ip", None)
            protected_match = self.resolve_protected_match(source_ip, destination_ip)
            protected_ip = getattr(protected_match, "protected_ip", None)
            protected_endpoint_id = getattr(protected_match, "endpoint_id", None)
            owner_user_id = getattr(protected_match, "owner_user_id", None)

            logger.debug(
                "MATCH: src=%s dst=%s matched_endpoint_id=%s "
                "matched_protected_ip=%s matched_owner_user_id=%s side=%s",
                source_ip,
                destination_ip,
                protected_endpoint_id,
                protected_ip,
                owner_user_id,
                getattr(protected_match, "side", None),
            )

            self.publish_event(
                "detection.attack",
                source_ip=source_ip,
                destination_ip=destination_ip,
                attack_type=getattr(detection, "attack_type", None),
                ai_confidence=getattr(detection, "ai_score", None),
                detection_methods=list(getattr(detection, "detected_by", None) or []),
                detection_method=getattr(detection, "detection_method", "none"),
                anomaly_score=getattr(detection, "anomaly_score", None),
                protocol=getattr(detection, "protocol", None),
                packet_size=getattr(detection, "packet_size", None),
                protected_ip=protected_ip,
                protected_endpoint_id=protected_endpoint_id,
                owner_user_id=owner_user_id,
            )

            risk = risk_engine.assess(detection)
            if risk is None:
                self.record_packet_processed()
                return

            severity = getattr(
                getattr(risk, "risk_level", None), "value", "UNKNOWN"
            ) or "UNKNOWN"

            risk_score_value = getattr(risk, "risk_score", None)
            if risk_score_value is not None:
                self.attach_capture_correlation(capture_ids, risk_score=risk_score_value)
                try:
                    record_risk_entry(
                        source_ip=str(source_ip or ""),
                        destination_ip=str(destination_ip or ""),
                        risk_score=risk_score_value,
                        risk_level=severity,
                        protected_ip=protected_ip,
                        attack_type=getattr(detection, "attack_type", None),
                    )
                except Exception:
                    logger.exception("Risk history recording failed")

            self.publish_event(
                "risk.assessed",
                source_ip=source_ip,
                destination_ip=destination_ip,
                attack_type=getattr(detection, "attack_type", None),
                risk_score=getattr(risk, "risk_score", None),
                severity=severity,
                threat_intel_score=getattr(risk, "threat_intel_score", 0.0),
                behavior_score=getattr(risk, "behavior_score", 0.0),
                asset_criticality=getattr(risk, "asset_criticality", "MEDIUM"),
                detection_method=getattr(risk, "detection_method", "none"),
                anomaly_score=getattr(risk, "anomaly_score", None),
                owner_user_id=owner_user_id,
            )

            if protected_ip is None:
                self.record_packet_processed()
                return

            if self.suppress_if_blocked(detection):
                # already blocked: Live Traffic / risk keep counting, no new incident or alert
                self.record_packet_processed()
                return

            incident, created = incident_manager.ingest_detection(
                source_ip=detection.src_ip,
                attack_type=detection.attack_type or "Unknown",
                destination_ip=getattr(detection, "dst_ip", None),
                protocol=getattr(detection, "protocol", None),
                destination_port=getattr(detection, "dst_port", None),
                severity=severity,
                risk_score=getattr(risk, "risk_score", None),
                ai_confidence=getattr(detection, "ai_score", None),
                detection_methods=getattr(detection, "detected_by", None),
                anomaly_score=getattr(detection, "anomaly_score", None),
                detection_method=getattr(detection, "detection_method", "none"),
                protected_ip=protected_ip,
                classification=getattr(detection, "classification", None) or "ATTACK",
            )

            self.record_incident(created)
            self.attach_capture_correlation(capture_ids, incident_id=incident.incident_id)

            incident_dict = incident.to_dict()
            record_dashboard_incident(incident_dict)
            logger.debug(
                "INCIDENT: incident_id=%s incident_protected_ip=%s",
                incident.incident_id,
                incident.protected_ip,
            )

            self.publish_event(
                "incident.created" if created else "incident.updated",
                **incident_dict,
            )

            policy, fw = self.respond(
                detection,
                risk,
                incident,
                severity=severity,
                protected_ip=protected_ip,
                owner_user_id=owner_user_id,
                alert_event=dict(
                    incident_id=incident.incident_id,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    severity=severity,
                    detection_method=getattr(detection, "detection_method", "none"),
                    anomaly_score=getattr(detection, "anomaly_score", None),
                    owner_user_id=owner_user_id,
                ),
            )
            if policy is None:
                self.record_packet_processed()
                return

            self.log_event(
                detection, risk, policy, fw.status.value if fw is not None else FIREWALL_ALERT_ONLY,
                incident.incident_id, created,
            )

            self.record_packet_processed()

        except Exception as exc:
            self.record_processing_failure(exc)

    # Firewall states in which the source really is blocked right now. DRY_RUN is
    # not: nothing stops the traffic, so the operator keeps seeing every alert.
    SUPPRESSING_STATES = frozenset({"BLOCKED", "PENDING", "PERMANENT"})
    MAX_SUPPRESSED_KEYS = 4096

    def suppress_if_blocked(self, detection) -> bool:
        """True when ``detection``'s source is actively blocked: no new incident,
        alert, e-mail or toast is produced for it. The block's incident (if still
        ACTIVE) quietly counts the packet; Live Traffic was already recorded.
        The suppression ends by itself when the block expires or is unblocked.
        """
        src = getattr(detection, "src_ip", None)
        if not src:
            return False
        try:
            if firewall_manager.status_for(src) not in self.SUPPRESSING_STATES:
                return False
            block = firewall_manager.active_block(src) or {}
            incident_manager.touch(block.get("incident_id"),
                                   detection_methods=getattr(detection, "detected_by", None))
        except Exception:
            logger.exception("Already-blocked check failed for %s", src)
            return False
        key = block.get("block_id") or src
        with self.metrics_lock:
            self.suppressed_total += 1
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            self._suppressed.move_to_end(key)
            while len(self._suppressed) > self.MAX_SUPPRESSED_KEYS:
                self._suppressed.popitem(last=False)
        return True

    def suppressed_count(self, block_id) -> int:
        with self.metrics_lock:
            return int(self._suppressed.get(block_id, 0))

    MULTI_SOURCE_WINDOW_SECONDS = 3600.0
    MULTI_SOURCE_MIN_SOURCES = 3

    def note_flood_source(self, detection, attack_type):
        """Remember which sources were blocked for flooding which target."""
        target = getattr(detection, "dst_ip", None)
        # Only single-source flood verdicts count: spoofed floods appear as many
        # DoS sources. DDoS-labelled sources are never permanent anyway, and
        # benign hosts briefly labelled DDoS during a flood must not shield the
        # real attacker.
        if not target or attack_type != "DoS":
            return
        now = time.time()
        with self.metrics_lock:
            sources = self._flood_sources.setdefault(target, {})
            sources[getattr(detection, "src_ip", None)] = now
            if len(sources) > 256:
                for ip in sorted(sources, key=sources.get)[:128]:
                    sources.pop(ip, None)
            if len(self._flood_sources) > 1024:
                self._flood_sources.pop(next(iter(self._flood_sources)))

    def multi_source_flood(self, detection) -> bool:
        """>= 3 different sources were blocked for flooding this target recently.

        Per-source PERMANENT blocks are refused then: flood sources are
        easily spoofed and would permanently block innocent hosts. (A DDoS
        verdict alone is not used: during a single-source flood, ordinary
        traffic from other hosts can briefly make the target look like a
        DDoS victim, which must not shield the real attacker.)
        """
        target = getattr(detection, "dst_ip", None)
        if not target:
            return False
        now = time.time()
        with self.metrics_lock:
            recent = [t for t in self._flood_sources.get(target, {}).values()
                      if now - t < self.MULTI_SOURCE_WINDOW_SECONDS]
            return len(recent) >= self.MULTI_SOURCE_MIN_SOURCES

    def dispatch_alert(self, incident_id, severity, notify_kwargs, alert_event):
        """Send the incident e-mail on the alert worker; on success mark the
        alert as sent and publish ``alert.sent`` (same order as before)."""

        def send():
            return incident_email_notifier.notify(**notify_kwargs)

        def on_delivered():
            incident_manager.mark_alert_sent(incident_id)
            self.publish_event("alert.sent", **alert_event)

        return alert_dispatcher.submit((incident_id, severity), send, on_delivered)

    @staticmethod
    def log_event(detection, risk, policy, firewall_status, incident_id, incident_created):
        ai = getattr(detection, "ai_score", None)
        logger.info(
            "%s -> %s | Incident=%s (new=%s) | AI=%s | Risk=%.3f (%s) | Policy=%s (duration=%.1fs) | Firewall=%s",
            getattr(detection, "src_ip", "unknown"),
            getattr(detection, "attack_type", "unknown"),
            incident_id,
            incident_created,
            "N/A" if ai is None else f"{ai:.3f}",
            getattr(risk, "risk_score", 0.0),
            getattr(risk, "risk_level", "unknown"),
            getattr(policy, "action", "unknown"),
            getattr(policy, "duration_seconds", 0),
            firewall_status,
        )



ids_app = AIIDPSApplication()


def on_firewall_change(record: dict) -> None:
    """Firewall worker callback: async status changes (BLOCKED, FAILED,
    EXPIRED, UNBLOCKED) are written to the linked incident and announced."""
    try:
        incident_id = record.get("incident_id")
        incident = None
        if incident_id:
            incident_manager.update_outcome(
                incident_id,
                firewall_status=record["status"],
                firewall_detail=record.get("detail") or "",
                blocked_until=record.get("expires_at") if record.get("active") else None,
                blocked_at=record.get("blocked_at") if record.get("active") else None,
                block_permanent=bool(record.get("permanent")) if record.get("active") else None,
            )
            incident = incident_manager.get(incident_id)
            if incident:
                record_dashboard_incident(incident)
        if record["status"] in (FirewallStatus.EXPIRED.value, FirewallStatus.UNBLOCKED.value):
            record_firewall_marker(
                "expire" if record["status"] == FirewallStatus.EXPIRED.value else "unblock",
                ip=record.get("ip"), attack_type=record.get("attack_type"), permanent=bool(record.get("permanent")),
                reason=record.get("detail"), protected_ip=record.get("protected_ip"),
            )
        AIIDPSApplication.publish_event(
            "firewall.action",
            incident_id=incident_id,
            source_ip=record.get("ip"),
            destination_ip=record.get("protected_ip"),
            protected_ip=record.get("protected_ip"),
            status=record["status"],
            executed=record["status"] == FirewallStatus.BLOCKED.value,
            detail=record.get("detail"),
            mode=record.get("mode"),
            expires_at=record.get("expires_at"),
            permanent=bool(record.get("permanent")),
            reason=record.get("reason"),
        )
        if (
            incident
            and record["status"] == FirewallStatus.BLOCKED.value
            and incident_manager.claim_block_alert(incident_id)
        ):
            ids_app.dispatch_alert(
                incident_id,
                "BLOCK",
                dict(
                    protected_ip=incident.get("protected_ip"),
                    severity=incident.get("severity") or "HIGH",
                    incident=incident,
                    policy_action=incident.get("policy_action") or "BLOCK",
                    firewall_status=record["status"],
                ),
                dict(
                    incident_id=incident_id,
                    source_ip=record.get("ip"),
                    destination_ip=incident.get("destination_ip"),
                    severity=incident.get("severity"),
                    classification=incident.get("classification"),
                ),
            )
    except Exception:
        logger.exception("Firewall status update failed")


firewall_manager.set_protected_ip_provider(ids_app.endpoint_registry.active_protected_ips)
if firewall_manager.mode_source == "os-env":
    firewall_manager.set_mode_source(setting_source("IDPS_FIREWALL_MODE"))
firewall_manager.add_listener(on_firewall_change)


def apply_runtime_config(path: str | None = None) -> None:
    """P26: the runtime-config values that used to be validated and then ignored.

    log_level sets the log level; firewall_enabled=false forces the firewall
    to mode "off" (never the other way: true leaves IDPS_FIREWALL_MODE in
    charge). Fields that still control nothing are reported once.
    """
    path = path or ids_app.config_path
    try:
        config = load_config(path)
    except (OSError, ValueError) as exc:
        logger.warning("Runtime config %s not applied: %s", path, exc)
        return
    logging.getLogger().setLevel(getattr(logging, config.log_level, logging.INFO))
    if not config.firewall_enabled and firewall_manager.mode != "off":
        logger.warning("firewall_enabled=false in %s: firewall mode forced to 'off' (was %s)",
                       path, firewall_manager.mode)
        firewall_manager.mode = "off"
        firewall_manager.set_mode_source(f"firewall_enabled=false in {path}")
    for message in ignored_settings(config):
        logger.warning(message)


def start_background_services():
    """Incident lifecycle timer + firewall worker (reconciles persisted blocks)."""
    from policy_engine import offence_log

    offence_log.preload()  # repeat-offender history, before the first packet
    apply_runtime_config()
    for path in unloaded_dotenv_files():
        logger.warning(
            "A .env file exists at %s but was not loaded (CHIPI was started from %s; loaded: %s). "
            "Settings such as IDPS_FIREWALL_MODE from that file are NOT in effect.",
            path, os.getcwd(), DOTENV_PATH or "none",
        )
    incident_manager.start_lifecycle()
    firewall_manager.start()


def stop_background_services():
    firewall_manager.shutdown()
    incident_manager.stop_lifecycle()

try:
    recovered_sessions = capture_session.recover_incomplete_sessions()
    if recovered_sessions:
        logger.warning(
            "Recovered %d capture sessions left ACTIVE by a previous process; marked INCOMPLETE with exports generated from persisted packets.",
            recovered_sessions,
        )
except Exception:
    logger.exception("Capture-session crash recovery failed at startup.")

app.register_blueprint(
    create_runtime_observer_blueprint(require_auth, ids_app, event_bus, auth_store, require_admin=require_admin)
)

app.register_blueprint(create_settings_blueprint(require_auth, lambda: auth_store))
app.register_blueprint(
    create_capture_session_blueprint(require_auth, context_provider=ids_app.capture_context)
)


def configure_logging():
    log_dir = os.getenv("IDPS_LOG_DIR", "logs")
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    handlers = []

    try:
        os.makedirs(log_dir, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            os.path.join(log_dir, "app_runtime.log"),
            maxBytes=10 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)
    except OSError:
        pass

    console_handler = logging.StreamHandler(sys.stdout)
    if hasattr(console_handler.stream, "reconfigure"):
        try:
            console_handler.stream.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
    console_handler.setFormatter(formatter)
    handlers.append(console_handler)

    logging.basicConfig(level=logging.INFO, handlers=handlers, force=True)


def main():
    configure_logging()
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    is_reloader_child = os.environ.get("WERKZEUG_RUN_MAIN") == "true"
    should_start_ids = is_reloader_child or not debug_mode

    warm_up_models_async()
    if should_start_ids:
        start_background_services()
        ids_app.start()

    try:
        app.run(host="127.0.0.1", port=5050, debug=debug_mode)
    except KeyboardInterrupt:
        pass
    finally:
        ids_app.stop()
        if should_start_ids:
            stop_background_services()


if __name__ == "__main__":
    main()