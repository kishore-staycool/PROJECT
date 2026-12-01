"""Notification service for incident alerts.

This module sends email notifications for security incidents.
"""

from __future__ import annotations

import logging
from datetime import datetime
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict

from email_verification import smtp_send, verification_email_configured

logger = logging.getLogger(__name__)


def _fmt_time(value) -> str:
    try:
        return datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return "N/A"


def _block_text(incident: Dict[str, Any], firewall_status: str) -> str:
    """Block times for the e-mail: blocked at, duration / PERMANENT, expiry, reason."""
    if not incident.get("blocked_at") or str(firewall_status).upper() not in ("BLOCKED", "DRY_RUN", "PENDING"):
        return ""
    if incident.get("permanent"):
        span = "PERMANENT (never expires; unblock from the Firewall page)"
    else:
        expires = incident.get("expires_at") or incident.get("blocked_until")
        try:
            minutes = round((float(expires) - float(incident["blocked_at"])) / 60)
            span = f"{minutes} min, expires {_fmt_time(expires)}"
        except (TypeError, ValueError):
            span = f"expires {_fmt_time(expires)}"
    reason = incident.get("block_reason") or incident.get("policy_reason") or "N/A"
    return (f"Blocked at         : {_fmt_time(incident['blocked_at'])}\n"
            f"Block duration     : {span}\n"
            f"Block reason       : {reason}\n")


def _format_incident_email(
    protected_ip: str,
    severity: str,
    incident: Dict[str, Any],
    policy_action: str,
    firewall_status: str,
) -> tuple[str, str]:
    """Build (subject, body) for an incident notification email."""
    incident_id = incident.get("incident_id", "UNKNOWN")
    attack_type = incident.get("attack_type") or incident.get("family") or "Unknown"
    src_ip = incident.get("src_ip") or incident.get("source_ip") or "Unknown"
    dst_ip = incident.get("dst_ip") or incident.get("destination_ip") or protected_ip
    risk_score = incident.get("risk_score", "N/A")
    timestamp = incident.get("last_seen") or incident.get("timestamp") or incident.get("created_at") or "N/A"

    block_line = _block_text(incident, firewall_status)
    subject = f"[CHIPI-IDPS] {severity} alert: {attack_type} on {protected_ip}"
    if block_line and incident.get("permanent"):
        subject = f"[CHIPI-IDPS] PERMANENT block: {attack_type} from {src_ip}"
    body = f"""CHIPI-IDPS Security Alert

Protected endpoint : {protected_ip}
Severity           : {severity}
Attack type        : {attack_type}
Source IP          : {src_ip}
Destination IP     : {dst_ip}
Risk score         : {risk_score}
Policy action      : {policy_action}
Firewall status    : {firewall_status}
{block_line}Incident ID        : {incident_id}
Last seen          : {timestamp}

This is an automated notification from your CHIPI-IDPS deployment.
"""
    return subject, body


def _send_email(to_addr: str, subject: str, body: str) -> bool:
    try:
        if not smtp_send(to_addr, subject, body):
            logger.error("SMTP not configured; cannot send incident email")
            return False
        logger.info("Incident email sent to %s: %s", to_addr, subject)
        return True
    except Exception as exc:
        logger.error("Failed to send incident email to %s: %s", to_addr, exc)
        return False


class IncidentEmailNotifier:
    """Send incident notifications via email."""

    def __init__(self, auth_store):
        self.auth_store = auth_store

    def notify(
        self,
        protected_ip: str,
        severity: str,
        incident: Dict[str, Any],
        policy_action: str,
        firewall_status: str,
    ) -> bool:
        """Send an incident notification email.

        Returns True if the email was sent successfully.
        """
        if not verification_email_configured():
            logger.debug("SMTP not configured; skipping email notification")
            return False

        recipient = self.auth_store.get_incident_recipient(protected_ip, severity)
        if not recipient:
            logger.debug("No recipient found for protected IP %s", protected_ip)
            return False

        to_addr = recipient.get("email")
        if not to_addr:
            logger.warning("Recipient record for %s has no email address", protected_ip)
            return False

        subject, body = _format_incident_email(
            protected_ip, severity, incident, policy_action, firewall_status
        )
        return _send_email(to_addr, subject, body)


class AsyncAlertDispatcher:
    """Run incident e-mail delivery off the packet-processing thread.

    SMTP connect + STARTTLS + login + send (10 s timeouts each) used to run
    inline in process_packet, stalling capture whenever the mail server was
    slow. Deliveries now run on one background worker, in submission order.

    ``key`` (incident id + severity) guards against duplicate mails: while a
    delivery for a key is in flight, further submissions for the same key are
    skipped -- the synchronous code could never send twice because it marked
    the alert as sent before the next packet was processed. A higher severity
    is a different key, so escalation mails behave as before.
    """

    def __init__(self, max_workers: int = 1):
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="alert-mail")
        self._lock = threading.Lock()
        self._in_flight: set = set()

    def submit(self, key, send: Callable[[], bool], on_delivered: Callable[[], None] | None = None) -> bool:
        """Queue ``send``; call ``on_delivered`` after it returns True. False if skipped."""
        with self._lock:
            if key in self._in_flight:
                return False
            self._in_flight.add(key)

        def _run():
            try:
                if send() and on_delivered is not None:
                    on_delivered()
            except Exception:
                logger.exception("Incident alert delivery failed for %s", key)
            finally:
                with self._lock:
                    self._in_flight.discard(key)

        try:
            self._executor.submit(_run)
        except RuntimeError:  # interpreter shutting down
            with self._lock:
                self._in_flight.discard(key)
            return False
        return True

    def in_flight(self) -> int:
        with self._lock:
            return len(self._in_flight)
