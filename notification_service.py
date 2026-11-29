"""Notification service for incident alerts.

This module sends email notifications for security incidents.
"""

from __future__ import annotations

import logging
import os
import smtplib
from email.mime.text import MIMEText
from typing import Any, Dict, Optional

from email_verification import verification_email_configured

logger = logging.getLogger(__name__)


def _get_smtp_config():
    """Read SMTP configuration from environment (same keys as email_verification.py)."""
    host = os.getenv("IDPS_SMTP_HOST", "").strip()
    port = int(os.getenv("IDPS_SMTP_PORT", "587"))
    from_addr = os.getenv("IDPS_SMTP_FROM", "").strip()
    password = os.getenv("IDPS_SMTP_PASSWORD", "").strip()
    return host, port, from_addr, password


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

    subject = f"[CHIPI-IDPS] {severity} alert: {attack_type} on {protected_ip}"
    body = f"""CHIPI-IDPS Security Alert

Protected endpoint : {protected_ip}
Severity           : {severity}
Attack type        : {attack_type}
Source IP          : {src_ip}
Destination IP     : {dst_ip}
Risk score         : {risk_score}
Policy action      : {policy_action}
Firewall status    : {firewall_status}
Incident ID        : {incident_id}
Last seen          : {timestamp}

This is an automated notification from your CHIPI-IDPS deployment.
"""
    return subject, body


def _send_email(to_addr: str, subject: str, body: str) -> bool:
    host, port, from_addr, password = _get_smtp_config()
    if not all([host, from_addr, password]):
        logger.error("SMTP not configured; cannot send incident email")
        return False

    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = from_addr
        msg["To"] = to_addr

        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            server.login(from_addr, password)
            server.send_message(msg)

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