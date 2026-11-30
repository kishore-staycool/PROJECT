# Placeholder: email_verification.py
"""Email verification service for user registration.

This module handles sending verification codes via SMTP.
"""

from __future__ import annotations

import logging
import os
import smtplib
import ssl
from email.mime.text import MIMEText

logger = logging.getLogger(__name__)


def _get_smtp_config():
    """Read SMTP configuration from environment."""
    host = os.getenv("IDPS_SMTP_HOST", "").strip()
    try:
        port = int(os.getenv("IDPS_SMTP_PORT", "587"))
    except ValueError:
        logger.error("IDPS_SMTP_PORT is not an integer; using 587")
        port = 587
    from_addr = os.getenv("IDPS_SMTP_FROM", "").strip()
    password = os.getenv("IDPS_SMTP_PASSWORD", "").strip()
    return host, port, from_addr, password


def smtp_send(to_addr: str, subject: str, body: str) -> bool:
    """Send one plain-text mail over STARTTLS with certificate verification.

    Shared by verification and incident mails. starttls() previously ran
    without an SSL context, i.e. without verifying the server certificate or
    hostname, so the SMTP password and verification codes could be
    intercepted by anyone on the network path.
    """
    host, port, from_addr, password = _get_smtp_config()
    if not all([host, from_addr, password]):
        logger.error("SMTP not configured")
        return False
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls(context=ssl.create_default_context())
        server.login(from_addr, password)
        server.send_message(msg)
    return True


def verification_email_configured() -> bool:
    """Check if SMTP is configured."""
    host, port, from_addr, password = _get_smtp_config()
    return bool(host and from_addr and password)


def send_verification_email(to_addr: str, token: str) -> bool:
    """Send a verification email with the given token."""
    if not verification_email_configured():
        logger.error("SMTP not configured")
        return False

    subject = "Verify your CHIPI-IDPS account"
    body = f"""Welcome to CHIPI-IDPS!

Your verification code is:

{token}

Enter this code to verify your email address.

If you did not request this, you can safely ignore this email.
"""

    try:
        if not smtp_send(to_addr, subject, body):
            return False
        logger.info("Verification email sent to %s", to_addr)
        return True

    except Exception as exc:
        logger.error("Failed to send verification email: %s", exc)
        return False


def send_resend_verification_email(to_addr: str, token: str) -> bool:
    """Send a resend verification email with the given token."""
    if not verification_email_configured():
        logger.error("SMTP not configured")
        return False

    subject = "Resend verification code - CHIPI-IDPS"
    body = f"""CHIPI-IDPS Email Verification

Your new verification code is:

{token}

This code replaces any previous verification code.

If you did not request this, you can safely ignore this email.
"""

    try:
        if not smtp_send(to_addr, subject, body):
            return False
        logger.info("Resend verification email sent to %s", to_addr)
        return True

    except Exception as exc:
        logger.error("Failed to send resend verification email: %s", exc)
        return False