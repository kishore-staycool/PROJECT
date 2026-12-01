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


# Optional provider of the mail settings saved on the Settings page (task 4);
# app.py installs it. Returns None to fall back to the IDPS_SMTP_* environment.
_settings_provider = None


def set_settings_provider(provider) -> None:
    global _settings_provider
    _settings_provider = provider


def _saved_config():
    if _settings_provider is None:
        return None
    try:
        return _settings_provider()
    except Exception:  # noqa: BLE001 - never let a settings problem break e-mail
        logger.exception("Saved mail settings unavailable; using the environment")
        return None


def smtp_source() -> str:
    """Where the effective SMTP configuration comes from: settings, env or none."""
    if _saved_config():
        return "settings"
    return "env" if os.getenv("IDPS_SMTP_HOST", "").strip() else "none"


def _get_smtp_config():
    """SMTP configuration: the Settings page if saved, otherwise the environment."""
    saved = _saved_config()
    if saved:
        return saved["host"], int(saved["port"]), saved["from_addr"], saved["password"]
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
    # one snapshot: host, sender, user name and password always come from the same source
    saved = _saved_config()
    if saved:
        host, port, from_addr, password = saved["host"], int(saved["port"]), saved["from_addr"], saved["password"]
        username = saved.get("username") or from_addr
    else:
        host, port, from_addr, password = _get_smtp_config()
        username = os.getenv("IDPS_SMTP_USERNAME", "").strip() or from_addr
    if not all([host, from_addr, password]):
        logger.error("SMTP not configured")
        return False
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls(context=ssl.create_default_context())
        server.login(username, password)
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