"""Mail server (SMTP) settings entered on the Settings page (task 4, Problem 7).

Stored as one JSON value in the auth database (app_settings, key "smtp"); the
password is encrypted with secret_store (Windows DPAPI) and is never returned
by the API or written to a log. A host saved here takes precedence over the
IDPS_SMTP_* variables in .env; with no saved host, .env is used as before.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable

import secret_store

logger = logging.getLogger(__name__)

SETTING_KEY = "smtp"
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$|^[0-9.:a-fA-F]{2,45}$")


class MailSettings:
    def __init__(self, store_provider: Callable[[], Any], email_validator: Callable[[str], str]):
        self._store = store_provider
        self._validate_email = email_validator

    def _load(self) -> dict[str, Any]:
        try:
            raw = self._store().get_setting(SETTING_KEY)
            return json.loads(raw) if raw else {}
        except Exception:  # noqa: BLE001 - a broken row must never break e-mail entirely
            logger.exception("Stored mail settings unreadable; falling back to .env")
            return {}

    def public_view(self) -> dict[str, Any]:
        data = self._load()
        return {
            "host": data.get("host") or "",
            "port": int(data.get("port") or 587),
            "username": data.get("username") or "",
            "from_addr": data.get("from_addr") or "",
            "password_set": bool(data.get("password")),
            "stored": bool(data.get("host")),
            "encryption_available": secret_store.available(),
        }

    def effective(self) -> dict[str, Any] | None:
        """The saved configuration with the decrypted password, or None (use .env)."""
        data = self._load()
        if not data.get("host"):
            return None
        password = ""
        if data.get("password"):
            try:
                password = secret_store.unprotect(data["password"])
            except Exception:  # noqa: BLE001
                logger.error("Saved SMTP password cannot be decrypted on this Windows account; "
                             "enter it again on the Settings page")
        return {"host": data["host"], "port": int(data.get("port") or 587),
                "from_addr": data.get("from_addr") or "", "username": data.get("username") or "",
                "password": password}

    def save(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and store. ``password`` absent keeps the saved one; "" clears it."""
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        current = self._load()
        host = payload.get("host", current.get("host", ""))
        if not isinstance(host, str):
            raise ValueError("host must be a string")
        host = host.strip()
        if not host:  # clearing the host removes the saved configuration: .env applies again
            self._store().set_setting(SETTING_KEY, None)
            return self.public_view()
        if not _HOST_RE.match(host):
            raise ValueError("host must be a host name or IP address")
        port = payload.get("port", current.get("port", 587))
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be a whole number from 1 to 65535")
        from_addr = payload.get("from_addr", current.get("from_addr", ""))
        if not isinstance(from_addr, str) or not from_addr.strip():
            raise ValueError("from_addr (the sender address) is required")
        from_addr = self._validate_email(from_addr)
        username = payload.get("username", current.get("username", ""))
        if not isinstance(username, str) or len(username) > 254:
            raise ValueError("username must be a string of at most 254 characters")
        stored = {"host": host, "port": port, "from_addr": from_addr, "username": username.strip(),
                  "password": current.get("password") or ""}
        if "password" in payload:
            password = payload["password"]
            if not isinstance(password, str) or len(password) > 512:
                raise ValueError("password must be a string of at most 512 characters")
            stored["password"] = secret_store.protect(password) if password else ""
        self._store().set_setting(SETTING_KEY, json.dumps(stored))
        logger.info("Mail server settings saved (host %s, port %s)", host, port)
        return self.public_view()
