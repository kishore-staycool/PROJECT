"""Validated persistent runtime configuration for the local IDPS endpoint."""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class RuntimeConfig:
    """User-editable runtime settings; secrets remain outside this file."""

    protected_ips: list[str] = field(default_factory=list)
    capture_interface: str | None = None
    auto_detect_interface: bool = True
    ai_threshold: float = 0.80
    firewall_enabled: bool = True
    log_level: str = "INFO"
    alert_severities: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])


_ALLOWED_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _strict_bool(value: Any, field_name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean")
    return value


def _validate_protected_ips(data: dict[str, Any]) -> list[str]:
    protected = data.get("protected_ips", [])
    if not isinstance(protected, list):
        raise ValueError("protected_ips must be a list of IPv4/IPv6 addresses")
    normalized: list[str] = []
    for value in protected:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("protected_ips must contain only non-empty strings")
        try:
            normalized.append(str(ipaddress.ip_address(value.strip())))
        except ValueError as exc:
            raise ValueError("protected_ips must contain valid IPv4/IPv6 addresses") from exc
    return list(dict.fromkeys(normalized))


def _validate(data: dict[str, Any]) -> RuntimeConfig:
    if not isinstance(data, dict):
        raise ValueError("configuration root must be an object")

    protected = _validate_protected_ips(data)

    threshold = data.get("ai_threshold", 0.80)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= float(threshold) <= 1:
        raise ValueError("ai_threshold must be between 0 and 1")

    level = data.get("log_level", "INFO")
    if not isinstance(level, str) or level.upper() not in _ALLOWED_LEVELS:
        raise ValueError("invalid log_level")
    level = level.upper()

    severities = data.get("alert_severities", ["CRITICAL", "HIGH"])
    if not isinstance(severities, list) or any(
        not isinstance(value, str) or value.upper() not in _ALLOWED_SEVERITIES for value in severities
    ):
        raise ValueError("invalid alert severity")
    normalized_severities = list(dict.fromkeys(value.upper() for value in severities))

    interface = data.get("capture_interface")
    if interface is not None and not isinstance(interface, str):
        raise ValueError("capture_interface must be a string or null")
    normalized_interface = interface.strip() if isinstance(interface, str) else None
    if normalized_interface == "":
        normalized_interface = None

    auto_detect = _strict_bool(data.get("auto_detect_interface"), "auto_detect_interface", True)
    firewall_enabled = _strict_bool(data.get("firewall_enabled"), "firewall_enabled", True)

    return RuntimeConfig(
        protected_ips=protected,
        capture_interface=normalized_interface,
        auto_detect_interface=auto_detect,
        ai_threshold=float(threshold),
        firewall_enabled=firewall_enabled,
        log_level=level,
        alert_severities=normalized_severities,
    )


# P26: fields that are validated for backward compatibility but do NOT control
# anything, and where the real setting lives. (ai_threshold is deliberately not
# wired in: it would change detect.py's frozen detection threshold.)
IGNORED_FIELDS: dict[str, str] = {
    "ai_threshold": "IDPS_AI_THRESHOLD in .env (detect.py)",
    "alert_severities": "each user's notification preferences (Notifications page)",
    "protected_ips": "the registered endpoints (Endpoint Management)",
}


def ignored_settings(config: RuntimeConfig) -> list[str]:
    """One warning per ignored field that a config file sets to a non-default value."""
    defaults = RuntimeConfig()
    return [
        f"runtime config '{name}' is ignored; use {where}"
        for name, where in IGNORED_FIELDS.items()
        if getattr(config, name) != getattr(defaults, name)
    ]


def load_config(path: str | os.PathLike[str]) -> RuntimeConfig:
    """Load validated configuration or return safe defaults when absent."""
    target = Path(path)
    if not target.exists():
        return RuntimeConfig()
    try:
        with target.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError("configuration file contains invalid JSON") from exc
    return _validate(data)


def save_config(path: str | os.PathLike[str], config: RuntimeConfig) -> None:
    """Atomically save validated non-secret runtime settings."""
    validated = _validate(asdict(config))
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".idps-config-", dir=str(target.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(asdict(validated), handle, indent=2)
            handle.write("\n")
        os.replace(temp_name, target)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
