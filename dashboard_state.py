"""Thread-safe in-memory SOC dashboard state.

This module stores only records produced by the real CHIPI runtime. It never
creates synthetic dashboard data. Traffic is visible for packets that touch a
registered endpoint in either direction; IDS/IPS decisions remain controlled
by the application pipeline.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Iterable

_LOCK = threading.RLock()
_MAX_TRAFFIC = 2000
_MAX_DETECTIONS = 1000
_MAX_RISK = 1000
_MAX_BLOCKS = 500
_MAX_INCIDENTS = 500
_MAX_POLICIES = 500

_live_traffic: deque[dict[str, Any]] = deque(maxlen=_MAX_TRAFFIC)
_detections: deque[dict[str, Any]] = deque(maxlen=_MAX_DETECTIONS)
_risk_history: deque[dict[str, Any]] = deque(maxlen=_MAX_RISK)
_firewall_blocks: deque[dict[str, Any]] = deque(maxlen=_MAX_BLOCKS)
_incidents: deque[dict[str, Any]] = deque(maxlen=_MAX_INCIDENTS)
_policies: deque[dict[str, Any]] = deque(maxlen=_MAX_POLICIES)


def _now() -> float:
    return time.time()


def _first(data: dict[str, Any], *names: str, default=None):
    for name in names:
        value = data.get(name)
        if value is not None:
            return value
    return default


def _as_float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _canonical_flow_id(source_ip, source_port, destination_ip, destination_port, protocol) -> str:
    left = f"{source_ip or ''}:{'' if source_port is None else source_port}"
    right = f"{destination_ip or ''}:{'' if destination_port is None else destination_port}"
    return "|".join(sorted((left, right))) + f"|{protocol or ''}"


def _matches_protected(record: dict[str, Any], protected_ips: set[str] | None) -> bool:
    if protected_ips is None:
        return True
    if not protected_ips:
        return False
    return any(
        value in protected_ips
        for value in (
            record.get("protected_ip"),
            record.get("source_ip"),
            record.get("destination_ip"),
            record.get("src_ip"),
            record.get("dst_ip"),
        )
    )


def _copy_filtered(items: Iterable[dict[str, Any]], protected_ips: set[str] | None, limit: int) -> list[dict[str, Any]]:
    output = [dict(item) for item in items if _matches_protected(item, protected_ips)]
    output.sort(key=lambda row: float(row.get("timestamp") or 0.0), reverse=True)
    return output[: max(1, min(int(limit), 2000))]


def record_live_traffic(data: dict[str, Any]) -> dict[str, Any]:
    """Record one real packet/traffic observation for the dashboard."""
    data = dict(data or {})
    source_ip = _first(data, "source_ip", "src_ip", default="")
    destination_ip = _first(data, "destination_ip", "dst_ip", default="")
    source_port = _first(data, "source_port", "src_port")
    destination_port = _first(data, "destination_port", "dst_port")
    protocol = _first(data, "protocol", "proto", default="")
    protected_ip = data.get("protected_ip")
    direction = data.get("direction")
    if not direction and protected_ip:
        direction = "INBOUND" if destination_ip == protected_ip else "OUTBOUND"

    record = {
        "timestamp": _as_float(data.get("timestamp"), _now()),
        "source_ip": str(source_ip or ""),
        "source_port": source_port,
        "destination_ip": str(destination_ip or ""),
        "destination_port": destination_port,
        "protocol": protocol,
        "direction": direction or "UNKNOWN",
        "protected_ip": protected_ip,
        "flow_id": data.get("flow_id") or _canonical_flow_id(source_ip, source_port, destination_ip, destination_port, protocol),
        "classification": data.get("classification") or ("ATTACK" if data.get("is_attack") else "NORMAL"),
        "attack_type": data.get("attack_type"),
        "severity": data.get("severity") or data.get("risk_level") or "NORMAL",
        "is_attack": bool(data.get("is_attack", False)),
        "ai_score": _as_float(data.get("ai_score")),
        "anomaly_score": _as_float(data.get("anomaly_score")),
        "risk_score": _as_float(data.get("risk_score")),
        "detection_method": data.get("detection_method") or "traffic_visibility",
        "is_legitimate_response": bool(data.get("is_legitimate_response", False)),
        "packet_size": data.get("packet_size"),
    }
    with _LOCK:
        _live_traffic.append(record)
    return record


def record_detection(data: dict[str, Any]) -> dict[str, Any]:
    data = dict(data or {})
    record = {
        "timestamp": _as_float(data.get("timestamp"), _now()),
        "source_ip": _first(data, "source_ip", "src_ip", default=""),
        "destination_ip": _first(data, "destination_ip", "dst_ip", default=""),
        "protected_ip": data.get("protected_ip"),
        "attack_type": data.get("attack_type"),
        "severity": data.get("severity") or data.get("risk_level") or "UNKNOWN",
        "risk_score": _as_float(data.get("risk_score")),
        "ai_score": _as_float(data.get("ai_score")),
        "anomaly_score": _as_float(data.get("anomaly_score")),
        "detection_method": data.get("detection_method") or "none",
        "detected_by": list(data.get("detected_by") or data.get("detection_methods") or []),
        "is_attack": bool(data.get("is_attack", False)),
    }
    with _LOCK:
        _detections.append(record)
    return record


def record_risk_entry(*, source_ip: str, destination_ip: str, risk_score: float, risk_level: str, protected_ip: str | None = None, timestamp: float | None = None, **extra) -> dict[str, Any]:
    score = _as_float(risk_score)
    if score is None:
        raise ValueError("risk_score must be numeric")
    record = {
        "timestamp": _as_float(timestamp, _now()),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protected_ip": protected_ip,
        "risk_score": score,
        "risk_level": str(risk_level or "UNKNOWN"),
        **extra,
    }
    with _LOCK:
        _risk_history.append(record)
    return record


def record_incident(incident: dict[str, Any]) -> dict[str, Any]:
    record = dict(incident or {})
    record.setdefault("timestamp", record.get("last_seen") or record.get("first_seen") or _now())
    with _LOCK:
        incident_id = record.get("incident_id")
        if incident_id:
            for index, current in enumerate(_incidents):
                if current.get("incident_id") == incident_id:
                    _incidents[index] = record
                    break
            else:
                _incidents.append(record)
        else:
            _incidents.append(record)
    return record


def record_policy(detection: dict[str, Any], risk: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    record = {
        "timestamp": _now(),
        "source_ip": _first(detection, "source_ip", "src_ip", default=""),
        "destination_ip": _first(detection, "destination_ip", "dst_ip", default=""),
        "protected_ip": detection.get("protected_ip"),
        "attack_type": detection.get("attack_type"),
        "risk_score": _as_float(risk.get("risk_score")),
        "risk_level": risk.get("risk_level") or "UNKNOWN",
        "action": policy.get("action") or "UNKNOWN",
        "duration_seconds": policy.get("duration_seconds", 0),
        "reason": policy.get("reason"),
    }
    with _LOCK:
        _policies.append(record)
    return record


def record_block(detection: dict[str, Any], policy: dict[str, Any], firewall_status: str | None = None, verified: bool | None = None, error: str | None = None) -> dict[str, Any]:
    action = policy.get("action") or "UNKNOWN"
    if firewall_status is None:
        firewall_status = "POLICY DECIDED BLOCK"
    record = {
        "timestamp": _now(),
        "source_ip": _first(detection, "source_ip", "src_ip", default=""),
        "destination_ip": _first(detection, "destination_ip", "dst_ip", default=""),
        "protected_ip": detection.get("protected_ip"),
        "action": action,
        "duration_seconds": policy.get("duration_seconds", 0),
        "status": firewall_status,
        "firewall_status": firewall_status,
        "verified": verified,
        "error": error,
    }
    with _LOCK:
        _firewall_blocks.append(record)
    return record


def get_live_traffic(limit: int = 200, protected_ips: set[str] | None = None) -> list[dict[str, Any]]:
    with _LOCK:
        return _copy_filtered(_live_traffic, protected_ips, limit)


def get_risk_history(limit: int = 200, protected_ips: set[str] | None = None) -> list[dict[str, Any]]:
    """Return risk history (real risk_score values) written by record_risk_entry()."""
    with _LOCK:
        return _copy_filtered(_risk_history, protected_ips, limit)


def get_firewall_blocks(protected_ips: set[str] | None = None, limit: int = 200) -> list[dict[str, Any]]:
    with _LOCK:
        return _copy_filtered(_firewall_blocks, protected_ips, limit)


def get_dashboard_snapshot(protected_ips: set[str] | None = None) -> dict[str, Any]:
    with _LOCK:
        traffic = [dict(x) for x in _live_traffic if _matches_protected(x, protected_ips)]
        detections = [dict(x) for x in _detections if _matches_protected(x, protected_ips)]
        incidents = [dict(x) for x in _incidents if _matches_protected(x, protected_ips)]
        blocks = [dict(x) for x in _firewall_blocks if _matches_protected(x, protected_ips)]

    attack_count = sum(1 for x in detections if x.get("is_attack"))
    normal_count = sum(1 for x in traffic if not x.get("is_attack"))
    total = len(traffic)
    normal_pct = round((normal_count / total) * 100, 2) if total else 0.0

    return {
        "total_packets": total,
        "total_attacks": attack_count,
        "normal_traffic_pct": normal_pct,
        "active_incidents": incidents,
        "active_blocks": blocks,
        "traffic_records": total,
        "detection_records": len(detections),
    }


def clear_dashboard_state() -> None:
    with _LOCK:
        _live_traffic.clear()
        _detections.clear()
        _risk_history.clear()
        _firewall_blocks.clear()
        _incidents.clear()
        _policies.clear()