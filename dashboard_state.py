"""Thread-safe in-memory SOC dashboard state.

This module stores only records produced by the real CHIPI runtime. It never
creates synthetic dashboard data. Traffic is visible for packets that touch a
registered endpoint in either direction; IDS/IPS decisions remain controlled
by the application pipeline.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import Any, Iterable

_LOCK = threading.RLock()
_MAX_TRAFFIC = 2000
_MAX_DETECTIONS = 1000
_MAX_RISK = 1000
_MAX_BLOCKS = 500
_MAX_INCIDENTS = 500
_MAX_POLICIES = 500
_MAX_RECON = 500

_live_traffic: deque[dict[str, Any]] = deque(maxlen=_MAX_TRAFFIC)
_detections: deque[dict[str, Any]] = deque(maxlen=_MAX_DETECTIONS)
# P19: total_packets / total_attacks count only the records still in the deques
# above (the last 2000 / 1000). These monotonic counters give real lifetime
# totals: [packets, attacks] per protected IP, and over everything.
_LIFETIME_KEYS_MAX = 10_000
_lifetime: dict[str, list[int]] = {}
_lifetime_all = [0, 0]


def _count_lifetime(record: dict[str, Any], index: int) -> None:
    """Caller holds _LOCK. index 0 = packet, 1 = attack."""
    _lifetime_all[index] += 1
    key = record.get("protected_ip")
    if key:
        counts = _lifetime.get(key)
        if counts is None:
            if len(_lifetime) >= _LIFETIME_KEYS_MAX:
                return
            counts = _lifetime[key] = [0, 0]
        counts[index] += 1
_risk_history: deque[dict[str, Any]] = deque(maxlen=_MAX_RISK)
_firewall_blocks: deque[dict[str, Any]] = deque(maxlen=_MAX_BLOCKS)
_incidents: deque[dict[str, Any]] = deque(maxlen=_MAX_INCIDENTS)
_policies: deque[dict[str, Any]] = deque(maxlen=_MAX_POLICIES)
# One entry per reconnaissance event (e.g. one port scan), keyed by detect.py's alert_id.
_reconnaissance: "OrderedDict[str, dict[str, Any]]" = OrderedDict()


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


def _classification_of(record: dict[str, Any]) -> str:
    """NORMAL / RECONNAISSANCE / ATTACK for a traffic or detection record."""
    return record.get("classification") or ("ATTACK" if record.get("is_attack") else "NORMAL")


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


def _as_ip_set(protected_ips) -> set[str] | None:
    # Callers pass lists; membership tests against a set are O(1).
    if protected_ips is None or isinstance(protected_ips, (set, frozenset)):
        return protected_ips
    return set(protected_ips)


def _newest_first(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items.sort(key=lambda row: float(row.get("timestamp") or 0.0), reverse=True)
    return items


def _copy_filtered(items: Iterable[dict[str, Any]], protected_ips: set[str] | None, limit: int) -> list[dict[str, Any]]:
    # Filter and sort references, then copy only the rows actually returned
    # (previously every matching record -- up to 2000 -- was copied under the
    # global lock before slicing). Stable sort => identical output order.
    protected_ips = _as_ip_set(protected_ips)
    matched = _newest_first([item for item in items if _matches_protected(item, protected_ips)])
    return [dict(item) for item in matched[: max(1, min(int(limit), 2000))]]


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
        _count_lifetime(record, 0)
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
        "classification": _classification_of(data),
        "alert_id": data.get("alert_id"),
    }
    with _LOCK:
        _detections.append(record)
        if record["is_attack"]:
            _count_lifetime(record, 1)
    return record


def record_reconnaissance(data: dict[str, Any]) -> dict[str, Any]:
    """Create or update the dashboard entry for one reconnaissance event (e.g. a port scan).

    Called for every packet of the event, so the entry keeps growing evidence (ports probed,
    SYN count, packets) instead of freezing at the first alert. Entries are keyed by alert_id.
    """
    data = dict(data or {})
    behavior = (data.get("evidence") or {}).get("behavior") or {}
    source_ip = _first(data, "source_ip", "src_ip", default="")
    destination_ip = _first(data, "destination_ip", "dst_ip", default="")
    attack_type = data.get("attack_type") or data.get("suspected_attack_type") or "PortScan"
    event_id = data.get("alert_id") or f"{source_ip}|{attack_type}|{destination_ip}"
    ts = _as_float(data.get("timestamp"), _now())

    with _LOCK:
        record = _reconnaissance.get(event_id)
        if record is None:
            record = {"alert_id": event_id, "first_seen": ts, "packets_seen": 0, "peak_severity_rank": 0}
            _reconnaissance[event_id] = record
            while len(_reconnaissance) > _MAX_RECON:
                _reconnaissance.popitem(last=False)
        else:
            _reconnaissance.move_to_end(event_id)
        rank = {"NORMAL": 0, "SUSPICIOUS": 1, "HIGH_RISK": 2, "ATTACK": 3}.get(str(data.get("severity")), 0)
        record.update({
            "timestamp": ts,
            "last_seen": ts,
            "source_ip": str(source_ip or ""),
            "destination_ip": str(destination_ip or ""),
            "protected_ip": data.get("protected_ip"),
            "attack_type": attack_type,
            "classification": "RECONNAISSANCE",
            "is_attack": False,
            "severity": data.get("severity") or "SUSPICIOUS",
            "risk_score": _as_float(data.get("risk_score")),
            "confidence": _as_float(data.get("confidence")),
            "detection_method": data.get("detection_method") or "none",
            "detection_rule": data.get("detection_rule"),
            "reasons": list(data.get("reasons") or []),
            "scan_type": behavior.get("scan_type"),
            "target_ip": behavior.get("target_ip"),
            "unique_dst_ports": behavior.get("unique_dst_ports", data.get("unique_dst_ports")),
            "unique_dst_hosts": behavior.get("unique_dst_hosts", data.get("unique_dst_hosts")),
            "syn_count": behavior.get("syn_count", data.get("syn_count")),
            "packet_count": behavior.get("packet_count", data.get("packet_count")),
            "scan_span_seconds": behavior.get("scan_span_seconds"),
            "probes_per_second": behavior.get("probes_per_second"),
            "detection_window": behavior.get("detection_window", data.get("detection_window")),
        })
        record["packets_seen"] += 1
        record["peak_severity_rank"] = max(record["peak_severity_rank"], rank)
        return dict(record)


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
        _add_to_series(record)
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


def get_reconnaissance_events(protected_ips: set[str] | None = None, limit: int = 100) -> list[dict[str, Any]]:
    """Reconnaissance events (one per scan), newest first."""
    with _LOCK:
        return _copy_filtered(_reconnaissance.values(), protected_ips, limit)


def get_dashboard_snapshot(protected_ips: set[str] | None = None) -> dict[str, Any]:
    protected_ips = _as_ip_set(protected_ips)
    with _LOCK:
        # Traffic and detections are only counted, so they are not copied
        # (previously ~3000 dicts were copied per poll just to be counted).
        total = 0
        normal_count = 0
        recon_packets = 0
        for x in _live_traffic:
            if _matches_protected(x, protected_ips):
                total += 1
                classification = _classification_of(x)
                # NORMAL means classified NORMAL; reconnaissance and attack traffic are never counted as normal.
                if classification == "NORMAL":
                    normal_count += 1
                elif classification == "RECONNAISSANCE":
                    recon_packets += 1
        detection_records = 0
        attack_count = 0
        for x in _detections:
            if _matches_protected(x, protected_ips):
                detection_records += 1
                if x.get("is_attack"):
                    attack_count += 1
        incidents = [dict(x) for x in _incidents if _matches_protected(x, protected_ips)]
        blocks = [dict(x) for x in _firewall_blocks if _matches_protected(x, protected_ips)]
        # Reconnaissance records are mutated in place by record_reconnaissance(),
        # so the 50 returned rows are copied while still holding the lock.
        recon_matched = _newest_first([x for x in _reconnaissance.values() if _matches_protected(x, protected_ips)])
        recon_total = len(recon_matched)
        recon_events = [dict(x) for x in recon_matched[:50]]
        if protected_ips is None:
            lifetime_packets, lifetime_attacks = _lifetime_all
        else:
            lifetime_packets = sum(_lifetime.get(ip, (0, 0))[0] for ip in protected_ips)
            lifetime_attacks = sum(_lifetime.get(ip, (0, 0))[1] for ip in protected_ips)

    normal_pct = round((normal_count / total) * 100, 2) if total else 0.0

    return {
        "total_packets": total,
        "total_attacks": attack_count,
        "normal_traffic_pct": normal_pct,
        "active_incidents": incidents,
        "active_blocks": blocks,
        "traffic_records": total,
        "detection_records": detection_records,
        "total_reconnaissance": recon_total,
        "reconnaissance_packets": recon_packets,
        "reconnaissance_events": recon_events,
        # P19: total_packets / total_attacks above are the recent window
        # (window_size); these are the real totals since start-up.
        "lifetime_packets": lifetime_packets,
        "lifetime_attacks": lifetime_attacks,
        "window_size": {"packets": _MAX_TRAFFIC, "detections": _MAX_DETECTIONS},
    }


def clear_dashboard_state() -> None:
    with _LOCK:
        _live_traffic.clear()
        _detections.clear()
        _lifetime.clear()
        _lifetime_all[0] = _lifetime_all[1] = 0
        _risk_history.clear()
        _firewall_blocks.clear()
        _incidents.clear()
        _policies.clear()
        _markers.clear()
        for per_key in _risk_series.values():
            per_key.clear()
        _reconnaissance.clear()

# ---------------------------------------------------------------------------
# Risk time series (task 3): pre-bucketed per tenant key, never rebuilt from
# the raw history. record_risk_entry() updates one bucket per resolution.
# ---------------------------------------------------------------------------
RISK_RANGES: dict[str, tuple[int, int]] = {"15m": (900, 10), "1h": (3600, 60), "24h": (86400, 300)}
_MAX_TYPES_PER_SERIES = 5
_MAX_MARKERS = 1000
_MAX_MARKERS_IN_RESPONSE = 80  # keeps the 24 h response well under 30 KB
_MAX_SERIES_KEYS = 256


class _RiskBucket:
    __slots__ = ("max", "sum", "count", "types")

    def __init__(self):
        self.max = 0.0
        self.sum = 0.0
        self.count = 0
        self.types: dict[str, int] = {}


# range -> tenant key -> OrderedDict[bucket_start -> _RiskBucket]
_risk_series: dict[str, dict[Any, "OrderedDict[int, _RiskBucket]"]] = {name: {} for name in RISK_RANGES}
_markers: deque[dict[str, Any]] = deque(maxlen=_MAX_MARKERS)


def _series_key(record: dict[str, Any]) -> tuple:
    """The tenant key of a record: its protected endpoint, or (without one) both
    destination and source, so it is visible to whichever side is protected,
    exactly like the tables (task 3 low item: it used to keep only one of them)."""
    if record.get("protected_ip"):
        return (record["protected_ip"],)
    return tuple(ip for ip in (record.get("destination_ip"), record.get("source_ip")) if ip) or (None,)


def _key_visible(key: tuple, protected_ips: set[str] | None) -> bool:
    return protected_ips is None or any(ip is not None and ip in protected_ips for ip in key)


def _add_to_series(record: dict[str, Any]) -> None:
    """Caller holds _LOCK."""
    ts = float(record["timestamp"])
    score = float(record["risk_score"])
    attack = str(record.get("attack_type") or "Unknown")
    key = _series_key(record)
    for name, (span, step) in RISK_RANGES.items():
        per_key = _risk_series[name]
        buckets = per_key.get(key)
        if buckets is None:
            if len(per_key) >= _MAX_SERIES_KEYS:
                per_key.pop(next(iter(per_key)))
            buckets = per_key[key] = OrderedDict()
        start = int(ts // step) * step
        bucket = buckets.get(start)
        if bucket is None:
            bucket = buckets[start] = _RiskBucket()
            horizon = start - span - step
            while buckets and next(iter(buckets)) < horizon:
                buckets.popitem(last=False)
        bucket.max = max(bucket.max, score)
        bucket.sum += score
        bucket.count += 1
        bucket.types[attack] = bucket.types.get(attack, 0) + 1


def record_firewall_marker(kind: str, *, ip: str | None, attack_type: str | None = None,
                           permanent: bool = False, duration_seconds: float | None = None,
                           reason: str | None = None, protected_ip: str | None = None,
                           timestamp: float | None = None) -> dict[str, Any]:
    """A block / unblock / expiry event for the risk chart."""
    marker = {
        "t": _as_float(timestamp, _now()), "kind": str(kind), "ip": ip, "attack_type": attack_type,
        "permanent": bool(permanent),
        "duration_seconds": None if permanent else _as_float(duration_seconds),
        "reason": (reason or "")[:160], "protected_ip": protected_ip,
    }
    with _LOCK:
        _markers.append(marker)
    return marker


def get_risk_timeseries(range_name: str = "15m", protected_ips: set[str] | None = None,
                        now: float | None = None) -> dict[str, Any]:
    """Pre-bucketed risk series for one range, columnar and compact.

    ``max``/``avg`` are None for empty buckets; ``by_type`` holds the top
    attack types (plus "Other") per bucket; markers are blocks/unblocks/expiries.
    """
    if range_name not in RISK_RANGES:
        raise ValueError(f"range must be one of {', '.join(RISK_RANGES)}")
    span, step = RISK_RANGES[range_name]
    protected_ips = _as_ip_set(protected_ips)
    now = _now() if now is None else float(now)
    n = span // step
    last = int(now // step) * step
    t0 = last - (n - 1) * step
    maxes = [None] * n
    sums = [0.0] * n
    counts = [0] * n
    types: list[dict[str, int]] = [dict() for _ in range(n)]
    with _LOCK:
        for key, buckets in _risk_series[range_name].items():
            if not _key_visible(key, protected_ips):
                continue
            for start, bucket in buckets.items():
                i = (start - t0) // step
                if 0 <= i < n:
                    maxes[i] = bucket.max if maxes[i] is None else max(maxes[i], bucket.max)
                    sums[i] += bucket.sum
                    counts[i] += bucket.count
                    for attack, c in bucket.types.items():
                        types[i][attack] = types[i].get(attack, 0) + c
        markers = [dict(m) for m in _markers
                   if m["t"] >= t0 and _key_visible((m.get("protected_ip"), m.get("ip")), protected_ips)]
    totals: dict[str, int] = {}
    for per in types:
        for attack, c in per.items():
            totals[attack] = totals.get(attack, 0) + c
    top_types = [t for t, _ in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:_MAX_TYPES_PER_SERIES]]
    by_type = {t: [per.get(t, 0) for per in types] for t in top_types}
    if len(totals) > len(top_types):
        by_type["Other"] = [sum(c for a, c in per.items() if a not in top_types) for per in types]
    top = [max(per.items(), key=lambda kv: (kv[1], kv[0]))[0] if per else None for per in types]
    avg = [round(sums[i] / counts[i], 1) if counts[i] else None for i in range(n)]
    peak = max((m for m in maxes if m is not None), default=None)
    for m in markers:
        m.pop("protected_ip", None)
        m["reason"] = (m.get("reason") or "")[:60]
    return {
        "range": range_name, "step": step, "t0": t0, "n": n,
        "max": [round(m, 1) if m is not None else None for m in maxes],
        "avg": avg, "count": counts, "top": top, "by_type": by_type,
        "markers": markers[-_MAX_MARKERS_IN_RESPONSE:],
        "summary": {
            "peak": round(peak, 1) if peak is not None else None,
            "peak_t": t0 + maxes.index(peak) * step if peak is not None else None,
            "detections": sum(counts),
            "top_attack": top_types[0] if top_types else None,
            "blocks": sum(1 for m in markers if m["kind"] == "block"),
        },
    }
