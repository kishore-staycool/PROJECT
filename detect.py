"""Rule and AI detection for live packets."""

from __future__ import annotations

import anomaly_detector
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet, Raw

from feature_extractor import ordered_model_vector
from flow_tracker import tracker as flow_tracker
from model_bundle import validate_bundle
from network_identity import get_local_ips

logger = logging.getLogger(__name__)
BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = "advanced_ids_model.h5"
SCALER_PATH = "scaler.pkl"
LABEL_CLASSES_PATH = "label_classes.json"
FEATURE_NAMES_PATH = "feature_names.json"
CLIP_THRESHOLDS_PATH = "clip_thresholds.json"
MODEL_MANIFEST_PATH = "model_manifest.json"

NORMAL_LABELS = {"benign", "normal", "normal traffic"}
AI_SCORE_THRESHOLD = 0.7
AI_CONFIRMATION_THRESHOLD = 0.85
AI_MIN_PACKETS = 3
AI_MIN_DURATION_SECONDS = 0.25
DDOS_PACKET_RATE_THRESHOLD = 100
DDOS_SELF_REPLY_PACKET_RATE_THRESHOLD = 500
DDOS_TIME_WINDOW_SECONDS = 10
DDOS_CONFIRMATION_WINDOWS = 2
PORT_SCAN_PORT_THRESHOLD = 20
PORT_SCAN_TIME_WINDOW_SECONDS = 60
PORT_SCAN_CONFIRMATION_WINDOWS = 2
PORT_SCAN_STEALTH_THRESHOLD = 10
BRUTE_FORCE_ATTEMPT_THRESHOLD = 8
BRUTE_FORCE_TIME_WINDOW_SECONDS = 30
BRUTE_FORCE_CONFIRMATION_WINDOWS = 2
BRUTE_FORCE_AGGREGATE_THRESHOLD = 15
BRUTE_FORCE_AGGREGATE_MIN_DESTINATIONS = 3
BRUTE_FORCE_PORTS = {21, 22, 23, 25, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900}
MIN_CONFIRMATION_SIGNALS = 2
ANOMALY_CONFIRMATION_WINDOWS = 2
SLOW_CONNECTION_MIN_DURATION_SECONDS = 10.0
SLOW_CONNECTION_MAX_BYTES_PER_SEC = 500.0
SLOW_CONNECTION_MIN_IDLE_MEAN_SECONDS = 2.0
SLOW_CONNECTION_PORTS = {80, 443, 8080, 8443}
SLOW_CONNECTION_CONFIRMATION_WINDOWS = 2

# --- TLS record recognition -------------------------------------------------
#
# Root cause being fixed here: _check_injection_signatures() previously ran
# plaintext SQLi/XSS/command-injection/path-traversal regexes against the raw
# TCP payload bytes of EVERY packet carrying a Raw layer, with no distinction
# between plaintext application payloads and encrypted TLS application data.
# Because TLS ciphertext is high-entropy binary content, the injection
# regexes (which look for short byte sequences such as backtick pairs,
# "../../", or "$(...)") can incidentally match ciphertext bytes purely by
# chance. When that happened on a flow the local machine itself initiated
# (e.g. a normal HTTPS response from Google/YouTube/Gmail), the resulting
# inj_flag=True unconditionally defeated the is_self_initiated_reply
# suppression in classify() below, producing a false "Command Injection" /
# "SQL Injection" / etc. classification on completely normal encrypted
# browsing traffic.
#
# Fix: recognize the standard TLS record layer header (RFC 5246 section 6.2 /
# RFC 8446 section 5.1) at the START of the payload and skip plaintext
# signature matching for payloads that look like TLS records. This is a
# well-known, cheap, passive heuristic (the same leading bytes are used by
# JA3/JA3S fingerprinting and Zeek's SSL analyzer to identify TLS records
# without decrypting them) -- it does not require decrypting anything, does
# not assume port 443 is safe, and does not touch is_self_initiated_reply,
# FlowTracker, or any other detector. Genuine plaintext attacks (HTTP, or any
# other non-TLS payload) are completely unaffected and continue to be
# scanned exactly as before.
_TLS_CONTENT_TYPES = frozenset({0x14, 0x15, 0x16, 0x17})  # change_cipher_spec, alert, handshake, application_data
_TLS_VERSION_MAJOR = 0x03  # SSL 3.0 / TLS 1.0-1.3 all report major version 3
_TLS_VERSION_MINORS = frozenset({0x00, 0x01, 0x02, 0x03, 0x04})
_TLS_MAX_RECORD_LENGTH = 16384 + 2048  # RFC cap (16384) plus slack for TLS 1.3 padding/overhead


def _looks_like_tls_record(payload: bytes) -> bool:
    """Return True if `payload` starts with a plausible TLS record header.

    Checks the standard 5-byte TLS record layer header: ContentType (1
    byte, one of change_cipher_spec/alert/handshake/application_data),
    ProtocolVersion (2 bytes, major=3), and a 16-bit record length that is
    internally consistent with a real TLS record (non-zero, within the
    protocol's maximum record size). This does not decrypt or interpret the
    TLS payload itself -- it only recognizes the outer record framing that
    every TLS record (including encrypted application_data) is required to
    have, which is enough to distinguish TLS traffic from plaintext
    application payloads without assuming any IP/port is inherently safe.
    """
    if len(payload) < 5:
        return False
    content_type = payload[0]
    version_major = payload[1]
    version_minor = payload[2]
    if content_type not in _TLS_CONTENT_TYPES:
        return False
    if version_major != _TLS_VERSION_MAJOR or version_minor not in _TLS_VERSION_MINORS:
        return False
    record_length = (payload[3] << 8) | payload[4]
    if record_length == 0 or record_length > _TLS_MAX_RECORD_LENGTH:
        return False
    return True


INJECTION_PATTERNS: dict[str, list[re.Pattern]] = {
    "SQL Injection": [
        re.compile(rb"(?i)\bunion\s+select\b"),
        re.compile(rb"(?i)\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?"),
        re.compile(rb"(?i)'\s*or\s*'[^']*'\s*=\s*'"),
        re.compile(rb"(?i)\bxp_cmdshell\b"),
        re.compile(rb"(?i)\bsleep\(\s*\d+\s*\)"),
        re.compile(rb"(?i)\bbenchmark\(\s*\d+"),
        re.compile(rb"(?i)\b(select|union).{0,80}\bfrom\b.{0,80}\binformation_schema\b"),
        re.compile(rb"(?i);\s*drop\s+table\b"),
        re.compile(rb"(?i)'\s*;\s*--"),
    ],
    "Cross-Site Scripting (XSS)": [
        re.compile(rb"(?i)<script[\s>]"),
        re.compile(rb"(?i)javascript\s*:"),
        re.compile(rb"(?i)\bonerror\s*="),
        re.compile(rb"(?i)\bonload\s*="),
        re.compile(rb"(?i)<img[^>]+onerror"),
    ],
    "Command Injection": [
        re.compile(rb";\s*(cat|ls|whoami|wget|curl|nc|bash|sh|ping)\s"),
        re.compile(rb"\|\s*(cat|ls|whoami|wget|curl|nc|bash|sh)\s"),
        re.compile(rb"`[^`]{1,80}`"),
        re.compile(rb"\$\([^)]{1,80}\)"),
        re.compile(rb"(?i)&&\s*(cat|ls|whoami|dir|type)\s"),
    ],
    "Path Traversal": [
        re.compile(rb"\.\./\.\./"),
        re.compile(rb"\.\.\\\.\.\\"),
        re.compile(rb"(?i)\.\.%2f\.\.%2f"),
        re.compile(rb"(?i)/etc/passwd"),
        re.compile(rb"(?i)boot\.ini"),
        re.compile(rb"(?i)win\.ini"),
    ],
}

_model = None
_scaler = None
_label_classes: list[str] | None = None
_feature_names: list[str] | None = None
_clip_thresholds: dict[str, float] = {}
_artifacts_load_error: Exception | None = None
_packet_counter: dict[str, list[float]] = {}
_port_scan_tracker: dict[str, list[tuple[float, int]]] = {}
_stealth_scan_tracker: dict[str, list[tuple[float, int, int]]] = {}
_brute_force_tracker: dict[tuple[str, int], list[float]] = {}
_brute_force_aggregate_tracker: dict[str, list[tuple[float, str, int]]] = {}
_confirmation_state: dict[tuple[str, str], dict[str, int | float]] = {}
_confirmation_lock = threading.RLock()


def _artifact_path(name: str) -> Path:
    return BASE_DIR / name


@dataclass
class DetectionResult:
    src_ip: str
    protocol: int
    packet_size: int
    is_attack: bool
    attack_type: str | None
    ai_score: float | None
    reasons: list[str] = field(default_factory=list)
    detected_by: list[str] = field(default_factory=list)
    is_self_initiated_reply: bool = False
    dst_ip: str | None = None
    dst_port: int | None = None
    anomaly_score: float | None = None
    detection_method: str = "none"

    def to_dict(self) -> dict:
        return self.__dict__


def _load_artifacts() -> None:
    global _model, _scaler, _label_classes, _feature_names, _clip_thresholds, _artifacts_load_error
    if _artifacts_load_error is not None or _model is not None:
        return
    try:
        bundle = validate_bundle(BASE_DIR)
        _feature_names = bundle["features"]
        _label_classes = bundle["labels"]
        _clip_thresholds = bundle["clip_thresholds"]

        import joblib
        from tensorflow.keras.models import load_model

        _scaler = joblib.load(_artifact_path(SCALER_PATH))
        expected = getattr(_scaler, "n_features_in_", None)
        if expected is not None and int(expected) != len(_feature_names):
            raise RuntimeError(
                f"Artifact mismatch: scaler expects {expected}, feature_names.json has {len(_feature_names)}"
            )
        _model = load_model(_artifact_path(MODEL_PATH), compile=False)

        model_output_count = getattr(_model, "output_shape", (None, None))[-1]
        if model_output_count is not None and int(model_output_count) != len(_label_classes):
            raise RuntimeError(
                f"Artifact mismatch: model outputs {model_output_count} classes but label_classes.json has {len(_label_classes)}"
            )

        _artifacts_load_error = None
    except Exception as exc:
        _model = None
        _scaler = None
        _label_classes = None
        _feature_names = None
        _clip_thresholds = None
        _artifacts_load_error = exc
        logger.warning("AI artifacts unavailable or inconsistent; rule detection remains active: %s", exc)


def _check_ddos(src_ip: str, is_self_initiated_reply: bool) -> tuple[bool, list[str]]:
    now = time.time()
    with _confirmation_lock:
        _packet_counter.setdefault(src_ip, []).append(now)
        _packet_counter[src_ip] = [t for t in _packet_counter[src_ip] if now - t < DDOS_TIME_WINDOW_SECONDS]
        rate = len(_packet_counter[src_ip])
    threshold = DDOS_SELF_REPLY_PACKET_RATE_THRESHOLD if is_self_initiated_reply else DDOS_PACKET_RATE_THRESHOLD
    if rate > threshold:
        context = "self-initiated reply" if is_self_initiated_reply else "unsolicited traffic"
        return True, [
            f"excessive packet rate ({rate}/{DDOS_TIME_WINDOW_SECONDS}s; threshold {threshold})",
            f"suspicious traffic rate ({context})",
        ]
    return False, []


def _check_port_scan(src_ip: str, packet: Packet, now: float) -> tuple[bool, list[str]]:
    if not packet.haslayer(TCP):
        return False, []

    tcp = packet[TCP]
    dst_port = int(tcp.dport)
    flags = int(tcp.flags)

    with _confirmation_lock:
        _port_scan_tracker.setdefault(src_ip, []).append((now, dst_port))
        _port_scan_tracker[src_ip] = [
            (t, p) for t, p in _port_scan_tracker[src_ip]
            if now - t < PORT_SCAN_TIME_WINDOW_SECONDS
        ]
        unique_ports = len({p for _, p in _port_scan_tracker[src_ip]})

        is_syn_only = bool(flags & 0x02) and not bool(flags & 0x10)  # SYN, no ACK
        is_fin_only = bool(flags & 0x01) and not bool(flags & 0x02) and not bool(flags & 0x10)  # FIN, no SYN/ACK
        is_null = flags == 0  # No flags set

        if is_syn_only or is_fin_only or is_null:
            _stealth_scan_tracker.setdefault(src_ip, []).append((now, dst_port, flags))
            _stealth_scan_tracker[src_ip] = [
                (t, p, f) for t, p, f in _stealth_scan_tracker[src_ip]
                if now - t < PORT_SCAN_TIME_WINDOW_SECONDS
            ]
            stealth_count = len(_stealth_scan_tracker[src_ip])
        else:
            stealth_count = len(_stealth_scan_tracker.get(src_ip, []))

    if unique_ports > PORT_SCAN_PORT_THRESHOLD:
        return True, [
            f"{unique_ports} distinct ports scanned rapidly",
            "reconnaissance behavior"
        ]

    if stealth_count > PORT_SCAN_STEALTH_THRESHOLD:
        flag_types = []
        if any(f & 0x02 and not f & 0x10 for _, _, f in _stealth_scan_tracker.get(src_ip, [])):
            flag_types.append("SYN-only")
        if any(f & 0x01 and not f & 0x02 and not f & 0x10 for _, _, f in _stealth_scan_tracker.get(src_ip, [])):
            flag_types.append("FIN")
        if any(f == 0 for _, _, f in _stealth_scan_tracker.get(src_ip, [])):
            flag_types.append("NULL")

        return True, [
            f"{stealth_count} stealth scan packets detected ({', '.join(flag_types)} flags)",
            "stealth reconnaissance behavior"
        ]

    return False, []


def _check_brute_force(src_ip: str, packet: Packet, now: float) -> tuple[bool, list[str]]:
    if not packet.haslayer(TCP):
        return False, []
    tcp = packet[TCP]
    dst_port = int(tcp.dport)
    if dst_port not in BRUTE_FORCE_PORTS:
        return False, []
    flags = int(tcp.flags)
    is_syn_only = bool(flags & 0x02) and not bool(flags & 0x10)  # SYN set, ACK not set
    if not is_syn_only:
        return False, []

    dst_ip = packet[IP].dst

    with _confirmation_lock:
        key = (src_ip, dst_port)
        _brute_force_tracker.setdefault(key, []).append(now)
        _brute_force_tracker[key] = [
            t for t in _brute_force_tracker[key] if now - t < BRUTE_FORCE_TIME_WINDOW_SECONDS
        ]
        per_dest_attempts = len(_brute_force_tracker[key])

        _brute_force_aggregate_tracker.setdefault(src_ip, []).append((now, dst_ip, dst_port))
        _brute_force_aggregate_tracker[src_ip] = [
            (t, d, p) for t, d, p in _brute_force_aggregate_tracker[src_ip]
            if now - t < BRUTE_FORCE_TIME_WINDOW_SECONDS
        ]
        aggregate_entries = _brute_force_aggregate_tracker[src_ip]
        aggregate_attempts = len(aggregate_entries)
        distinct_destinations = len({(d, p) for _, d, p in aggregate_entries})

    if per_dest_attempts > BRUTE_FORCE_ATTEMPT_THRESHOLD:
        return True, [
            f"{per_dest_attempts} connection attempts to port {dst_port} within {BRUTE_FORCE_TIME_WINDOW_SECONDS}s",
            "credential brute-force pattern",
        ]

    if (aggregate_attempts > BRUTE_FORCE_AGGREGATE_THRESHOLD and
        distinct_destinations >= BRUTE_FORCE_AGGREGATE_MIN_DESTINATIONS):
        return True, [
            f"{aggregate_attempts} connection attempts across {distinct_destinations} destinations within {BRUTE_FORCE_TIME_WINDOW_SECONDS}s",
            "distributed credential brute-force pattern",
        ]

    return False, []


def _check_slow_connection(src_ip: str, dst_port: int, flow_stats: dict) -> tuple[bool, list[str]]:
    if dst_port not in SLOW_CONNECTION_PORTS:
        return False, []

    duration = flow_stats.get("flow_duration_seconds", 0.0)
    byte_rate = flow_stats.get("flow_bytes_per_sec", 0.0)
    idle_mean = flow_stats.get("idle_mean_seconds", 0.0)
    down_up_ratio = flow_stats.get("down_up_ratio", 0.0)

    if (duration > SLOW_CONNECTION_MIN_DURATION_SECONDS and
        byte_rate < SLOW_CONNECTION_MAX_BYTES_PER_SEC and
        idle_mean > SLOW_CONNECTION_MIN_IDLE_MEAN_SECONDS and
        down_up_ratio < 0.5):
        return True, [
            f"slow-rate connection held for {duration:.1f}s at {byte_rate:.1f} bytes/s",
            f"mean idle gap {idle_mean:.1f}s suggests connection holding",
            "low-and-slow HTTP DoS pattern"
        ]
    return False, []


def _check_injection_signatures(packet: Packet) -> tuple[bool, str | None, list[str]]:
    if not packet.haslayer(Raw):
        return False, None, []
    payload = bytes(packet[Raw].load)
    if not payload:
        return False, None, []
    if _looks_like_tls_record(payload):
        # Encrypted/opaque TLS record framing detected at the start of the
        # payload: this is ciphertext (or TLS handshake/alert/CCS
        # metadata), not a plaintext application payload. Running the
        # plaintext injection regexes against it would only match by
        # incidental byte coincidence, which is exactly the false-positive
        # path this fix closes. Skip signature matching entirely for this
        # packet; genuine attacks carried inside TLS still require actual
        # decryption/inspection at the application layer, which no rule
        # signature over raw ciphertext could ever legitimately detect.
        return False, None, []
    for category, patterns in INJECTION_PATTERNS.items():
        for pattern in patterns:
            if pattern.search(payload):
                return True, category, [f"payload matched {category} signature"]
    return False, None, []


def _get_local_ips() -> set[str]:
    return get_local_ips()


def _is_response_to_local_init(packet: Packet, flow_initiator_ip: str | None) -> bool:
    local_ips = _get_local_ips()
    return flow_initiator_ip is not None and flow_initiator_ip in local_ips and packet[IP].src != flow_initiator_ip


def _prepare_ai_features(flow_stats: dict) -> np.ndarray:
    values = ordered_model_vector(flow_stats)
    features = np.asarray([values], dtype=float)
    if _feature_names is None:
        raise RuntimeError("feature_names.json was not loaded")
    expected = getattr(_scaler, "n_features_in_", None)
    if expected is not None and features.shape[1] != int(expected):
        raise RuntimeError(f"Runtime feature vector has {features.shape[1]} values; scaler expects {expected}")
    for name, upper in _clip_thresholds.items():
        if name in _feature_names:
            index = _feature_names.index(name)
            features[0, index] = min(features[0, index], float(upper))
    return features


def _confirmation_key(src_ip: str, attack_family: str) -> tuple[str, str]:
    return (str(src_ip), str(attack_family))


def _record_confirmation(key: tuple[str, str], signal: str, required_windows: int) -> bool:
    now = time.time()
    expiry = max(DDOS_TIME_WINDOW_SECONDS, PORT_SCAN_TIME_WINDOW_SECONDS)
    with _confirmation_lock:
        state = _confirmation_state.get(key)
        stale = state is not None and (now - float(state.get("last_seen", 0.0)) > expiry)
        if state is None or stale:
            state = {"last_seen": now, "signals": {}}
            _confirmation_state[key] = state
        signals = state["signals"]
        if not isinstance(signals, dict):
            signals = {}
            state["signals"] = signals
        signals[signal] = int(signals.get(signal, 0)) + 1
        state["last_seen"] = now
        return int(signals[signal]) >= required_windows


def _purge_confirmation_state() -> None:
    now = time.time()
    expiry = max(DDOS_TIME_WINDOW_SECONDS, PORT_SCAN_TIME_WINDOW_SECONDS, BRUTE_FORCE_TIME_WINDOW_SECONDS) * 3
    with _confirmation_lock:
        stale = [key for key, value in _confirmation_state.items() if now - float(value.get("last_seen", 0.0)) > expiry]
        for key in stale:
            _confirmation_state.pop(key, None)
        stale_packets = [key for key, values in _packet_counter.items() if not values]
        for key in stale_packets:
            _packet_counter.pop(key, None)
        stale_scans = [key for key, values in _port_scan_tracker.items() if not values]
        for key in stale_scans:
            _port_scan_tracker.pop(key, None)
        for src_ip in list(_stealth_scan_tracker.keys()):
            _stealth_scan_tracker[src_ip] = [
                (t, p, f) for t, p, f in _stealth_scan_tracker[src_ip]
                if now - t < PORT_SCAN_TIME_WINDOW_SECONDS
            ]
        stale_stealth = [src_ip for src_ip, entries in _stealth_scan_tracker.items() if not entries]
        for src_ip in stale_stealth:
            _stealth_scan_tracker.pop(src_ip, None)
        for key in list(_brute_force_tracker.keys()):
            _brute_force_tracker[key] = [
                t for t in _brute_force_tracker[key] if now - t < BRUTE_FORCE_TIME_WINDOW_SECONDS
            ]
        stale_brute_force = [key for key, values in _brute_force_tracker.items() if not values]
        for key in stale_brute_force:
            _brute_force_tracker.pop(key, None)
        for src_ip in list(_brute_force_aggregate_tracker.keys()):
            _brute_force_aggregate_tracker[src_ip] = [
                (t, d, p) for t, d, p in _brute_force_aggregate_tracker[src_ip]
                if now - t < BRUTE_FORCE_TIME_WINDOW_SECONDS
            ]
        stale_aggregate = [src_ip for src_ip, entries in _brute_force_aggregate_tracker.items() if not entries]
        for src_ip in stale_aggregate:
            _brute_force_aggregate_tracker.pop(src_ip, None)


def ai_status() -> dict:
    _load_artifacts()
    available = (
        _artifacts_load_error is None
        and _model is not None
        and _scaler is not None
        and bool(_label_classes)
    )
    anomaly = anomaly_detector.anomaly_status()
    return {
        "ai_available": available,
        "ai_error": None if _artifacts_load_error is None else str(_artifacts_load_error),
        "anomaly_available": anomaly["anomaly_available"],
        "anomaly_error": anomaly["anomaly_error"],
        "rule_detection_active": True,
    }


def _derive_detection_method(detected_by: list[str]) -> str:
    families = []
    if any(entry.startswith("rule:") for entry in detected_by):
        families.append("rule")
    if "ai" in detected_by:
        families.append("ai")
    if any(entry.startswith("anomaly:") for entry in detected_by):
        families.append("anomaly")
    return "+".join(families) if families else "none"


def classify(packet: Packet) -> DetectionResult | None:
    if not packet.haslayer(IP):
        return None

    _purge_confirmation_state()
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = int(packet[IP].proto)
    packet_size = len(packet)
    dst_port = None
    if packet.haslayer(TCP):
        dst_port = int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        dst_port = int(packet[UDP].dport)

    flow_stats = flow_tracker.update(packet)
    is_self_initiated_reply = _is_response_to_local_init(packet, flow_stats.get("initiator_ip"))

    reasons: list[str] = []
    detected_by: list[str] = []
    candidate_type: str | None = None
    ai_score: float | None = None
    signal_strength = 0

    ddos_flag, ddos_reasons = _check_ddos(src_ip, is_self_initiated_reply)
    if ddos_flag:
        reasons.extend(ddos_reasons)
        detected_by.append("rule:ddos")
        signal_strength += 1
        ddos_persistent = _record_confirmation(_confirmation_key(src_ip, "ddos"), "ddos_rate", DDOS_CONFIRMATION_WINDOWS)
    else:
        ddos_persistent = False

    scan_flag, scan_reasons = _check_port_scan(src_ip, packet, time.time())
    if scan_flag:
        reasons.extend(scan_reasons)
        detected_by.append("rule:port_scan")
        signal_strength += 1
        scan_persistent = _record_confirmation(_confirmation_key(src_ip, "port_scan"), "port_scan", PORT_SCAN_CONFIRMATION_WINDOWS)
    else:
        scan_persistent = False

    bf_flag, bf_reasons = _check_brute_force(src_ip, packet, time.time())
    if bf_flag:
        reasons.extend(bf_reasons)
        detected_by.append("rule:brute_force")
        signal_strength += 1
        bf_persistent = _record_confirmation(_confirmation_key(src_ip, "brute_force"), "brute_force", BRUTE_FORCE_CONFIRMATION_WINDOWS)
    else:
        bf_persistent = False

    slow_flag, slow_reasons = _check_slow_connection(
        src_ip, packet[TCP].dport if packet.haslayer(TCP) else 0, flow_stats
    )
    if slow_flag:
        reasons.extend(slow_reasons)
        detected_by.append("rule:slow_connection")
        signal_strength += 1
        slow_persistent = _record_confirmation(
            _confirmation_key(src_ip, "slow_connection"),
            "slow_connection",
            SLOW_CONNECTION_CONFIRMATION_WINDOWS
        )
    else:
        slow_persistent = False

    inj_flag, inj_category, inj_reasons = _check_injection_signatures(packet)
    if inj_flag:
        reasons.extend(inj_reasons)
        detected_by.append(f"rule:injection:{inj_category}")
        signal_strength += 1

    _load_artifacts()
    packets = flow_stats.get("total_fwd_packets", 0) + flow_stats.get("total_backward_packets", 0)
    duration = flow_stats.get("flow_duration_seconds", 0.0)
    if _model is not None and _scaler is not None and _label_classes and (packets >= AI_MIN_PACKETS or duration >= AI_MIN_DURATION_SECONDS):
        try:
            features = _prepare_ai_features(flow_stats)
            prediction = np.asarray(_model.predict(_scaler.transform(features), verbose=0))[0]
            index = int(np.argmax(prediction))
            ai_score = float(prediction[index])
            predicted_label = str(_label_classes[index])
            if predicted_label.strip().lower() not in NORMAL_LABELS and ai_score >= AI_SCORE_THRESHOLD:
                reasons.append(f"AI model predicted '{predicted_label}' with {ai_score:.2f} confidence")
                detected_by.append("ai")
                signal_strength += 1
                ai_persistent = _record_confirmation(_confirmation_key(src_ip, predicted_label), "ai", 2)
            else:
                ai_persistent = False
        except Exception as exc:
            logger.warning("AI inference unavailable for %s; continuing with rules: %s", src_ip, exc)
            ai_score = None
            ai_persistent = False
    else:
        ai_persistent = False

    anomaly_score_value: float | None = None
    anomaly_flag = False
    anomaly_persistent = False
    if packets >= AI_MIN_PACKETS or duration >= AI_MIN_DURATION_SECONDS:
        anomaly_flag, anomaly_score_value = anomaly_detector.evaluate_flow(flow_stats)
        if anomaly_flag:
            reasons.append(f"Anomaly detector flagged {anomaly_detector.UNKNOWN_ANOMALOUS} (score {anomaly_score_value:.2f})")
            detected_by.append("anomaly:UNKNOWN_ANOMALOUS")
            signal_strength += 1
            anomaly_persistent = _record_confirmation(
                _confirmation_key(src_ip, "anomaly"), "anomaly", ANOMALY_CONFIRMATION_WINDOWS
            )

    malicious_evidence = signal_strength >= MIN_CONFIRMATION_SIGNALS
    persistent_behavior = ddos_persistent or scan_persistent or bf_persistent or anomaly_persistent or slow_persistent
    strong_ai = ai_score is not None and ai_score >= AI_CONFIRMATION_THRESHOLD and ai_persistent
    if malicious_evidence and (persistent_behavior or strong_ai) or inj_flag or bf_persistent or slow_persistent:
        if ddos_flag and ddos_persistent:
            candidate_type = "DDoS Attack"
        elif bf_persistent:
            # Confirmed brute force is checked ahead of Port Scan: repeated
            # SYN-only attempts to a single credential-facing port (e.g.
            # 22) simultaneously trip the stealth-scan flag counter (SYN,
            # no ACK) AND the brute-force per-destination counter. Once
            # brute force itself has cleared BRUTE_FORCE_CONFIRMATION_WINDOWS,
            # that repetition is the more specific, more actionable
            # classification for this traffic and must not be shadowed by
            # the generic Port Scan branch that used to be checked first.
            candidate_type = "Brute Force Attempt"
        elif scan_flag and scan_persistent:
            candidate_type = "Port Scan"
        elif slow_persistent:
            candidate_type = "Slow HTTP DoS"
        elif inj_flag:
            candidate_type = inj_category
        else:
            ai_labels = [r for r in reasons if r.startswith("AI model predicted")]
            if ai_labels:
                candidate_type = "AI Detected Threat"
            elif anomaly_flag and anomaly_persistent:
                candidate_type = "Unknown Anomalous Activity"
            else:
                candidate_type = None

    if candidate_type is None:
        return DetectionResult(
            src_ip=src_ip,
            protocol=protocol,
            packet_size=packet_size,
            is_attack=False,
            attack_type=None,
            ai_score=ai_score,
            reasons=reasons,
            detected_by=detected_by,
            is_self_initiated_reply=is_self_initiated_reply,
            dst_ip=dst_ip,
            dst_port=dst_port,
            anomaly_score=anomaly_score_value,
            detection_method=_derive_detection_method(detected_by),
        )

    if is_self_initiated_reply and not strong_ai and not inj_flag and not bf_persistent and not slow_persistent and not (ddos_persistent and signal_strength >= 3):
        return DetectionResult(
            src_ip=src_ip,
            protocol=protocol,
            packet_size=packet_size,
            is_attack=False,
            attack_type=None,
            ai_score=ai_score,
            reasons=reasons + ["traffic is a response to a locally initiated flow; confirmation suppressed"],
            detected_by=detected_by,
            is_self_initiated_reply=True,
            dst_ip=dst_ip,
            dst_port=dst_port,
            anomaly_score=anomaly_score_value,
            detection_method=_derive_detection_method(detected_by),
        )

    return DetectionResult(
        src_ip=src_ip,
        protocol=protocol,
        packet_size=packet_size,
        is_attack=True,
        attack_type=candidate_type,
        ai_score=ai_score,
        reasons=reasons,
        detected_by=detected_by,
        is_self_initiated_reply=is_self_initiated_reply,
        dst_ip=dst_ip,
        dst_port=dst_port,
        anomaly_score=anomaly_score_value,
        detection_method=_derive_detection_method(detected_by),
    )