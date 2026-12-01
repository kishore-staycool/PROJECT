"""
CHIPI-IDPS: Packet Classification Engine (stateful hybrid revision)

Combines:
1. Rule-based detection (flow signatures + stateful per-host rules)
2. AI classifier (trained model)
3. Anomaly detection (Isolation Forest)
4. Behavioural tracking (sliding windows, rolling baselines, multi-signal scoring)

Returns DetectionResult with all fields needed for downstream pipeline.

Architecture (additive; public API unchanged)
---------------------------------------------
classify(packet)
  -> flow_tracker.update(packet)            (unchanged integration)
  -> _BehaviorEngine.observe(...)           (NEW: stateful port scan / DoS / DDoS /
                                             brute-force / deviation analysis)
  -> _detect_by_rules_detailed(features)    (flow-feature rules, now evidence-gated)
  -> AI + anomaly inference                 (cached per flow, gated on minimum evidence)
  -> _fuse(...)                             (one risk score, one severity, one label)

Risk scoring
------------
Every behavioural detector produces several *independent signals* in [0, 1].
Each signal has a weight; the detector score is the weighted mean of the signals
that are actually observable (an unobservable signal, e.g. connection failures
when only one direction of traffic is captured, is excluded instead of being
counted as evidence or as counter-evidence). A signal counts as "active" at
>= 0.5. Corroboration caps apply: <2 active signals => score <= 0.45
(SUSPICIOUS at most), 2 active => <= 0.70 (HIGH_RISK at most), >=3 active signals
are required for an ATTACK-level score.

Layers are then fused:
  behaviour      (stateful, packet history)      coefficient 0.95
  flow rules     \\
  AI classifier   > share the same flow features => treated as ONE correlated group:
  anomaly        /   max(contribution) + 0.25 * (sum of the others)
  final = 1 - (1 - behaviour) * (1 - feature_group)   (noisy-OR of 2 independent groups)

Severity bands: NORMAL < 0.30 <= SUSPICIOUS < 0.55 <= HIGH_RISK < 0.75 <= ATTACK.
ATTACK additionally needs >=2 agreeing layers (or a behavioural verdict with >=3
active signals) and is never reported above 0.97. is_attack is True only for ATTACK.

Reconnaissance
--------------
A port scan (label "PortScan") is probing, not exploitation. It is reported with
classification "RECONNAISSANCE" (is_attack stays False, severity is capped at HIGH_RISK)
so the dashboard can show NORMAL / RECONNAISSANCE / ATTACK separately.
"""
from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
from feature_extractor import FEATURE_NAMES, extract_flow_features, ordered_model_vector

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet

from flow_tracker import tracker as flow_tracker

logger = logging.getLogger(__name__)


def _env_float(name: str, default: float, lo: float = -1e18, hi: float = 1e18) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        logger.warning("Invalid value for %s; using default %s", name, default)
        value = default
    if math.isnan(value):
        value = default
    return max(lo, min(hi, value))


def _env_int(name: str, default: int, lo: int = 0, hi: int = 10 ** 9) -> int:
    return int(_env_float(name, float(default), float(lo), float(hi)))


# Model paths
# Task 5: the v3 classifier replaces the broken legacy model. IDPS_AI_MODEL selects it:
#   unset / "v3" -> advanced_ids_model_v3.h5 + scaler_v3.pkl (Pipeline arcsinh->MinMax, then
#                   clip [0,1]); 14 classes of label_classes.json (next to the model file)
#   "legacy"     -> best_model.keras + scaler.pkl with the old 8-entry _LABEL_MAP
#   any other value is a model file path and keeps the legacy behaviour (as before task 5).
# IDPS_AI_SCALER applies to the legacy behaviour only; v3 always uses scaler_v3.pkl.
_AI_MODEL_ENV = os.getenv("IDPS_AI_MODEL", "").strip()
AI_MODE = "v3" if _AI_MODEL_ENV.lower() in ("", "v3") else "legacy"
if AI_MODE == "v3":
    MODEL_PATH = "advanced_ids_model_v3.h5"
    SCALER_PATH = "scaler_v3.pkl"
else:
    MODEL_PATH = "best_model.keras" if _AI_MODEL_ENV.lower() == "legacy" else _AI_MODEL_ENV
    SCALER_PATH = os.getenv("IDPS_AI_SCALER", "scaler.pkl")
ANOMALY_MODEL_PATH = os.getenv("IDPS_ANOMALY_MODEL", "anomaly_isolation_forest.pkl")

# Layer activation thresholds (existing names preserved)
AI_THRESHOLD = _env_float("IDPS_AI_THRESHOLD", 0.5, 0.0, 1.0)
ANOMALY_THRESHOLD = _env_float("IDPS_ANOMALY_THRESHOLD", 0.6, 0.0, 1.0)
RULE_THRESHOLD = _env_float("IDPS_RULE_THRESHOLD", 0.7, 0.0, 1.0)
BEHAVIOR_THRESHOLD = _env_float("IDPS_BEHAVIOR_THRESHOLD", 0.30, 0.05, 1.0)

# Severity bands
SEV_NORMAL = "NORMAL"
SEV_SUSPICIOUS = "SUSPICIOUS"
SEV_HIGH_RISK = "HIGH_RISK"
SEV_ATTACK = "ATTACK"
_SEV_RANK = {SEV_NORMAL: 0, SEV_SUSPICIOUS: 1, SEV_HIGH_RISK: 2, SEV_ATTACK: 3}

# Classification shown on the dashboard (separate from severity)
CLASS_NORMAL = "NORMAL"
CLASS_RECON = "RECONNAISSANCE"
CLASS_ATTACK = "ATTACK"
RECON_LABELS = ("PortScan",)         # attack labels reported as reconnaissance, never as ATTACK

SUSPICIOUS_MIN = _env_float("IDPS_SUSPICIOUS_SCORE", 0.30, 0.05, 0.90)
HIGH_RISK_MIN = _env_float("IDPS_HIGH_RISK_SCORE", 0.55, 0.05, 0.95)
ATTACK_MIN = _env_float("IDPS_ATTACK_SCORE", 0.75, 0.05, 0.99)
if not (SUSPICIOUS_MIN < HIGH_RISK_MIN < ATTACK_MIN):
    logger.warning("Severity thresholds are not strictly increasing; using defaults")
    SUSPICIOUS_MIN, HIGH_RISK_MIN, ATTACK_MIN = 0.30, 0.55, 0.75
MAX_CONFIDENCE = 0.97

# Fusion coefficients (maximum contribution of each layer)
BEHAVIOR_COEF = _env_float("IDPS_W_BEHAVIOR", 0.95, 0.0, 1.0)
RULE_COEF = _env_float("IDPS_W_RULE", 0.60, 0.0, 1.0)
AI_COEF = _env_float("IDPS_W_AI", 0.70, 0.0, 1.0)
ANOMALY_COEF = _env_float("IDPS_W_ANOMALY", 0.50, 0.0, 1.0)
ATTACK_MIN_FLOW_PACKETS = _env_int("IDPS_ATTACK_MIN_FLOW_PACKETS", 10, 1, 10000)

# Inference gating / caching
AI_MIN_FLOW_PACKETS = _env_int("IDPS_AI_MIN_PACKETS", 5, 1, 10000)
AI_REINFER_PACKETS = _env_int("IDPS_AI_REINFER_PACKETS", 10, 1, 100000)
AI_REINFER_SECONDS = _env_float("IDPS_AI_REINFER_SECONDS", 3.0, 0.1, 600.0)
INFERENCE_CACHE_SIZE = _env_int("IDPS_INFERENCE_CACHE", 20000, 100, 1000000)
INFERENCE_CACHE_TTL = 120.0
RULE_MIN_FLOW_PACKETS = _env_int("IDPS_RULE_MIN_PACKETS", 20, 1, 100000)

# Behavioural engine limits
WINDOW_SECONDS = _env_float("IDPS_WINDOW_SECONDS", 60.0, 10.0, 600.0)
RATE_WINDOW = 5                      # seconds used for rate computations (DoS / deviation)
DDOS_WINDOW = 10                     # seconds used for destination-side analysis
BUCKET_COUNT = int(WINDOW_SECONDS) + 5
MAX_TRACKED_HOSTS = _env_int("IDPS_MAX_HOSTS", 20000, 100, 5000000)
HOST_TTL = _env_float("IDPS_HOST_TTL", 300.0, 30.0, 86400.0)
MAX_PAIRS_PER_HOST = _env_int("IDPS_MAX_PAIRS_PER_HOST", 1024, 64, 100000)
MAX_AUTH_TARGETS = 64
BF_MAX_EVENTS = 512
KNOWN_SRC_CAP = 2048
DST_CAP_PER_BUCKET = 64
PORT_CAP_PER_BUCKET = 256
SRC_CAP_PER_BUCKET = 256
EVAL_INTERVAL = _env_float("IDPS_EVAL_INTERVAL", 0.5, 0.0, 10.0)
SWEEP_INTERVAL = 10.0
FREEZE_SECONDS = 120.0               # baseline learning paused after suspicious verdicts
ALERT_COOLDOWN = _env_float("IDPS_ALERT_COOLDOWN", 60.0, 1.0, 3600.0)
ALERT_EVENT_GAP = 120.0
MAX_ALERT_KEYS = 50000

# Adaptive baselines
BASE_ALPHA = 0.05
BASE_MIN_SAMPLES = 20
ADAPT_CEIL_FACTOR = 8.0              # adaptive threshold can never exceed floor * this

# Port scan
PS_MIN_PORTS = _env_int("IDPS_PS_MIN_PORTS", 10, 3, 10000)
PS_FULL_PORTS = max(PS_MIN_PORTS + 1, _env_int("IDPS_PS_FULL_PORTS", 60, 4, 65535))
PS_MIN_HOSTS = _env_int("IDPS_PS_MIN_HOSTS", 15, 3, 100000)
PS_FULL_HOSTS = max(PS_MIN_HOSTS + 1, _env_int("IDPS_PS_FULL_HOSTS", 100, 4, 100000))
PS_MIN_EVAL_PAIRS = min(PS_MIN_PORTS, PS_MIN_HOSTS)
PS_UDP_MAX_PKTS = 2
PS_REEVAL_PAIRS = _env_int("IDPS_PS_REEVAL_PAIRS", 5, 1, 1000)   # re-evaluate a source after this many new probe pairs

# DoS (single source)
DOS_PPS_FLOOR = _env_float("IDPS_DOS_PPS", 300.0, 10.0, 1e9)
DOS_BPS_FLOOR = _env_float("IDPS_DOS_BPS", 2_000_000.0, 1000.0, 1e12)
DOS_SYN_FLOOR = _env_float("IDPS_DOS_SYN", 100.0, 5.0, 1e9)
DOS_MIN_PACKETS = _env_int("IDPS_DOS_MIN_PACKETS", 150, 10, 10 ** 8)
DOS_MIN_SUSTAIN = 3
DOS_FULL_SUSTAIN = 10
DOS_K = 5.0
DEV_MIN_PPS = 50.0
DEV_MIN_SYN = 5.0
DEV_MIN_PORTS = 20

# DDoS (destination side)
DDOS_PPS_FLOOR = _env_float("IDPS_DDOS_PPS", 1000.0, 10.0, 1e9)
DDOS_BPS_FLOOR = _env_float("IDPS_DDOS_BPS", 5_000_000.0, 1000.0, 1e12)
DDOS_SYN_FLOOR = _env_float("IDPS_DDOS_SYN", 200.0, 5.0, 1e9)
DDOS_MIN_SOURCES = _env_int("IDPS_DDOS_MIN_SOURCES", 20, 2, 10 ** 6)
DDOS_FULL_SOURCES = max(DDOS_MIN_SOURCES + 1, _env_int("IDPS_DDOS_FULL_SOURCES", 200, 3, 10 ** 6))
DDOS_MIN_PACKETS = _env_int("IDPS_DDOS_MIN_PACKETS", 500, 10, 10 ** 8)

# Brute force
BF_WINDOW = _env_float("IDPS_BF_WINDOW", 120.0, 20.0, 3600.0)
BF_MIN_ATTEMPTS = _env_int("IDPS_BF_MIN_ATTEMPTS", 10, 3, 10000)
BF_MIN_FAILURES = 5
BF_MIN_RATE_PM = 6.0
BF_FULL_RATE_PM = 60.0
BF_METADATA_CAP = _env_float("IDPS_BF_METADATA_CAP", 0.72, 0.1, 0.95)

SIGNAL_ACTIVE = 0.5

AUTH_SERVICES: Dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 110: "pop3", 143: "imap", 389: "ldap",
    445: "smb", 465: "smtps", 587: "smtp-submission", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5900: "vnc", 5985: "winrm", 5986: "winrm-tls",
}

_TCP_FIN, _TCP_SYN, _TCP_RST, _TCP_PSH, _TCP_ACK, _TCP_URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

_FEATURE_NAMES = [
    "flow_duration_seconds", "total_fwd_packets", "total_backward_packets",
    "total_length_fwd_packets", "total_length_bwd_packets", "flow_bytes_per_sec",
    "flow_packets_per_sec", "fwd_packet_length_mean", "bwd_packet_length_mean",
    "packet_length_mean", "packet_length_std", "syn_flag_count", "ack_flag_count",
    "rst_flag_count", "psh_flag_count", "down_up_ratio", "active_mean_seconds",
    "idle_mean_seconds", "init_win_bytes_forward", "average_packet_size",
]

_LABEL_MAP = {
    0: "BENIGN", 1: "DDoS", 2: "DoS", 3: "PortScan",
    4: "Bot", 5: "BruteForce", 6: "WebAttack", 7: "Infiltration",
}

# v3: CICIDS2017 class name (label_classes.json) -> verdict category used by
# detect/risk_engine/policy_engine. Names kept as-is: BENIGN, Bot, DDoS, Infiltration, PortScan.
_V3_KEEP = ("BENIGN", "Bot", "DDoS", "Infiltration", "PortScan")
_v3_classes: List[str] = []


def _v3_family(class_name: str) -> str:
    if class_name in _V3_KEEP:
        return class_name
    if class_name.startswith("DoS "):            # GoldenEye, Hulk, Slowhttptest, slowloris
        return "DoS"
    if class_name.endswith("-Patator"):          # FTP-Patator, SSH-Patator
        return "BruteForce"
    if class_name.startswith("Web Attack"):      # Brute Force, Sql Injection, XSS
        return _LABEL_MAP[6]
    return "UNKNOWN"


@dataclass
class DetectionResult:
    """Standardized detection result for pipeline consumption.

    The first block of fields is the original, unchanged contract. Fields after
    ``timestamp`` are additive (all have defaults) and are meant for the dashboard.
    """
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: int
    attack_type: Optional[str]
    is_attack: bool
    ai_score: float
    anomaly_score: float
    rule_score: float
    detection_method: str
    detected_by: Set[str] = field(default_factory=set)
    flow_id: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    # --- additive explainability fields ---
    severity: str = SEV_NORMAL
    risk_score: float = 0.0
    confidence: float = 0.0
    suspected_attack_type: Optional[str] = None
    detection_rule: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    unique_dst_ports: Optional[int] = None
    unique_dst_hosts: Optional[int] = None
    packet_count: Optional[int] = None
    syn_count: Optional[int] = None
    detection_window: Optional[float] = None
    behavior_score: float = 0.0
    ai_label: Optional[str] = None
    tcp_flags: Optional[int] = None
    new_alert: bool = False
    alert_id: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    # --- dashboard classification: NORMAL | RECONNAISSANCE | ATTACK ---
    classification: str = CLASS_NORMAL
    is_reconnaissance: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "attack_type": self.attack_type,
            "is_attack": self.is_attack,
            "ai_score": self.ai_score,
            "anomaly_score": self.anomaly_score,
            "rule_score": self.rule_score,
            "detection_method": self.detection_method,
            "detected_by": sorted(self.detected_by),
            "flow_id": self.flow_id,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "suspected_attack_type": self.suspected_attack_type,
            "detection_rule": self.detection_rule,
            "reasons": list(self.reasons),
            "unique_dst_ports": self.unique_dst_ports,
            "unique_dst_hosts": self.unique_dst_hosts,
            "packet_count": self.packet_count,
            "syn_count": self.syn_count,
            "detection_window": self.detection_window,
            "behavior_score": self.behavior_score,
            "ai_label": self.ai_label,
            "tcp_flags": self.tcp_flags,
            "new_alert": self.new_alert,
            "alert_id": self.alert_id,
            "evidence": self.evidence,
            "classification": self.classification,
            "is_reconnaissance": self.is_reconnaissance,
        }


# ---------------------------------------------------------------------------
# AI Classifier (lazy-loaded)
# ---------------------------------------------------------------------------
_model_lock = threading.Lock()
_ai_model = None
_ai_scaler = None
_ai_available = False
_ai_error: Optional[str] = None


def _load_ai_model():
    """Load AI model and scaler on first use."""
    global _ai_model, _ai_scaler, _ai_available, _ai_error

    with _model_lock:
        if _ai_model is not None or _ai_error is not None:
            return

        try:
            import numpy as np  # noqa: F401
            from tensorflow.keras.models import load_model
            import pickle

            if not os.path.exists(MODEL_PATH):
                _ai_error = f"Model file not found: {MODEL_PATH}"
                logger.warning(_ai_error)
                return

            if not os.path.exists(SCALER_PATH):
                _ai_error = f"Scaler file not found: {SCALER_PATH}"
                logger.warning(_ai_error)
                return

            if AI_MODE == "v3":
                import json
                import joblib
                labels_path = os.path.join(os.path.dirname(MODEL_PATH) or ".", "label_classes.json")
                with open(labels_path, "r", encoding="utf-8") as f:
                    classes = json.load(f)
                model = load_model(MODEL_PATH, compile=False)
                scaler = joblib.load(SCALER_PATH)
                if model.output_shape[-1] != len(classes):
                    _ai_error = (f"v3 model has {model.output_shape[-1]} outputs but "
                                 f"{labels_path} lists {len(classes)} classes")
                    logger.error(_ai_error)
                    return
                _v3_classes[:] = [str(c) for c in classes]
            else:
                model = load_model(MODEL_PATH)
                with open(SCALER_PATH, "rb") as f:
                    scaler = pickle.load(f)

            _ai_model = model
            _ai_scaler = scaler
            _ai_available = True
            logger.info("AI model loaded: %s (mode %s)", MODEL_PATH, AI_MODE)

        except Exception as exc:
            _ai_error = f"Failed to load AI model: {exc}"
            logger.exception(_ai_error)


def _model_input(estimator: Any, feature_vector: List[float]):
    """2-D input row for a fitted sklearn estimator.

    An estimator fitted on a pandas DataFrame records ``feature_names_in_``;
    giving it a bare ndarray makes sklearn warn on EVERY prediction ("X does
    not have valid feature names, but MinMaxScaler was fitted with feature
    names"). When the fitted names are exactly feature_names.json (the order
    ordered_model_vector() produces), the row is passed as a DataFrame with
    those columns. Otherwise the ndarray is kept, exactly as before. Values
    and column order are identical either way, so scores do not change.
    """
    import numpy as np

    fitted_names = getattr(estimator, "feature_names_in_", None)
    if fitted_names is not None and list(fitted_names) == list(FEATURE_NAMES):
        try:
            import pandas as pd
        except ImportError:  # e.g. a build without pandas: previous behaviour
            return np.array([feature_vector])
        return pd.DataFrame([feature_vector], columns=list(FEATURE_NAMES))
    return np.array([feature_vector])


def _predict_ai(features: Dict[str, float]) -> tuple[float, Optional[str]]:
    """
    Predict class probability and class using AI model.
    Returns (probability_of_predicted_class, predicted_class) or (0.0, None) on error.
    """
    global _ai_available

    if not _ai_available:
        _load_ai_model()
        if not _ai_available:
            return 0.0, None

    try:
        import numpy as np

        feature_vector = ordered_model_vector(features)
        X = _model_input(_ai_scaler, feature_vector)

        X_scaled = _ai_scaler.transform(X)
        if AI_MODE == "v3":
            X_scaled = np.clip(X_scaled, 0.0, 1.0)  # values outside the training range

        proba = np.asarray(_ai_model.predict(X_scaled, verbose=0))[0]
        if proba.ndim == 0 or proba.size == 1:
            # Defensive: single sigmoid output (no class names available).
            p = float(proba.reshape(-1)[0])
            if p >= 0.5:
                return p, "UNKNOWN"
            return 1.0 - p, "BENIGN"

        predicted_class = int(np.argmax(proba))
        probability = float(proba[predicted_class])
        if AI_MODE == "v3":
            attack_type = (_v3_family(_v3_classes[predicted_class])
                           if predicted_class < len(_v3_classes) else "UNKNOWN")
        else:
            attack_type = _LABEL_MAP.get(predicted_class, "UNKNOWN")

        return probability, attack_type

    except Exception as exc:
        logger.exception("AI prediction failed: %s", exc)
        return 0.0, None


# ---------------------------------------------------------------------------
# Anomaly Detector (lazy-loaded)
# ---------------------------------------------------------------------------
_anomaly_model = None
_anomaly_available = False
_anomaly_error: Optional[str] = None


def _load_anomaly_model():
    """Load anomaly detection model on first use."""
    global _anomaly_model, _anomaly_available, _anomaly_error

    with _model_lock:
        if _anomaly_model is not None or _anomaly_error is not None:
            return

        try:
            import pickle

            if not os.path.exists(ANOMALY_MODEL_PATH):
                _anomaly_error = f"Anomaly model not found: {ANOMALY_MODEL_PATH}"
                logger.warning(_anomaly_error)
                return

            with open(ANOMALY_MODEL_PATH, "rb") as f:
                model = pickle.load(f)

            _anomaly_model = model
            _anomaly_available = True
            logger.info("Anomaly model loaded: %s", ANOMALY_MODEL_PATH)

        except Exception as exc:
            _anomaly_error = f"Failed to load anomaly model: {exc}"
            logger.exception(_anomaly_error)


def _predict_anomaly(features: Dict[str, float]) -> float:
    """
    Predict anomaly score (0.0 = normal, 1.0 = highly anomalous).

    Isolation Forest score_samples() is -(anomaly score) in (-1, 0); ~0.5 is the
    inlier/outlier boundary and larger means more isolated. The score is mapped
    monotonically (-score) instead of saturating every outlier at 1.0.
    """
    if not _anomaly_available:
        _load_anomaly_model()
        if not _anomaly_available:
            return 0.0

    try:
        import numpy as np

        feature_vector = ordered_model_vector(features)
        X = _model_input(_anomaly_model, feature_vector)

        score = float(_anomaly_model.score_samples(X)[0])
        return max(0.0, min(1.0, -score))

    except Exception as exc:
        logger.exception("Anomaly prediction failed: %s", exc)
        return 0.0


# ---------------------------------------------------------------------------
# Rule-Based Detection (flow features)
# ---------------------------------------------------------------------------
def _flow_packet_count(features: Dict[str, float]) -> int:
    try:
        return int(features.get("total_fwd_packets", 0) + features.get("total_backward_packets", 0))
    except Exception:
        return 0


def _detect_by_rules_detailed(features: Dict[str, float]) -> List[Tuple[float, str, str]]:
    """
    Flow-feature rules. Returns every triggered rule as (score, attack_type, rule_name).

    Rate-based rules need a minimum number of packets in the flow: a flow with a
    handful of packets and a tiny duration produces absurd per-second rates.
    Single-flow flood rules report "DoS"; "DDoS" is decided by the stateful,
    destination-level analysis, which is the only place many sources are visible.
    """
    triggered: List[Tuple[float, str, str]] = []
    if not features:
        return triggered

    flow_pkts = _flow_packet_count(features)
    enough = flow_pkts >= RULE_MIN_FLOW_PACKETS

    # Rule 1: High packet rate (single flow flood)
    if enough and features.get("flow_packets_per_sec", 0) > 1000:
        triggered.append((0.9, "DoS", "flow_high_packet_rate"))

    # Rule 2: High byte rate
    if enough and features.get("flow_bytes_per_sec", 0) > 1000000:
        triggered.append((0.8, "DoS", "flow_high_byte_rate"))

    # Rule 3: Many small backward packets with RSTs (probe/reset pattern). A plain
    # large download (many backward packets, big ratio) must not match.
    if (features.get("total_backward_packets", 0) > 100
            and features.get("down_up_ratio", 0) > 10
            and features.get("average_packet_size", 0) < 100
            and features.get("rst_flag_count", 0) > 10):
        triggered.append((0.7, "PortScan", "flow_probe_reset_pattern"))

    # Rule 4: SYN flood indicator
    if features.get("syn_flag_count", 0) > 50 and features.get("ack_flag_count", 0) < 10:
        triggered.append((0.85, "DoS", "flow_syn_flood"))

    # Rule 5: RST flood
    if features.get("rst_flag_count", 0) > 30:
        triggered.append((0.75, "DoS", "flow_rst_flood"))

    # Rule 6: Small packet flood
    if enough and features.get("average_packet_size", 0) < 100 and features.get("flow_packets_per_sec", 0) > 500:
        triggered.append((0.8, "DoS", "flow_small_packet_flood"))

    # Rule 7: Long-duration flow with high data transfer (potential infiltration)
    if features.get("flow_duration_seconds", 0) > 300 and features.get("total_length_fwd_packets", 0) > 1000000:
        triggered.append((0.65, "Infiltration", "flow_long_bulk_transfer"))

    return triggered


def _detect_by_rules(packet: Packet, features: Dict[str, float]) -> tuple[float, Optional[str]]:
    """
    Rule-based detection with signature matching and threshold checks.
    Returns (rule_score, attack_type) or (0.0, None).
    """
    hits = _detect_by_rules_detailed(features)
    if not hits:
        return 0.0, None
    best = max(hits, key=lambda x: x[0])
    return best[0], best[1]


def _extract_attack_type_from_packet(packet: Packet) -> Optional[str]:
    """
    Quick signature-based attack type extraction from packet headers.

    Retained for backward compatibility. A destination port alone is not evidence
    of an attack, so classify() no longer uses it to label traffic.
    """
    if not packet.haslayer(IP):
        return None

    if packet.haslayer(TCP):
        dst_port = packet[TCP].dport

        if dst_port == 22:
            return "BruteForce"

        if dst_port in (80, 443, 8080):
            return "WebAttack"

        if dst_port in (21, 23, 25, 110, 143, 445, 3389):
            return "PortScan"

    return None


# ---------------------------------------------------------------------------
# Scoring helpers
# ---------------------------------------------------------------------------
def _ramp(x: float, lo: float, hi: float) -> float:
    """0 at or below lo, 1 at or above hi, linear in between."""
    if hi <= lo:
        return 1.0 if x >= hi else 0.0
    if x <= lo:
        return 0.0
    if x >= hi:
        return 1.0
    return (x - lo) / (hi - lo)


def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else (1.0 if x > 1.0 else x)


def _weighted(signals: Dict[str, Tuple[float, Optional[float]]]) -> Tuple[float, int, Dict[str, Optional[float]]]:
    """
    signals: name -> (weight, strength or None when the signal is not observable).
    Returns (score, active_signal_count, breakdown). Unobservable signals are
    excluded from both numerator and denominator; each signal is counted once.
    """
    total_w = 0.0
    acc = 0.0
    active = 0
    breakdown: Dict[str, Optional[float]] = {}
    for name, (weight, strength) in signals.items():
        if strength is None:
            breakdown[name] = None
            continue
        s = _clamp01(strength)
        total_w += weight
        acc += weight * s
        if s >= SIGNAL_ACTIVE:
            active += 1
        breakdown[name] = round(s, 3)
    if total_w <= 0.0:
        return 0.0, 0, breakdown
    return acc / total_w, active, breakdown


def _cap_by_corroboration(score: float, active: int) -> float:
    if active < 2:
        return min(score, 0.45)
    if active < 3:
        return min(score, 0.70)
    return min(score, 0.95)


def _severity_for(score: float) -> str:
    if score >= ATTACK_MIN:
        return SEV_ATTACK
    if score >= HIGH_RISK_MIN:
        return SEV_HIGH_RISK
    if score >= SUSPICIOUS_MIN:
        return SEV_SUSPICIOUS
    return SEV_NORMAL


def _family(attack_type: Optional[str]) -> Optional[str]:
    """Group compatible labels so that DoS vs DDoS is not reported as a conflict."""
    if attack_type in (None, "Anomaly", "UNKNOWN", "BENIGN"):
        return None
    if attack_type in ("DoS", "DDoS"):
        return "FLOOD"
    return attack_type


# ---------------------------------------------------------------------------
# Packet info
# ---------------------------------------------------------------------------
class _PacketInfo:
    __slots__ = ("src", "dst", "sport", "dport", "proto", "size", "flags",
                 "is_tcp", "is_udp", "syn_only", "synack", "rst", "stealth", "ack_data")

    def __init__(self, packet: Packet, ip: Any):
        self.src = str(ip.src)
        self.dst = str(ip.dst)
        self.proto = ip.proto
        self.flags = 0
        self.syn_only = self.synack = self.rst = self.stealth = self.ack_data = False
        try:
            self.size = int(len(packet))
        except Exception:
            self.size = 0
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            self.is_tcp, self.is_udp = True, False
            self.sport, self.dport = tcp.sport, tcp.dport
            try:
                self.flags = int(tcp.flags) & 0x3F
            except Exception:
                self.flags = 0
            f = self.flags
            self.syn_only = (f & (_TCP_SYN | _TCP_ACK | _TCP_RST | _TCP_FIN)) == _TCP_SYN
            self.synack = (f & (_TCP_SYN | _TCP_ACK)) == (_TCP_SYN | _TCP_ACK)
            self.rst = bool(f & _TCP_RST)
            self.stealth = f in (0, _TCP_FIN, _TCP_FIN | _TCP_PSH | _TCP_URG)
            self.ack_data = bool(f & _TCP_ACK) and not self.synack and not self.rst
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            self.is_tcp, self.is_udp = False, True
            self.sport, self.dport = udp.sport, udp.dport
        else:
            self.is_tcp = self.is_udp = False
            self.sport = self.dport = None


# ---------------------------------------------------------------------------
# Behavioural engine
# ---------------------------------------------------------------------------
class _Baseline:
    """Bounded EWMA mean/variance. Learning is winsorized so that a ramping attacker
    can raise the baseline only slowly, and thresholds are clamped by the caller."""
    __slots__ = ("mean", "var", "n")

    def __init__(self) -> None:
        self.mean = 0.0
        self.var = 0.0
        self.n = 0

    @property
    def warm(self) -> bool:
        return self.n >= BASE_MIN_SAMPLES

    def update(self, x: float, cap: float) -> None:
        x = float(x)
        if x > cap:
            x = cap
        if self.n >= BASE_MIN_SAMPLES:
            limit = self.mean + 3.0 * math.sqrt(self.var) + 0.25 * self.mean + 1.0
            if x > limit:
                x = limit
        if self.n < 1000000:
            self.n += 1
        alpha = max(BASE_ALPHA, 1.0 / self.n)
        delta = x - self.mean
        self.mean += alpha * delta
        self.var = (1.0 - alpha) * (self.var + alpha * delta * delta)

    def threshold(self, floor: float, ceiling: float, k: float) -> float:
        """Adaptive threshold bounded to [floor, ceiling]; floor until warm."""
        if not self.warm:
            return floor
        t = self.mean + k * max(math.sqrt(self.var), 0.1 * self.mean)
        return min(ceiling, max(floor, t))


class _Bucket:
    __slots__ = ("sec", "tx_pkts", "tx_bytes", "tx_syn", "tx_tcp", "tx_udp",
                 "rx_pkts", "rx_bytes", "rx_syn", "rx_tcp", "rx_ack",
                 "dsts", "ports", "srcs", "src_trunc")

    def __init__(self, sec: int):
        self.sec = sec
        self.tx_pkts = self.tx_bytes = self.tx_syn = self.tx_tcp = self.tx_udp = 0
        self.rx_pkts = self.rx_bytes = self.rx_syn = self.rx_tcp = self.rx_ack = 0
        self.dsts: Optional[Dict[str, int]] = None
        self.ports: Optional[Set[int]] = None
        self.srcs: Optional[Dict[str, int]] = None
        self.src_trunc = False


class _Sums:
    __slots__ = ("tx_pkts", "tx_bytes", "tx_syn", "tx_tcp", "tx_udp",
                 "rx_pkts", "rx_bytes", "rx_syn", "rx_tcp", "rx_ack",
                 "peak_tx", "peak_ports", "first_rx_sec", "recent_rx", "prev_rx")

    def __init__(self) -> None:
        self.tx_pkts = self.tx_bytes = self.tx_syn = self.tx_tcp = self.tx_udp = 0
        self.rx_pkts = self.rx_bytes = self.rx_syn = self.rx_tcp = self.rx_ack = 0
        self.peak_tx = self.peak_ports = 0
        self.first_rx_sec: Optional[int] = None
        self.recent_rx = self.prev_rx = 0


class _Auth:
    __slots__ = ("times", "failures", "recent")

    def __init__(self) -> None:
        self.times: Deque[float] = deque(maxlen=BF_MAX_EVENTS)
        self.failures: Deque[float] = deque(maxlen=BF_MAX_EVENTS)
        self.recent: Deque[Tuple[Any, float]] = deque(maxlen=8)


class _Verdict:
    __slots__ = ("attack_type", "score", "rule", "signals", "evidence", "reasons", "active")

    def __init__(self, attack_type: str, score: float, rule: str,
                 signals: Dict[str, Optional[float]], evidence: Dict[str, Any],
                 reasons: List[str], active: int):
        self.attack_type = attack_type
        self.score = score
        self.rule = rule
        self.signals = signals
        self.evidence = evidence
        self.reasons = reasons
        self.active = active


# pair record indexes: [first_ts, last_ts, syn, progressed, rst, pkts, status, stealth]
_P_FIRST, _P_LAST, _P_SYN, _P_PROG, _P_RST, _P_PKT, _P_STATUS, _P_STEALTH = range(8)


class _Host:
    __slots__ = ("ip", "first_seen", "last_seen", "buckets", "pairs", "auth",
                 "base_pps", "base_syn", "base_ports", "base_udp", "base_rx",
                 "known_srcs", "freeze_until", "next_eval_tx", "cache_tx",
                 "next_eval_rx", "cache_rx", "eval_pairs")

    def __init__(self, ip: str, now: float):
        self.ip = ip
        self.first_seen = now
        self.last_seen = now
        self.buckets: Deque[_Bucket] = deque(maxlen=BUCKET_COUNT)
        self.pairs: "OrderedDict[Tuple[str, int, int], list]" = OrderedDict()
        self.auth: "OrderedDict[Tuple[str, int], _Auth]" = OrderedDict()
        self.base_pps = _Baseline()
        self.base_syn = _Baseline()
        self.base_ports = _Baseline()
        self.base_udp = _Baseline()
        self.base_rx = _Baseline()
        self.known_srcs: Optional["OrderedDict[str, float]"] = None
        self.freeze_until = 0.0
        self.next_eval_tx = 0.0
        self.eval_pairs = 0
        self.cache_tx: Optional[_Verdict] = None
        self.next_eval_rx = 0.0
        self.cache_rx: Optional[_Verdict] = None


class _BehaviorEngine:
    """Thread-safe stateful tracker. All state is bounded and expires automatically:
    hosts (LRU + TTL), per-host pairs (LRU + TTL), 1-second buckets (fixed deque),
    auth targets (LRU), known sources (LRU), alert table (LRU + TTL)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._hosts: "OrderedDict[str, _Host]" = OrderedDict()
        self._glob: Deque[list] = deque(maxlen=BUCKET_COUNT)   # [sec, pkts, dst set]
        self._alerts: "OrderedDict[Tuple[str, str, str], list]" = OrderedDict()
        self._last_sweep = 0.0
        self.stats: Dict[str, int] = {"packets": 0, "expired_hosts": 0, "evicted_hosts": 0}

    # -- housekeeping -------------------------------------------------------
    def reset(self) -> None:
        with self._lock:
            self._hosts.clear()
            self._glob.clear()
            self._alerts.clear()
            self._last_sweep = 0.0
            for k in self.stats:
                self.stats[k] = 0

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "tracked_hosts": len(self._hosts),
                "tracked_alert_keys": len(self._alerts),
                "max_tracked_hosts": MAX_TRACKED_HOSTS,
                "window_seconds": WINDOW_SECONDS,
                **self.stats,
            }

    def _maybe_sweep(self, now: float) -> None:
        if now - self._last_sweep < SWEEP_INTERVAL:
            return
        self._last_sweep = now
        cutoff = now - HOST_TTL
        hosts = self._hosts
        while hosts:
            ip = next(iter(hosts))
            if hosts[ip].last_seen < cutoff:
                del hosts[ip]
                self.stats["expired_hosts"] += 1
            else:
                break
        alerts = self._alerts
        while alerts:
            k = next(iter(alerts))
            if now - alerts[k][1] > ALERT_EVENT_GAP:
                del alerts[k]
            else:
                break

    def _touch(self, ip: str, now: float) -> _Host:
        h = self._hosts.get(ip)
        if h is None:
            h = _Host(ip, now)
            self._hosts[ip] = h
            if len(self._hosts) > MAX_TRACKED_HOSTS:
                self._hosts.popitem(last=False)
                self.stats["evicted_hosts"] += 1
        else:
            self._hosts.move_to_end(ip)
        h.last_seen = now
        return h

    # -- alert de-duplication ----------------------------------------------
    def alert(self, key: Tuple[str, str, str], severity: str, now: float) -> Tuple[bool, str]:
        """Returns (new_alert, alert_id). New only for a new event, an escalation,
        or after the cooldown; repeated packets of one event return False."""
        rank = _SEV_RANK[severity]
        with self._lock:
            e = self._alerts.get(key)
            if e is None or now - e[1] > ALERT_EVENT_GAP:
                e = [now, now, now, rank, f"{key[0]}|{key[1]}|{key[2]}|{int(now)}"]
                self._alerts[key] = e
                self._alerts.move_to_end(key)
                while len(self._alerts) > MAX_ALERT_KEYS:
                    self._alerts.popitem(last=False)
                return True, e[4]
            new = False
            if rank > e[3]:
                new = True
                e[3] = rank
            elif now - e[2] >= ALERT_COOLDOWN:
                new = True
            if new:
                e[2] = now
            e[1] = now
            self._alerts.move_to_end(key)
            return new, e[4]

    # -- recording ----------------------------------------------------------
    def _learn(self, h: _Host, b: _Bucket, now: float) -> None:
        """Learn baselines from a closed 1-second bucket, unless learning is frozen."""
        if now < h.freeze_until:
            return
        if b.tx_pkts > 0:
            # Outliers are not learned: once warm, a second above the current adaptive
            # threshold is excluded; while cold, values are capped at 2x the static floor.
            thr = h.base_pps.threshold(DOS_PPS_FLOOR, DOS_PPS_FLOOR * ADAPT_CEIL_FACTOR, DOS_K)
            if h.base_pps.warm:
                if b.tx_pkts <= thr:
                    h.base_pps.update(b.tx_pkts, thr)
            else:
                h.base_pps.update(b.tx_pkts, 2.0 * DOS_PPS_FLOOR)
            h.base_syn.update(b.tx_syn, DOS_SYN_FLOOR * ADAPT_CEIL_FACTOR)
            h.base_ports.update(len(b.ports) if b.ports else 0, 1000.0)
            h.base_udp.update(100.0 * b.tx_udp / b.tx_pkts, 100.0)
        if b.rx_pkts > 0:
            thr = h.base_rx.threshold(DDOS_PPS_FLOOR, DDOS_PPS_FLOOR * ADAPT_CEIL_FACTOR, 4.0)
            if h.base_rx.warm:
                if b.rx_pkts <= thr:
                    h.base_rx.update(b.rx_pkts, thr)
            else:
                h.base_rx.update(b.rx_pkts, 2.0 * DDOS_PPS_FLOOR)

    def _bucket(self, h: _Host, sec: int, now: float) -> _Bucket:
        bs = h.buckets
        if bs:
            last = bs[-1]
            if sec <= last.sec:
                return last
            self._learn(h, last, now)
        nb = _Bucket(sec)
        bs.append(nb)
        return nb

    def _record_packet(self, src: _Host, dst: _Host, p: _PacketInfo, now: float) -> None:
        sec = int(now)
        tb = self._bucket(src, sec, now)
        tb.tx_pkts += 1
        tb.tx_bytes += p.size
        if p.is_tcp:
            tb.tx_tcp += 1
            if p.syn_only:
                tb.tx_syn += 1
        elif p.is_udp:
            tb.tx_udp += 1
        d = tb.dsts
        if d is None:
            d = tb.dsts = {}
        if p.dst in d:
            d[p.dst] += 1
        elif len(d) < DST_CAP_PER_BUCKET:
            d[p.dst] = 1
        if p.dport is not None:
            ports = tb.ports
            if ports is None:
                ports = tb.ports = set()
            if len(ports) < PORT_CAP_PER_BUCKET:
                ports.add(p.dport)

        rb = tb if dst is src else self._bucket(dst, sec, now)
        rb.rx_pkts += 1
        rb.rx_bytes += p.size
        if p.is_tcp:
            rb.rx_tcp += 1
            if p.syn_only:
                rb.rx_syn += 1
            elif p.ack_data:
                rb.rx_ack += 1
        sd = rb.srcs
        if sd is None:
            sd = rb.srcs = {}
        if p.src in sd:
            sd[p.src] += 1
        elif len(sd) < SRC_CAP_PER_BUCKET:
            sd[p.src] = 1
        else:
            rb.src_trunc = True

        g = self._glob
        if not g or g[-1][0] < sec:
            g.append([sec, 0, set()])
        gb = g[-1]
        gb[1] += 1
        if len(gb[2]) < 128:
            gb[2].add(p.dst)

    def _track_pair(self, h: _Host, p: _PacketInfo, now: float) -> None:
        if p.is_udp and p.sport is not None and p.sport < 1024 <= p.dport:
            return  # reply from a well-known service (DNS/NTP/...) to an ephemeral port: not a probe
        key = (p.dst, p.dport, 1 if p.is_udp else 0)
        pairs = h.pairs
        pr = pairs.get(key)
        if pr is None:
            if p.is_tcp and not (p.syn_only or p.stealth):
                return  # established-flow packet for an unknown pair: not a probe candidate
            if not (p.is_tcp or p.is_udp):
                return
            pr = [now, now, 0, 0, 0, 0, 0, 0]
            pairs[key] = pr
            if len(pairs) > MAX_PAIRS_PER_HOST:
                pairs.popitem(last=False)
        else:
            pairs.move_to_end(key)
        pr[_P_LAST] = now
        pr[_P_PKT] += 1
        if p.is_tcp:
            if p.syn_only:
                pr[_P_SYN] += 1
            elif p.stealth:
                pr[_P_STEALTH] += 1
            elif p.rst:
                pr[_P_RST] += 1
            elif p.ack_data:
                pr[_P_PROG] += 1

    def _track_outcome(self, p: _PacketInfo) -> None:
        """A SYN-ACK (open) or RST (closed) from X:sport to Y answers Y's probe of X:sport."""
        scanner = self._hosts.get(p.dst)
        if scanner is None:
            return
        pr = scanner.pairs.get((p.src, p.sport, 0))
        if pr is not None and pr[_P_STATUS] == 0:
            pr[_P_STATUS] = 1 if p.synack else 2

    def _track_auth(self, h: _Host, p: _PacketInfo, now: float) -> None:
        key = (p.dst, p.dport)
        a = h.auth.get(key)
        if a is None:
            a = _Auth()
            h.auth[key] = a
            if len(h.auth) > MAX_AUTH_TARGETS:
                h.auth.popitem(last=False)
        else:
            h.auth.move_to_end(key)
        for sport, ts in a.recent:
            if sport == p.sport and now - ts < 10.0:
                return  # SYN retransmission of the same connection attempt
        a.recent.append((p.sport, now))
        a.times.append(now)

    def report_auth_failure(self, src_ip: str, dst_ip: str, dst_port: int,
                            timestamp: Optional[float] = None) -> bool:
        """Hook for modules that can really observe authentication failures
        (application logs / decoded protocol data)."""
        now = float(timestamp) if timestamp is not None else time.time()
        with self._lock:
            h = self._touch(str(src_ip), now)
            key = (str(dst_ip), int(dst_port))
            a = h.auth.get(key)
            if a is None:
                a = _Auth()
                h.auth[key] = a
                if len(h.auth) > MAX_AUTH_TARGETS:
                    h.auth.popitem(last=False)
            a.failures.append(now)
            return True

    @staticmethod
    def _expire_pairs(h: _Host, now: float) -> None:
        cutoff = now - WINDOW_SECONDS
        pairs = h.pairs
        while pairs:
            k = next(iter(pairs))
            if pairs[k][_P_LAST] < cutoff:
                del pairs[k]
            else:
                break

    # -- window helpers -----------------------------------------------------
    @staticmethod
    def _sum_buckets(h: _Host, cur: int, seconds: float) -> _Sums:
        s = _Sums()
        lo = cur - int(seconds) + 1
        for b in reversed(h.buckets):
            if b.sec < lo:
                break
            s.tx_pkts += b.tx_pkts
            s.tx_bytes += b.tx_bytes
            s.tx_syn += b.tx_syn
            s.tx_tcp += b.tx_tcp
            s.tx_udp += b.tx_udp
            s.rx_pkts += b.rx_pkts
            s.rx_bytes += b.rx_bytes
            s.rx_syn += b.rx_syn
            s.rx_tcp += b.rx_tcp
            s.rx_ack += b.rx_ack
            if b.tx_pkts > s.peak_tx:
                s.peak_tx = b.tx_pkts
            if b.ports is not None and len(b.ports) > s.peak_ports:
                s.peak_ports = len(b.ports)
            if b.rx_pkts:
                s.first_rx_sec = b.sec
                if b.sec >= cur - 1:
                    s.recent_rx += b.rx_pkts
                else:
                    s.prev_rx += b.rx_pkts
        return s

    @staticmethod
    def _agg_dsts(h: _Host, cur: int, seconds: float) -> Dict[str, int]:
        out: Dict[str, int] = {}
        lo = cur - int(seconds) + 1
        for b in reversed(h.buckets):
            if b.sec < lo:
                break
            if b.dsts:
                for k, v in b.dsts.items():
                    out[k] = out.get(k, 0) + v
        return out

    @staticmethod
    def _sustained_hot(h: _Host, cur: int, hot_pkts: float, hot_bytes: float) -> int:
        """Counts consecutive 1-second hot buckets, walking backward from `cur`.

        BUG FIX: under a genuine, continuous flood, bursty packet processing
        (capture backlog / GIL scheduling) can occasionally leave one 1-second
        bucket empty even though the attacker never actually paused -- the
        previous version treated ANY bucket gap as "the attack stopped" and
        reset the streak to 0, which kept capping real sustained floods at
        score<=0.50 via the DOS_MIN_SUSTAIN check in _eval_dos, regardless of
        how long or how hard the flood actually ran. Now a single skipped
        second is tolerated once per evaluation (not counted toward the
        streak, but doesn't break it either); two or more consecutive missed
        seconds still breaks the streak, since that's a real gap, not jitter.
        """
        if not h.buckets or h.buckets[-1].sec < cur - 1:
            return 0
        count = 0
        expect: Optional[int] = None
        gap_tolerated = False
        for b in reversed(h.buckets):
            if expect is not None and b.sec != expect:
                if not gap_tolerated and b.sec == expect - 1:
                    gap_tolerated = True
                    expect = b.sec
                else:
                    break
            hot = b.tx_pkts >= hot_pkts or b.tx_bytes >= hot_bytes
            if b.sec == cur and not hot and count == 0:
                expect = b.sec - 1  # current second is partial: it does not break a streak
                continue
            if not hot:
                break
            count += 1
            expect = b.sec - 1
        return count

    # -- main entry ---------------------------------------------------------
    def observe(self, p: _PacketInfo, now: float) -> Optional[_Verdict]:
        with self._lock:
            self.stats["packets"] += 1
            self._maybe_sweep(now)
            src = self._touch(p.src, now)
            dst = src if p.dst == p.src else self._touch(p.dst, now)
            self._record_packet(src, dst, p, now)

            if p.dport is not None:
                self._track_pair(src, p, now)
            if p.is_tcp and (p.synack or p.rst) and p.sport is not None:
                self._track_outcome(p)
            if p.is_tcp and p.syn_only and p.dport in AUTH_SERVICES:
                self._track_auth(src, p, now)

            sv = self._source_verdict(src, now)
            dv = self._dest_verdict(dst, now)

            participating = False
            dest_alert = dv is not None and dv.score >= SUSPICIOUS_MIN
            if dest_alert:
                known = dst.known_srcs
                participating = known is None or p.src not in known
                dst.freeze_until = now + FREEZE_SECONDS
            elif p.is_tcp and p.ack_data and now >= dst.freeze_until:
                self._learn_known(dst, p.src, now)
            if sv is not None and sv.score >= SUSPICIOUS_MIN:
                src.freeze_until = now + FREEZE_SECONDS

            candidates = [v for v in (sv, dv if participating else None) if v is not None]
            if not candidates:
                return None
            return max(candidates, key=lambda v: v.score)

    @staticmethod
    def _learn_known(dst: _Host, src_ip: str, now: float) -> None:
        k = dst.known_srcs
        if k is None:
            k = dst.known_srcs = OrderedDict()
        if src_ip in k:
            k.move_to_end(src_ip)
        else:
            k[src_ip] = now
            if len(k) > KNOWN_SRC_CAP:
                k.popitem(last=False)

    def _source_verdict(self, h: _Host, now: float) -> Optional[_Verdict]:
        # A fast scan can open hundreds of probe pairs inside one EVAL_INTERVAL. Re-evaluate
        # as soon as PS_REEVAL_PAIRS new pairs appeared instead of serving the cached verdict.
        grown = len(h.pairs) - h.eval_pairs >= PS_REEVAL_PAIRS
        if now < h.next_eval_tx and not grown:
            return h.cache_tx
        h.next_eval_tx = now + EVAL_INTERVAL
        h.eval_pairs = len(h.pairs)
        h.cache_tx = self._eval_source(h, now)
        return h.cache_tx

    def _dest_verdict(self, h: _Host, now: float) -> Optional[_Verdict]:
        if now < h.next_eval_rx:
            return h.cache_rx
        h.next_eval_rx = now + EVAL_INTERVAL
        h.cache_rx = self._eval_dest(h, now)
        return h.cache_rx

    # -- evaluation: source side -------------------------------------------
    def _eval_source(self, h: _Host, now: float) -> Optional[_Verdict]:
        self._expire_pairs(h, now)
        cur = int(now)
        sums = self._sum_buckets(h, cur, RATE_WINDOW)
        dev = self._deviation(h, sums)
        cands: List[_Verdict] = []

        v = self._eval_portscan(h, now, cur)
        if v is not None:
            cands.append(v)
        v = self._eval_dos(h, cur, sums, dev)
        if v is not None:
            cands.append(v)
        v = self._eval_bruteforce(h, now)
        if v is not None:
            cands.append(v)
        if dev is not None:
            d = max(dev["rate"], dev["connections"], dev["ports"], dev["protocol"])
            if d >= 0.6:
                score = 0.5 * d  # deviation alone never exceeds SUSPICIOUS
                cands.append(_Verdict(
                    "Anomaly", score, "behavior_deviation",
                    {k: round(dev[k], 3) for k in ("rate", "connections", "ports", "protocol")},
                    {"packet_rate": round(dev["pps"], 1),
                     "baseline_threshold_pps": round(dev["threshold"], 1),
                     "detection_window": float(RATE_WINDOW)},
                    [f"traffic deviates from this host's own baseline "
                     f"({dev['pps']:.0f} pps vs adaptive threshold {dev['threshold']:.0f} pps)"],
                    1))
        if not cands:
            return None
        return max(cands, key=lambda c: c.score)

    def _deviation(self, h: _Host, sums: _Sums) -> Optional[Dict[str, float]]:
        if not h.base_pps.warm or sums.tx_pkts <= 0:
            return None
        pps = sums.tx_pkts / float(RATE_WINDOW)
        if pps < DEV_MIN_PPS:
            return None
        thr = h.base_pps.threshold(DEV_MIN_PPS, DOS_PPS_FLOOR * ADAPT_CEIL_FACTOR, 4.0)
        rate_s = _ramp(pps / thr, 1.0, 4.0)
        syn_ps = sums.tx_syn / float(RATE_WINDOW)
        conn_s = 0.0
        if syn_ps >= DEV_MIN_SYN:
            sthr = h.base_syn.threshold(DEV_MIN_SYN, DOS_SYN_FLOOR * ADAPT_CEIL_FACTOR, 4.0)
            conn_s = _ramp(syn_ps / sthr, 1.0, 4.0)
        ports_s = 0.0
        if sums.peak_ports >= DEV_MIN_PORTS:
            pthr = h.base_ports.threshold(float(DEV_MIN_PORTS), 1000.0, 4.0)
            ports_s = _ramp(sums.peak_ports / pthr, 1.0, 4.0)
        proto_s = 0.0
        udp_share = 100.0 * sums.tx_udp / sums.tx_pkts
        if udp_share >= 60.0 and (udp_share - h.base_udp.mean) >= 40.0:
            proto_s = _ramp(udp_share - h.base_udp.mean, 40.0, 80.0)
        return {"rate": rate_s, "connections": conn_s, "ports": ports_s,
                "protocol": proto_s, "pps": pps, "threshold": thr}

    def _eval_portscan(self, h: _Host, now: float, cur: int) -> Optional[_Verdict]:
        pairs = h.pairs
        if len(pairs) < PS_MIN_EVAL_PAIRS:
            return None

        tcp_ports: Dict[str, Set[int]] = {}
        udp_ports: Dict[str, Set[int]] = {}
        port_hosts: Dict[int, Set[str]] = {}
        order: Dict[str, List[Tuple[float, int]]] = {}
        probe_syn = probe_stealth = tcp_probe_n = tcp_total = udp_probe_n = 0
        open_n = closed_n = 0
        first_ts: Optional[float] = None
        last_ts: Optional[float] = None

        for (dst, port, is_udp), pr in pairs.items():
            if not is_udp:
                tcp_total += 1
            if pr[_P_PROG] > 0:
                continue  # handshake completed / data exchanged: not a bare probe
            if is_udp:
                if pr[_P_PKT] > PS_UDP_MAX_PKTS:
                    continue
                udp_ports.setdefault(dst, set()).add(port)
                udp_probe_n += 1
            else:
                if pr[_P_SYN] == 0 and pr[_P_STEALTH] == 0:
                    continue
                tcp_probe_n += 1
                probe_syn += pr[_P_SYN]
                probe_stealth += pr[_P_STEALTH]
                tcp_ports.setdefault(dst, set()).add(port)
                port_hosts.setdefault(port, set()).add(dst)
                order.setdefault(dst, []).append((pr[_P_FIRST], port))
                if pr[_P_STATUS] == 1:
                    open_n += 1
                elif pr[_P_STATUS] == 2:
                    closed_n += 1
            f = pr[_P_FIRST]
            if first_ts is None or f < first_ts:
                first_ts = f
            if last_ts is None or f > last_ts:
                last_ts = f

        vert_dst, vert_tcp = None, 0
        for d, s in tcp_ports.items():
            if len(s) > vert_tcp:
                vert_dst, vert_tcp = d, len(s)
        vert_udp = max((len(s) for s in udp_ports.values()), default=0)
        vert = max(vert_tcp, int(vert_udp * 0.6))
        horiz, top_port = 0, None
        for port, hs in port_hosts.items():
            if len(hs) > horiz:
                horiz, top_port = len(hs), port

        if vert < PS_MIN_PORTS and horiz < PS_MIN_HOSTS:
            return None  # not enough breadth: a single packet / ordinary browsing is never a scan

        answered = open_n + closed_n
        open_ratio = (open_n / answered) if answered else 0.0
        live_discount = 0.4 if (answered >= 3 and open_ratio >= 0.7) else 1.0

        vert_s = _ramp(vert, PS_MIN_PORTS / 2.0, float(PS_FULL_PORTS)) * live_discount if vert >= 3 else None
        horiz_s = _ramp(horiz, PS_MIN_HOSTS / 2.0, float(PS_FULL_HOSTS)) * live_discount if horiz >= 3 else None

        probes_total = tcp_probe_n + udp_probe_n
        if tcp_probe_n > 0:
            share = tcp_probe_n / max(1, tcp_total)
            syn_s = _ramp(share, 0.5, 0.95) * min(1.0, (probe_syn + probe_stealth) / float(PS_MIN_PORTS))
        else:
            syn_s = 0.0
        fail_s = _ramp(closed_n / answered, 0.5, 0.95) if answered >= 3 else None

        seq_ratio = 0.0
        seq_s: Optional[float] = None
        if vert_dst is not None and vert_tcp >= PS_MIN_PORTS:
            ports_seq = [pt for _, pt in sorted(order.get(vert_dst, ()))][:256]
            if len(ports_seq) >= PS_MIN_PORTS:
                seq_pairs = sum(1 for a, b in zip(ports_seq, ports_seq[1:]) if 1 <= abs(a - b) <= 3)
                seq_ratio = seq_pairs / float(len(ports_seq) - 1)
                seq_s = _ramp(seq_ratio, 0.5, 0.9)

        span = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0
        rate = probes_total / max(span, 1.0)
        tempo_s = max(_ramp(rate, 2.0, 20.0), _ramp(span, 3.0, 20.0))

        score, active, breakdown = _weighted({
            "ports_vertical": (0.30, vert_s),
            "hosts_horizontal": (0.30, horiz_s),
            "syn_pattern": (0.15, syn_s),
            "connection_failures": (0.15, fail_s),
            "sequential_ports": (0.10, seq_s),
            "tempo": (0.10, tempo_s),
        })
        score = _cap_by_corroboration(score, active)
        notes: List[str] = []
        if tcp_probe_n == 0:
            score = min(score, 0.70)
            notes.append("UDP-only probing without ICMP/response visibility is capped at HIGH_RISK")

        scan_type = "mixed" if (vert >= PS_MIN_PORTS and horiz >= PS_MIN_HOSTS) else (
            "vertical" if vert >= PS_MIN_PORTS else "horizontal")
        distinct_dsts = len(set(tcp_ports) | set(udp_ports))
        win = self._sum_buckets(h, cur, WINDOW_SECONDS)
        evidence = {
            "scan_type": scan_type,
            "unique_dst_ports": vert,
            "unique_dst_hosts": distinct_dsts,
            "horizontal_hosts": horiz,
            "horizontal_port": top_port,
            "target_ip": vert_dst,
            "probe_pairs": probes_total,
            "syn_count": probe_syn,
            "stealth_probes": probe_stealth,
            "answered_open": open_n,
            "answered_closed": closed_n,
            "sequential_ratio": round(seq_ratio, 3),
            "scan_span_seconds": round(span, 2),
            "probes_per_second": round(rate, 2),
            "packet_count": win.tx_pkts,
            "detection_window": WINDOW_SECONDS,
        }
        reasons = [f"{vert} unique destination ports probed on one host" if vert >= PS_MIN_PORTS
                   else f"one port probed on {horiz} different hosts",
                   f"{probes_total} probe-only connection attempts (no completed handshake) in "
                   f"{WINDOW_SECONDS:.0f}s window"]
        if answered >= 3:
            reasons.append(f"{closed_n} of {answered} observed replies were resets (closed ports)")
        else:
            reasons.append("connection outcomes not observable: failure signal excluded")
        if live_discount < 1.0:
            reasons.append("most probed services answered (SYN-ACK): breadth signal discounted")
        reasons.extend(notes)
        return _Verdict("PortScan", score, "stateful_portscan", breakdown, evidence, reasons, active)

    def _eval_dos(self, h: _Host, cur: int, sums: _Sums,
                  dev: Optional[Dict[str, float]]) -> Optional[_Verdict]:
        if sums.tx_pkts < DOS_MIN_PACKETS:
            return None
        R = float(RATE_WINDOW)
        pps = sums.tx_pkts / R
        bps = sums.tx_bytes / R
        syn_ps = sums.tx_syn / R
        thr_pps = h.base_pps.threshold(DOS_PPS_FLOOR, DOS_PPS_FLOOR * ADAPT_CEIL_FACTOR, DOS_K)
        if pps < 0.5 * thr_pps and bps < 0.5 * DOS_BPS_FLOOR:
            return None

        volume = max(_ramp(pps / thr_pps, 0.5, 2.0), _ramp(bps / DOS_BPS_FLOOR, 0.5, 2.0))
        sustained = self._sustained_hot(h, cur, 0.5 * thr_pps, 0.5 * DOS_BPS_FLOOR)
        sustained_s = _ramp(float(sustained), 1.0, float(DOS_FULL_SUSTAIN))

        syn_thr = h.base_syn.threshold(DOS_SYN_FLOOR, DOS_SYN_FLOOR * ADAPT_CEIL_FACTOR, DOS_K)
        syn_share = sums.tx_syn / sums.tx_pkts
        syn_based = _ramp(syn_ps / syn_thr, 0.5, 2.0) * _ramp(syn_share, 0.4, 0.9)
        nontcp_share = 1.0 - sums.tx_tcp / sums.tx_pkts
        recip = sums.rx_pkts / sums.tx_pkts
        nontcp_based = _ramp(nontcp_share, 0.6, 0.95) * (1.0 - _ramp(recip, 0.02, 0.3))
        conn_s = max(syn_based, nontcp_based)

        dsts = self._agg_dsts(h, cur, RATE_WINDOW)
        tot = sum(dsts.values())
        top_dst, top_n = (None, 0)
        if dsts:
            top_dst, top_n = max(dsts.items(), key=lambda kv: kv[1])
        share = top_n / tot if tot else 0.0
        conc_s = _ramp(share, 0.6, 0.95)
        dev_s = max(dev["rate"], dev["connections"]) if dev is not None else None

        score, active, breakdown = _weighted({
            "volume": (0.30, volume),
            "sustained": (0.20, sustained_s),
            "connections": (0.20, conn_s),
            "concentration": (0.10, conc_s),
            "deviation": (0.20, dev_s),
        })
        score = _cap_by_corroboration(score, active)
        reasons = [f"{pps:.0f} packets/s and {bps / 1000.0:.0f} kB/s from one source "
                   f"(adaptive packet threshold {thr_pps:.0f}/s)",
                   f"traffic sustained for {sustained}s, {share * 100:.0f}% aimed at one destination"]
        if volume < SIGNAL_ACTIVE:
            score = min(score, 0.45)
        if sustained < DOS_MIN_SUSTAIN:
            score = min(score, 0.50)
            reasons.append(f"burst shorter than {DOS_MIN_SUSTAIN}s: treated as a possible legitimate burst")
        if sums.tx_tcp / sums.tx_pkts > 0.9 and syn_share < 0.05 and recip >= 0.2:
            score *= 0.6
            reasons.append("bidirectional established TCP transfer: discounted")
        if sums.tx_syn:
            reasons.append(f"{sums.tx_syn} SYN-only packets ({syn_share * 100:.0f}% of traffic)")
        if sums.peak_ports >= PS_MIN_PORTS:
            score = min(score, 0.45)
            reasons.append(
                f"traffic also touched {sums.peak_ports} distinct destination ports in one second: "
                "this looks like scanning breadth, not a flood against one service, so the DoS score is capped"
            )
        evidence = {
            "packet_rate": round(pps, 1),
            "byte_rate": round(bps, 1),
            "syn_rate": round(syn_ps, 1),
            "peak_second_packets": sums.peak_tx,
            "mean_second_packets": round(pps, 1),
            "sustained_seconds": sustained,
            "destination_concentration": round(share, 3),
            "target_ip": top_dst,
            "reciprocity": round(recip, 3),
            "packet_count": sums.tx_pkts,
            "syn_count": sums.tx_syn,
            "detection_window": float(RATE_WINDOW),
        }
        return _Verdict("DoS", score, "stateful_dos", breakdown, evidence, reasons, active)

    def _eval_bruteforce(self, h: _Host, now: float) -> Optional[_Verdict]:
        if not h.auth:
            return None
        cutoff = now - BF_WINDOW
        live: List[Tuple[Tuple[str, int], _Auth]] = []
        targets_per_port: Dict[int, int] = {}
        for key, a in list(h.auth.items()):
            t = a.times
            while t and t[0] < cutoff:
                t.popleft()
            while a.failures and a.failures[0] < cutoff:
                a.failures.popleft()
            if not t and not a.failures:
                del h.auth[key]
                continue
            live.append((key, a))
            if len(t) >= 2:
                targets_per_port[key[1]] = targets_per_port.get(key[1], 0) + 1

        best: Optional[_Verdict] = None
        for (dst_ip, dport), a in live:
            n = len(a.times)
            f = len(a.failures)
            if n < BF_MIN_ATTEMPTS and f < BF_MIN_FAILURES:
                continue
            times = list(a.times)
            span = (times[-1] - times[0]) if n >= 2 else 0.0
            rate_pm = n * 60.0 / max(span, 10.0)
            freq_s = _ramp(rate_pm, BF_MIN_RATE_PM, BF_FULL_RATE_PM)
            slots = {int(ts // 5) for ts in times}
            continuity = len(slots) / float(int(span // 5) + 1) if n >= 2 else 0.0
            pers_s = _ramp(span, 10.0, 60.0) * (0.5 + 0.5 * continuity)
            reg_s: Optional[float] = None
            cv = None
            if n >= 8 and span > 0:
                mean = span / (n - 1)
                var = sum((b - a_ - mean) ** 2 for a_, b in zip(times, times[1:])) / (n - 1)
                cv = math.sqrt(var) / mean if mean > 0 else 5.0
                reg_s = 1.0 - _ramp(cv, 0.25, 1.25)
            tcount = targets_per_port.get(dport, 0)
            spray_s = _ramp(float(tcount), 1.0, 5.0) if tcount >= 2 else None
            fail_s = _ramp(float(f), 3.0, 15.0) if f > 0 else None

            score, active, breakdown = _weighted({
                "attempt_frequency": (0.35, freq_s),
                "persistence": (0.25, pers_s),
                "regularity": (0.15, reg_s),
                "multi_target_spray": (0.10, spray_s),
                "observed_auth_failures": (0.35, fail_s),
            })
            score = _cap_by_corroboration(score, active)
            service = AUTH_SERVICES.get(dport, str(dport))
            reasons = [f"{n} connection attempts to {service} ({dst_ip}:{dport}) in "
                       f"{span:.0f}s, about {rate_pm:.0f}/min"]
            if f == 0:
                score = min(score, BF_METADATA_CAP)
                reasons.append("authentication failures are not observable from packet metadata: "
                               "classification is based on connection behaviour only")
            else:
                reasons.append(f"{f} authentication failures reported by an application/log source")
            evidence = {
                "service": service,
                "target_ip": dst_ip,
                "dst_port": dport,
                "attempts": n,
                "attempts_per_minute": round(rate_pm, 1),
                "attempt_span_seconds": round(span, 1),
                "interval_cv": None if cv is None else round(cv, 3),
                "targets_same_service": tcount,
                "failures_observed": f if f > 0 else None,
                "failure_visibility": "reported" if f > 0 else "not_observable",
                "packet_count": n,
                "syn_count": n,
                "detection_window": BF_WINDOW,
            }
            v = _Verdict("BruteForce", score, "stateful_bruteforce", breakdown, evidence, reasons, active)
            if best is None or v.score > best.score:
                best = v
        return best

    # -- evaluation: destination side --------------------------------------
    def _eval_dest(self, h: _Host, now: float) -> Optional[_Verdict]:
        if not h.buckets:
            return None
        cur = int(now)
        sums = self._sum_buckets(h, cur, DDOS_WINDOW)
        if sums.rx_pkts < DDOS_MIN_PACKETS:
            return None
        first = sums.first_rx_sec if sums.first_rx_sec is not None else cur
        span = float(max(1, min(DDOS_WINDOW, cur - first + 1)))
        pps = sums.rx_pkts / span
        bps = sums.rx_bytes / span
        thr_pps = h.base_rx.threshold(DDOS_PPS_FLOOR, DDOS_PPS_FLOOR * ADAPT_CEIL_FACTOR, 4.0)
        if pps < 0.5 * thr_pps and bps < 0.5 * DDOS_BPS_FLOOR:
            return None
        volume = max(_ramp(pps / thr_pps, 0.5, 2.0), _ramp(bps / DDOS_BPS_FLOOR, 0.5, 2.0))

        # surge: against the rolling baseline when warm, otherwise against the preceding seconds
        surge_s: Optional[float] = None
        if h.base_rx.warm:
            base = h.base_rx.mean + 4.0 * max(math.sqrt(h.base_rx.var), 0.1 * h.base_rx.mean)
            surge_s = _ramp(pps / max(base, 1.0), 1.5, 6.0)
        elif span > 2:
            recent_pps = sums.recent_rx / 2.0
            prev_pps = sums.prev_rx / max(1.0, span - 2.0)
            surge_s = _ramp(recent_pps / (prev_pps + 0.1 * DDOS_PPS_FLOOR), 3.0, 12.0)

        srcset: Set[str] = set()
        truncated = False
        lo = cur - DDOS_WINDOW + 1
        for b in reversed(h.buckets):
            if b.sec < lo:
                break
            if b.srcs:
                srcset.update(b.srcs)
            truncated = truncated or b.src_trunc
        distinct = len(srcset)
        known = h.known_srcs
        novel: Optional[float] = None
        if known is not None and len(known) >= 10 and distinct:
            novel = sum(1 for s in srcset if s not in known) / float(distinct)
            factor = 0.5 + 0.5 * novel
        else:
            factor = 0.7
        sources_s = _ramp(float(distinct), float(DDOS_MIN_SOURCES), float(DDOS_FULL_SOURCES)) * factor

        syn_share = sums.rx_syn / sums.rx_pkts
        ack_share = sums.rx_ack / sums.rx_pkts
        syn_ps = sums.rx_syn / span
        syn_based = _ramp(syn_ps / DDOS_SYN_FLOOR, 0.5, 3.0) * _ramp(syn_share, 0.3, 0.8)
        nontcp_share = 1.0 - sums.rx_tcp / sums.rx_pkts
        recip = sums.tx_pkts / sums.rx_pkts
        nontcp_based = _ramp(nontcp_share, 0.6, 0.95) * (1.0 - _ramp(recip, 0.05, 0.5))
        conn_s = max(syn_based, nontcp_based)

        gtotal, gdsts = 0, set()
        for gb in reversed(self._glob):
            if gb[0] < lo:
                break
            gtotal += gb[1]
            gdsts |= gb[2]
        conc_s: Optional[float] = None
        share = 0.0
        if len(gdsts) >= 3 and gtotal > 0:
            share = min(1.0, sums.rx_pkts / float(gtotal))
            conc_s = _ramp(share, 0.5, 0.9)

        score, active, breakdown = _weighted({
            "volume": (0.25, volume),
            "surge": (0.20, surge_s),
            "source_diversity": (0.20, sources_s),
            "connection_pattern": (0.20, conn_s),
            "concentration": (0.15, conc_s),
        })
        score = _cap_by_corroboration(score, active)
        reasons = [f"{distinct}{'+' if truncated else ''} distinct sources sending {pps:.0f} packets/s "
                   f"to one destination over {span:.0f}s"]
        if distinct < DDOS_MIN_SOURCES or volume < SIGNAL_ACTIVE:
            score = min(score, 0.45)
            reasons.append("source count and traffic volume must both be elevated: score capped")
        elif not ((surge_s or 0.0) >= SIGNAL_ACTIVE or conn_s >= SIGNAL_ACTIVE):
            score = min(score, 0.70)
            reasons.append("no sudden surge or abnormal connection pattern: capped at HIGH_RISK")
        if ack_share >= 0.6 and syn_share < 0.2:
            score *= 0.7
            reasons.append("mostly established, ACK-carrying flows (flash-crowd profile): discounted")
        if syn_share >= 0.3:
            reasons.append(f"{syn_share * 100:.0f}% of packets are SYN-only")
        evidence = {
            "distinct_sources": distinct,
            "sources_truncated": truncated,
            "novel_source_ratio": None if novel is None else round(novel, 3),
            "packet_rate": round(pps, 1),
            "byte_rate": round(bps, 1),
            "syn_share": round(syn_share, 3),
            "ack_share": round(ack_share, 3),
            "destination_share_of_traffic": round(share, 3),
            "target_ip": h.ip,
            "packet_count": sums.rx_pkts,
            "syn_count": sums.rx_syn,
            "detection_window": float(DDOS_WINDOW),
        }
        return _Verdict("DDoS", score, "stateful_ddos", breakdown, evidence, reasons, active)


_engine = _BehaviorEngine()


def report_auth_failure(src_ip: str, dst_ip: str, dst_port: int, timestamp: Optional[float] = None) -> bool:
    """Optional hook: call from a log/protocol parser that really observes login failures."""
    return _engine.report_auth_failure(src_ip, dst_ip, dst_port, timestamp)


def reset_state() -> None:
    """Clear behavioural and inference-cache state (tests, operator command)."""
    _engine.reset()
    _inference_cache.clear()


def behavior_status() -> Dict[str, Any]:
    """Return behavioural engine status (bounded-state counters)."""
    status = _engine.snapshot()
    status["inference_cache_entries"] = _inference_cache.size()
    return status


# ---------------------------------------------------------------------------
# Inference gating and caching
# ---------------------------------------------------------------------------
class _InferenceCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._d: "OrderedDict[Any, tuple]" = OrderedDict()

    def get(self, key: Any) -> Optional[tuple]:
        with self._lock:
            e = self._d.get(key)
            if e is not None:
                self._d.move_to_end(key)
            return e

    def put(self, key: Any, entry: tuple, now: float) -> None:
        with self._lock:
            self._d[key] = entry
            self._d.move_to_end(key)
            while len(self._d) > INFERENCE_CACHE_SIZE:
                self._d.popitem(last=False)
            while self._d:
                k = next(iter(self._d))
                if now - self._d[k][0] > INFERENCE_CACHE_TTL:
                    del self._d[k]
                else:
                    break

    def clear(self) -> None:
        with self._lock:
            self._d.clear()

    def size(self) -> int:
        with self._lock:
            return len(self._d)


_inference_cache = _InferenceCache()


def _flow_key(p: _PacketInfo) -> tuple:
    a = (p.src, p.sport if p.sport is not None else -1)
    b = (p.dst, p.dport if p.dport is not None else -1)
    return (a, b, p.proto) if a <= b else (b, a, p.proto)


def _infer(features: Dict[str, float], p: _PacketInfo, now: float,
           flow_pkts: int) -> Tuple[float, Optional[str], float]:
    """
    Run AI + anomaly inference only when the flow has enough packets to carry
    evidence, and re-run only when the flow grew or the cached result is old.
    Returns (ai_score, ai_label, anomaly_score).
    """
    if not features or flow_pkts < AI_MIN_FLOW_PACKETS:
        return 0.0, None, 0.0
    key = _flow_key(p)
    cached = _inference_cache.get(key)
    if cached is not None:
        ts, pkts, ai_s, ai_l, an_s = cached
        if flow_pkts - pkts < AI_REINFER_PACKETS and now - ts < AI_REINFER_SECONDS:
            return ai_s, ai_l, an_s
    ai_s, ai_l = _predict_ai(features)
    an_s = _predict_anomaly(features)
    _inference_cache.put(key, (now, flow_pkts, ai_s, ai_l, an_s), now)
    return ai_s, ai_l, an_s


# ---------------------------------------------------------------------------
# Fusion
# ---------------------------------------------------------------------------
def _fuse(beh: Optional[_Verdict], rule_score: float, rule_type: Optional[str], rule_name: Optional[str],
          ai_score: float, ai_label: Optional[str], anomaly_score: float, flow_pkts: int) -> Dict[str, Any]:
    layers: List[Tuple[str, float, Optional[str], Optional[str]]] = []
    if beh is not None and beh.score >= BEHAVIOR_THRESHOLD:
        layers.append(("behavior", BEHAVIOR_COEF * beh.score, _family(beh.attack_type), beh.attack_type))
    if rule_type and rule_score >= RULE_THRESHOLD:
        layers.append(("rule", RULE_COEF * rule_score, _family(rule_type), rule_type))
    if ai_label not in (None, "BENIGN") and ai_score >= AI_THRESHOLD:
        t = None if ai_label == "UNKNOWN" else ai_label
        layers.append(("ai", AI_COEF * ai_score, _family(t), t))
    if anomaly_score >= ANOMALY_THRESHOLD:
        layers.append(("anomaly", ANOMALY_COEF * anomaly_score, None, None))

    reasons: List[str] = []
    tally: Dict[str, float] = {}
    for _, c, fam, _t in layers:
        if fam is not None:
            tally[fam] = tally.get(fam, 0.0) + c
    winner = max(tally, key=tally.get) if tally else None

    agreeing = [l for l in layers if l[2] is None or l[2] == winner]
    conflicts = [(l[0], l[3]) for l in layers if l[2] is not None and l[2] != winner]

    label: Optional[str] = None
    if winner is not None:
        typed = [l for l in agreeing if l[2] == winner]
        pref = [l for l in typed if l[0] == "behavior"]
        label = (pref[0] if pref else max(typed, key=lambda l: l[1]))[3]
    elif layers:
        label = "Anomaly"

    c_beh = sum(l[1] for l in agreeing if l[0] == "behavior")
    feat = sorted((l[1] for l in agreeing if l[0] != "behavior"), reverse=True)
    f_group = min(0.90, (feat[0] + 0.25 * sum(feat[1:])) if feat else 0.0)
    final = 1.0 - (1.0 - c_beh) * (1.0 - f_group)

    if conflicts:
        final *= 0.85
        reasons.append("layers disagree on attack type (" +
                       ", ".join(f"{n}={t}" for n, t in conflicts) + "): score reduced")
    if ai_label == "BENIGN" and ai_score >= 0.9 and c_beh < 0.30:
        final *= 0.7
        reasons.append("AI classifier is confident the flow is benign and no behavioural evidence exists")

    n_layers = len(agreeing)
    beh_in = any(l[0] == "behavior" for l in agreeing)

    # DoS/DDoS special case: trust the behavioral engine's own verdict outright,
    # the same way PortScan is already special-cased elsewhere in this pipeline
    # (RECON_LABELS) instead of being run through the generic multi-layer
    # corroboration rule below. _eval_dos() already requires sums.tx_pkts >=
    # DOS_MIN_PACKETS and a packet/byte rate meaningfully above this host's own
    # adaptive floor before it returns a score at all -- a score this high
    # (HIGH_RISK-or-above on the behavioral engine's own 0-1 scale) from that
    # function is, on its own, a real single-source flood. Requiring a SECOND
    # independent layer (rule/AI/anomaly) or 3-of-5 internal sub-signals on top
    # of that was defeating real, high-volume attacks for reasons that have
    # nothing to do with whether an attack is happening: flow-level rules get
    # defeated by attacker source-port randomization (a flow_tracker artifact,
    # not a sign of benign traffic), the AI model was trained on CICIDS2017's
    # application-layer DoS tools (Hulk/GoldenEye/Slowloris) and may never
    # score a raw SYN/ICMP flood as DoS at all, and "deviation" structurally
    # can't fire until this host's baseline is warm. None of that means the
    # flood isn't real.
    dos_override = (
        beh is not None and beh.attack_type in ("DoS", "DDoS") and beh.score >= 0.55
    )
    if dos_override:
        final = max(final, ATTACK_MIN)
        reasons.append(
            f"DoS/DDoS behavioral verdict ({beh.score:.2f}) trusted directly, "
            "bypassing multi-layer corroboration"
        )
    elif final >= ATTACK_MIN:
        # BUG FIX: requiring 3 of _eval_dos's 5 sub-signals (volume, sustained,
        # connections, concentration, deviation) to independently cross the
        # 0.5 "active" bar was stricter than it looks. "deviation" can only
        # ever be active once this host's adaptive baseline is "warm" (20+
        # learned samples) -- for a fresh host (or right after a reset) it is
        # always None, permanently removing one of the five candidates before
        # the attack even starts. That left only 4 signals in play, and a
        # perfectly real, high-volume, single-destination SYN flood could
        # still land at exactly 2 active (e.g. volume + connections, with
        # "sustained" lagging a second behind due to processing jitter) and
        # get capped at HIGH_RISK forever, no matter how hard the attack ran.
        # Two independently-derived signals agreeing (two different angles on
        # the same flood: e.g. raw packet/byte rate AND SYN/connection
        # pattern, or rate AND destination concentration) is already solid,
        # non-coincidental corroboration for a single-source attack -- so the
        # bar is 2, not 3.
        corroborated = n_layers >= 2 or (beh_in and beh is not None and beh.active >= 2)
        if not beh_in and flow_pkts < ATTACK_MIN_FLOW_PACKETS:
            corroborated = False
        if not corroborated:
            final = min(final, ATTACK_MIN - 0.01)
            reasons.append("insufficient corroboration for ATTACK: capped at HIGH_RISK")
    final = max(0.0, min(MAX_CONFIDENCE, final))
    severity = _severity_for(final)

    detected_by: Set[str] = set()
    names: Set[str] = set()
    if severity != SEV_NORMAL:
        for name, _c, _f, _t in agreeing:
            names.add(name)
            detected_by.add("rule" if name == "behavior" else name)

    if severity == SEV_NORMAL:
        method = "none"
    elif len(names) > 1:
        method = "hybrid"
    else:
        method = next(iter(detected_by), "none")

    confidence = 0.0
    if severity != SEV_NORMAL:
        confidence = final * {1: 0.80, 2: 0.95}.get(n_layers, 1.0) * (0.9 if conflicts else 1.0)
        confidence = min(MAX_CONFIDENCE, confidence)

    rule_used: Optional[str] = None
    if severity != SEV_NORMAL:
        for name, _c, _f, _t in agreeing:
            if name == "behavior" and beh is not None:
                rule_used = beh.rule
            elif name == "rule":
                rule_used = rule_name
            elif name == "ai":
                rule_used = "ai_classifier"
            else:
                rule_used = "anomaly_detector"
            break

    if severity != SEV_NORMAL:
        if beh_in and beh is not None:
            reasons = list(beh.reasons) + reasons
        if any(l[0] == "rule" for l in agreeing):
            reasons.append(f"flow rule {rule_name} matched (score {rule_score:.2f})")
        if any(l[0] == "ai" for l in agreeing):
            reasons.append(f"AI classifier predicts {ai_label} (probability {ai_score:.2f})")
        if any(l[0] == "anomaly" for l in agreeing):
            reasons.append(f"anomaly detector score {anomaly_score:.2f}")

    return {
        "severity": severity, "risk": final, "confidence": confidence, "label": label,
        "detected_by": detected_by, "method": method, "reasons": reasons, "rule": rule_used,
        "conflicts": conflicts, "layers": [l[0] for l in agreeing], "behavior_used": beh_in,
    }


# ---------------------------------------------------------------------------
# Main classification
# ---------------------------------------------------------------------------
def _alert_key(label: str, p: _PacketInfo, beh: Optional[_Verdict]) -> Tuple[str, str, str]:
    if label == "DDoS":
        return ("*", "DDoS", p.dst)  # one alert per victim, regardless of source
    if label == "BruteForce" and beh is not None and beh.attack_type == "BruteForce":
        return (p.src, label, f"{beh.evidence.get('target_ip')}:{beh.evidence.get('dst_port')}")
    if label == "PortScan":
        return (p.src, label, "*")
    return (p.src, label, p.dst)


def classify(packet: Packet) -> Optional[DetectionResult]:
    """
    Main classification function.

    Pipeline:
    1. Extract flow features
    2. Update stateful behavioural tracking and evaluate behavioural detectors
    3. Run flow-feature rules
    4. Run AI prediction and anomaly detection (gated and cached)
    5. Fuse scores into one risk score, severity and attack classification

    Returns DetectionResult or None if packet cannot be classified.
    """
    if not packet.haslayer(IP):
        return None
    return _classify_at(packet, time.time())


def _classify_at(packet: Packet, now: float) -> Optional[DetectionResult]:
    ip = packet[IP]
    p = _PacketInfo(packet, ip)

    # Extract flow features
    try:
        features = flow_tracker.update(packet)
    except Exception as exc:
        logger.exception("Flow tracking failed: %s", exc)
        features = {}
    if features is None:
        features = {}

    # Stateful behavioural analysis
    try:
        beh = _engine.observe(p, now)
    except Exception as exc:
        logger.exception("Behavioural analysis failed: %s", exc)
        beh = None

    flow_pkts = _flow_packet_count(features)

    # Rule-based detection (flow features)
    hits = _detect_by_rules_detailed(features)
    rule_score, rule_attack_type, rule_name = 0.0, None, None
    if hits:
        rule_score, rule_attack_type, rule_name = max(hits, key=lambda x: x[0])

    # AI prediction + anomaly detection
    ai_score, ai_label, anomaly_score = _infer(features, p, now, flow_pkts)

    fused = _fuse(beh, rule_score, rule_attack_type, rule_name, ai_score, ai_label, anomaly_score, flow_pkts)
    severity = fused["severity"]
    label = fused["label"]
    risk = fused["risk"]
    reasons = list(fused["reasons"])

    # A port scan is reconnaissance, not a confirmed attack: report it as its own class and
    # never above HIGH_RISK, so ATTACK-level response is reserved for real attacks.
    is_recon = label in RECON_LABELS and severity != SEV_NORMAL
    if is_recon:
        if severity == SEV_ATTACK:
            severity = SEV_HIGH_RISK
            risk = min(risk, ATTACK_MIN - 0.01)
        reasons.append("port scan = reconnaissance (probing only, no exploitation observed): "
                       "classified RECONNAISSANCE, not ATTACK")
    is_attack = severity == SEV_ATTACK
    classification = CLASS_ATTACK if is_attack else (CLASS_RECON if is_recon else CLASS_NORMAL)

    new_alert, alert_id = False, None
    if severity != SEV_NORMAL and label:
        try:
            new_alert, alert_id = _engine.alert(_alert_key(label, p, beh), severity, now)
        except Exception as exc:
            logger.exception("Alert tracking failed: %s", exc)

    bev: Dict[str, Any] = dict(beh.evidence) if (beh is not None and fused["behavior_used"]) else {}
    evidence: Dict[str, Any] = {
        "layers": {
            "behavior": round(beh.score, 4) if beh is not None else 0.0,
            "rule": rule_score,
            "ai": ai_score,
            "anomaly": anomaly_score,
        },
        "ai_label": ai_label,
        "rule_name": rule_name,
        "signals": dict(beh.signals) if (beh is not None and fused["behavior_used"]) else {},
        "conflicts": [list(c) for c in fused["conflicts"]],
        "contributing_layers": fused["layers"],
        "flow_packets": flow_pkts,
        "behavior": bev,
    }

    # Generate flow ID
    flow_id = f"{p.src}:{p.sport}-{p.dst}:{p.dport}-{p.proto}"

    return DetectionResult(
        src_ip=p.src,
        dst_ip=p.dst,
        src_port=p.sport,
        dst_port=p.dport,
        protocol=p.proto,
        attack_type=label if (is_attack or is_recon) else None,
        is_attack=is_attack,
        ai_score=ai_score,
        anomaly_score=anomaly_score,
        rule_score=max(rule_score, beh.score if beh is not None else 0.0),
        detection_method=fused["method"],
        detected_by=fused["detected_by"],
        flow_id=flow_id,
        timestamp=now,
        severity=severity,
        risk_score=round(risk, 4),
        confidence=round(fused["confidence"], 4),
        suspected_attack_type=label if (severity != SEV_NORMAL and not is_attack and not is_recon) else None,
        detection_rule=fused["rule"],
        reasons=reasons,
        unique_dst_ports=bev.get("unique_dst_ports"),
        unique_dst_hosts=bev.get("unique_dst_hosts"),
        packet_count=bev.get("packet_count"),
        syn_count=bev.get("syn_count"),
        detection_window=bev.get("detection_window"),
        behavior_score=round(beh.score, 4) if beh is not None else 0.0,
        ai_label=ai_label,
        tcp_flags=p.flags if p.is_tcp else None,
        new_alert=new_alert,
        alert_id=alert_id,
        evidence=evidence,
        classification=classification,
        is_reconnaissance=is_recon,
    )


def ai_status() -> Dict[str, Any]:
    """Return AI engine status."""
    if _ai_model is None and _ai_error is None:
        _load_ai_model()
    if _anomaly_model is None and _anomaly_error is None:
        _load_anomaly_model()

    return {
        "ai_available": _ai_available,
        "ai_error": _ai_error,
        "ai_mode": AI_MODE,
        "model_path": MODEL_PATH,
        "scaler_path": SCALER_PATH,
        "anomaly_available": _anomaly_available,
        "anomaly_error": _anomaly_error,
    }


def anomaly_status() -> Dict[str, Any]:
    """Return anomaly detector status."""
    if _anomaly_model is None and _anomaly_error is None:
        _load_anomaly_model()

    return {
        "anomaly_available": _anomaly_available,
        "anomaly_error": _anomaly_error,
        "model_path": ANOMALY_MODEL_PATH,
    }