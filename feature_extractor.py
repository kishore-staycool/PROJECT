"""Feature extractor: builds the 20-feature CICIDS-style vector the trained models expect.

The models (best_model.keras / advanced_ids_model.h5), scaler.pkl and the
IsolationForest were all trained on these 20 CICIDS2017 columns, listed in
feature_names.json. FlowTracker already accumulates every one of them; this
module only maps FlowStats -> CICIDS names and converts units.

Sizes are payload-only (as in CICFlowMeter), from the payload_* fields of FlowStats.
Units: CICIDS times are in MICROSECONDS. FlowTracker reports seconds, so
Flow Duration / Active Mean / Idle Mean are multiplied by 1e6 here.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
FEATURE_NAMES_PATH = BASE_DIR / "feature_names.json"

_US = 1_000_000.0

# CICIDS feature name -> (FlowStats attribute, multiplier)
_CICIDS_MAP: Dict[str, tuple] = {
    "Flow Duration": ("flow_duration_seconds", _US),
    "Total Fwd Packets": ("total_fwd_packets", 1.0),
    "Total Backward Packets": ("total_backward_packets", 1.0),
    "Total Length of Fwd Packets": ("payload_fwd_bytes", 1.0),
    "Total Length of Bwd Packets": ("payload_bwd_bytes", 1.0),
    "Flow Bytes/s": ("payload_bytes_per_sec", 1.0),
    "Flow Packets/s": ("flow_packets_per_sec", 1.0),
    "Fwd Packet Length Mean": ("fwd_payload_mean", 1.0),
    "Bwd Packet Length Mean": ("bwd_payload_mean", 1.0),
    "Packet Length Mean": ("payload_mean", 1.0),
    "Packet Length Std": ("payload_std", 1.0),
    "Average Packet Size": ("payload_mean", 1.0),
    "SYN Flag Count": ("syn_flag_count", 1.0),
    "ACK Flag Count": ("ack_flag_count", 1.0),
    "RST Flag Count": ("rst_flag_count", 1.0),
    "PSH Flag Count": ("psh_flag_count", 1.0),
    "Down/Up Ratio": ("down_up_ratio", 1.0),
    "Active Mean": ("active_mean_seconds", _US),
    "Idle Mean": ("idle_mean_seconds", _US),
    "Init_Win_bytes_forward": ("init_win_bytes_forward", 1.0),
}


# In the CICIDS CSVs (and therefore in scaler.pkl, whose max for these is 1) the flag
# counts are 0/1 "flag seen in this flow" values, not per-packet counts.
_BINARY_FLAGS = ("SYN Flag Count", "ACK Flag Count", "RST Flag Count", "PSH Flag Count")
_TCP = 6


def load_feature_names() -> List[str]:
    if not FEATURE_NAMES_PATH.exists():
        logger.warning("feature_names.json not found; using empty feature list")
        return []
    try:
        with open(FEATURE_NAMES_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return [str(x) for x in data]
        if isinstance(data, dict) and "feature_names" in data:
            return [str(x) for x in data["feature_names"]]
        logger.warning("feature_names.json has unexpected structure")
        return []
    except Exception as exc:
        logger.warning("Failed to load feature_names.json: %s", exc)
        return []


FEATURE_NAMES = load_feature_names()


def _read(source: Any, key: str) -> float:
    """Read a field from a FlowStats object or a dict."""
    if isinstance(source, dict):
        value = source.get(key, 0.0)
    else:
        value = getattr(source, key, 0.0)
    return 0.0 if value is None else float(value)


def extract_flow_features(flow: Any, local_ips: Optional[set] = None) -> Dict[str, float]:
    """Return {CICIDS feature name: value} for a FlowStats object or its dict.

    `local_ips` is accepted for backward compatibility and ignored.
    """
    out = {name: _read(flow, attr) * mult for name, (attr, mult) in _CICIDS_MAP.items()}
    for name in _BINARY_FLAGS:
        out[name] = 1.0 if out[name] > 0 else 0.0
    # CICIDS stores -1 for Init_Win_bytes_forward when there is no forward TCP window (UDP etc.).
    if int(_read(flow, "protocol")) != _TCP:
        out["Init_Win_bytes_forward"] = -1.0
    return out


def ordered_model_vector(features: Any, feature_names: Optional[List[str]] = None) -> List[float]:
    """Return the numeric vector in feature_names order.

    Accepts a FlowStats, a FlowStats.to_dict(), or an already-built
    {CICIDS name: value} dict. Raises ValueError if a required feature cannot
    be produced, instead of zero-filling it and scoring garbage.
    """
    if feature_names is None:
        feature_names = FEATURE_NAMES
    if not feature_names:
        return []

    if isinstance(features, dict) and all(n in features for n in feature_names):
        built = features
    else:
        built = extract_flow_features(features)

    missing = [n for n in feature_names if n not in built]
    if missing:
        raise ValueError(f"Cannot build features {missing}; feature_names.json does not match the extractor")
    return [float(built[n]) for n in feature_names]