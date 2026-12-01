"""Opt-in AI self-test (task 5): prove in a running build that the AI layer scores attacks.

Enabled only with IDPS_AI_SELFTEST=true (default off). After the models are loaded,
app.py's warm-up thread calls run(detect) once; it scores the synthetic flows below
through detect._predict_ai (the same path live packets use) and logs one INFO line each:

    AI self-test: synthetic DoS Hulk -> label=DoS score=1.000 (mode v3, advanced_ids_model_v3.h5)

The flows are SYNTHETIC: each value is the per-feature median of that class's rows in
the CICIDS2017 CSVs (inf/NaN rows dropped), so no row is a real captured flow. No packet
is sent or captured, nothing is blocked and no incident is created.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Tuple

logger = logging.getLogger("ai_selftest")

SYNTHETIC_FLOWS: Dict[str, Dict[str, float]] = {
    "DoS Hulk": {
        "Flow Duration": 84944326.0, "Total Fwd Packets": 6.0, "Total Backward Packets": 6.0,
        "Total Length of Fwd Packets": 334.0, "Total Length of Bwd Packets": 11595.0,
        "Flow Bytes/s": 121.169, "Flow Packets/s": 0.163, "Fwd Packet Length Mean": 46.375,
        "Bwd Packet Length Mean": 1656.429, "Packet Length Mean": 796.733,
        "Packet Length Std": 1521.806, "Average Packet Size": 853.643, "SYN Flag Count": 0.0,
        "ACK Flag Count": 1.0, "RST Flag Count": 0.0, "PSH Flag Count": 0.0, "Down/Up Ratio": 0.0,
        "Active Mean": 10.0, "Idle Mean": 84500000.0, "Init_Win_bytes_forward": 251.0,
    },
    "PortScan": {
        "Flow Duration": 47.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 1.0,
        "Total Length of Fwd Packets": 0.0, "Total Length of Bwd Packets": 6.0,
        "Flow Bytes/s": 139534.884, "Flow Packets/s": 42553.191, "Fwd Packet Length Mean": 0.0,
        "Bwd Packet Length Mean": 6.0, "Packet Length Mean": 2.0, "Packet Length Std": 3.464,
        "Average Packet Size": 3.0, "SYN Flag Count": 0.0, "ACK Flag Count": 0.0,
        "RST Flag Count": 0.0, "PSH Flag Count": 1.0, "Down/Up Ratio": 1.0, "Active Mean": 0.0,
        "Idle Mean": 0.0, "Init_Win_bytes_forward": 29200.0,
    },
}


def enabled() -> bool:
    return os.getenv("IDPS_AI_SELFTEST", "false").strip().lower() in ("1", "true", "yes", "on")


def run(detect_module: Any) -> List[Tuple[str, float, Any]]:
    """Score every synthetic flow; log and return (name, score, label)."""
    results = []
    mode = getattr(detect_module, "AI_MODE", "legacy")
    path = getattr(detect_module, "MODEL_PATH", "?")
    for name, features in SYNTHETIC_FLOWS.items():
        score, label = detect_module._predict_ai(dict(features))
        results.append((name, float(score), label))
        logger.info("AI self-test: synthetic %s -> label=%s score=%.3f (mode %s, %s)",
                    name, label, float(score), mode, os.path.basename(str(path)))
    return results
