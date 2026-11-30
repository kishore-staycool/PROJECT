"""Risk assessment engine.

Produces numeric risk scores that are:
- Never NaN
- Never infinity
- JSON-serializable
- Null when genuinely unavailable
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any

from detect import DetectionResult

# Configurable via .env -- IDPS_BLOCK_THRESHOLD sets the HIGH cutoff (TEMP_BLOCK
# fires at/above this score); IDPS_CRITICAL_THRESHOLD sets the CRITICAL cutoff
# (full BLOCK). Both default to the original hardcoded values (75 / 90) when unset.
def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


_HIGH_THRESHOLD = _env_float("IDPS_BLOCK_THRESHOLD", 75.0)
_CRITICAL_THRESHOLD = _env_float("IDPS_CRITICAL_THRESHOLD", 90.0)


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


@dataclass
class RiskAssessment:
    risk_score: float | None
    risk_level: RiskLevel
    threat_intel_score: float
    behavior_score: float
    asset_criticality: str
    detection_method: str
    anomaly_score: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": _safe_numeric(self.risk_score),
            "risk_level": self.risk_level.value,
            "threat_intel_score": _safe_numeric(self.threat_intel_score),
            "behavior_score": _safe_numeric(self.behavior_score),
            "asset_criticality": self.asset_criticality,
            "detection_method": self.detection_method,
            "anomaly_score": _safe_numeric(self.anomaly_score),
        }


def _safe_numeric(value: float | None) -> float | None:
    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f):
        return None
    return f


_ATTACK_TYPE_BASE_SCORES: dict[str, float] = {
    # Human-readable labels (kept for any future caller that already uses them)
    "DDoS Attack": 95.0,
    "Port Scan": 60.0,
    "Brute Force Attempt": 75.0,
    "Slow HTTP DoS": 70.0,
    "SQL Injection": 90.0,
    "Cross-Site Scripting (XSS)": 70.0,
    "Command Injection": 95.0,
    "Path Traversal": 80.0,
    "AI Detected Threat": 85.0,
    "Unknown Anomalous Activity": 65.0,
    # detect.py's ACTUAL attack_type vocabulary (DetectionResult.attack_type /
    # _LABEL_MAP / behavioral-engine _Verdict.attack_type) -- without these,
    # every real detection fell through to the 50.0 default below, producing
    # an identical risk_score for every attack type.
    "DDoS": 95.0,
    "DoS": 90.0,
    "PortScan": 60.0,       # defensive only: app.py routes PortScan through
                            # handle_reconnaissance(), never through assess()
    "BruteForce": 75.0,
    "WebAttack": 85.0,
    "Infiltration": 80.0,
    "Bot": 85.0,
    "Anomaly": 65.0,
}

_CRITICALITY_MULTIPLIERS: dict[str, float] = {
    "CRITICAL": 1.2,
    "HIGH": 1.1,
    "MEDIUM": 1.0,
    "LOW": 0.9,
    "INFO": 0.8,
}


def _attack_type_score(attack_type: str | None) -> float:
    if attack_type is None:
        return 50.0
    return _ATTACK_TYPE_BASE_SCORES.get(attack_type, 50.0)


def _ai_confidence_score(ai_score: float | None) -> float:
    if ai_score is None:
        return 0.0
    return max(0.0, min(1.0, ai_score))


def _anomaly_score_value(anomaly_score: float | None) -> float:
    if anomaly_score is None:
        return 0.0
    return max(0.0, min(1.0, anomaly_score))


def _detection_method_score(detected_by: list[str] | None) -> float:
    if not detected_by:
        return 0.0
    # detect.py's _fuse() adds plain "rule" / "ai" / "anomaly" strings (no
    # colon prefix) to detected_by -- match those directly instead of a
    # "rule:"/"anomaly:" prefix that detect.py never actually produces.
    has_rule = "rule" in detected_by
    has_ai = "ai" in detected_by
    has_anomaly = "anomaly" in detected_by
    score = 0.0
    if has_rule:
        score += 0.5
    if has_ai:
        score += 0.3
    if has_anomaly:
        score += 0.2
    return min(1.0, score)


def _risk_level_from_score(score: float) -> RiskLevel:
    if score >= _CRITICAL_THRESHOLD:
        return RiskLevel.CRITICAL
    if score >= _HIGH_THRESHOLD:
        return RiskLevel.HIGH
    if score >= 50:
        return RiskLevel.MEDIUM
    if score >= 25:
        return RiskLevel.LOW
    return RiskLevel.INFO


def assess(detection: DetectionResult, asset_criticality: str = "MEDIUM") -> RiskAssessment | None:
    if detection is None:
        return None
    attack_score = _attack_type_score(detection.attack_type)
    ai_score = _ai_confidence_score(detection.ai_score)
    anomaly = _anomaly_score_value(detection.anomaly_score)
    method_score = _detection_method_score(detection.detected_by)
    threat_intel = (attack_score * 0.5 + ai_score * 30.0 + anomaly * 20.0) / 100.0
    threat_intel = max(0.0, min(1.0, threat_intel))
    behavior = method_score
    behavior = max(0.0, min(1.0, behavior))
    base_risk = attack_score * 0.6 + ai_score * 25.0 + anomaly * 15.0
    multiplier = _CRITICALITY_MULTIPLIERS.get(asset_criticality, 1.0)
    risk_score = base_risk * multiplier
    risk_score = max(0.0, min(100.0, risk_score))
    risk_level = _risk_level_from_score(risk_score)
    return RiskAssessment(
        risk_score=_safe_numeric(risk_score),
        risk_level=risk_level,
        threat_intel_score=_safe_numeric(threat_intel),
        behavior_score=_safe_numeric(behavior),
        asset_criticality=asset_criticality,
        detection_method=detection.detection_method or "none",
        anomaly_score=_safe_numeric(detection.anomaly_score),
    )