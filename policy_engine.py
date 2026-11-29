"""Policy engine for mapping risk to actions.

This module decides what action to take (LOG, NOTIFY, BLOCK) based on
risk level, detection method, and connection context.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

from risk_engine import RiskAssessment, RiskLevel


class PolicyActionType(str, Enum):
    LOG = "LOG"
    NOTIFY = "NOTIFY"
    TEMP_BLOCK = "TEMP_BLOCK"
    BLOCK = "BLOCK"
    UNKNOWN = "UNKNOWN"


@dataclass
class PolicyDecision:
    action: PolicyActionType
    duration_seconds: float
    reason: str
    detection_method: str
    anomaly_score: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "duration_seconds": self.duration_seconds,
            "reason": self.reason,
            "detection_method": self.detection_method,
            "anomaly_score": self.anomaly_score,
        }


def evaluate(
    risk: RiskAssessment,
    detection: Optional[Any] = None,
) -> Optional[PolicyDecision]:
    """Evaluate a policy decision from a risk assessment and detection.

    This is a simplified policy:
      - LOW risk -> LOG
      - MEDIUM risk -> NOTIFY
      - HIGH risk -> TEMP_BLOCK (e.g., 300 seconds)
      - CRITICAL risk -> BLOCK (longer or indefinite)

    Legitimate responses should never reach HIGH/CRITICAL in a well-tuned system.
    """
    if risk is None:
        return None

    is_legit = getattr(detection, "is_legitimate_response", False) if detection else False
    if is_legit:
        return PolicyDecision(
            action=PolicyActionType.LOG,
            duration_seconds=0.0,
            reason="Legitimate response on locally-initiated flow",
            detection_method=risk.detection_method,
            anomaly_score=risk.anomaly_score,
        )

    if risk.risk_level == RiskLevel.CRITICAL:
        return PolicyDecision(
            action=PolicyActionType.BLOCK,
            duration_seconds=3600.0,
            reason="Critical risk detected",
            detection_method=risk.detection_method,
            anomaly_score=risk.anomaly_score,
        )

    if risk.risk_level == RiskLevel.HIGH:
        return PolicyDecision(
            action=PolicyActionType.TEMP_BLOCK,
            duration_seconds=300.0,
            reason="High risk detected",
            detection_method=risk.detection_method,
            anomaly_score=risk.anomaly_score,
        )

    if risk.risk_level == RiskLevel.MEDIUM:
        return PolicyDecision(
            action=PolicyActionType.NOTIFY,
            duration_seconds=0.0,
            reason="Medium risk detected",
            detection_method=risk.detection_method,
            anomaly_score=risk.anomaly_score,
        )

    return PolicyDecision(
        action=PolicyActionType.LOG,
        duration_seconds=0.0,
        reason="Low or unknown risk",
        detection_method=risk.detection_method,
        anomaly_score=risk.anomaly_score,
    )


class _PolicyEngine:
    """Thin wrapper so `policy_engine.evaluate(...)` reaches the real
    evaluate() function above, instead of resolving to the PolicyDecision
    dataclass itself (the original bug: policy_engine = PolicyDecision)."""

    @staticmethod
    def evaluate(risk: RiskAssessment, detection: Optional[Any] = None) -> Optional[PolicyDecision]:
        return evaluate(risk, detection=detection)


policy_engine = _PolicyEngine()