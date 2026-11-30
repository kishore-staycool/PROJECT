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


# DoS/DDoS gets a permanent block regardless of risk score (see the
# attack-type override in evaluate() below). duration_seconds=0 would be
# ambiguous with "no block" in any future code that checks truthiness, so
# a large, unambiguous value is used instead. Nothing in this codebase
# currently auto-expires ANY block (firewall.py.execute() only creates/
# verifies the rule; no scheduler ever calls remove_block()), so this is
# "permanent" in the same practical sense every BLOCK/TEMP_BLOCK already is
# -- the label is just now honest about it for DoS/DDoS specifically.
PERMANENT_BLOCK_SECONDS = 10 * 365 * 24 * 3600  # 10 years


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
      - DoS/DDoS attack_type -> BLOCK (permanent), regardless of risk level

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

    # By the time a packet reaches here with attack_type DoS/DDoS, detect.py's
    # own internal ATTACK_MIN fusion threshold has already confirmed a real,
    # sustained flood (see detect.py's _BehaviorEngine DOS_MIN_SUSTAIN gate --
    # process_packet() never even calls risk_engine.assess() for anything that
    # hasn't already crossed that gate). So unlike other attack types, DoS/DDoS
    # is always blocked permanently here, instead of being scaled by whatever
    # HIGH/CRITICAL cutoff risk_engine happens to be configured with.
    attack_type = getattr(detection, "attack_type", None) if detection else None
    if attack_type in ("DoS", "DDoS"):
        return PolicyDecision(
            action=PolicyActionType.BLOCK,
            duration_seconds=float(PERMANENT_BLOCK_SECONDS),
            reason=f"{attack_type} attack confirmed -- permanent block",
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