"""Unsupervised anomaly detection for traffic that doesn't match known signatures.

This module provides:
- anomaly_status() - returns availability and error state
- evaluate_flow(flow_stats) - scores a flow and returns (is_anomalous, score)
- score(feature_vector) - raw anomaly scoring
- is_anomalous(feature_vector) - threshold-based anomaly flag

The anomaly detector is intentionally separate from the supervised AI model
in detect.py. It provides an independent signal for unusual behavior that
doesn't match any known attack class.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent

# Result name for anomalous traffic - deliberately not "zero-day"
UNKNOWN_ANOMALOUS = "UNKNOWN_ANOMALOUS"

# Module state
_forest = None
_metadata: dict[str, Any] | None = None
_load_error: Exception | None = None


def _artifact_path(name: str) -> Path:
    """Resolve artifact path relative to this module's directory."""
    return BASE_DIR / name


def _load_json(path: Path) -> Any:
    """Load JSON file safely."""
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def _validate_manifest_and_metadata(feature_names: list[str]) -> dict[str, Any]:
    """Validate anomaly detector artifacts before loading.
    
    Mirrors model_bundle.validate_bundle pattern: validate contract first,
    then load, then cross-check shapes.
    """
    manifest_path = _artifact_path("anomaly_manifest.json")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"anomaly manifest missing: {manifest_path.name}")
    
    manifest = _load_json(manifest_path)
    if manifest.get("schema_version") != "1.0":
        raise ValueError("Unsupported anomaly manifest schema version")
    
    artifacts = manifest.get("artifacts", {})
    model_name = artifacts.get("model")
    metadata_name = artifacts.get("metadata")
    
    if not model_name or not metadata_name:
        raise ValueError("Anomaly manifest missing artifact names")
    
    model_path = _artifact_path(model_name)
    metadata_path = _artifact_path(metadata_name)
    
    if not model_path.is_file():
        # Normal state when no artifact trained yet - not an error
        raise FileNotFoundError(f"Anomaly model artifact not present: {model_name}")
    
    if not metadata_path.is_file():
        raise FileNotFoundError(f"Anomaly metadata artifact not present: {metadata_name}")
    
    metadata = _load_json(metadata_path)
    expected_count = int(manifest.get("feature_count", 0))
    meta_features = metadata.get("feature_names")
    
    if not isinstance(meta_features, list) or len(meta_features) != expected_count:
        raise ValueError(
            f"Anomaly metadata feature_names has {len(meta_features) if isinstance(meta_features, list) else 'n/a'} "
            f"entries; manifest expects {expected_count}"
        )
    
    # Feature order must match feature_names.json exactly
    if meta_features != feature_names:
        raise ValueError("Anomaly metadata feature_names order does not match feature_names.json")
    
    # Validate required metadata fields
    for key in ("contamination", "score_threshold", "decision_function_min", "decision_function_max", "trained_at", "training_data_description"):
        if key not in metadata:
            raise ValueError(f"Anomaly metadata missing required field: {key}")
    
    return {"manifest": manifest, "metadata": metadata, "model_path": model_path}


def _load_artifacts() -> None:
    """Load anomaly detector artifacts lazily on first use."""
    global _forest, _metadata, _load_error
    
    if _load_error is not None or _forest is not None:
        return
    
    try:
        from feature_extractor import load_feature_names as _load_feature_names
        feature_names = _load_feature_names()
        validated = _validate_manifest_and_metadata(feature_names)
        
        import joblib
        forest = joblib.load(validated["model_path"])
        
        n_features_in = getattr(forest, "n_features_in_", None)
        if n_features_in is not None and int(n_features_in) != len(feature_names):
            raise ValueError(
                f"Artifact mismatch: anomaly model expects {n_features_in} features, "
                f"feature_names.json has {len(feature_names)}"
            )
        
        _forest = forest
        _metadata = validated["metadata"]
        _load_error = None
        
    except Exception as exc:
        _load_error = exc
        # Normal case: no artifact trained yet
        if isinstance(exc, FileNotFoundError):
            logger.info("Anomaly detector artifact not present; anomaly detection unavailable: %s", exc)
        else:
            logger.warning("Anomaly detector artifact unavailable or inconsistent: %s", exc)


def anomaly_status() -> dict[str, Any]:
    """Return anomaly detector availability status.
    
    Returns:
        dict with keys:
        - anomaly_available: bool
        - anomaly_error: str | None
    """
    _load_artifacts()
    available = _forest is not None and _metadata is not None
    return {
        "anomaly_available": available,
        "anomaly_error": None if _load_error is None else str(_load_error),
    }


def score(feature_vector: list[float]) -> float | None:
    """Return calibrated anomaly score in [0, 1] (higher = more anomalous).
    
    Returns None if detector is unavailable.
    
    Calibration: sklearn's IsolationForest.decision_function returns
    higher-is-more-normal values. This rescales to [0, 1] and inverts
    so higher output = more anomalous.
    """
    _load_artifacts()
    
    if _forest is None or _metadata is None:
        return None
    
    try:
        raw = float(_forest.decision_function([feature_vector])[0])
    except Exception:
        logger.exception("Anomaly scoring failed on feature vector")
        return None
    
    lo = float(_metadata["decision_function_min"])
    hi = float(_metadata["decision_function_max"])
    
    if hi <= lo:
        return None
    
    # Normalize to [0, 1] and invert (lower raw = more anomalous)
    normalized = (raw - lo) / (hi - lo)
    inverted = 1.0 - normalized
    
    return max(0.0, min(1.0, inverted))


def is_anomalous(feature_vector: list[float]) -> tuple[bool, float | None]:
    """Return (is_anomalous, calibrated_score) using trained threshold.
    
    Returns (False, None) if detector unavailable.
    """
    calibrated = score(feature_vector)
    
    if calibrated is None:
        return False, None
    
    threshold = float(_metadata["score_threshold"])
    return calibrated >= threshold, calibrated


def evaluate_flow(flow_stats: dict) -> tuple[bool, float | None]:
    """Evaluate a flow for anomalous behavior.
    
    This is the main entry point for detect.py's classify().
    Builds feature vector from flow_stats using the same ordering
    as the supervised model, but independently loaded artifacts.
    
    Returns:
        (is_anomalous, anomaly_score) where score is in [0, 1] or None
    """
    from feature_extractor import ordered_model_vector
    
    try:
        vector = ordered_model_vector(flow_stats)
    except Exception:
        logger.exception("Failed to build feature vector for anomaly scoring")
        return False, None
    
    return is_anomalous(vector)