"""Model bundle validation and loading for the supervised AI detector.

``detect.py`` calls ``validate_bundle(BASE_DIR)`` and reads three keys from the
result: ``features``, ``labels`` and ``clip_thresholds``.  This module loads and
cross-checks the JSON artifacts and raises a specific, readable error when
something is missing or inconsistent, instead of failing later with a bare
``KeyError``.  The model (.h5) and scaler (.pkl) themselves are loaded and
shape-checked by detect.py.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent

MODEL_FILE = "advanced_ids_model.h5"
SCALER_FILE = "scaler.pkl"
LABELS_FILE = "label_classes.json"
FEATURES_FILE = "feature_names.json"
CLIP_FILE = "clip_thresholds.json"
MANIFEST_FILE = "model_manifest.json"


def _read_json(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name} is not valid JSON: {exc}") from exc


def validate_bundle(base_dir: Path | str | None = None) -> dict[str, Any]:
    """Validate the AI artifact bundle in *base_dir* and return its contents.

    Returns a dict with:
      features        list[str]   ordered model input feature names
      labels          list[str]   output class names, in model output order
      clip_thresholds dict[str, float]
      files           dict[str, str] resolved artifact paths

    Raises FileNotFoundError / ValueError describing the first problem found.
    """
    root = Path(base_dir) if base_dir is not None else BASE_DIR
    if not root.is_dir():
        raise FileNotFoundError(f"model bundle directory not found: {root}")

    required = (MODEL_FILE, SCALER_FILE, LABELS_FILE, FEATURES_FILE, CLIP_FILE)
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        raise FileNotFoundError("AI artifact file(s) missing: " + ", ".join(missing))

    features = _read_json(root / FEATURES_FILE)
    if (
        not isinstance(features, list)
        or not features
        or not all(isinstance(name, str) and name for name in features)
    ):
        raise ValueError(f"{FEATURES_FILE} must be a non-empty list of feature names")
    if len(set(features)) != len(features):
        raise ValueError(f"{FEATURES_FILE} contains duplicate feature names")

    labels = _read_json(root / LABELS_FILE)
    if isinstance(labels, dict) and isinstance(labels.get("classes"), list):
        labels = labels["classes"]
    if not isinstance(labels, list) or not labels or not all(isinstance(x, str) for x in labels):
        raise ValueError(f"{LABELS_FILE} must be a non-empty list of class names")

    clip = _read_json(root / CLIP_FILE)
    if not isinstance(clip, dict):
        raise ValueError(f"{CLIP_FILE} must be a JSON object of feature name -> upper bound")
    clip_thresholds: dict[str, float] = {}
    for name, value in clip.items():
        try:
            clip_thresholds[str(name)] = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{CLIP_FILE}: value for '{name}' is not numeric") from None

    manifest_path = root / MANIFEST_FILE
    if manifest_path.is_file():
        manifest = _read_json(manifest_path)
        if isinstance(manifest, dict) and "feature_count" in manifest:
            if int(manifest["feature_count"]) != len(features):
                raise ValueError(
                    f"{MANIFEST_FILE} feature_count={manifest['feature_count']} but "
                    f"{FEATURES_FILE} has {len(features)} features"
                )

    return {
        "features": features,
        "labels": labels,
        "clip_thresholds": clip_thresholds,
        "files": {name: str(root / name) for name in required},
    }