"""Verify detect.py's model files before they are loaded (finding P31).

detect.py unpickles ``IDPS_AI_SCALER`` and ``IDPS_ANOMALY_MODEL`` and loads
``IDPS_AI_MODEL`` from paths taken from the environment; unpickling runs code,
so a tampered or substituted file is code execution. detect.py is frozen, so
the check runs here, before the first load: each file's SHA-256 must match
model_hashes.json. A file that does not match (or is not listed) is not loaded:
its path is pointed at a non-existent file, which detect.py already handles
("file not found" -> that layer is unavailable), and an ERROR is logged.

After retraining, refresh the list with:  python model_integrity.py --update
Set IDPS_VERIFY_MODELS=false to skip the check (not recommended).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from pathlib import Path

logger = logging.getLogger(__name__)

HASH_FILE = "model_hashes.json"
# detect.py module attribute -> what it holds
MODEL_ATTRS = {"SCALER_PATH": "AI scaler (pickle)", "ANOMALY_MODEL_PATH": "anomaly model (pickle)",
               "MODEL_PATH": "AI model (Keras)"}
REFUSED_SUFFIX = ".refused-unverified"


def sha256(path: str | os.PathLike) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _hash_file_candidates() -> list[Path]:
    if _frozen():  # the exe trusts only the list shipped next to itself
        return [Path(sys.executable).parent / HASH_FILE]
    return [Path.cwd() / HASH_FILE, Path(__file__).resolve().parent / HASH_FILE]


def load_hashes(path: str | os.PathLike | None = None) -> dict[str, str] | None:
    for candidate in ([Path(path)] if path else _hash_file_candidates()):
        if candidate.is_file():
            with open(candidate, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict) or not isinstance(data.get("sha256"), dict):
                raise ValueError(f"{candidate} is not a valid hash list")
            return {str(k): str(v).lower() for k, v in data["sha256"].items()}
    return None


def guard_detect_models(detect_module, hashes: dict[str, str] | None = None) -> list[str]:
    """Check detect_module's model paths; disable the ones that fail. Returns the problems."""
    if os.getenv("IDPS_VERIFY_MODELS", "true").strip().lower() in ("0", "false", "no", "off"):
        logger.warning("Model integrity check disabled (IDPS_VERIFY_MODELS=false)")
        return []
    if hashes is None:
        try:
            hashes = load_hashes()
        except (OSError, ValueError, TypeError) as exc:
            hashes = None
            logger.error("Model hash list unreadable: %s", exc)
            if _frozen():
                hashes = {}  # fail closed: nothing verifies
    if hashes is None:
        if _frozen():
            hashes = {}  # the exe ships the list; without it no model is trusted
            logger.error("%s missing next to the exe: models are not loaded", HASH_FILE)
        else:
            logger.warning("%s not found: model files cannot be verified before loading", HASH_FILE)
            return []
    problems = []
    for attr, what in MODEL_ATTRS.items():
        path = getattr(detect_module, attr, None)
        if not path or str(path).endswith(REFUSED_SUFFIX) or not os.path.isfile(path):
            continue  # missing files are reported by detect.py itself
        expected = hashes.get(os.path.basename(path))
        try:
            actual = sha256(path)
        except OSError as exc:
            actual, expected = None, expected or "?"
            logger.error("Cannot read %s %s: %s", what, path, exc)
        if expected is None:
            problem = f"{what} {path} is not in {HASH_FILE}"
        elif actual != expected:
            problem = f"{what} {path} does not match its SHA-256 in {HASH_FILE}"
        else:
            continue
        problems.append(problem)
        logger.error("NOT loading %s: %s. That detection layer stays unavailable.", what, problem)
        setattr(detect_module, attr, str(path) + REFUSED_SUFFIX)
    return problems


def main(argv: list[str]) -> int:
    if argv[:1] != ["--update"]:
        print(__doc__)
        return 2
    names = {"best_model.keras", "scaler.pkl", "anomaly_isolation_forest.pkl",
             "advanced_ids_model_v3.h5", "scaler_v3.pkl"}  # task 5: v3 is the default AI model
    hashes = {name: sha256(name) for name in sorted(names) if os.path.isfile(name)}
    with open(HASH_FILE, "w", encoding="utf-8") as fh:
        json.dump({"sha256": hashes}, fh, indent=2)
        fh.write("\n")
    print(f"Wrote {HASH_FILE}: {', '.join(hashes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
