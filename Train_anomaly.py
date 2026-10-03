"""Retrain the anomaly detector on the SAME features the runtime produces.

Why this exists: anomaly_metadata.json lists 20 CICFlowMeter dataset columns
("Flow Duration", "Total Fwd Packets", ...), but at runtime the detector is fed
the 21-value vector defined in feature_names.json ("duration", "total_packets",
...).  Those are different features, so the old model cannot score runtime flows
and anomaly_detector.py correctly refuses to load it.

Usage (from the project folder, venv active):
    python train_anomaly.py --csv path\\to\\benign_runtime_flows.csv

The CSV must contain one column per name in feature_names.json (exact names) and,
unless --all-benign is given, a label column whose benign rows are used for
training.  Use rows produced by the SAME feature extraction the runtime uses.
Existing anomaly artifacts are backed up with a .bak suffix before overwrite.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import shutil
import sys
import time
from pathlib import Path

import numpy as np

BASE = Path(__file__).resolve().parent
BENIGN = {"benign", "normal", "normal traffic"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", required=True, help="training CSV in runtime feature format")
    ap.add_argument("--label-column", default="label")
    ap.add_argument("--all-benign", action="store_true", help="treat every row as benign (no label column)")
    ap.add_argument("--contamination", type=float, default=0.02)
    ap.add_argument("--out-dir", default=str(BASE))
    ap.add_argument("--min-rows", type=int, default=1000)
    args = ap.parse_args()

    out = Path(args.out_dir)
    features = json.loads((out / "feature_names.json").read_text(encoding="utf-8"))

    # Standard-library CSV reading (no pandas). utf-8-sig strips an optional BOM.
    try:
        handle = open(args.csv, "r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        print(f"ERROR: cannot open CSV '{args.csv}': {exc}", file=sys.stderr)
        return 2

    with handle:
        reader = csv.DictReader(handle)
        columns = reader.fieldnames or []

        missing = [c for c in features if c not in columns]
        if missing:
            print(f"ERROR: CSV is missing runtime feature columns: {missing}", file=sys.stderr)
            return 2
        if not args.all_benign and args.label_column not in columns:
            print(f"ERROR: label column '{args.label_column}' not in CSV (or pass --all-benign)", file=sys.stderr)
            return 2

        # Keep only benign rows (unless --all-benign), coerce every runtime
        # feature to a finite float, and drop any row with a blank, non-numeric,
        # NaN or infinite value -- the same rows the previous version dropped.
        rows: list[list[float]] = []
        for record in reader:
            if not args.all_benign:
                label = str(record.get(args.label_column) or "").strip().lower()
                if label not in BENIGN:
                    continue
            try:
                values = [float(record[name]) for name in features]
            except (TypeError, ValueError, KeyError):
                continue
            if all(math.isfinite(v) for v in values):
                rows.append(values)

    X = np.asarray(rows, dtype=float).reshape(-1, len(features))
    if len(X) < args.min_rows:
        print(f"ERROR: only {len(X)} usable benign rows (< --min-rows {args.min_rows})", file=sys.stderr)
        return 2

    from sklearn.ensemble import IsolationForest
    import joblib

    forest = IsolationForest(n_estimators=200, contamination=args.contamination, random_state=42, n_jobs=-1)
    forest.fit(X)
    raw = forest.decision_function(X)
    lo, hi = float(raw.min()), float(raw.max())
    if hi <= lo:
        print("ERROR: degenerate decision function range", file=sys.stderr)
        return 2
    raw_threshold = float(np.percentile(raw, args.contamination * 100))
    score_threshold = 1.0 - (raw_threshold - lo) / (hi - lo)

    manifest_path = out / "anomaly_manifest.json"
    names = {"model": "anomaly_model.joblib", "metadata": "anomaly_metadata.json"}
    if manifest_path.is_file():
        try:
            old = json.loads(manifest_path.read_text(encoding="utf-8")).get("artifacts", {})
            names["model"] = old.get("model") or names["model"]
            names["metadata"] = old.get("metadata") or names["metadata"]
        except Exception:
            pass

    for name in (names["model"], names["metadata"], "anomaly_manifest.json"):
        target = out / name
        if target.is_file():
            shutil.copy2(target, target.with_name(target.name + ".bak"))

    joblib.dump(forest, out / names["model"])
    (out / names["metadata"]).write_text(json.dumps({
        "feature_names": features,
        "algorithm": "IsolationForest",
        "contamination": args.contamination,
        "decision_function_min": lo,
        "decision_function_max": hi,
        "score_threshold": score_threshold,
        "trained_at": time.time(),
        "training_sample_count": int(len(X)),
        "training_data_description": f"Trained on {len(X)} benign rows from {Path(args.csv).name} using the runtime feature set in feature_names.json.",
    }, indent=2), encoding="utf-8")
    manifest_path.write_text(json.dumps({
        "schema_version": "1.0",
        "feature_count": len(features),
        "artifacts": names,
    }, indent=2), encoding="utf-8")
    print(f"OK: trained on {len(X)} rows; wrote {names['model']}, {names['metadata']}, anomaly_manifest.json")
    print(f"score_threshold={score_threshold:.4f} (range {lo:.4f}..{hi:.4f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())