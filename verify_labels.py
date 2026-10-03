"""Derive label_classes.json for advanced_ids_model.h5 from labeled CICIDS rows.

No pandas/scipy needed (only csv + numpy + joblib + tensorflow, which the IDS already uses).

Run from the project folder, giving it ALL the CICIDS day files (Monday alone is
all BENIGN, so it can only identify BENIGN):
    python verify_labels.py --csv .\\dataset\\*.csv
    python verify_labels.py .\\dataset            (a folder works too)

Writes proposals to .\\proposed\\ and never overwrites project files.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import glob
import json
import os
import re
import sys
import warnings

import joblib
import numpy as np

warnings.filterwarnings("ignore")


def clean_label(value: str) -> str:
    return re.sub(r"[^\x20-\x7e]", "-", str(value).strip())


def expand(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += glob.glob(os.path.join(p, "**", "*.csv"), recursive=True)
        elif any(ch in p for ch in "*?["):
            out += glob.glob(p)
        else:
            out.append(p)
    return sorted(dict.fromkeys(out))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--csv", nargs="+", default=[])
    ap.add_argument("--per-class", type=int, default=300)
    ap.add_argument("--project", default=".")
    ap.add_argument("--model", default="advanced_ids_model.h5")
    ap.add_argument("--no-clip", action="store_true", help="ignore clip_thresholds.json (to compare)")
    args = ap.parse_args()

    P = lambda n: os.path.join(args.project, n)
    files = expand(args.paths + args.csv or ["dataset"])
    if not files:
        sys.exit("no CSV files found")

    features = json.load(open(P("feature_names.json"), encoding="utf-8"))
    scaler = joblib.load(P("scaler.pkl"))
    if int(scaler.n_features_in_) != len(features):
        sys.exit(f"scaler expects {scaler.n_features_in_} features, feature_names.json has {len(features)}")
    clip = {}
    if not args.no_clip and os.path.isfile(P("clip_thresholds.json")):
        clip = json.load(open(P("clip_thresholds.json"), encoding="utf-8"))
        print(f"applying clip_thresholds.json ({len(clip)} entries)")
    else:
        print("no clip_thresholds.json found; not clipping")

    rng = np.random.default_rng(0)
    cap = args.per_class
    seen: dict[str, int] = {}
    kept: dict[str, list] = {}
    for f in files:
        with open(f, encoding="latin-1", newline="") as fh:
            reader = csv.reader(fh)
            header = [h.strip() for h in next(reader)]
            if "Label" not in header or any(n not in header for n in features):
                print(f"skip {os.path.basename(f)}: missing Label or feature columns")
                continue
            li = header.index("Label")
            fi = [header.index(n) for n in features]
            for row in reader:
                if len(row) <= li:
                    continue
                label = clean_label(row[li])
                n = seen.get(label, 0)
                seen[label] = n + 1
                bucket = kept.setdefault(label, [])
                if len(bucket) < cap:
                    slot = len(bucket)
                else:
                    slot = int(rng.integers(0, n + 1))
                    if slot >= cap:
                        continue
                try:
                    vec = [float(row[i]) for i in fi]
                except ValueError:
                    continue
                if not np.all(np.isfinite(vec)):
                    continue
                if slot == len(bucket):
                    bucket.append(vec)
                else:
                    bucket[slot] = vec
        print(f"read {os.path.basename(f)}")

    labels = sorted(l for l in kept if kept[l])
    if not labels:
        sys.exit("no usable rows found")
    X = np.asarray([v for l in labels for v in kept[l]], dtype=float)
    y = np.asarray([i for i, l in enumerate(labels) for _ in kept[l]])
    for name, upper in clip.items():
        if name in features:
            j = features.index(name)
            X[:, j] = np.minimum(X[:, j], float(upper))

    from tensorflow.keras.models import load_model
    model = load_model(P(args.model), compile=False)
    n_out = int(model.output_shape[-1])
    pred = np.argmax(model.predict(scaler.transform(X), verbose=0, batch_size=1024), axis=1)

    conf = np.zeros((len(labels), n_out), dtype=int)
    for i in range(len(labels)):
        conf[i] = np.bincount(pred[y == i], minlength=n_out)

    # one-to-one match: repeatedly take the largest remaining count
    work = conf.astype(float).copy()
    mapping: dict[int, str] = {}
    assigned_rows: dict[int, int] = {}
    while work.max() > 0:
        r, c = np.unravel_index(np.argmax(work), work.shape)
        mapping[int(c)] = labels[r]
        assigned_rows[int(r)] = int(c)
        work[r, :] = -1
        work[:, c] = -1

    print(f"\nmodel outputs: {n_out}   true labels found: {len(labels)}\n")
    print(f"{'true label':32} {'rows':>6}  index  agreement")
    ok = True
    for r, lab in enumerate(labels):
        total = int(conf[r].sum())
        if r in assigned_rows:
            c = assigned_rows[r]
            agree = conf[r, c] / total
            ok &= agree >= 0.5
            flag = "" if agree >= 0.8 else "   <-- low"
            print(f"{lab:32} {total:6d}  {c:5d}  {agree:8.1%}{flag}")
        else:
            print(f"{lab:32} {total:6d}  (no output index; not a class of this model)")
        top = np.argsort(conf[r])[::-1][:4]
        print("    predicted as: " + ", ".join(f"{int(k)}={conf[r, k] / total:.1%}" for k in top if conf[r, k]))
    unmapped = sorted(set(range(n_out)) - set(mapping))
    if unmapped:
        print(f"\noutput indices with no label yet: {unmapped}")

    print(f"\nclipping: {'off' if args.no_clip or not clip else 'on'}")
    if not ok or unmapped:
        print("\nNOT writing proposals: some outputs have no label (add the other day files) or agreement < 50%.")
        return 2

    os.makedirs("proposed", exist_ok=True)
    with open("proposed/label_classes.json", "w", encoding="utf-8") as fh:
        json.dump({str(i): mapping[i] for i in range(n_out)}, fh, indent=2)
    manifest = json.load(open(P("model_manifest.json"), encoding="utf-8")) if os.path.isfile(P("model_manifest.json")) else {}
    manifest.update({"features": len(features), "classes": n_out})
    manifest.setdefault("created", datetime.date.today().isoformat())
    with open("proposed/model_manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    print("\nwrote proposed/label_classes.json and proposed/model_manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())