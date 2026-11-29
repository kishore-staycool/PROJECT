import json
import pandas as pd
import numpy as np
from pathlib import Path

DATASET_DIR = Path("dataset")
feature_names = json.loads(Path("feature_names.json").read_text(encoding="utf-8"))

csv_files = sorted(DATASET_DIR.glob("*.csv"))
print(f"Found {len(csv_files)} CSV files")

frames = []
for csv_path in csv_files:
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()
    if "Label" not in df.columns:
        print(f"SKIPPING {csv_path.name}: no Label column")
        continue
    missing = [c for c in feature_names if c not in df.columns]
    if missing:
        print(f"SKIPPING {csv_path.name}: missing columns {missing}")
        continue
    benign = df[df["Label"].astype(str).str.strip().str.lower() == "benign"]
    frames.append(benign[feature_names])
    print(f"Loaded {csv_path.name}: {len(benign)} benign rows (of {len(df)} total)")

full = pd.concat(frames, ignore_index=True)
print(f"Total benign rows before cleaning: {len(full)}")

full = full.replace([np.inf, -np.inf], np.nan).dropna()
print(f"Total benign rows after cleaning: {len(full)}")

full.to_csv("benign_runtime_flows.csv", index=False)
print("Wrote benign_runtime_flows.csv")