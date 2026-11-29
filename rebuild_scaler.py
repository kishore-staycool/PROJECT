import json
import pickle
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.preprocessing import MinMaxScaler

DATASET_DIR = Path("dataset")
feature_names = json.loads(Path("feature_names.json").read_text(encoding="utf-8"))

csv_files = sorted(DATASET_DIR.glob("*.csv"))
print(f"Found {len(csv_files)} CSV files")

frames = []
for csv_path in csv_files:
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()  # CICIDS2017 headers have leading spaces
    missing = [c for c in feature_names if c not in df.columns]
    if missing:
        print(f"SKIPPING {csv_path.name}: missing columns {missing}")
        continue
    frames.append(df[feature_names])
    print(f"Loaded {csv_path.name}: {len(df)} rows")

full = pd.concat(frames, ignore_index=True)
print(f"Total rows before cleaning: {len(full)}")

# CICIDS2017 has inf/-inf in rate columns (division by near-zero duration) and some NaNs
full = full.replace([np.inf, -np.inf], np.nan).dropna()
print(f"Total rows after cleaning: {len(full)}")

scaler = MinMaxScaler()
scaler.fit(full.values)

with open("scaler_new.pkl", "wb") as f:
    pickle.dump(scaler, f)

print("Saved scaler_new.pkl")
print("n_features_in_:", scaler.n_features_in_)