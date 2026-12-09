"""Train + evaluate a new CHIPI AI classifier (v2) on CICIDS2017.

  python train_eval_v2.py --tag base   --out-dir <dir>
  python train_eval_v2.py --tag log    --out-dir <dir> --log

Each run writes <out-dir>/<tag>_model.h5, <tag>_scaler.pkl and <tag>_results.txt.
The scaler file is a sklearn Pipeline that contains the whole preprocessing
(optional arcsinh log-transform + MinMaxScaler fitted on TRAIN only), so raw
20-feature rows can be passed straight to scaler.transform().
Never touches the original model/scaler/json files.
"""
import argparse, glob, json, os, re, time, warnings
warnings.filterwarnings("ignore")
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"  # CPU only
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler, FunctionTransformer
from sklearn.pipeline import Pipeline
from sklearn.utils.class_weight import compute_class_weight

ap = argparse.ArgumentParser()
ap.add_argument("--tag", required=True)
ap.add_argument("--out-dir", required=True)
ap.add_argument("--log", action="store_true",
                help="signed log transform (arcsinh) on all features before MinMax scaling")
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--epochs", type=int, default=40)
args = ap.parse_args()
os.makedirs(args.out_dir, exist_ok=True)

import tensorflow as tf
tf.keras.utils.set_random_seed(args.seed)

features = json.load(open("feature_names.json", encoding="utf-8"))
classes = json.load(open("label_classes.json", encoding="utf-8"))
idx = {c: i for i, c in enumerate(classes)}

def clean_label(v):
    # collapse a run of non-printable/non-ASCII bytes (mis-decoded en dash) into one "-"
    return re.sub(r"[^\x20-\x7e]+", "-", str(v).strip())

# ---------------- data ----------------
frames = []
for p in sorted(glob.glob("dataset/*.csv")):
    df = pd.read_csv(p, low_memory=False, encoding="latin-1")
    df.columns = df.columns.str.strip()
    frames.append(df[features + ["Label"]])
    print("loaded", os.path.basename(p), len(df), flush=True)
df = pd.concat(frames, ignore_index=True)
n_loaded = len(df)
df = df.replace([np.inf, -np.inf], np.nan).dropna()
n_clean = len(df)
df["Label"] = df["Label"].map(clean_label)
counts = df["Label"].value_counts()
small = counts[counts < 10]
df = df[df["Label"].isin(counts[counts >= 10].index)]
# Heartbleed has 11 rows after inf/NaN drop, so the <10 rule keeps it; label_classes.json
# (the 14-class contract) excludes it, so restrict to those classes explicitly.
outside = df.loc[~df["Label"].isin(classes), "Label"].value_counts()
df = df[df["Label"].isin(classes)]
small = pd.concat([small, outside])
unknown = sorted(set(df["Label"]) - set(classes))
missing = sorted(set(classes) - set(df["Label"]))
if unknown or missing:
    raise SystemExit(f"label mismatch: not in label_classes.json={unknown}, absent from data={missing}")
print(f"rows loaded {n_loaded}, after inf/NaN drop {n_clean}, dropped small classes "
      f"{dict(small)}, final {len(df)}", flush=True)

X = df[features].values.astype(np.float64)
y = df["Label"].map(idx).values.astype(np.int64)
del df, frames
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=args.seed)
print(f"train rows {len(Xtr)}, test rows {len(Xte)}", flush=True)

# ---------------- preprocessing (fit on TRAIN only) ----------------
steps = []
if args.log:
    steps.append(("log", FunctionTransformer(np.arcsinh, validate=False)))  # signed log-like
steps.append(("minmax", MinMaxScaler()))
scaler = Pipeline(steps).fit(Xtr)
Xtr_s = scaler.transform(Xtr).astype("float32")
Xte_s = np.clip(scaler.transform(Xte), 0.0, 1.0).astype("float32")  # test values outside train range

# validation split carved from TRAIN (stratified) for early stopping
Xfit, Xval, yfit, yval = train_test_split(Xtr_s, ytr, test_size=0.1, stratify=ytr,
                                          random_state=args.seed)
cw = compute_class_weight("balanced", classes=np.arange(len(classes)), y=yfit)
class_weight = {i: float(w) for i, w in enumerate(cw)}

# ---------------- model ----------------
L = tf.keras.layers
model = tf.keras.Sequential([
    L.Input(shape=(len(features),)),
    L.Dense(128, activation="relu"), L.BatchNormalization(), L.Dropout(0.2),
    L.Dense(64, activation="relu"), L.BatchNormalization(), L.Dropout(0.2),
    L.Dense(32, activation="relu"), L.Dropout(0.1),
    L.Dense(len(classes), activation="softmax"),
])
model.compile(optimizer=tf.keras.optimizers.Adam(1e-3),
              loss="sparse_categorical_crossentropy", metrics=["accuracy"])
cbs = [tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=5, restore_best_weights=True),
       tf.keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=2, min_lr=1e-5)]
t0 = time.time()
hist = model.fit(Xfit, yfit, validation_data=(Xval, yval), epochs=args.epochs, batch_size=2048,
                 class_weight=class_weight, callbacks=cbs, verbose=2)
train_secs = time.time() - t0
epochs_run = len(hist.history["loss"])
print(f"training time {train_secs:.1f}s over {epochs_run} epochs", flush=True)

# ---------------- evaluate on untouched test set ----------------
pred = np.argmax(model.predict(Xte_s, batch_size=8192, verbose=0), axis=1)
n = len(classes)
cm = np.zeros((n, n), dtype=np.int64)
np.add.at(cm, (yte, pred), 1)

def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f

rows = []
for i, c in enumerate(classes):
    tp = cm[i, i]; fp = cm[:, i].sum() - tp; fn = cm[i, :].sum() - tp
    rows.append((c, *prf(tp, fp, fn), int(cm[i, :].sum())))
sup = np.array([r[4] for r in rows], float)
P = np.array([r[1] for r in rows]); R = np.array([r[2] for r in rows]); F = np.array([r[3] for r in rows])
acc = np.trace(cm) / cm.sum()
wP, wR, wF = (P * sup).sum() / sup.sum(), (R * sup).sum() / sup.sum(), (F * sup).sum() / sup.sum()
mF = F.mean()
b = idx["BENIGN"]
fpr = (cm[b, :].sum() - cm[b, b]) / cm[b, :].sum()

def merged(names):
    ids = [idx[x] for x in names]
    tp = cm[np.ix_(ids, ids)].sum()
    return prf(tp, cm[:, ids].sum() - tp, cm[ids, :].sum() - tp)

pct = lambda v: f"{v * 100:.2f}%"
pre = "arcsinh (signed log) + MinMaxScaler fit on train" if args.log else "MinMaxScaler fit on train"
out = [f"RUN '{args.tag}': preprocessing = {pre}; test values clipped to [0,1]",
       f"split seed {args.seed} | train rows {len(Xtr)} (of which {len(Xval)} used as validation) | "
       f"test rows {len(Xte)} | epochs run {epochs_run} | training time {train_secs:.1f}s",
       "",
       f"TABLE 5.1 - overall (untouched stratified 20% test set, {len(Xte)} rows)",
       f"Accuracy                 {pct(acc)}", f"Precision (weighted)     {pct(wP)}",
       f"Recall (weighted)        {pct(wR)}", f"F1-Score (weighted)      {pct(wF)}",
       f"F1-Score (macro)         {pct(mF)}", f"False Positive Rate      {pct(fpr)}",
       "", "TABLE 5.2 - class-wise",
       f"{'Class':32}{'Precision':>11}{'Recall':>10}{'F1':>10}{'Support':>10}"]
show = [("BENIGN", ["BENIGN"]), ("DoS Hulk", ["DoS Hulk"]), ("DoS Slowhttptest", ["DoS Slowhttptest"]),
        ("DDoS", ["DDoS"]), ("PortScan", ["PortScan"]),
        ("FTP/SSH-Patator", ["FTP-Patator", "SSH-Patator"]),
        ("Web Attack - Brute Force", ["Web Attack - Brute Force"])]
for label, names in show:
    p, r, f = merged(names)
    s = int(sum(cm[idx[x], :].sum() for x in names))
    out.append(f"{label:32}{pct(p):>11}{pct(r):>10}{pct(f):>10}{s:>10}")
out += ["", "All 14 classes"]
for c, p, r, f, s in rows:
    out.append(f"{c:32}{pct(p):>11}{pct(r):>10}{pct(f):>10}{s:>10}")
text = "\n".join(out)
print("\n" + text)

model.save(os.path.join(args.out_dir, f"{args.tag}_model.h5"))
joblib.dump(scaler, os.path.join(args.out_dir, f"{args.tag}_scaler.pkl"))
open(os.path.join(args.out_dir, f"{args.tag}_results.txt"), "w", encoding="utf-8").write(text)
json.dump({"accuracy": acc}, open(os.path.join(args.out_dir, f"{args.tag}_acc.json"), "w"))
print("saved run artifacts to", args.out_dir)
