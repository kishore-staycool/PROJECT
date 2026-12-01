"""CHIPI AI classifier v3 - CICIDS2017, deduplicated, 3 variants, validation-based selection.

  python train_eval_v3.py

Pipeline:
  load -> drop inf/NaN -> clean labels -> keep 14 classes (label_classes.json)
  -> drop duplicate rows (20 features + Label)  [BEFORE any split]
  -> stratified 80/20 train/test (seed 42) -> stratified 90/10 fit/validation from train
  -> arcsinh + MinMaxScaler fitted on the TRAIN split only
  -> train variants A (no weights), B (dampened capped weights), C (A + 2x oversampling of
     classes with < 5,000 train rows), each early-stopped on the validation split
  -> choose the variant with the best VALIDATION macro-F1
  -> evaluate ONLY the chosen variant, ONCE, on the untouched test split.
Writes only advanced_ids_model_v3.h5, scaler_v3.pkl, eval_results_v3.txt (refuses to overwrite).
"""
import glob, json, os, re, time, warnings
warnings.filterwarnings("ignore")
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"  # CPU only
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler, FunctionTransformer
from sklearn.pipeline import Pipeline

SEED = 42
MODEL_OUT, SCALER_OUT, RESULTS_OUT = "advanced_ids_model_v3.h5", "scaler_v3.pkl", "eval_results_v3.txt"
for f in (MODEL_OUT, SCALER_OUT, RESULTS_OUT):
    if os.path.exists(f):
        raise SystemExit(f"{f} already exists - refusing to overwrite")

import tensorflow as tf

features = json.load(open("feature_names.json", encoding="utf-8"))
classes = json.load(open("label_classes.json", encoding="utf-8"))
idx = {c: i for i, c in enumerate(classes)}
n_cls = len(classes)

def clean_label(v):
    return re.sub(r"[^\x20-\x7e]+", "-", str(v).strip())

# ---------------- data ----------------
frames = []
for p in sorted(glob.glob("dataset/*.csv")):
    df = pd.read_csv(p, low_memory=False, encoding="latin-1")
    df.columns = df.columns.str.strip()
    frames.append(df[features + ["Label"]])
    print("loaded", os.path.basename(p), len(df), flush=True)
df = pd.concat(frames, ignore_index=True); del frames
log = []
log.append(f"rows loaded                         {len(df)}")
df = df.replace([np.inf, -np.inf], np.nan).dropna()
log.append(f"after inf/NaN drop                  {len(df)}")
df["Label"] = df["Label"].map(clean_label)
dropped = df.loc[~df["Label"].isin(classes), "Label"].value_counts().to_dict()
df = df[df["Label"].isin(classes)]
log.append(f"in the 14 classes (dropped {dropped})  {len(df)}")
missing = sorted(set(classes) - set(df["Label"]))
if missing:
    raise SystemExit(f"classes absent from data: {missing}")
n_before = len(df)
df = df.drop_duplicates(subset=features + ["Label"])
log.append(f"BEFORE dedup {n_before} -> AFTER dedup {len(df)} (removed {n_before - len(df)})")
for line in log:
    print(line, flush=True)

X = df[features].values.astype(np.float64)
y = df["Label"].map(idx).values.astype(np.int64)
del df
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)

# preprocessing fitted on TRAIN split only (train = fit + validation)
scaler = Pipeline([("log", FunctionTransformer(np.arcsinh, validate=False)),
                   ("minmax", MinMaxScaler())]).fit(Xtr)
Xtr_s = scaler.transform(Xtr).astype("float32")
Xfit, Xval, yfit, yval = train_test_split(Xtr_s, ytr, test_size=0.1, stratify=ytr, random_state=SEED)
print(f"train rows {len(Xtr)} (fit {len(Xfit)} + validation {len(Xval)}), test rows {len(Xte)}", flush=True)

# ---------------- metrics ----------------
def confusion(yt, yp):
    cm = np.zeros((n_cls, n_cls), dtype=np.int64)
    np.add.at(cm, (yt, yp), 1)
    return cm

def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f

def per_class(cm):
    out = []
    for i in range(n_cls):
        tp = cm[i, i]
        out.append((*prf(tp, cm[:, i].sum() - tp, cm[i, :].sum() - tp), int(cm[i, :].sum())))
    return out

def macro_f1(cm):
    return float(np.mean([r[2] for r in per_class(cm)]))

# ---------------- variants ----------------
fit_counts = np.bincount(yfit, minlength=n_cls)

def weights_B():
    N = fit_counts.sum()
    w = np.minimum((N / (n_cls * fit_counts)) ** 0.5, 10.0)
    return {i: float(w[i]) for i in range(n_cls)}

def oversample_C(Xa, ya):
    # 2x = one extra copy of every row of each class with < 5,000 TRAIN rows
    train_counts = np.bincount(ytr, minlength=n_cls)
    small = [c for c in range(n_cls) if train_counts[c] < 5000]
    extra = np.isin(ya, small)
    return np.concatenate([Xa, Xa[extra]]), np.concatenate([ya, ya[extra]]), small

def build():
    L = tf.keras.layers
    m = tf.keras.Sequential([
        L.Input(shape=(len(features),)),
        L.Dense(128, activation="relu"), L.BatchNormalization(), L.Dropout(0.2),
        L.Dense(64, activation="relu"), L.BatchNormalization(), L.Dropout(0.2),
        L.Dense(32, activation="relu"), L.Dropout(0.1),
        L.Dense(n_cls, activation="softmax"),
    ])
    m.compile(optimizer=tf.keras.optimizers.Adam(1e-3),
              loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return m

variants = {}
for name in ("A", "B", "C"):
    tf.keras.utils.set_random_seed(SEED)
    Xa, ya, cw, note = Xfit, yfit, None, ""
    if name == "A":
        note = "no class weights"
    elif name == "B":
        cw = weights_B()
        note = "dampened weights sqrt(N/(k*n_c)) capped at 10: " + \
               ", ".join(f"{classes[i]}={w:.2f}" for i, w in cw.items())
    else:
        Xa, ya, small = oversample_C(Xfit, yfit)
        note = (f"no class weights + 2x oversampling of {len(small)} classes with <5,000 train rows "
                f"({', '.join(classes[c] for c in small)}); fit rows {len(Xa)}")
    print(f"\n===== variant {name}: {note}", flush=True)
    model = build()
    cbs = [tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=5, restore_best_weights=True),
           tf.keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=2, min_lr=1e-5)]
    t0 = time.time()
    h = model.fit(Xa, ya, validation_data=(Xval, yval), epochs=40, batch_size=2048,
                  class_weight=cw, callbacks=cbs, verbose=2, shuffle=True)
    secs = time.time() - t0
    vcm = confusion(yval, np.argmax(model.predict(Xval, batch_size=8192, verbose=0), axis=1))
    vmf1 = macro_f1(vcm)
    vacc = np.trace(vcm) / vcm.sum()
    print(f"variant {name}: validation macro-F1 {vmf1 * 100:.2f}% | validation accuracy {vacc * 100:.2f}% "
          f"| {len(h.history['loss'])} epochs | {secs:.1f}s", flush=True)
    variants[name] = dict(model=model, note=note, vmf1=vmf1, vacc=vacc, secs=secs,
                          epochs=len(h.history["loss"]), fit_rows=len(Xa))

best = max(variants, key=lambda k: variants[k]["vmf1"])
print(f"\nchosen by validation macro-F1: variant {best}", flush=True)

# ---------------- single evaluation on the untouched test set ----------------
chosen = variants[best]
Xte_s = np.clip(scaler.transform(Xte), 0.0, 1.0).astype("float32")
cm = confusion(yte, np.argmax(chosen["model"].predict(Xte_s, batch_size=8192, verbose=0), axis=1))
rows = per_class(cm)
sup = np.array([r[3] for r in rows], float)
P, R, F = (np.array([r[k] for r in rows]) for k in range(3))
acc = np.trace(cm) / cm.sum()
wP, wR, wF = ((v * sup).sum() / sup.sum() for v in (P, R, F))
mF = F.mean()
b = idx["BENIGN"]
fpr = (cm[b, :].sum() - cm[b, b]) / cm[b, :].sum()

def merged(names):
    ids = [idx[x] for x in names]
    tp = cm[np.ix_(ids, ids)].sum()
    return prf(tp, cm[:, ids].sum() - tp, cm[ids, :].sum() - tp)

pct = lambda v: f"{v * 100:.2f}%"
out = ["CHIPI AI classifier v3 - CICIDS2017, 14 classes, duplicates removed BEFORE the split",
       "Preprocessing: arcsinh + MinMaxScaler fitted on the train split only (scaler_v3.pkl is the full Pipeline);",
       "test values clipped to [0,1]. Architecture 128-64-32 dense + dropout, softmax(14), batch 2048,",
       "early stopping on validation loss (patience 5), CPU.", ""]
out += ["DATA"] + ["  " + l for l in log]
out += [f"  split seed {SEED} | train {len(Xtr)} = fit {len(Xfit)} + validation {len(Xval)} | test {len(Xte)}", ""]
out.append("VARIANTS (selection metric = VALIDATION macro-F1; test set not used for selection)")
for k, v in variants.items():
    out.append(f"  {k}: val macro-F1 {pct(v['vmf1'])} | val accuracy {pct(v['vacc'])} | "
               f"{v['epochs']} epochs | training time {v['secs']:.1f}s | fit rows {v['fit_rows']}")
    out.append(f"     {v['note']}")
out += [f"  CHOSEN: variant {best}", "",
        f"TEST SET - evaluated once, variant {best} (training time {chosen['secs']:.1f}s)", "",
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
for c, (p, r, f, s) in zip(classes, rows):
    out.append(f"{c:32}{pct(p):>11}{pct(r):>10}{pct(f):>10}{s:>10}")
out += ["", "Confusion matrix (rows = true, cols = predicted, order = label_classes.json)"]
for c, row in zip(classes, cm):
    out.append(f"{c[:26]:26}" + "".join(f"{v:>8}" for v in row))
text = "\n".join(out)
print("\n" + text)

chosen["model"].save(MODEL_OUT)
joblib.dump(scaler, SCALER_OUT)
open(RESULTS_OUT, "w", encoding="utf-8").write(text + "\n")
print(f"\nsaved {MODEL_OUT}, {SCALER_OUT}, {RESULTS_OUT}")
