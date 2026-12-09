"""Real evaluation of CHIPI's AI model on CICIDS2017 (stratified 20% hold-out).

Run from the project folder:   python eval_model.py
Optional: python eval_model.py --model best_model.keras
Writes eval_results.txt with Table 5.1 / 5.2 values.
"""
import argparse, glob, json, os, re, warnings
warnings.filterwarnings("ignore")
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import train_test_split

ap = argparse.ArgumentParser()
ap.add_argument("--model", default="advanced_ids_model.h5")
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--dedup", action="store_true", help="drop duplicate feature+label rows before splitting")
ap.add_argument("--out", default="eval_results.txt")
ap.add_argument("--scaler", default="scaler.pkl", help="read-only; scaler file to load")
ap.add_argument("--heartbleed15", action="store_true", help="map a 15-output model assuming alphabetical labels incl. Heartbleed")
args = ap.parse_args()

features = json.load(open("feature_names.json", encoding="utf-8"))
classes = json.load(open("label_classes.json", encoding="utf-8"))
if isinstance(classes, dict):
    classes = classes.get("classes") or [classes[k] for k in sorted(classes, key=int)]
clip = json.load(open("clip_thresholds.json", encoding="utf-8"))
scaler = joblib.load(args.scaler)

def clean_label(v):
    # collapse a run of non-printable bytes (e.g. mis-decoded en dash) into one "-"
    return re.sub(r"[^\x20-\x7e]+", "-", str(v).strip())

frames = []
for p in sorted(glob.glob("dataset/*.csv")):
    df = pd.read_csv(p, low_memory=False, encoding="latin-1")
    df.columns = df.columns.str.strip()
    frames.append(df[features + ["Label"]])
    print("loaded", os.path.basename(p), len(df))
df = pd.concat(frames, ignore_index=True)
print("rows loaded:", len(df))
df = df.replace([np.inf, -np.inf], np.nan).dropna()
print("rows after NaN/inf cleaning:", len(df))
if args.dedup:
    df["Label"] = df["Label"].map(clean_label)
    df = df.drop_duplicates(subset=features + ["Label"])
    print("rows after dropping duplicate (features+Label) rows:", len(df))
n_clean = len(df)
print("(training log said 1,986,970)")
df["Label"] = df["Label"].map(clean_label)
df = df[df["Label"].isin(classes)]
print("rows in the model's 14 classes:", len(df))

idx = {c: i for i, c in enumerate(classes)}
y = df["Label"].map(idx).values
X = df[features].values.astype(np.float64)
_, Xt, _, yt = train_test_split(X, y, test_size=0.2, stratify=y, random_state=args.seed)
print("hold-out rows:", len(Xt), "(training log said 397,381)")

Xs = np.clip(scaler.transform(Xt), clip.get("min", 0.0), clip.get("max", 1.0)).astype("float32")

from tensorflow.keras.models import load_model
model = load_model(args.model, compile=False)
pred = np.argmax(model.predict(Xs, batch_size=4096, verbose=0), axis=1)
n_out = model.output_shape[-1]
if n_out != len(classes):
    if n_out == len(classes) + 1 and args.heartbleed15:
        # ASSUMPTION (opt-in): 15-output model uses the alphabetical CICIDS2017 label
        # order, i.e. label_classes.json with "Heartbleed" inserted at its sorted slot.
        hb = sorted(classes + ["Heartbleed"]).index("Heartbleed")
        print(f"15-output model: treating output {hb} as Heartbleed (not in eval classes -> counted as wrong)")
        # map outputs above the Heartbleed slot down by one; Heartbleed -> -1 (always wrong)
        pred = np.where(pred == hb, -1, np.where(pred > hb, pred - 1, pred))
    else:
        raise SystemExit(f"model has {n_out} outputs but label_classes.json has {len(classes)}; "
                         "pass --heartbleed15 for a 15-output model")

n = len(classes)
# extra last column = predictions outside the 14 eval classes (e.g. Heartbleed); always errors
cm = np.zeros((n, n + 1), dtype=np.int64)
np.add.at(cm, (yt, np.where(pred < 0, n, pred)), 1)
print("predictions outside the eval classes:", int(cm[:, n].sum()))

def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f

rows = []
for i, c in enumerate(classes):
    tp = cm[i, i]; fp = cm[:, i].sum() - tp; fn = cm[i, :].sum() - tp
    rows.append((c, *prf(tp, fp, fn), int(cm[i, :].sum())))
sup = np.array([r[4] for r in rows], dtype=float)
P = np.array([r[1] for r in rows]); R = np.array([r[2] for r in rows]); F = np.array([r[3] for r in rows])
acc = np.trace(cm) / cm.sum()
wP, wR, wF = (P * sup).sum() / sup.sum(), (R * sup).sum() / sup.sum(), (F * sup).sum() / sup.sum()
present = sup > 0
mF = F[present].mean()
b = idx["BENIGN"]
fpr = (cm[b, :].sum() - cm[b, b]) / cm[b, :].sum()

def merged(names):
    ids = [idx[x] for x in names]
    tp = cm[np.ix_(ids, ids)].sum()
    fp = cm[:, ids].sum() - tp; fn = cm[ids, :].sum() - tp
    return prf(tp, fp, fn)

pct = lambda v: f"{v * 100:.2f}%"
out = []
out.append(f"Model: {args.model} | scaler: {args.scaler} | seed: {args.seed} | dedup: {args.dedup} | rows after cleaning: {n_clean} | hold-out: {len(Xt)}\n")
out.append(f"TABLE 5.1 - overall (stratified 20% hold-out, {len(Xt)} rows)")
out += [f"Accuracy                 {pct(acc)}", f"Precision (weighted)     {pct(wP)}",
        f"Recall (weighted)        {pct(wR)}", f"F1-Score (weighted)      {pct(wF)}",
        f"F1-Score (macro)         {pct(mF)}", f"False Positive Rate      {pct(fpr)}"]
out.append("\nTABLE 5.2 - class-wise")
out.append(f"{'Class':32}{'Precision':>11}{'Recall':>10}{'F1':>10}{'Support':>10}")
show = [("BENIGN", ["BENIGN"]), ("DoS Hulk", ["DoS Hulk"]), ("DoS Slowhttptest", ["DoS Slowhttptest"]),
        ("DDoS", ["DDoS"]), ("PortScan", ["PortScan"]),
        ("FTP/SSH-Patator", ["FTP-Patator", "SSH-Patator"]),
        ("Web Attack - Brute Force", ["Web Attack - Brute Force"])]
for label, names in show:
    p, r, f = merged(names)
    s = int(sum(cm[idx[x], :].sum() for x in names))
    out.append(f"{label:32}{pct(p):>11}{pct(r):>10}{pct(f):>10}{s:>10}")
out.append("\nAll 14 classes (for reference)")
for c, p, r, f, s in rows:
    out.append(f"{c:32}{pct(p):>11}{pct(r):>10}{pct(f):>10}{s:>10}")
text = "\n".join(out)
print("\n" + text)
open(args.out, "w", encoding="utf-8").write(text)
print("\nsaved", args.out)
