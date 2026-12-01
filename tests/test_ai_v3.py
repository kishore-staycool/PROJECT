"""Task 5: the v3 AI classifier wired into detect.py (IDPS_AI_MODEL=v3 default, =legacy old path).

The suite's conftest pins IDPS_AI_MODEL to the best_model.keras PATH, so detect is imported in
legacy mode and every other test exercises the legacy behaviour unchanged. The v3 tests switch
the already-imported module to v3 with monkeypatch (restored after each test); the env-var
selection itself is tested in fresh subprocesses.
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

import detect

REPO = Path(__file__).resolve().parent.parent
V3_MODEL = REPO / "advanced_ids_model_v3.h5"
V3_SCALER = REPO / "scaler_v3.pkl"
CLASSES = json.loads((REPO / "label_classes.json").read_text(encoding="utf-8"))
FEATURES = json.loads((REPO / "feature_names.json").read_text(encoding="utf-8"))
CATEGORIES = {"BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot", "Infiltration"}

EXPECTED_FAMILY = {
    "BENIGN": "BENIGN", "Bot": "Bot", "DDoS": "DDoS",
    "DoS GoldenEye": "DoS", "DoS Hulk": "DoS", "DoS Slowhttptest": "DoS", "DoS slowloris": "DoS",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
    "Infiltration": "Infiltration", "PortScan": "PortScan",
    "Web Attack - Brute Force": "WebAttack", "Web Attack - Sql Injection": "WebAttack",
    "Web Attack - XSS": "WebAttack",
}

needs_v3 = pytest.mark.skipif(not (V3_MODEL.is_file() and V3_SCALER.is_file()), reason="v3 files absent")


def _fresh_ai_state(monkeypatch):
    for name, value in (("_ai_model", None), ("_ai_scaler", None), ("_ai_available", False),
                        ("_ai_error", None), ("_v3_classes", [])):
        monkeypatch.setattr(detect, name, value)


@pytest.fixture
def v3(monkeypatch):
    """detect switched to v3 with the repo's v3 files; legacy state restored afterwards."""
    monkeypatch.setattr(detect, "AI_MODE", "v3")
    monkeypatch.setattr(detect, "MODEL_PATH", str(V3_MODEL))
    monkeypatch.setattr(detect, "SCALER_PATH", str(V3_SCALER))
    _fresh_ai_state(monkeypatch)
    status = detect.ai_status()
    assert status["ai_available"], status["ai_error"]
    return detect


# ---------------------------------------------------------------- env-var selection
def _mode_in_subprocess(env_value):
    env = {k: v for k, v in os.environ.items() if k not in ("IDPS_AI_MODEL", "IDPS_AI_SCALER")}
    if env_value is not None:
        env["IDPS_AI_MODEL"] = env_value
    env["IDPS_AI_SCALER"] = "custom_scaler.pkl"
    code = "import detect, json; print(json.dumps([detect.AI_MODE, detect.MODEL_PATH, detect.SCALER_PATH]))"
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True,
                         text=True, timeout=180)
    assert out.returncode == 0, out.stderr[-800:]
    return json.loads(out.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("value,expected", [
    (None, ["v3", "advanced_ids_model_v3.h5", "scaler_v3.pkl"]),        # default
    ("v3", ["v3", "advanced_ids_model_v3.h5", "scaler_v3.pkl"]),        # IDPS_AI_SCALER ignored
    ("legacy", ["legacy", "best_model.keras", "custom_scaler.pkl"]),
    ("D:/models/old.keras", ["legacy", "D:/models/old.keras", "custom_scaler.pkl"]),  # path = as before
])
def test_ai_model_env_var_selects_mode(value, expected):
    assert _mode_in_subprocess(value) == expected


# ---------------------------------------------------------------- v3 loading and prediction
@needs_v3
def test_v3_loads_with_14_classes(v3):
    assert v3._ai_model.output_shape[-1] == 14
    assert v3._v3_classes == CLASSES and len(CLASSES) == 14
    assert v3.ai_status()["ai_mode"] == "v3"


@needs_v3
def test_v3_predicts_20_synthetic_rows(v3):
    rng = np.random.default_rng(7)
    rows = np.abs(rng.lognormal(mean=3.0, sigma=3.0, size=(20, len(FEATURES))))
    for row in rows:
        score, label = v3._predict_ai(dict(zip(FEATURES, map(float, row))))
        assert 0.0 <= score <= 1.0
        assert label in CATEGORIES


def test_v3_class_to_category_mapping_is_complete():
    import policy_engine
    import risk_engine

    assert set(EXPECTED_FAMILY) == set(CLASSES)
    for name, family in EXPECTED_FAMILY.items():
        assert detect._v3_family(name) == family, name
    assert detect._v3_family("Heartbleed") == "UNKNOWN"
    # every attack category the v3 path can emit already has a policy row and a risk weight
    policy_types = set().union(*(row.get("attack_types", ()) for row in policy_engine.RESPONSE_MATRIX.values()))
    risk_src = Path(risk_engine.__file__).read_text(encoding="utf-8")
    for family in set(EXPECTED_FAMILY.values()) - {"BENIGN"}:
        assert family in policy_types, family
        assert f'"{family}"' in risk_src, family


@needs_v3
def test_v3_selftest_scores_synthetic_attacks(v3, monkeypatch):
    import ai_selftest

    monkeypatch.delenv("IDPS_AI_SELFTEST", raising=False)
    assert not ai_selftest.enabled()
    results = {name: (score, label) for name, score, label in ai_selftest.run(v3)}
    assert results["DoS Hulk"][1] == "DoS" and results["DoS Hulk"][0] >= detect.AI_THRESHOLD
    assert results["PortScan"][1] == "PortScan" and results["PortScan"][0] >= detect.AI_THRESHOLD


@needs_v3
def test_model_integrity_accepts_v3_files():
    from types import SimpleNamespace

    import model_integrity

    hashes = model_integrity.load_hashes(REPO / "model_hashes.json")
    fake = SimpleNamespace(MODEL_PATH=str(V3_MODEL), SCALER_PATH=str(V3_SCALER), ANOMALY_MODEL_PATH=None)
    assert model_integrity.guard_detect_models(fake, hashes) == []
    assert fake.MODEL_PATH == str(V3_MODEL) and fake.SCALER_PATH == str(V3_SCALER)


# ---------------------------------------------------------------- spot-check vs eval_results_v3.txt
def _confusion_from_results():
    text = (REPO / "eval_results_v3.txt").read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(text) if l.startswith("Confusion matrix"))
    rows = [list(map(int, l.split()[-14:])) for l in text[start + 1:start + 15]]
    return np.array(rows)


@pytest.fixture(scope="module")
def v3_test_split():
    """Rebuild the exact v3 test split (same steps as train_eval_v3.py, seed 42)."""
    import pandas as pd
    from sklearn.model_selection import train_test_split

    files = sorted(glob.glob(str(REPO / "dataset" / "*.csv")))
    if len(files) != 8 or not (REPO / "eval_results_v3.txt").is_file():
        pytest.skip("CICIDS2017 CSVs or eval_results_v3.txt absent")
    wanted = set(FEATURES + ["Label"])
    frames = []
    for p in files:
        df = pd.read_csv(p, low_memory=False, encoding="latin-1", usecols=lambda c: c.strip() in wanted)
        df.columns = df.columns.str.strip()
        frames.append(df[FEATURES + ["Label"]])
    df = pd.concat(frames, ignore_index=True)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df["Label"] = df["Label"].map(lambda v: re.sub(r"[^\x20-\x7e]+", "-", str(v).strip()))
    df = df[df["Label"].isin(CLASSES)].drop_duplicates(subset=FEATURES + ["Label"])
    X = df[FEATURES].values.astype(np.float64)
    y = df["Label"].map({c: i for i, c in enumerate(CLASSES)}).values.astype(np.int64)
    _, Xte, _, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    assert len(Xte) == 397392  # the test-set size recorded in eval_results_v3.txt
    return Xte, yte


SPOT = 200


@needs_v3
def test_v3_spot_check_reproduces_eval_results(v3, v3_test_split):
    """Up to 200 test rows per class through detect's v3 path.

    Classes with <= 200 test rows are checked in full: their predictions must equal the
    confusion-matrix row in eval_results_v3.txt exactly. Larger classes are sampled; their
    sample recall must agree with the recorded recall within 4 binomial standard errors.
    A subset also goes through detect._predict_ai one row at a time (the live path).
    """
    Xte, yte = v3_test_split
    cm = _confusion_from_results()
    rng = np.random.default_rng(42)
    for c, name in enumerate(CLASSES):
        idx = np.flatnonzero(yte == c)
        full = len(idx) <= SPOT
        pick = idx if full else rng.choice(idx, SPOT, replace=False)
        Xs = np.clip(v3._ai_scaler.transform(Xte[pick]), 0.0, 1.0)
        pred = np.argmax(v3._ai_model.predict(Xs, batch_size=4096, verbose=0), axis=1)
        if full:
            assert np.array_equal(np.bincount(pred, minlength=14), cm[c]), name
        else:
            p = cm[c, c] / cm[c].sum()
            sample_recall = float(np.mean(pred == c))
            tol = max(4 * np.sqrt(p * (1 - p) / SPOT), 1.0 / SPOT)
            assert abs(sample_recall - p) <= tol, (name, sample_recall, p)
        for i in range(min(5, len(pick))):   # the live single-row path agrees with the batch
            score, label = v3._predict_ai(dict(zip(FEATURES, map(float, Xte[pick[i]]))))
            assert label == detect._v3_family(CLASSES[pred[i]]), name


# ---------------------------------------------------------------- legacy mode unchanged
def test_suite_runs_detect_in_legacy_mode():
    assert detect.AI_MODE == "legacy"
    assert detect.MODEL_PATH.endswith("best_model.keras")
    assert detect.SCALER_PATH.endswith("scaler.pkl")


def test_legacy_prediction_matches_the_pre_task5_computation(monkeypatch):
    """Legacy: scaler.transform without clipping, argmax, the old 8-entry _LABEL_MAP."""
    import pickle

    from tensorflow.keras.models import load_model

    model_path, scaler_path = REPO / "best_model.keras", REPO / "scaler.pkl"
    if not (model_path.is_file() and scaler_path.is_file()):
        pytest.skip("legacy model files absent")
    monkeypatch.setattr(detect, "AI_MODE", "legacy")
    monkeypatch.setattr(detect, "MODEL_PATH", str(model_path))
    monkeypatch.setattr(detect, "SCALER_PATH", str(scaler_path))
    _fresh_ai_state(monkeypatch)
    model = load_model(str(model_path))
    with open(scaler_path, "rb") as fh:
        scaler = pickle.load(fh)
    rng = np.random.default_rng(3)
    rows = np.abs(rng.lognormal(mean=3.0, sigma=3.0, size=(20, len(FEATURES))))
    for row in rows:
        proba = np.asarray(model.predict(scaler.transform(np.array([row])), verbose=0))[0]
        k = int(np.argmax(proba))
        expected = (float(proba[k]), detect._LABEL_MAP.get(k, "UNKNOWN"))
        score, label = detect._predict_ai(dict(zip(FEATURES, map(float, row))))
        assert label == expected[1] and score == pytest.approx(expected[0], rel=1e-5)
