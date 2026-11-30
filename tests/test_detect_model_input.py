"""P9 equivalence test for detect._model_input (frozen detect.py change).

The change may only remove sklearn's "X does not have valid feature names"
warning; scaled features and anomaly scores must be identical before/after.
"old" below is the pre-change code path: np.array([feature_vector]).
"""
from __future__ import annotations

import copy
import pickle
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import MinMaxScaler

import detect
from feature_extractor import FEATURE_NAMES

REPO = Path(__file__).resolve().parent.parent
RNG = np.random.default_rng(42)
SAMPLES = np.abs(RNG.normal(loc=500, scale=400, size=(64, len(FEATURE_NAMES))))


def _old_input(vec):
    return np.array([vec])


def _run(fn, estimator, rows, make_input):
    out, caught = [], []
    for row in rows:
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            out.append(np.asarray(fn(estimator, make_input(estimator, list(row)))))
        caught += [str(x.message) for x in w if "feature names" in str(x.message)]
    return np.vstack(out), caught


def _transform(est, X):
    return est.transform(X)


def _score(est, X):
    return est.score_samples(X)


def _load(name):
    path = REPO / name
    if not path.exists():
        pytest.skip(f"{name} not present")
    with open(path, "rb") as fh:
        return pickle.load(fh)


def _named(estimator):
    """Same fitted parameters, but recorded as fitted on a DataFrame."""
    named = copy.deepcopy(estimator)
    named.feature_names_in_ = np.asarray(FEATURE_NAMES, dtype=object)
    return named


ESTIMATORS = {
    "synthetic MinMaxScaler fitted on DataFrame": lambda: (
        MinMaxScaler().fit(pd.DataFrame(SAMPLES, columns=FEATURE_NAMES)), _transform),
    "synthetic IsolationForest fitted on DataFrame": lambda: (
        IsolationForest(random_state=0, n_estimators=50).fit(pd.DataFrame(SAMPLES, columns=FEATURE_NAMES)), _score),
    "real scaler.pkl": lambda: (_load("scaler.pkl"), _transform),
    "real scaler.pkl with feature names": lambda: (_named(_load("scaler.pkl")), _transform),
    "real anomaly_isolation_forest.pkl": lambda: (_load("anomaly_isolation_forest.pkl"), _score),
    "real anomaly model with feature names": lambda: (_named(_load("anomaly_isolation_forest.pkl")), _score),
}


@pytest.mark.parametrize("name", list(ESTIMATORS))
def test_outputs_identical_and_warning_gone(name):
    estimator, fn = ESTIMATORS[name]()
    old_scores, _ = _run(fn, estimator, SAMPLES, lambda est, vec: _old_input(vec))
    new_scores, new_warnings = _run(fn, estimator, SAMPLES, detect._model_input)
    assert np.allclose(old_scores, new_scores, rtol=0, atol=0)
    assert np.allclose(old_scores, new_scores)
    assert new_warnings == []


def test_old_path_did_warn_for_named_scaler():
    scaler = MinMaxScaler().fit(pd.DataFrame(SAMPLES, columns=FEATURE_NAMES))
    _, old_warnings = _run(_transform, scaler, SAMPLES[:1], lambda est, vec: _old_input(vec))
    assert old_warnings and "MinMaxScaler was fitted with feature names" in old_warnings[0]


def test_mismatched_names_keep_old_ndarray_path():
    scaler = MinMaxScaler().fit(pd.DataFrame(SAMPLES, columns=list(reversed(FEATURE_NAMES))))
    X = detect._model_input(scaler, list(SAMPLES[0]))
    assert isinstance(X, np.ndarray)
