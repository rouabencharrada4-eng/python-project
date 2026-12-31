"""Phishing web-page detection: baselines on the clean data and the frozen split.

Data: data/processed/html_features.csv (built by page_features.py), split from
data/processed/split.csv (built by make_split.py). Label 1 = phishing, 0 = benign.
Dataset: CIC/UNB HTML pages, CC BY-NC 4.0 (non-commercial research; cite the authors).

Cleaning (data/processed/page_info.csv, see page_kind.py):
- pages that are only a notice (error, anti-robot wait page, suspension...) are set aside from
  training and testing: their labels contradict each other and the detector does not judge them;
- in training, a family of look-alike pages (copies of one phishing kit) counts less the larger
  it is: each page weighs 1 / square root of the family's size.

The dataset's legitimate pages date from around 2021, so the final models also learn from recent
legitimate pages (data/processed/real_pages.csv, see real_sites.py). They join the TRAINING data
only; val and test stay pure dataset pages.

Rule: everything is chosen on "val". The "test" rows are scored only once, at the end,
through evaluate_on_test().
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[2]
PROCESSED = ROOT / "data" / "processed"
CLEAN = PROCESSED / "html_clean.csv"
SPLIT = PROCESSED / "split.csv"
REAL = PROCESSED / "real_pages.csv"
INFO = PROCESSED / "page_info.csv"
FEATURES = PROCESSED / "html_features.csv"
MODEL_PATH = PROCESSED / "phishing_html_model.joblib"
SEED = 42
# How much a recent real page counts against a typical dataset page. Chosen on training pages only:
# the smallest weight whose false alarms on held-out real companies are within 1.5 points of the best.
REAL_WEIGHT = 2.0
NON_FEATURES = ("source", "label", "split", "family")


def load_data(extra: bool = True, notices: bool = False) -> pd.DataFrame:
    """Every real page with its features (measured in one common layout, see page_features.py), its
    part of the frozen split and its family. extra=False leaves out our 26 x_ features;
    notices=True keeps the pages that are only a notice."""
    d = pd.read_csv(FEATURES)
    s = pd.read_csv(SPLIT, usecols=["source", "split"])
    d = d.merge(s, on="source", how="left", validate="one_to_one")
    if d.isna().any().any():
        raise ValueError("Missing values: rebuild html_features.csv with page_features.py")
    info = pd.read_csv(INFO, keep_default_na=False)
    d = d.merge(info, on="source", how="left", validate="one_to_one")
    if d.family.isna().any():
        raise ValueError("Pages without a family: rebuild page_info.csv with page_kind.py")
    if not notices:
        d = d[d.kind == ""]
    d = d.drop(columns="kind").reset_index(drop=True)
    return d if extra else d[[c for c in d.columns if not c.startswith("x_")]]


def feature_columns(d: pd.DataFrame) -> list[str]:
    return [c for c in d.columns if c not in NON_FEATURES]


def get_xy(d: pd.DataFrame, part: str, cols: list[str]):
    p = d[d.split == part]
    return p[cols], p.label.astype(int)


def training_data(pages: pd.DataFrame, cols: list[str]):
    """(X, y, weights) to fit a model on the given dataset pages: every family of look-alikes counts
    less the larger it is, and the recent legitimate pages kept for training are added."""
    size = pages.family.map(pages.family.value_counts())
    weight = (1 / np.sqrt(size)).to_numpy()
    weight = weight / weight.mean()
    r = pd.read_csv(REAL)
    r = r[r.split == "train"]
    X = pd.concat([pages[cols], r[cols]], ignore_index=True)
    y = pd.Series(np.r_[pages.label.to_numpy(dtype=int), np.zeros(len(r), dtype=int)], name="label")
    return X, y, np.r_[weight, np.full(len(r), REAL_WEIGHT)]


def fit_weighted(model, X, y, weight):
    """model.fit with page weights (a pipeline takes them for its last step)."""
    if isinstance(model, Pipeline):
        return model.fit(X, y, **{f"{model.steps[-1][0]}__sample_weight": weight})
    return model.fit(X, y, sample_weight=weight)


def make_models() -> dict:
    return {
        # log1p tames the very skewed counts (page sizes range from bytes to megabytes)
        "LogisticRegression": make_pipeline(FunctionTransformer(np.log1p), StandardScaler(),
                                            LogisticRegression(max_iter=2000)),
        "RandomForest": RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=SEED),
        "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.9,
                                 colsample_bytree=0.9, eval_metric="logloss", n_jobs=-1,
                                 random_state=SEED),
    }


def evaluate(model, X, y, threshold: float = 0.5) -> dict:
    proba = model.predict_proba(X)[:, 1]
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    fpr, tpr, _ = roc_curve(y, proba)
    return {"accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred),
            "recall": recall_score(y, pred), "f1": f1_score(y, pred),
            "roc_auc": roc_auc_score(y, proba),
            "recall_at_2pct_fpr": float(np.interp(0.02, fpr, tpr)),
            "missed_phishing": int(fn), "false_alarms": int(fp)}


def run_baselines(extra: bool = True, verbose: bool = True):
    """Fit each model on train and score it on val. Returns (models, results, cols)."""
    d = load_data(extra)
    cols = feature_columns(d)
    X_tr, y_tr = get_xy(d, "train", cols)
    X_va, y_va = get_xy(d, "val", cols)
    models, rows = make_models(), []
    for name, m in models.items():
        m.fit(X_tr, y_tr)
        rows.append({"model": name, **evaluate(m, X_va, y_va)})
    results = pd.DataFrame(rows)
    if verbose:
        print(f"train {len(y_tr)} pages | val {len(y_va)} pages | {len(cols)} features")
        print(results.round(4).to_string(index=False))
    return models, results, cols


def evaluate_on_test(model, cols: list[str], threshold: float = 0.5) -> dict:
    """Final score. Call once, after every choice has been made on val."""
    X_te, y_te = get_xy(load_data(), "test", cols)
    return evaluate(model, X_te, y_te, threshold)


def save_model(model, cols: list[str], threshold: float = 0.5, path: Path = MODEL_PATH) -> Path:
    joblib.dump({"model": model, "features": cols, "threshold": threshold}, path)
    return path


def predict_features(row: dict | pd.DataFrame, model_path: str | Path | None = None):
    """Score pre-extracted page features (same columns as the dataset)."""
    bundle = joblib.load(model_path or MODEL_PATH)
    df = pd.DataFrame([row]) if isinstance(row, dict) else row
    p = bundle["model"].predict_proba(df[bundle["features"]])[:, 1]
    thr = bundle.get("threshold", 0.5)
    return pd.DataFrame({"phishing_probability": p.round(4), "is_phishing": p >= thr})


def predict_html(html: str | bytes, model_path: str | Path | None = None) -> dict:
    """Score raw page HTML: measure it in the common layout, then classify."""
    from src.models.page_features import page_features
    res = predict_features(page_features(html), model_path).iloc[0]
    return {"phishing_probability": float(res.phishing_probability), "is_phishing": bool(res.is_phishing)}


if __name__ == "__main__":
    print("== 38 dataset features ==")
    run_baselines(extra=False)
    print("\n== 38 dataset features + 26 extra HTML features ==")
    run_baselines(extra=True)
