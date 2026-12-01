"""Train and evaluate the phishing URL classifier."""
from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (average_precision_score, balanced_accuracy_score, brier_score_loss,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split

from .features import FEATURE_NAMES, extract, normalize_url

LABEL_MAP = {"phishing": 1, "malicious": 1, "1": 1, "legitimate": 0, "legit": 0, "benign": 0, "0": 0}
MIN_PER_CLASS = 25  # fewer unique URLs than this per class is too little to train or test on


def load_dataset(path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(path, dtype=str).fillna("")
    missing = {"url", "label"} - set(df.columns)
    if missing:
        raise SystemExit(f"CSV is missing column(s): {', '.join(sorted(missing))}")
    df["label"] = df["label"].str.strip().str.lower().map(LABEL_MAP)
    if df["label"].isna().any():
        raise SystemExit(f"{int(df['label'].isna().sum())} rows have an unsupported label")
    df["label"] = df["label"].astype(int)
    normalized, invalid = [], []
    for idx, value in enumerate(df["url"].astype(str)):
        try:
            normalized.append(normalize_url(value))
        except ValueError:
            normalized.append(None)
            invalid.append(idx + 2)
    if invalid:
        raise SystemExit(f"Dataset contains {len(invalid)} invalid URLs (first CSV row numbers: {invalid[:10]})")
    df["url"] = normalized
    conflicts = df.groupby("url")["label"].nunique()
    conflicts = conflicts[conflicts > 1]
    if len(conflicts):
        raise SystemExit(f"{len(conflicts)} URL(s) appear with both labels. Fix or remove them before training.")
    df = df.drop_duplicates(subset="url", keep="first").reset_index(drop=True)
    counts = df["label"].value_counts()
    for value, name in ((0, "legitimate"), (1, "phishing")):
        have = int(counts.get(value, 0))
        if have < MIN_PER_CLASS:
            raise SystemExit(f"Need at least {MIN_PER_CLASS} unique {name} URLs; found {have}.")
    if counts.max() / counts.min() > 5:
        warnings.warn(f"Classes are imbalanced ({int(counts.max())} vs {int(counts.min())}). Check false-positive rates carefully.")
    return df


def split(df: pd.DataFrame, test_size: float = 0.2, seed: int = 42):
    if "first_seen" in df.columns:
        seen = pd.to_datetime(df["first_seen"], errors="coerce", utc=True)
        if seen.notna().all():
            ordered = df.assign(_seen=seen).sort_values("_seen").drop(columns="_seen")
            cut = int(len(ordered) * (1 - test_size))
            train, test = ordered.iloc[:cut], ordered.iloc[cut:]
            if len(train) and len(test) and train["label"].nunique() == 2 and test["label"].nunique() == 2:
                return train, test, "chronological holdout by first_seen"
            warnings.warn("Chronological split would leave a partition without both classes; using stratified random split.")
    train, test = train_test_split(df, test_size=test_size, stratify=df["label"], random_state=seed)
    return train, test, "random stratified split; temporal generalisation is not measured"


def featurize(urls) -> pd.DataFrame:
    return pd.DataFrame([extract(url) for url in urls])[FEATURE_NAMES]


def main(argv: list[str] | None = None) -> dict:
    parser = argparse.ArgumentParser(description="Train the phishing URL classifier.")
    parser.add_argument("--data", required=True)
    parser.add_argument("--out", default="models")
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args(argv)
    if not 0 < args.threshold < 1:
        raise SystemExit("--threshold must be between 0 and 1")
    df = load_dataset(args.data)
    synthetic = "source" in df.columns and df["source"].str.lower().eq("synthetic").any()
    if synthetic:
        print("WARNING: synthetic data detected. Metrics are pipeline smoke-test results only.")
    train_df, test_df, split_note = split(df)
    model = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.08, l2_regularization=1.0, random_state=42)
    model.fit(featurize(train_df["url"]), train_df["label"])
    probabilities = model.predict_proba(featurize(test_df["url"]))[:, 1]
    predictions = (probabilities >= args.threshold).astype(int)
    y = test_df["label"].to_numpy()
    tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
    metrics = {
        "dataset": str(args.data), "synthetic_data_warning": bool(synthetic), "split": split_note,
        "train_size": len(train_df), "test_size": len(test_df),
        "class_counts_test": {"legitimate": int((y == 0).sum()), "phishing": int((y == 1).sum())},
        "threshold": args.threshold,
        "precision": round(float(precision_score(y, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y, predictions, zero_division=0)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y, predictions)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4) if (fp + tn) else None,
        "false_negative_rate": round(float(fn / (fn + tp)), 4) if (fn + tp) else None,
        "roc_auc": round(float(roc_auc_score(y, probabilities)), 4) if len(np.unique(y)) == 2 else None,
        "pr_auc_average_precision": round(float(average_precision_score(y, probabilities)), 4) if len(np.unique(y)) == 2 else None,
        "brier_score": round(float(brier_score_loss(y, probabilities)), 4),
        "confusion_matrix_rows_actual_cols_predicted": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES, "threshold": args.threshold}, out / "peephole.joblib")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    main()
