"""Prepare a curated URL dataset for training without fetching or opening URLs."""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

from peephole.features import normalize_url

LABELS = {
    "phishing": "phishing",
    "malicious": "phishing",
    "1": "phishing",
    "legitimate": "legitimate",
    "legit": "legitimate",
    "benign": "legitimate",
    "0": "legitimate",
}


def prepare(input_path: str | Path, output_path: str | Path) -> dict:
    frame = pd.read_csv(input_path, dtype=str).fillna("")
    missing = {"url", "label"} - set(frame.columns)
    if missing:
        raise SystemExit(f"CSV is missing column(s): {', '.join(sorted(missing))}")

    raw_labels = frame["label"].str.strip().str.lower()
    unsupported = sorted(set(raw_labels[~raw_labels.isin(LABELS)].tolist()))
    if unsupported:
        raise SystemExit(f"Unsupported labels: {unsupported}")
    frame["label"] = raw_labels.map(LABELS)

    normalized = []
    invalid = []
    for row_number, value in enumerate(frame["url"].astype(str), start=2):
        try:
            normalized.append(normalize_url(value))
        except ValueError:
            normalized.append(None)
            invalid.append(row_number)
    if invalid:
        raise SystemExit(f"Invalid URLs on CSV rows: {invalid[:20]}{'...' if len(invalid) > 20 else ''}")
    frame["url"] = normalized
    frame = frame.dropna(subset=["url"])
    conflicts = frame.groupby("url")["label"].nunique()
    conflicting_urls = int((conflicts > 1).sum())
    if conflicting_urls:
        raise SystemExit(f"{conflicting_urls} URL(s) have conflicting labels")
    frame = frame.drop_duplicates(subset=["url"], keep="first")

    counts = frame["label"].value_counts()
    if len(counts) != 2 or counts.min() < 25:
        raise SystemExit("A real training dataset needs at least 25 unique URLs in each class")

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output, index=False)
    return {"rows": len(frame), "legitimate": int(counts.get("legitimate", 0)), "phishing": int(counts.get("phishing", 0)), "output": str(output)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize and validate a curated phishing URL CSV.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", default="data/curated_urls.csv")
    args = parser.parse_args()
    print(prepare(args.input, args.output))


if __name__ == "__main__":
    main()
