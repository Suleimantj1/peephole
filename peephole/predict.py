"""Explainable URL risk scoring. The URL is never fetched."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd

from .features import explain, extract, normalize_url

DEFAULT_MODEL = Path(__file__).resolve().parent.parent / "models" / "peephole.joblib"

# Hand-set priors for strong heuristic signals. They are NOT fitted to data.
# Check them by removing one rule at a time on a labelled set before relying on them.
RULE_WEIGHTS = {
    "has_ip_host": 0.72,
    "brand_impersonation": 0.86,
    "brand_lookalike": 0.90,
    "homoglyph_brand_impersonation": 0.90,
    "punycode_host": 0.40,  # internationalized names are common on legitimate sites, so this is only a review signal
    "has_at_symbol": 0.72,
}


class Detector:
    def __init__(self, bundle: dict):
        self.model = bundle["model"]
        self.features = bundle["features"]
        self.threshold = float(bundle.get("threshold", 0.5))

    @classmethod
    def load(cls, path: str | Path = DEFAULT_MODEL) -> "Detector":
        return cls(joblib.load(path))

    def check(self, url: str) -> dict:
        url = normalize_url(url)
        features = extract(url)
        row = pd.DataFrame([features])[self.features]
        ml_probability = float(self.model.predict_proba(row)[0, 1])
        rule_risks = [weight for name, weight in RULE_WEIGHTS.items() if features.get(name, 0)]
        rule_risk_score = max(rule_risks, default=0.0)
        final_score = max(ml_probability, rule_risk_score)
        if final_score >= self.threshold:
            verdict = "likely_phishing"
        elif final_score >= self.threshold / 2:
            verdict = "suspicious"
        else:
            verdict = "low_risk"
        return {
            "url": url,
            "score": round(final_score, 3),
            "ml_probability": round(ml_probability, 3),
            "rule_risk_score": round(rule_risk_score, 3),
            "verdict": verdict,
            "threshold": self.threshold,
            "reasons": explain(url),
            "score_note": "Combined score is the maximum of the model probability and configured rule-risk floor; it is not a calibrated probability.",
            "fetched": False,
        }


def main(argv: list[str] | None = None) -> None:
    urls = argv if argv is not None else sys.argv[1:]
    if not urls:
        raise SystemExit("Pass one or more URLs to check.")
    peephole = Detector.load()
    for url in urls:
        try:
            print(json.dumps(peephole.check(url), indent=2))
        except ValueError as exc:
            print(json.dumps({"url": url, "error": str(exc)}))


if __name__ == "__main__":
    main()
