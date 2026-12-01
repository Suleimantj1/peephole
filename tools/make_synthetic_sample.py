"""Generate a SYNTHETIC URL dataset to smoke-test the pipeline.

This is not real phishing data. A model trained on it can look accurate for
reasons that have nothing to do with the real web, so do not quote its numbers.
Replace it with real exports as described in the README.

Usage (from the project root):
    python tools/make_synthetic_sample.py
"""

from __future__ import annotations

import csv
import random
import string
import sys
from datetime import datetime, timedelta
from pathlib import Path

rng = random.Random(7)

LEGIT_DOMAINS = [
    "google.com", "github.com", "wikipedia.org", "bbc.co.uk", "gtbank.com", "zenithbank.com",
    "stackoverflow.com", "amazon.com", "paypal.com", "microsoft.com", "netflix.com",
    "unn.edu.ng", "nytimes.com", "reddit.com",
]
LEGIT_PATHS = [
    "", "/", "/about", "/help/articles/123", "/products?id=45", "/user/profile",
    "/search?q=weather", "/news/world/2026/11/20/story", "/signin", "/login", "/account/settings",
]
BRANDS = ["paypal", "apple", "microsoft", "gtbank", "zenithbank", "netflix", "amazon", "facebook"]
PHISH_WORDS = ["login", "verify", "secure", "account", "update", "confirm", "signin", "wallet"]
BAD_TLDS = ["tk", "ml", "ga", "cf", "top", "xyz", "click"]


def random_word(n: int) -> str:
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(n))


def legit() -> str:
    if rng.random() < 0.1:
        return f"https://my-{random_word(5)}-{rng.randint(1, 99)}.com/cart"
    domain = rng.choice(LEGIT_DOMAINS)
    if rng.random() < 0.3:
        domain = "www." + domain
    scheme = "https" if rng.random() < 0.9 else "http"
    return f"{scheme}://{domain}{rng.choice(LEGIT_PATHS)}"


def phish() -> str:
    brand, word = rng.choice(BRANDS), rng.choice(PHISH_WORDS)
    tld = rng.choice(BAD_TLDS + ["com", "net", "info"])
    style = rng.randrange(6)
    if style == 0:
        return f"http://{brand}-{word}-{rng.randint(10, 99)}.{rng.choice(BAD_TLDS)}/{word}"
    if style == 1:
        return f"http://{brand}.{word}{rng.randint(1, 999)}.{tld}/"
    if style == 2:
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{brand}/{word}/index.php"
    if style == 3:
        lookalike = brand.replace("l", "1").replace("o", "0")
        return f"https://{lookalike}-{word}.{tld}/{word}?session={random_word(12)}"
    if style == 4:
        return f"http://{brand}.com@{random_word(rng.randint(8, 14))}.{tld}/{word}"
    return f"https://{random_word(rng.randint(8, 14))}.{tld}/{random_word(6)}?id={rng.randint(1000, 99999)}"


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/sample_synthetic.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    start = datetime(2025, 1, 1)
    rows = []
    for label, generate, count in [("legitimate", legit, 500), ("phishing", phish, 500)]:
        for _ in range(count):
            seen = start + timedelta(days=rng.randint(0, 700))
            rows.append({
                "url": generate(),
                "label": label,
                "first_seen": seen.date().isoformat(),
                "source": "synthetic",
            })
    rng.shuffle(rows)
    with out.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["url", "label", "first_seen", "source"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} synthetic rows to {out}")


if __name__ == "__main__":
    main()
