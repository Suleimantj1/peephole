"""Static URL feature extraction. URLs are parsed locally and never fetched."""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from difflib import SequenceMatcher
from urllib.parse import urlsplit
import urllib.parse

import idna

try:
    from publicsuffix2 import get_sld
except ImportError as exc:  # fail clearly rather than silently use an incomplete suffix list
    raise RuntimeError("Install dependencies with: pip install -r requirements.txt") from exc

SUSPICIOUS_WORDS = (
    "login", "signin", "verify", "verification", "account", "secure", "update",
    "confirm", "banking", "password", "wallet", "suspend", "unlock", "validate", "recover",
)
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click"}
# Hand-written starting point. Every entry needs checking against the company's published domains.
BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.co.uk"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "googleapis.com", "googleusercontent.com", "google-analytics.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazonaws.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "gtbank": {"gtbank.com"}, "zenithbank": {"zenithbank.com"},
    "accessbank": {"accessbankplc.com"}, "firstbank": {"firstbanknigeria.com"},
    "ubagroup": {"ubagroup.com"},
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
_LOOKALIKE_THRESHOLD = 0.82

# Letters from other alphabets that look like ASCII letters. This is a small hand-written subset
# of the Unicode confusables list (UTS #39). Extend it from the full table before relying on it.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u",
})


def _to_ascii(host: str) -> str:
    """Convert a hostname to ASCII with IDNA 2008 and UTS #46 mapping, as browsers do.

    Python's built-in "idna" codec implements the older IDNA 2003 rules, which map some
    characters (for example 'ß') differently. ASCII-only hosts are returned unchanged, so the
    existing hostname rules still apply to them.
    """
    if host.isascii():
        return host
    return idna.encode(host, uts46=True).decode("ascii")


def _skeleton(host: str) -> str:
    """Map lookalike letters from other alphabets to the ASCII letters they imitate."""
    return host.translate(_CONFUSABLES)


def normalize_url(url: str) -> str:
    """Normalize a user-supplied URL and reject ambiguous/unsafe syntax."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    value = url.strip()
    if not value or len(value) > 2048:
        raise ValueError("URL is empty or too long")
    if any(ord(ch) < 32 or ch.isspace() for ch in value):
        raise ValueError("URL must not contain whitespace or control characters")
    if "\\" in value:
        raise ValueError("Backslashes are not allowed in URLs")
    if urllib.parse.unquote(value).lower().startswith(("data:", "javascript:", "file:", "ftp:", "mailto:", "vbscript:")):
        raise ValueError("Only http and https URLs are supported")
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only http and https URLs are supported")
        if parts.fragment:
            raise ValueError("URL fragments are not supported")
        if "%" in parts.netloc:
            raise ValueError("Encoded characters are not allowed in the hostname")
        if not parts.hostname:
            raise ValueError("URL must contain a hostname")
        # Accessing .port validates malformed/out-of-range ports.
        _ = parts.port
        host = parts.hostname.rstrip(".")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # IDNA conversion also rejects malformed internationalized labels.
            ascii_host = _to_ascii(host)
            if len(ascii_host) > 253:
                raise ValueError("Hostname is too long")
            labels = ascii_host.split(".")
            if any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in labels):
                raise ValueError("URL contains an invalid hostname")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid URL or hostname") from exc
    return value


def _ascii_host(host: str) -> str:
    try:
        return _to_ascii(host).lower().rstrip(".")
    except UnicodeError:
        return host.lower().rstrip(".")


def registered_domain(host: str) -> str:
    """Return the registrable domain using the packaged Public Suffix List."""
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    # publicsuffix2 ships a PSL snapshot; no network lookup is performed.
    result = get_sld(host, strict=False)
    return (result or host).lower()


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((count / n) * math.log2(count / n) for count in Counter(text).values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _brand_hits(tokens: list[str], reg: str) -> list[str]:
    hits = []
    for brand, allowed in BRAND_DOMAINS.items():
        if reg in allowed:
            continue
        if any(token.startswith(brand) for token in tokens):
            hits.append(brand)
    return hits


def _lookalikes(tokens: list[str]) -> list[str]:
    found = []
    for token in tokens:
        if len(token) < 5:
            continue
        normalized = token.translate(_LEET)
        for brand in BRAND_DOMAINS:
            if token.startswith(brand):
                continue
            if SequenceMatcher(None, normalized, brand).ratio() >= _LOOKALIKE_THRESHOLD:
                found.append(brand)
    return sorted(set(found))


def _analyse(url: str) -> dict:
    normalized = normalize_url(url)
    parts = urlsplit(normalized)
    raw_host = (parts.hostname or "").lower().rstrip(".")
    host = _ascii_host(raw_host)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("Invalid port") from exc
    labels = [label for label in host.split(".") if label]
    reg = registered_domain(host)
    tokens = [token for token in re.split(r"[.\-]", host) if token]
    skeleton_tokens = [token for token in re.split(r"[.\-]", _skeleton(raw_host)) if token]
    brands = _brand_hits(tokens, reg)
    # Brands that only appear once lookalike letters are mapped to ASCII (for example Cyrillic 'а').
    homoglyph_brands = [brand for brand in _brand_hits(skeleton_tokens, reg) if brand not in brands]
    lower = normalized.lower()
    return {
        "parts": parts, "host": host, "raw_host": raw_host, "port": port,
        "labels": labels, "reg": reg, "tokens": tokens,
        "brands": brands, "lookalikes": _lookalikes(tokens),
        "homoglyph_brands": homoglyph_brands,
        "words": [word for word in SUSPICIOUS_WORDS if word in lower],
        "is_ip": _is_ip(host),
    }


def extract(url: str) -> dict[str, float]:
    a = _analyse(url)
    parts, host, labels = a["parts"], a["host"], a["labels"]
    path, query = parts.path or "", parts.query or ""
    digits = sum(ch.isdigit() for ch in host)
    # Hyphens in the punycode "xn--" prefix are not the author's; don't count them.
    hyphens = sum(label.count("-") for label in labels if not label.startswith("xn--"))
    path_segments = [segment for segment in path.split("/") if segment]
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    return {
        "url_length": len(url), "host_length": len(host), "path_length": len(path),
        "query_length": len(query), "num_dots_host": host.count("."),
        "num_subdomains": max(len(labels) - len(a["reg"].split(".")), 0),
        "num_hyphens_host": hyphens, "num_digits_host": digits,
        "digit_ratio_host": digits / len(host) if host else 0.0,
        "host_entropy": _entropy(host.replace(".", "")),
        "num_special_chars": sum(url.count(ch) for ch in "%=&?_~"),
        "has_at_symbol": int("@" in parts.netloc), "has_ip_host": int(is_ip),
        "uses_https": int(parts.scheme.lower() == "https"),
        "non_default_port": int(a["port"] not in (None, 80, 443)),
        "double_slash_in_path": path.count("//"), "path_depth": len(path_segments),
        "suspicious_word_count": len(a["words"]),
        "suspicious_tld": int(bool(labels) and labels[-1] in SUSPICIOUS_TLDS),
        "punycode_host": int("xn--" in host),
        "non_ascii_host": int(any(ord(ch) > 127 for ch in a["raw_host"])),
        "num_host_tokens": len(a["tokens"]), "brand_impersonation": len(a["brands"]),
        "brand_lookalike": len(a["lookalikes"]),
        "homoglyph_brand_impersonation": len(a["homoglyph_brands"]),
        "official_brand_domain": int(any(a["reg"] in allowed for allowed in BRAND_DOMAINS.values())),
    }


def explain(url: str) -> list[str]:
    a = _analyse(url)
    f = extract(url)
    reasons = []
    if a["is_ip"]: reasons.append("The host is an IP address, not a domain name")
    if f["has_at_symbol"]: reasons.append("The address contains '@', which can obscure the actual hostname")
    if a["brands"]: reasons.append("Names " + ", ".join(a["brands"]) + " but is not on a configured brand domain")
    if a["homoglyph_brands"]: reasons.append("Imitates " + ", ".join(a["homoglyph_brands"]) + " using letters from another alphabet")
    if a["lookalikes"]: reasons.append("A hostname label resembles the brand name(s): " + ", ".join(a["lookalikes"]))
    if a["words"]: reasons.append("Contains account-style words: " + ", ".join(a["words"]))
    if f["punycode_host"] or f["non_ascii_host"]: reasons.append("The domain uses internationalized or punycode characters; inspect for homograph deception")
    if f["suspicious_tld"]: reasons.append(f"Uses the .{a['labels'][-1]} domain ending, which appears in some phishing campaigns")
    if f["num_subdomains"] >= 3: reasons.append(f"Deep subdomain chain ({f['num_subdomains']} levels above the registrable domain)")
    if f["num_hyphens_host"] >= 3: reasons.append("Several hyphens appear in the hostname")
    if f["non_default_port"]: reasons.append("Uses a non-standard port")
    if not f["uses_https"]: reasons.append("Not using HTTPS; this alone does not prove phishing")
    if f["double_slash_in_path"]: reasons.append("Contains repeated slashes in the URL path")
    if f["host_entropy"] >= 4.0 and f["host_length"] >= 8: reasons.append("The hostname has relatively high character entropy")
    return reasons


FEATURE_NAMES = list(extract("https://example.com/").keys())
