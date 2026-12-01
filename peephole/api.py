"""Flask API. Uses Flask-Limiter and optional bearer-token authentication."""
from __future__ import annotations

import hmac
import json
import logging
import os
import time
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

from .predict import DEFAULT_MODEL, Detector

MAX_URL_LENGTH = 2048
log = logging.getLogger("peephole")


def _configure_logging() -> None:
    """Write one JSON line per event to stderr. Logs never contain submitted URLs or hostnames."""
    level = os.getenv("LOG_LEVEL", "INFO").strip().upper()
    log.setLevel(level if level in {"DEBUG", "INFO", "WARNING", "ERROR"} else "INFO")
    if not log.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(handler)


def create_app(model_path: str | Path = DEFAULT_MODEL) -> Flask:
    path = Path(model_path)
    if not path.exists():
        raise RuntimeError(f"No trained model at {path}. Train one first: python -m peephole.train --data <csv>")
    _configure_logging()
    peephole = Detector.load(path)
    app = Flask(__name__)
    if os.getenv("TRUST_PROXY_HEADERS", "").strip().lower() in {"1", "true", "yes"}:
        # Only enable this behind a reverse proxy that overwrites X-Forwarded-For.
        # Otherwise clients can spoof their address and bypass the rate limit.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    app.config["RATELIMIT_STORAGE_URI"] = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    Limiter(get_remote_address, app=app, default_limits=["60 per minute"], storage_uri=app.config["RATELIMIT_STORAGE_URI"])
    api_token = os.getenv("PHISHING_API_TOKEN", "").strip()

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify(error="Request body is too large."), 413

    @app.get("/")
    def dashboard():
        return send_from_directory(Path(__file__).resolve().parent.parent / "web", "index.html")

    @app.get("/health")
    def health():
        return jsonify(status="ok", model_loaded=True)

    @app.post("/check")
    def check():
        started = time.perf_counter()
        if api_token:
            supplied = request.headers.get("Authorization", "")
            expected = f"Bearer {api_token}"
            # compare_digest raises TypeError on non-ASCII str, so compare bytes.
            if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                log.warning(json.dumps({"event": "auth_failed"}))
                return jsonify(error="Authentication required."), 401
        payload = request.get_json(silent=True)
        url = payload.get("url") if isinstance(payload, dict) else None
        if not isinstance(url, str) or not url.strip():
            log.info(json.dumps({"event": "rejected", "status": 400}))
            return jsonify(error='Send JSON like {"url": "https://example.com"}.'), 400
        if len(url) > MAX_URL_LENGTH:
            log.info(json.dumps({"event": "rejected", "status": 400}))
            return jsonify(error=f"URLs must be {MAX_URL_LENGTH} characters or fewer."), 400
        try:
            result = peephole.check(url)
        except ValueError as exc:
            log.info(json.dumps({"event": "rejected", "status": 400}))
            return jsonify(error=str(exc)), 400
        log.info(json.dumps({
            "event": "check",
            "verdict": result["verdict"],
            "score": result["score"],
            "reasons": len(result["reasons"]),
            "ms": round((time.perf_counter() - started) * 1000, 1),
        }))
        return jsonify(result)

    return app


if __name__ == "__main__":
    # Development only. Production: gunicorn --bind 0.0.0.0:8000 'peephole.api:create_app()'
    create_app().run(host="127.0.0.1", port=8000, debug=False)
