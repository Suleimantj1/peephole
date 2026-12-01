import logging
from pathlib import Path

import pytest

from peephole.api import create_app
from peephole.train import main as train_main

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample_synthetic.csv"


@pytest.fixture(scope="module")
def model_path(tmp_path_factory):
    out = tmp_path_factory.mktemp("model")
    train_main(["--data", str(SAMPLE), "--out", str(out)])
    return out / "peephole.joblib"


@pytest.fixture(scope="module")
def client(model_path):
    app = create_app(model_path)
    app.config["TESTING"] = True
    return app.test_client()


def test_dashboard_and_health(client):
    assert client.get("/").status_code == 200
    assert client.get("/health").get_json()["status"] == "ok"


def test_check_returns_separate_scores_and_reasons(client):
    response = client.post("/check", json={"url": "http://192.168.10.5/paypal/login"})
    assert response.status_code == 200
    body = response.get_json()
    assert 0 <= body["score"] <= 1
    assert 0 <= body["ml_probability"] <= 1
    assert 0 <= body["rule_risk_score"] <= 1
    assert body["verdict"] in {"likely_phishing", "suspicious", "low_risk"}
    assert body["fetched"] is False
    assert body["reasons"]


def test_missing_url_and_invalid_payload_are_rejected(client):
    assert client.post("/check", json={}).status_code == 400
    assert client.post("/check", data="not json").status_code == 400


def test_invalid_url_is_rejected(client):
    assert client.post("/check", json={"url": "javascript:alert(1)"}).status_code == 400


def test_oversized_url_is_rejected(client):
    assert client.post("/check", json={"url": "https://example.com/" + "a" * 2050}).status_code == 400


def test_lookalike_and_impersonation_are_not_low_risk(client):
    for url in ("http://paypai.com/login", "https://paypal.secure-check.example.ru/signin", "https://аррӏе.com"):
        body = client.post("/check", json={"url": url}).get_json()
        assert body["verdict"] != "low_risk", url


def test_official_brand_login_page_is_not_likely_phishing(client):
    body = client.post("/check", json={"url": "https://www.paypal.com/signin"}).get_json()
    assert body["verdict"] != "likely_phishing"


def test_bearer_token_is_enforced_without_crashing_on_non_ascii(model_path, monkeypatch):
    monkeypatch.setenv("PHISHING_API_TOKEN", "secret-token")
    client = create_app(model_path).test_client()
    payload = {"url": "https://example.com"}
    assert client.post("/check", json=payload).status_code == 401
    assert client.post("/check", json=payload, headers={"Authorization": "Bearer wrong"}).status_code == 401
    # Non-ASCII header values used to raise TypeError (a 500). They must now be a plain 401.
    assert client.post("/check", json=payload, headers={"Authorization": "Bearer tést"}).status_code == 401
    assert client.post("/check", json=payload, headers={"Authorization": "Bearer secret-token"}).status_code == 200


def test_internationalized_name_is_a_review_signal_not_a_strong_one(client):
    body = client.post("/check", json={"url": "https://faß.de"}).get_json()
    assert body["rule_risk_score"] == 0.4
    assert not any("several hyphens" in reason.lower() for reason in body["reasons"])


def test_logs_record_verdicts_but_never_the_submitted_url(client, caplog):
    caplog.set_level(logging.INFO, logger="peephole")
    client.post("/check", json={"url": "https://marker-zq9x.example.com/login"})
    assert '"event": "check"' in caplog.text
    assert "marker-zq9x" not in caplog.text
