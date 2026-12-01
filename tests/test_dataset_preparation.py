import pandas as pd
import pytest

from tools.prepare_real_dataset import prepare


def _write_dataset(path, rows):
    pd.DataFrame(rows, columns=["url", "label"]).to_csv(path, index=False)


def test_prepare_normalizes_and_validates_curated_data(tmp_path):
    source = tmp_path / "source.csv"
    output = tmp_path / "normalized.csv"
    rows = [(f"site{i}.example.com", "benign") for i in range(25)]
    rows += [(f"http://phish{i}.example.tk/login", "malicious") for i in range(25)]
    _write_dataset(source, rows)

    summary = prepare(source, output)

    normalized = pd.read_csv(output)
    assert summary["rows"] == 50
    assert summary["legitimate"] == 25
    assert summary["phishing"] == 25
    assert normalized.iloc[0]["url"] == "https://site0.example.com"
    assert set(normalized["label"]) == {"legitimate", "phishing"}


def test_prepare_rejects_conflicting_labels_after_normalization(tmp_path):
    source = tmp_path / "conflict.csv"
    rows = [(f"site{i}.example.com", "legitimate") for i in range(25)]
    rows += [(f"http://phish{i}.example.tk/login", "phishing") for i in range(25)]
    rows += [("https://site0.example.com", "phishing")]
    _write_dataset(source, rows)

    with pytest.raises(SystemExit, match="conflicting labels"):
        prepare(source, tmp_path / "out.csv")
