import pytest

from peephole.train import load_dataset


def _write(path, rows):
    path.write_text("url,label\n" + "\n".join(f"{url},{label}" for url, label in rows) + "\n", encoding="utf-8")


def _rows(count_each):
    legit = [(f"https://site{i}.example.com/", "legitimate") for i in range(count_each)]
    phish = [(f"http://phish{i}.example.tk/login", "phishing") for i in range(count_each)]
    return legit + phish


def test_too_few_examples_per_class_is_rejected(tmp_path):
    path = tmp_path / "small.csv"
    _write(path, _rows(10))
    with pytest.raises(SystemExit, match="at least 25"):
        load_dataset(path)


def test_same_url_with_both_labels_is_rejected(tmp_path):
    path = tmp_path / "conflict.csv"
    _write(path, _rows(30) + [("https://site0.example.com/", "phishing")])
    with pytest.raises(SystemExit, match="both labels"):
        load_dataset(path)


def test_valid_dataset_loads_and_is_deduplicated(tmp_path):
    path = tmp_path / "ok.csv"
    _write(path, _rows(30) + [("https://site1.example.com/", "legitimate")])
    df = load_dataset(path)
    assert len(df) == 60
    assert df["label"].nunique() == 2
