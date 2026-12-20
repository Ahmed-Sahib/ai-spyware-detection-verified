"""Fit a URL-only phishing classifier without visiting dataset URLs."""
import argparse
import csv
import hashlib
import io
import ipaddress
import json
import math
import re
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

MODEL_PATH = Path(__file__).parent / "data" / "url-model.json"
WORDS = re.compile(r"login|verify|account|secure|password|wallet|signin|update", re.I)


def url_features(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("Expected an HTTP URL.")
    path = parts.path
    labels = host.split(".")
    try:
        ipaddress.ip_address(host)
        numeric_address = True
    except ValueError:
        numeric_address = False
    return host, [
        math.log1p(len(host)), len(labels),
        host.count("-"), path.count("-"), path.count("%"),
        sum(char.isdigit() for char in host) / len(host),
        sum(char.isdigit() for char in path) / max(len(path), 1),
        int(parts.scheme == "https"), int(numeric_address), int("xn--" in host),
        len(WORDS.findall(host + "/" + path)), int(parts.port is not None),
        int("." in path.rsplit("/", 1)[-1]),
    ]


def score_url(url, model):
    _, features = url_features(url)
    logit = model["intercept"] + sum(
        weight * (value - mean) / scale
        for value, mean, scale, weight in zip(
            features, model["mean"], model["scale"], model["weights"], strict=True
        )
    )
    return 1 / (1 + math.exp(-max(-40, min(40, logit))))


def read_splits(source):
    splits = [([], []) for _ in range(3)]
    with ZipFile(source) as archive:
        member = next(name for name in archive.namelist() if name.endswith(".csv"))
        with archive.open(member) as stream:
            for record in csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8-sig")):
                try:
                    host, features = url_features(record["URL"])
                    label = {"0": 1, "1": 0}[record["label"]]
                except (ValueError, KeyError):
                    continue
                digest = hashlib.sha256(host.rstrip(".").removeprefix("www.").encode()).digest()
                bucket = int.from_bytes(digest[:2], "big") % 10
                rows, labels = splits[0 if bucket < 7 else 1 if bucket == 7 else 2]
                rows.append(features)
                labels.append(label)
    return splits


def main():
    import numpy as np

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    options = parser.parse_args()
    (train, train_labels), (validation, val_labels), (test, test_labels) = read_splits(options.dataset)
    train, labels = np.asarray(train), np.asarray(train_labels)
    mean = train.mean(axis=0)
    scale = np.maximum(train.std(axis=0), 0.1)
    x = (train - mean) / scale
    weights = np.zeros(x.shape[1])
    intercept = 0.0
    rng = np.random.default_rng(42)
    sigmoid = lambda logits: 1 / (1 + np.exp(-np.clip(logits, -40, 40)))
    for _ in range(8):
        for indexes in np.array_split(rng.permutation(len(labels)), 170):
            batch = x[indexes]
            error = sigmoid(batch @ weights + intercept) - labels[indexes]
            weights -= 0.04 * (batch.T @ error / len(indexes) + 0.001 * weights)
            intercept -= 0.04 * error.mean()
    validation_scores = sigmoid(((np.asarray(validation) - mean) / scale) @ weights + intercept)
    benign = validation_scores[np.asarray(val_labels) == 0]
    threshold = float(np.nextafter(np.quantile(benign, 0.99), 1.0))
    scores = sigmoid(((np.asarray(test) - mean) / scale) @ weights + intercept)
    truth = np.asarray(test_labels, dtype=bool)
    flagged = scores >= threshold
    tp, fp = int(np.sum(flagged & truth)), int(np.sum(flagged & ~truth))
    positives, negatives = int(truth.sum()), int((~truth).sum())
    report = {
        "dataset": "PhiUSIIL Phishing URL (UCI 967, CC BY 4.0)",
        "split": "Deterministic hostname groups (www prefix removed), 70/10/20",
        "training": len(labels), "validation": len(val_labels), "test": len(truth),
        "true_positives": tp, "false_positives": fp,
        "true_negatives": negatives - fp, "false_negatives": positives - tp,
        "recall": tp / positives, "false_positive_rate": fp / negatives,
        "threshold": threshold,
    }
    MODEL_PATH.write_text(json.dumps({
        "weights": weights.tolist(), "mean": mean.tolist(), "scale": scale.tolist(),
        "intercept": intercept, "threshold": threshold, "report": report,
    }, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
