"""Score static PDF models and train the EMBER2024 centroid baseline."""
import argparse
import json
from pathlib import Path
from zipfile import ZipFile

import numpy as np


MODEL_PATH = Path(__file__).resolve().parent / "data" / "pdf-model.json"


def features(histogram):
    counts = np.asarray(histogram, dtype=np.float64)
    if counts.shape != (256,) or not np.isfinite(counts).all() or (counts < 0).any():
        raise ValueError("Invalid byte histogram.")
    size = counts.sum()
    if size <= 0:
        raise ValueError("Empty file.")
    return np.append(np.sqrt(counts / size), np.log1p(size) / 20)


def read_split(path, seen):
    rows, labels = [], []
    with ZipFile(path) as archive:
        for name in archive.namelist():
            if not name.endswith(".jsonl"):
                continue
            with archive.open(name) as records:
                for line in records:
                    row = json.loads(line)
                    if row["label"] not in (0, 1) or row["sha256"] in seen:
                        continue
                    rows.append(features(row["histogram"]))
                    labels.append(row["label"])
                    seen.add(row["sha256"])
    if set(labels) != {0, 1}:
        raise ValueError("The PDF split needs both benign and malicious examples.")
    return np.asarray(rows, dtype=np.float32), np.asarray(labels)


def anomaly_scores(rows, centroids):
    benign, malicious = np.asarray(centroids)
    benign_distance = np.linalg.norm(rows - benign, axis=1)
    malicious_distance = np.linalg.norm(rows - malicious, axis=1)
    return benign_distance / np.maximum(benign_distance + malicious_distance, 1e-12)


def load_model(path=MODEL_PATH):
    return validate_model(json.loads(path.read_text(encoding="utf-8")))


def validate_model(model):
    if not isinstance(model, dict):
        raise ValueError("Expected a PDF model object.")
    model = model.copy()
    kind = model.get("type", "nearest_centroid" if "centroids" in model else "logistic_regression")
    if kind == "nearest_centroid":
        fields = {"centroids": (2, 257)}
    elif kind == "logistic_regression":
        fields = {"weights": (257,), "mean": (257,), "scale": (257,), "intercept": ()}
    else:
        raise ValueError(f"Unsupported PDF model type: {kind}")
    for key, shape in fields.items():
        values = np.asarray(model.get(key), dtype=np.float64)
        if values.shape != shape or not np.isfinite(values).all():
            raise ValueError(f"Invalid PDF model field: {key}")
        model[key] = values
    if kind == "logistic_regression" and np.any(model["scale"] <= 0):
        raise ValueError("PDF model scale must be positive.")
    threshold = model.get("threshold", 0.5 if kind == "nearest_centroid" else None)
    if type(threshold) not in (int, float) or not 0 <= threshold <= np.nextafter(1.0, np.inf):
        raise ValueError("Invalid PDF model threshold.")
    return {**model, "type": kind, "threshold": threshold}


def score_pdf(body, model):
    if model is None or b"%PDF-" not in body[:1024]:
        return None
    counts = np.bincount(np.frombuffer(body, dtype=np.uint8), minlength=256)
    return score_features(features(counts), model)


def score_features(row, model):
    kind = model.get("type", "logistic_regression" if "weights" in model else "nearest_centroid")
    if kind == "logistic_regression":
        logit = ((row - model["mean"]) / model["scale"]) @ model["weights"] + model["intercept"]
        score = float(1 / (1 + np.exp(-np.clip(logit, -40, 40))))
    else:
        score = float(anomaly_scores(row[None, :], model["centroids"])[0])
    threshold = model.get("threshold", 0.5)
    return {"score": score, "threshold": threshold, "flagged": score >= threshold}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("train", type=Path)
    parser.add_argument("test", type=Path)
    args = parser.parse_args()
    seen = set()
    train, labels = read_split(args.train, seen)
    test, truth = read_split(args.test, seen)
    centroids = np.stack([train[labels == label].mean(axis=0) for label in (0, 1)])
    predicted = anomaly_scores(test, centroids) >= 0.5
    tn = int(np.count_nonzero((truth == 0) & ~predicted))
    fp = int(np.count_nonzero((truth == 0) & predicted))
    fn = int(np.count_nonzero((truth == 1) & ~predicted))
    tp = int(np.count_nonzero((truth == 1) & predicted))
    report = {
        "dataset": "EMBER2024 PDF",
        "model": "Nearest centroid",
        "features": "Square-root byte frequencies and scaled log file size",
        "threshold": 0.5,
        "train_files": len(labels),
        "test_files": len(truth),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "precision": tp / max(tp + fp, 1),
        "recall": tp / (tp + fn),
        "false_positive_rate": fp / (fp + tn),
    }
    artifact = {"centroids": centroids.tolist(), "report": report}
    MODEL_PATH.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
