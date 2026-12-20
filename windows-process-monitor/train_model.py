"""Train two models and evaluate on held-out Windows recording sessions."""
import argparse
import csv
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
    roc_curve,
)

from record_session import EXTENDED_FEATURES, FEATURES

EXTENDED_ALERT_BUDGET = 12


def load_partition(root, name, features=FEATURES):
    records = []
    sessions = set()
    for path in sorted((root / name).glob("*.csv")):
        with path.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        ids = {row["session"] for row in rows}
        if len(ids) != 1 or sessions & ids:
            raise ValueError(f"Expected one unique session per CSV: {path}")
        sessions.update(ids)
        records.extend(rows)
    if not sessions:
        raise ValueError(f"No recordings found in {root / name}")
    x = np.array([[float(row[key]) for key in features] for row in records])
    y = np.array([int(row["label"]) for row in records])
    if not np.isfinite(x).all() or set(y) != {0, 1}:
        raise ValueError(f"{name} requires finite features and both labels.")
    return x, y, sessions, sorted({row["profile"] for row in records}), records


def scores(name, estimator, x):
    if name == "random_forest":
        return estimator.predict_proba(x)[:, 1]
    return -estimator.score_samples(x)


def metrics(y, score, threshold):
    prediction = score >= threshold
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y, prediction)),
        "precision": float(precision_score(y, prediction, zero_division=0)),
        "recall": float(recall_score(y, prediction, zero_division=0)),
        "f1": float(f1_score(y, prediction, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, score)),
        "false_positive_rate": float(fp / (fp + tn)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "threshold": float(threshold),
    }


def choose_threshold(y, score, minimum=-np.inf):
    fpr, recall, thresholds = roc_curve(y, score, drop_intermediate=False)
    thresholds[0] = np.nextafter(score.max(), np.inf)
    positives = y.sum()
    tp = recall * positives
    fp = fpr * (len(y) - positives)
    f1 = 2 * tp / (positives + tp + fp)
    selected = max(
        np.flatnonzero((fpr <= .05) & (thresholds >= minimum)),
        key=lambda i: (f1[i], recall[i], -fpr[i], thresholds[i]),
    )
    return metrics(y, score, thresholds[selected])


def operational_metrics(records, predicted):
    """Count new alerts on benign sessions and first detection per scenario."""
    windows = {}
    scenario_delays = {}
    for row, flagged in zip(records, predicted):
        session = row["session"]
        if row["label"] == "1":
            scenario_delays.setdefault(session, None)
            if flagged and row.get("scenario_seconds"):
                elapsed = float(row["scenario_seconds"])
                previous = scenario_delays[session]
                scenario_delays[session] = elapsed if previous is None else min(previous, elapsed)
        if row["profile"] not in ("ordinary", "benign-burst") or not row.get("window_seconds"):
            continue
        key = (session, int(row["window"]))
        duration, identities = windows.setdefault(key, (float(row["window_seconds"]), set()))
        if flagged:
            identities.add((row["pid"], row["started"]))
    seconds = sum(duration for duration, _ in windows.values())
    episodes = 0
    previous = set()
    previous_key = None
    for key, (_, identities) in sorted(windows.items()):
        if previous_key != (key[0], key[1] - 1):
            previous = set()
        episodes += len(identities - previous)
        previous, previous_key = identities, key
    delays = [elapsed for elapsed in scenario_delays.values() if elapsed is not None]
    return {
        "benign_only_seconds": seconds,
        "false_alert_episodes": episodes if seconds else None,
        "false_alert_episodes_per_hour": 3600 * episodes / seconds if seconds else None,
        "scenarios": len(scenario_delays),
        "detected_scenarios": len(delays) if any(row.get("scenario_seconds") for row in records) else None,
        "median_first_detection_seconds": float(np.median(delays)) if delays else None,
    }


def scenario_threshold(records, y, score):
    positive = np.flatnonzero(y)
    benign = np.array([row["profile"] in ("ordinary", "benign-burst") for row in records])
    benign_indices = np.flatnonzero(benign)
    indexed = {
        (row["session"], int(row["window"]), row["pid"], row["started"]): index
        for index in benign_indices for row in (records[index],)
    }
    predecessors = np.array([
        indexed.get((row["session"], int(row["window"]) - 1, row["pid"], row["started"]), -1)
        for index in benign_indices for row in (records[index],)
    ], dtype=int)
    exposure = operational_metrics(records, np.zeros(len(records), dtype=bool))["benign_only_seconds"]
    if not exposure:
        raise ValueError("Scenario validation requires timed benign-only recordings.")
    candidates = np.unique(np.concatenate((
        score[positive], np.quantile(score, np.linspace(.90, 1, 129)),
        [np.nextafter(score.max(), np.inf)],
    )))
    positive_sessions = np.array([records[index]["session"] for index in positive])

    def rank(threshold):
        active = score >= threshold
        previous_active = (predecessors >= 0) & active[predecessors]
        alerts = int(np.count_nonzero(active[benign_indices] & ~previous_active))
        if 3600 * alerts / exposure > EXTENDED_ALERT_BUDGET:
            return (-1, 0, 0, threshold)
        caught = active[positive]
        return (len(set(positive_sessions[caught])), -alerts, int(caught.sum()), threshold)

    threshold = max(candidates, key=rank)
    return metrics(y, score, threshold)


def train(root, output, desktop=False, extended=False):
    desktop = desktop or extended
    source_features = EXTENDED_FEATURES if extended else FEATURES
    partitions = [load_partition(root, name, source_features) for name in ("train", "validation", "test")]
    if any(a[2] & b[2] for index, a in enumerate(partitions) for b in partitions[index + 1:]):
        raise ValueError("A recording session appears in more than one partition.")
    (raw_train, y_train, *_), (raw_val, y_val, *_), (raw_test, y_test, *_) = partitions
    features = tuple(name for name in source_features if not desktop or name != "memory_mib")
    columns = [source_features.index(feature) for feature in features]
    x_train, x_val, x_test = (x[:, columns] for x in (raw_train, raw_val, raw_test))
    models = {
        "random_forest": RandomForestClassifier(
            n_estimators=160, min_samples_leaf=2, class_weight="balanced", random_state=42,
        ).fit(x_train, y_train),
        "isolation_forest": IsolationForest(
            n_estimators=160, random_state=42,
        ).fit(x_train[y_train == 0]),
    }
    report = {
        "features": list(features),
        "dataset": "desktop_calibration" if desktop else "pilot",
        "validation_policy": (
            f"Scenario detection with at most {EXTENDED_ALERT_BUDGET} false alert episodes per benign hour"
            if extended else
            "F1 with at most 5% false-positive windows overall and no alerts in benign-only sessions"
            if desktop else "F1 with at most 5% false-positive windows"
        ),
        "constant_training_features": [
            feature for feature, column in zip(features, x_train.T)
            if np.ptp(column) == 0
        ],
        "partitions": {},
        "models": {},
    }
    for name, (x, y, sessions, profiles, _) in zip(("train", "validation", "test"), partitions):
        report["partitions"][name] = {"sessions": len(sessions), "windows": len(x),
                                      "positives": int(y.sum()), "profiles": profiles}
    peak_index = FEATURES.index("active_tcp_peak")
    baseline_val, baseline_test = raw_val[:, peak_index], raw_test[:, peak_index]
    report["models"]["fixed_tcp_concurrency_rule"] = {
        "validation": metrics(y_val, baseline_val, 8),
        "test": metrics(y_test, baseline_test, 8),
        "test_operations": operational_metrics(partitions[2][4], baseline_test >= 8),
    }
    thresholds = {}
    for name, model in models.items():
        val_scores = scores(name, model, x_val)
        benign_sessions = np.array([
            row["profile"] in ("ordinary", "benign-burst") for row in partitions[1][4]
        ])
        minimum = (
            np.nextafter(val_scores[benign_sessions].max(), np.inf)
            if desktop and benign_sessions.any() else -np.inf
        )
        validation = (scenario_threshold(partitions[1][4], y_val, val_scores) if extended
                      else choose_threshold(y_val, val_scores, minimum))
        thresholds[name] = validation["threshold"]
        test_scores = scores(name, model, x_test)
        result = {
            "validation": validation,
            "validation_operations": operational_metrics(
                partitions[1][4], val_scores >= thresholds[name]
            ),
            "test": metrics(y_test, test_scores, thresholds[name]),
            "test_operations": operational_metrics(partitions[2][4], test_scores >= thresholds[name]),
        }
        if name == "random_forest":
            result["training_feature_importance"] = dict(
                zip(features, map(float, model.feature_importances_))
            )
        report["models"][name] = result
    def selection_key(name):
        item = report["models"][name]
        if extended:
            operations = item["validation_operations"]
            return (operations["detected_scenarios"], -operations["false_alert_episodes"],
                    item["validation"]["recall"], name == "random_forest")
        return (
            item["validation"]["f1"], -item["validation"]["false_positive_rate"],
            name == "random_forest",
        )

    selected = max(models, key=selection_key)
    report["selected_on_validation"] = selected
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump({"models": models, "thresholds": thresholds, "features": features,
                 "selected": selected, "normal_medians": np.median(x_train[y_train == 0], axis=0),
                 "report": report}, output / "model.joblib", compress=3)
    (output / "evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sessions", type=Path, help="Folder containing train, validation, and test CSV folders.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--desktop", action="store_true", help="Exclude absolute working-set size.")
    parser.add_argument("--extended", action="store_true", help="Tune using scenario and alert-episode metrics.")
    args = parser.parse_args()
    train(args.sessions, args.output, args.desktop, args.extended)


if __name__ == "__main__":
    main()

