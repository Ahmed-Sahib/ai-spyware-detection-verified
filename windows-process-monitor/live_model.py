"""Score live Windows telemetry with a locally trained model."""
import logging
import threading
import subprocess
import time

import joblib
import numpy as np

from record_session import EXTENDED_FEATURES, feature_rows, snapshot
from train_model import scores


class LiveScorer:
    def __init__(self, model_path, interval, samples):
        self.artifact = joblib.load(model_path)
        self.features = tuple(self.artifact["features"])
        if (not self.features or len(set(self.features)) != len(self.features)
                or not set(self.features) <= set(EXTENDED_FEATURES)):
            raise ValueError("The model was trained with a different feature schema.")
        self.name = self.artifact["selected"]
        self.model = self.artifact["models"][self.name]
        self.threshold = self.artifact["thresholds"][self.name]
        self.interval = interval
        self.samples = samples
        self.lock = threading.Lock()
        self.updated = None
        self.flagged = []
        self.scored = 0
        self.error = None

    def status(self):
        with self.lock:
            return {
                "model": self.name, "threshold": self.threshold, "updated": self.updated,
                "list": self.flagged, "scored": self.scored, "error": self.error,
                "test": self.artifact["report"]["models"][self.name]["test"],
                "test_partition": self.artifact["report"]["partitions"]["test"],
                "dataset": self.artifact["report"].get("dataset", "pilot"),
                "test_operations": self.artifact["report"]["models"][self.name].get("test_operations"),
            }

    def score_window(self, samples):
        rows = list(feature_rows(samples))
        if not rows:
            return 0, []
        x = np.array([[values[key] for key in self.features] for _, values in rows])
        values = scores(self.name, self.model, x)

        def prediction(index):
            strength = float(values[index])
            row = x[index]
            probes = np.tile(row, (len(self.features), 1))
            np.fill_diagonal(probes, self.artifact["normal_medians"])
            delta = strength - scores(self.name, self.model, probes)
            contributors = [
                {"feature": self.features[i], "observed": float(row[i]),
                 "typical": float(self.artifact["normal_medians"][i]), "score_drop": float(delta[i])}
                for i in np.argsort(-delta)[:3] if delta[i] > 0
            ]
            pid, created = rows[index][0]
            return {"pid": pid, "started": created, "score": strength, "contributors": contributors}

        flagged = [
            prediction(index) for index in np.argsort(-values)[:12]
            if values[index] >= self.threshold
        ]
        return len(rows), flagged

    def run(self, stop):
        while not stop.is_set():
            try:
                samples = []
                for _ in range(self.samples):
                    started = time.monotonic()
                    samples.append(snapshot())
                    if stop.wait(max(0, self.interval - (time.monotonic() - started))):
                        return
                scored, flagged = self.score_window(samples)
                with self.lock:
                    self.updated = time.time()
                    self.scored, self.flagged, self.error = scored, flagged, None
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                logging.warning("AI telemetry failed: %s", error)
                with self.lock:
                    self.error = "A Windows telemetry sample could not be collected."
                stop.wait(self.interval)

