import json
from math import log
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pdf_model import load_model, score_pdf


class PdfModelTests(unittest.TestCase):
    def load_artifact(self, artifact):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            return load_model(path)

    def test_logistic_uses_model_threshold(self):
        model = self.load_artifact({
            "type": "logistic_regression", "threshold": 0.29,
            "weights": [0.0] * 257, "mean": [0.0] * 257, "scale": [1.0] * 257,
            "intercept": log(0.3 / 0.7),
        })
        result = score_pdf(b"%PDF-1.7", model)
        self.assertAlmostEqual(result["score"], 0.3)
        self.assertEqual(result["threshold"], 0.29)
        self.assertTrue(result["flagged"])
        self.assertIsNone(score_pdf(b"plain text", model))

        model["threshold"] = 0.31
        self.assertFalse(score_pdf(b"%PDF-1.7", model)["flagged"])

    def test_legacy_centroid_keeps_half_threshold(self):
        model = self.load_artifact({"centroids": [[0.0] * 257, [0.0] * 257]})
        self.assertEqual(score_pdf(b"%PDF-1.7", model),
                         {"score": 0.5, "threshold": 0.5, "flagged": True})

    def test_rejects_nonpositive_scale(self):
        with self.assertRaisesRegex(ValueError, "scale must be positive"):
            self.load_artifact({
                "type": "logistic_regression", "threshold": 0.29,
                "weights": [0.0] * 257, "mean": [0.0] * 257, "scale": [0.0] * 257,
                "intercept": 0.0,
            })
