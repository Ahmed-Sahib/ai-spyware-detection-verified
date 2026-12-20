import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from import_colab import FEATURE_SPEC, install


class ColabImportTests(unittest.TestCase):
    def test_installs_ember_v3_export(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            archive, binary = folder / "training.zip", folder / "binary.json"
            run = {"dataset": "joyce8/EMBER2024", "feature_spec": "thrember-pe-v3",
                   "feature_extractor": "FutureComputing4AI/EMBER2024@0ef753e81d98bf209f71b03cd331dfc190b5b54d"}
            model = {"type": "lightgbm_pe_v3", "threshold": 0.4,
                     "feature_count": 2381, "model_text": "tree\nversion=v4"}
            models = {"schema_version": 2, "run": run, "formats": {
                "Win64": {"selected": "lightgbm", "candidates": {"lightgbm": model}},
            }}
            evaluation = {"run": run, "formats": {"Win64": {
                "selected_on_validation": "lightgbm", "test_selected": {"threshold": 0.4},
                "validation": {"lightgbm": {"threshold": 0.4}},
            }}}
            with ZipFile(archive, "w") as output:
                output.writestr("static-models.json", json.dumps(models))
                output.writestr("evaluation.json", json.dumps(evaluation))
            install(archive, binary_path=binary)
            installed = json.loads(binary.read_text(encoding="utf-8"))
            self.assertEqual(installed["schema_version"], 2)
            self.assertEqual(installed["models"]["Win64"]["feature_count"], 2381)

    def test_updates_only_exported_formats(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            archive = folder / "training.zip"
            pdf = folder / "pdf.json"
            binary = folder / "binary.json"
            original = {"models": {"Win32": {"threshold": 0.5}}}
            binary.write_text(json.dumps(original), encoding="utf-8")
            pdf.write_text("{}", encoding="utf-8")
            run = {"dataset": "joyce8/EMBER2024", "feature_spec": FEATURE_SPEC}
            model = {"type": "nearest_centroid", "threshold": 0.65, "centroids": [[0] * 257] * 2}
            models = {"schema_version": 1, "run": run, "formats": {
                "Win64": {"selected": "centroid", "candidates": {"centroid": model}},
            }}
            test = {"threshold": 0.5}
            evaluation = {"run": run, "formats": {"Win64": {
                "selected_on_validation": "centroid", "test_selected": test,
                "validation": {"centroid": {"threshold": 0.65}},
            }}}

            for threshold in (0.5, 0.65):
                test["threshold"] = threshold
                with ZipFile(archive, "w") as output:
                    output.writestr("static-models.json", json.dumps(models))
                    output.writestr("evaluation.json", json.dumps(evaluation))
                if threshold == 0.5:
                    with self.assertRaisesRegex(ValueError, "threshold"):
                        install(archive, pdf, binary)
                    self.assertEqual(json.loads(binary.read_text(encoding="utf-8")), original)
                else:
                    install(archive, pdf, binary)
                    installed = json.loads(binary.read_text(encoding="utf-8"))["models"]
                    self.assertEqual(installed["Win32"], original["models"]["Win32"])
                    self.assertEqual(installed["Win64"]["threshold"], 0.65)
                self.assertEqual(pdf.read_text(encoding="utf-8"), "{}")
