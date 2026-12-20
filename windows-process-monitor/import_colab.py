"""Install selected PDF and executable models from a Colab training ZIP."""
import argparse
import json
import math
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZipFile

from binary_model import FORMATS, MODEL_PATH as BINARY_PATH
from pdf_model import MODEL_PATH as PDF_PATH, validate_model

FEATURE_SPEC = "sqrt(histogram / sum(histogram)), followed by log1p(sum(histogram)) / 20"
EMBER_FEATURE_SPEC = "thrember-pe-v3"
EMBER_EXTRACTOR = "FutureComputing4AI/EMBER2024@0ef753e81d98bf209f71b03cd331dfc190b5b54d"


def read_export(path):
    with ZipFile(path) as source:
        models = json.loads(source.read("static-models.json"))
        evaluation = json.loads(source.read("evaluation.json"))
    if models["schema_version"] not in (1, 2) or models["run"] != evaluation["run"]:
        raise ValueError("The export model and evaluation do not describe the same run.")
    run = models["run"]
    expected_feature = FEATURE_SPEC if models["schema_version"] == 1 else EMBER_FEATURE_SPEC
    dataset_ok = run["dataset"] == "joyce8/EMBER2024"
    if (not dataset_ok or run["feature_spec"] != expected_feature
            or models["schema_version"] == 2 and run.get("feature_extractor") != EMBER_EXTRACTOR):
        raise ValueError("The export has an incompatible dataset or feature definition.")
    formats = models["formats"]
    if not formats or formats.keys() != evaluation["formats"].keys():
        raise ValueError("The export and evaluation must cover the same file formats.")
    selected = {}
    for kind, result in formats.items():
        if kind not in ("PDF", *FORMATS):
            raise ValueError(f"Unsupported file format: {kind}.")
        name = result["selected"]
        model = result["candidates"][name]
        report = evaluation["formats"][kind]
        threshold = model["threshold"]
        if (report["selected_on_validation"] != name
                or report["validation"][name]["threshold"] != threshold
                or report["test_selected"]["threshold"] != threshold):
            raise ValueError(f"{kind} model selection or threshold does not match the evaluation.")
        if models["schema_version"] == 1:
            validate_model(model)
        else:
            threshold = model.get("threshold")
            if (not isinstance(model.get("model_text"), str) or not model["model_text"].startswith("tree")
                    or type(threshold) not in (int, float) or not math.isfinite(threshold)
                    or not 0 <= threshold <= math.nextafter(1.0, math.inf)
                    or type(model.get("feature_count")) is not int or model["feature_count"] <= 0):
                raise ValueError(f"{kind} export has an invalid LightGBM model.")
        selected[kind] = {**model, "run": run, "report": report}
    return selected


def write_model(path, model):
    data = json.dumps(model, indent=2, allow_nan=False) + "\n"
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
    try:
        pending.write_text(data, encoding="utf-8")
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def install(path, pdf_path=PDF_PATH, binary_path=BINARY_PATH):
    models = read_export(path)
    executables = {kind: model for kind, model in models.items() if kind in FORMATS}
    if executables:
        if binary_path.is_file():
            binary = json.loads(binary_path.read_text(encoding="utf-8"))
        else:
            binary = {"models": {}}
        binary["models"].update(executables)
        run = next(iter(executables.values()))["run"]
        binary["dataset"] = run["dataset"]
        if run["feature_spec"] == EMBER_FEATURE_SPEC:
            binary.update({"schema_version": 2, "feature_spec": run["feature_spec"]})
        write_model(binary_path, binary)
    if "PDF" in models:
        write_model(pdf_path, models["PDF"])
    return models


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    args = parser.parse_args()
    for kind, model in install(args.export).items():
        print(f"{kind}: installed {model['type']} at threshold {model['threshold']:.6f}")


if __name__ == "__main__":
    main()
