"""Score PE files with locally installed EMBER2024 LightGBM models."""
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "data" / "binary-model.json"
FORMATS = ("Win32", "Win64", "ELF")


def executable_format(data):
    if data.startswith(b"\x7fELF") and len(data) >= 16:
        return "ELF"
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    offset = int.from_bytes(data[60:64], "little")
    if offset + 26 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        return None
    magic = data[offset + 24:offset + 26]
    return {b"\x0b\x01": "Win32", b"\x0b\x02": "Win64"}.get(magic)


def features(histogram, np):
    counts = np.asarray(histogram, dtype=np.float64)
    size = counts.sum()
    return np.append(np.sqrt(counts / size), np.log1p(size) / 20)


def score_binary(data, artifact):
    kind = executable_format(data)
    model = artifact["models"].get(kind)
    if model is None:
        return None
    if "booster" not in model:
        import numpy as np
        from pdf_model import score_features

        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        result = score_features(features(counts, np), model)
        return {"format": kind, **result}
    import numpy as np
    from thrember.features import PEFeatureExtractor

    try:
        feature_vector = np.asarray(PEFeatureExtractor().feature_vector(data), dtype=np.float32)
    except Exception:
        return None
    score = float(model["booster"].predict(feature_vector.reshape(1, -1))[0])
    threshold = model["threshold"]
    return {"format": kind, "score": score, "threshold": threshold, "flagged": score >= threshold}


def load_model(path=MODEL_PATH):
    import json
    import math
    import lightgbm as lgb

    artifact = json.loads(Path(path).read_text(encoding="utf-8"))
    if "schema_version" not in artifact:
        return artifact
    if artifact.get("schema_version") != 2 or artifact.get("feature_spec") != "thrember-pe-v3":
        raise ValueError("Unsupported executable model schema or feature definition.")
    models = artifact.get("models")
    if not isinstance(models, dict) or not models:
        raise ValueError("Executable model artifact has no models.")
    for kind, model in models.items():
        if kind not in FORMATS:
            raise ValueError(f"Invalid executable model for {kind}.")
        if "model_text" not in model:
            continue
        if not isinstance(model["model_text"], str):
            raise ValueError(f"Invalid executable model for {kind}.")
        threshold = model.get("threshold")
        if (type(threshold) not in (int, float) or not math.isfinite(threshold)
                or not 0 <= threshold <= math.nextafter(1.0, math.inf)):
            raise ValueError(f"Invalid executable model threshold for {kind}.")
        model["booster"] = lgb.Booster(model_str=model.pop("model_text"))
        if model["booster"].num_feature() != model.get("feature_count"):
            raise ValueError(f"Unexpected EMBER2024 feature count for {kind}.")
    return artifact


def main():
    raise SystemExit("Training runs in Google Colab; install its export with import_colab.py.")


if __name__ == "__main__":
    main()
