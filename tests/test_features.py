"""Feature extraction on a hand-built trace, plus a tiny training run."""

from pathlib import Path

import numpy as np
import pytest

from features.extract import FEATURE_NAMES, extract_features, extract_vector
from models.infer_live import classify_window, load_model
from models.train import train


def test_known_trace_features():
    feats = extract_features([0.0, 0.1, 0.4], [1, -1, 1], [100, 50, 100])
    assert feats["n_pkt"] == 3
    assert feats["n_out"] == 2
    assert feats["n_in"] == 1
    assert feats["bytes_total"] == 250
    assert feats["bytes_out"] == 200
    assert feats["bytes_in"] == 50
    assert feats["frac_out"] == pytest.approx(2 / 3)
    assert feats["burst_count"] == 3
    assert feats["iat_mean"] == pytest.approx(0.2)
    assert feats["first_00"] == 100
    assert feats["first_01"] == -50
    assert feats["first_02"] == 100
    assert feats["first_03"] == 0
    # Cumulative signed sizes are 100, 50, 150. Sampling 20 points includes the ends.
    assert feats["cumul_00"] == 100
    assert feats["cumul_19"] == 150
    vector = extract_vector([0.0, 0.1, 0.4], [1, -1, 1], [100, 50, 100])
    assert vector.shape == (len(FEATURE_NAMES),)
    assert vector[FEATURE_NAMES.index("bytes_total")] == 250


def test_empty_trace_is_zeros():
    vector = extract_vector([], [], [])
    assert vector.shape == (len(FEATURE_NAMES),)
    assert np.all(vector == 0)


def _write_trace(directory: Path, visit: int, length: int) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    lines = ["ts,direction,length"]
    for i in range(12):
        direction = 1 if i % 2 == 0 else -1
        lines.append(f"{i * 0.05:.2f},{direction},{length}")
    (directory / f"{visit:03d}.csv").write_text("\n".join(lines) + "\n")


def test_train_and_infer_on_synthetic_traces(tmp_path: Path):
    for visit in range(4):
        _write_trace(tmp_path / "traces" / "small.example", visit, 80)
        _write_trace(tmp_path / "traces" / "large.example", visit, 1400)
    row = train(
        tmp_path / "traces",
        tmp_path / "artifacts",
        tmp_path / "results.json",
    )
    assert row["accuracy"] == 1.0
    assert (tmp_path / "artifacts" / "model.joblib").exists()
    assert (tmp_path / "artifacts" / "confusion.png").exists()
    bundle = load_model(tmp_path / "artifacts" / "model.joblib")
    ts = np.arange(12, dtype=np.float64) * 0.05
    direction = np.array([1, -1] * 6, dtype=np.int8)
    guesses = classify_window(bundle, ts, direction, np.full(12, 1400), k=2)
    assert guesses[0]["label"] == "large.example"
    assert guesses[0]["confidence"] > 0.5
