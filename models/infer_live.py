"""Score one trace with a model saved by ``models/train.py``.

Pass a tshark CSV (``ts,direction,length`` with ``frame.len``), the same
series ``collector/capture.py`` writes and the forest was trained on.
``var/live_packets.csv`` from ``collector/live_capture.py`` is that series.
``var/live_trace.csv`` is the proxy frame log. Do not score it with a
packet-trained model: the lengths are not the same quantity.

``--since`` / ``--until`` keep one visit. The dashboard uses the same cut.

Confidence is the fraction of trees that voted for the class. It is not
a calibrated probability.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np

from features.extract import FEATURE_NAMES, extract_vector, load_trace


def load_model(path: Path | str) -> dict:
    """Load a joblib bundle and refuse a model trained on different features."""

    bundle = joblib.load(path)
    saved = list(bundle.get("feature_names", []))
    if saved != list(FEATURE_NAMES):
        raise ValueError(
            f"{path} was trained with a different feature list. Retrain with models/train.py."
        )
    return bundle


def classify_window(
    bundle: dict,
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    k: int = 3,
) -> list[dict[str, float | str]]:
    """Return up to ``k`` guesses, highest confidence first."""

    if len(ts) == 0:
        return []
    vector = extract_vector(ts, direction, length).reshape(1, -1)
    model = bundle["model"]
    proba = model.predict_proba(vector)[0]
    classes = [str(label) for label in model.classes_]
    order = np.argsort(proba)[::-1][:k]
    return [
        {"label": classes[int(i)], "confidence": float(proba[int(i)])}
        for i in order
    ]


def rows_between(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    t0: float | None,
    t1: float | None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Keep packets with ``t0 <= ts <= t1``. A missing bound is open."""

    ts = np.asarray(ts, dtype=np.float64)
    direction = np.asarray(direction)
    length = np.asarray(length)
    mask = np.ones(ts.shape, dtype=bool)
    if t0 is not None:
        mask &= ts >= t0
    if t1 is not None:
        mask &= ts <= t1
    return ts[mask], direction[mask], length[mask]


def _window(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    window: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    if window > 0 and len(ts) > window:
        return ts[-window:], direction[-window:], length[-window:]
    return ts, direction, length


def score_file(
    bundle: dict,
    path: Path,
    window: int,
    k: int,
    since: float | None = None,
    until: float | None = None,
) -> list[dict[str, float | str]]:
    ts, direction, length = load_trace(path)
    ts, direction, length = rows_between(ts, direction, length, since, until)
    ts, direction, length = _window(ts, direction, length, window)
    return classify_window(bundle, ts, direction, length, k)


def main() -> None:
    parser = argparse.ArgumentParser(description="Classify a trace CSV")
    parser.add_argument("--model", default="models/artifacts/model.joblib")
    parser.add_argument("--trace", required=True, help="tshark CSV, e.g. var/live_packets.csv")
    parser.add_argument("--window", type=int, default=0, help="use only the last N packets")
    parser.add_argument("--since", type=float, default=None, help="drop packets before this epoch")
    parser.add_argument("--until", type=float, default=None, help="drop packets after this epoch")
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--watch", action="store_true", help="re-read the CSV until interrupted")
    args = parser.parse_args()
    bundle = load_model(args.model)
    path = Path(args.trace)
    if not args.watch:
        guesses = score_file(bundle, path, args.window, args.k, args.since, args.until)
        print(json.dumps(guesses, indent=2))
        return
    last = -1
    try:
        while True:
            if path.exists():
                count = sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("ts"))
                if count != last:
                    last = count
                    guesses = score_file(bundle, path, args.window, args.k, args.since, args.until)
                    print(json.dumps({"packets": count, "top": guesses}), flush=True)
            time.sleep(1.0)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
