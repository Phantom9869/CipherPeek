"""Train a closed-world classifier on trace CSVs.

Layout it expects::

    data/traces/mode0/<site-host>/000.csv
    data/traces/mode0/<site-host>/001.csv

The label is the directory name. Each CSV has the header
``ts,direction,length`` and nothing else. The saved model is fit on
every row so the live demo can use it. The accuracy written to
``results/latest.json`` is cross-validated, so it is not the training
score of that saved model.

A run with fewer than 30 traces, or fewer than 5 per site, is marked
``unreliable``. The number still proves the pipeline. It is not a
measurement you should quote at the expo.

XGBoost is used as a second model when the ``xgboost`` package imports.
The saved artifact stays a random forest, which has no extra dependency.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold

from features.extract import FEATURE_NAMES, extract_vector, load_trace

_NOTE = (
    "Accuracy is closed-world cross-validation on traces you collected. "
    "Null cells were not measured. Percentages in the game-plan PDF are "
    "hypotheses, not results from this repo."
)


def load_dataset(root: Path) -> tuple[np.ndarray, np.ndarray]:
    """Stack feature vectors from every CSV under ``root``.

    Returns ``(X, y)`` with ``y`` the parent directory of each file.
    """

    rows: list[np.ndarray] = []
    labels: list[str] = []
    for path in sorted(Path(root).rglob("*.csv")):
        ts, direction, length = load_trace(path)
        if ts.size == 0:
            continue
        rows.append(extract_vector(ts, direction, length))
        labels.append(path.parent.name)
    if not rows:
        raise SystemExit(f"no non-empty trace CSVs under {root}")
    return np.vstack(rows), np.asarray(labels)


def make_forest() -> RandomForestClassifier:
    """The default attacker. ``n_jobs=1`` keeps a small run deterministic."""

    return RandomForestClassifier(n_estimators=200, random_state=0, n_jobs=1)


def cross_validated(
    X: np.ndarray,
    y: np.ndarray,
    n_splits: int,
) -> dict[str, object]:
    """Stratified k-fold predictions for the random forest.

    Also returns top-3 hit flags. With 3 or fewer classes, top-3 is
    trivially 1. The caller records that in the result note.
    """

    splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=0)
    predicted = np.empty(len(y), dtype=y.dtype)
    top3_hit = np.zeros(len(y), dtype=bool)
    for train_idx, test_idx in splitter.split(X, y):
        clf = make_forest()
        clf.fit(X[train_idx], y[train_idx])
        proba = clf.predict_proba(X[test_idx])
        classes = np.asarray(clf.classes_)
        predicted[test_idx] = classes[np.argmax(proba, axis=1)]
        k = min(3, proba.shape[1])
        best = np.argpartition(proba, -k, axis=1)[:, -k:]
        chosen = classes[best]
        top3_hit[test_idx] = (chosen == y[test_idx, None]).any(axis=1)
    accuracy = float(accuracy_score(y, predicted))
    macro_f1 = float(f1_score(y, predicted, average="macro"))
    top3 = float(top3_hit.mean())
    return {
        "accuracy": accuracy,
        "macro_f1": macro_f1,
        "top3_accuracy": top3,
        "predicted": predicted,
    }


def optional_xgboost(X: np.ndarray, y: np.ndarray, n_splits: int) -> dict[str, float] | None:
    """Cross-validated XGBoost accuracy, or None if xgboost is not installed."""

    try:
        from xgboost import XGBClassifier
    except ImportError:
        return None
    classes = np.unique(y)
    index = {label: i for i, label in enumerate(classes)}
    coded = np.array([index[label] for label in y])
    splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=0)
    predicted = np.empty(len(y), dtype=int)
    for train_idx, test_idx in splitter.split(X, coded):
        clf = XGBClassifier(
            n_estimators=100,
            max_depth=4,
            random_state=0,
            n_jobs=1,
            verbosity=0,
        )
        clf.fit(X[train_idx], coded[train_idx])
        predicted[test_idx] = clf.predict(X[test_idx])
    return {"accuracy": float(accuracy_score(coded, predicted))}


def save_confusion(path: Path, y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]) -> None:
    """Write a confusion-matrix PNG. Uses the Agg backend so a display is optional."""

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    matrix = confusion_matrix(y_true, y_pred, labels=class_names)
    fig, ax = plt.subplots(figsize=(max(6, len(class_names) * 0.6), 5))
    image = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks(range(len(class_names)), class_names, rotation=45, ha="right")
    ax.set_yticks(range(len(class_names)), class_names)
    ax.set_xlabel("predicted")
    ax.set_ylabel("actual")
    ax.set_title("Cross-validated confusion")
    for row in range(matrix.shape[0]):
        for col in range(matrix.shape[1]):
            ax.text(col, row, str(matrix[row, col]), ha="center", va="center")
    fig.colorbar(image, ax=ax, fraction=0.046)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=120)
    plt.close(fig)


def update_results(path: Path, mode_row: dict[str, object]) -> None:
    """Replace the mode 0 row. Leave mode 1 and 2 rows alone if they exist."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        document = json.loads(path.read_text(encoding="utf-8"))
    else:
        document = {"note": _NOTE, "modes": _empty_modes()}
    document["note"] = _NOTE
    document["updated"] = datetime.now(timezone.utc).isoformat()
    modes = document.setdefault("modes", _empty_modes())
    for row in modes:
        if row.get("mode") == 0:
            row.clear()
            row.update(mode_row)
            break
    else:
        modes.insert(0, mode_row)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _empty_modes() -> list[dict[str, object]]:
    return [
        _blank_row(0, "passthrough"),
        _blank_row(1, "naive_padding"),
        _blank_row(2, "chameleon"),
    ]


def _blank_row(mode: int, name: str) -> dict[str, object]:
    return {
        "mode": mode,
        "name": name,
        "accuracy": None,
        "top3_accuracy": None,
        "macro_f1": None,
        "bandwidth_overhead": 0.0 if mode == 0 else None,
        "time_overhead": 0.0 if mode == 0 else None,
        "n_traces": 0,
        "unreliable": True,
        "detail": "not measured",
    }


def train(traces: Path, out_dir: Path, results: Path) -> dict[str, object]:
    """Fit the demo model and write metrics. Returns the metrics dict."""

    X, y = load_dataset(traces)
    counts = Counter(y.tolist())
    n_classes = len(counts)
    if n_classes < 2:
        raise SystemExit(f"need at least two sites, found {counts}")
    min_count = min(counts.values())
    reliable_split = min_count >= 2
    if reliable_split:
        n_splits = min(5, min_count)
        cv = cross_validated(X, y, n_splits)
        predicted = cv.pop("predicted")
        split_desc = f"{n_splits}-fold stratified CV"
    else:
        # One visit per site cannot be split. Report training accuracy
        # and mark it so nobody quotes it.
        clf = make_forest()
        clf.fit(X, y)
        predicted = clf.predict(X)
        cv = {
            "accuracy": float(accuracy_score(y, predicted)),
            "macro_f1": float(f1_score(y, predicted, average="macro")),
            "top3_accuracy": 1.0,
        }
        n_splits = 0
        split_desc = "resubstitution on a set that cannot be split"

    model = make_forest()
    model.fit(X, y)
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": model,
        "feature_names": list(FEATURE_NAMES),
        "labels": [str(label) for label in model.classes_],
        "kind": "random_forest",
    }
    joblib.dump(bundle, out_dir / "model.joblib")
    class_names = [str(label) for label in model.classes_]
    save_confusion(out_dir / "confusion.png", y, np.asarray(predicted), class_names)

    xgb = optional_xgboost(X, y, n_splits) if n_splits >= 2 else None
    unreliable = len(y) < 30 or n_splits < 5
    detail = f"{split_desc} on {len(y)} traces, {n_classes} sites."
    if n_classes <= 3:
        detail += " Top-3 is uninformative with 3 or fewer sites."
    if unreliable:
        detail += " Too small to quote as a result; this checks the pipeline."
    row = {
        "mode": 0,
        "name": "passthrough",
        "accuracy": cv["accuracy"],
        "top3_accuracy": cv["top3_accuracy"],
        "macro_f1": cv["macro_f1"],
        "bandwidth_overhead": 0.0,
        "time_overhead": 0.0,
        "n_traces": int(len(y)),
        "unreliable": unreliable,
        "detail": detail,
        "xgboost_accuracy": None if xgb is None else xgb["accuracy"],
    }
    metrics = {"note": _NOTE, "mode0": row, "per_site": dict(counts)}
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    update_results(results, row)
    print(json.dumps(row, indent=2))
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the closed-world random forest")
    parser.add_argument("--traces", default="data/traces/mode0")
    parser.add_argument("--out", default="models/artifacts")
    parser.add_argument("--results", default="results/latest.json")
    args = parser.parse_args()
    train(Path(args.traces), Path(args.out), Path(args.results))


if __name__ == "__main__":
    main()
