"""Leave-one-round-out evaluation for a multi-round capture.

A round is one pass over the sites. Every trace from a held-out round is
test data. Hyperparameters are chosen only on the other rounds, by an
inner leave-one-round-out. There is no scaling. The shuffled-label run
uses the same fixed forest and the same round splits, with labels
permuted, and should land near 1/n_sites.

This is a small-sample procedure. The mean accuracy is not a finding
unless the round count and the site count are both large enough to say
so in the written report.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

from features.extract import extract_vector, load_trace

# Fixed before looking at a collected set. Inner search may only use these.
HP_GRID = [
    {"max_depth": depth, "min_samples_leaf": leaf}
    for depth in (6, 12, None)
    for leaf in (1, 2)
]


def load_rounds(root: Path, min_packets: int = 30) -> list[dict[str, object]]:
    """One record per CSV. ``round`` is the parent directory's name."""

    records = []
    root = Path(root)
    for path in sorted(root.glob("round*/*/*.csv")):
        ts, direction, length = load_trace(path)
        if int(ts.size) < min_packets:
            continue
        records.append(
            {
                "round": path.parents[1].name,
                "label": path.parent.name,
                "path": str(path),
                "ts": ts,
                "direction": direction,
                "length": length,
                "vector": extract_vector(ts, direction, length),
            }
        )
    return records


def consistent_sites(records: list[dict[str, object]]) -> list[dict[str, object]]:
    """Keep sites that have a trace in every round. Drops a flaky site entirely."""

    by_round: dict[str, set[str]] = defaultdict(set)
    for record in records:
        by_round[str(record["round"])].add(str(record["label"]))
    if not by_round:
        return []
    common = set.intersection(*by_round.values())
    return [record for record in records if str(record["label"]) in common]


def _xy(records: list[dict[str, object]], column: str = "vector") -> tuple[np.ndarray, np.ndarray]:
    x = np.vstack([record[column] for record in records])
    y = np.array([str(record["label"]) for record in records])
    return x, y


def _forest(params: dict[str, object]) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=200,
        random_state=0,
        n_jobs=1,
        max_depth=params.get("max_depth"),
        min_samples_leaf=int(params.get("min_samples_leaf", 1)),
    )


def score_split(
    train: list[dict[str, object]],
    test: list[dict[str, object]],
    params: dict[str, object],
    column: str = "vector",
) -> float:
    """Accuracy of one forest. Returns 0 when a class is missing from train."""

    x_train, y_train = _xy(train, column)
    x_test, y_test = _xy(test, column)
    if len(set(y_train)) < 2 or len(y_test) == 0:
        return 0.0
    model = _forest(params)
    model.fit(x_train, y_train)
    predicted = model.predict(x_test)
    return float(accuracy_score(y_test, predicted))


def leave_one_round_out(
    records: list[dict[str, object]],
    params: dict[str, object],
    column: str = "vector",
) -> dict[str, object]:
    """Mean accuracy when each whole round is the test set."""

    rounds = sorted({str(record["round"]) for record in records})
    per_round = []
    for held in rounds:
        train = [record for record in records if str(record["round"]) != held]
        test = [record for record in records if str(record["round"]) == held]
        # A test label that never appears in train cannot be recovered.
        train_labels = {str(record["label"]) for record in train}
        test = [record for record in test if str(record["label"]) in train_labels]
        if not train or not test:
            continue
        per_round.append(
            {
                "round": held,
                "n_test": len(test),
                "accuracy": score_split(train, test, params, column),
            }
        )
    if not per_round:
        return {"accuracy": None, "per_round": [], "n_rounds": 0}
    mean = float(np.mean([row["accuracy"] for row in per_round]))
    return {"accuracy": mean, "per_round": per_round, "n_rounds": len(per_round)}


def select_hyperparameters(train_records: list[dict[str, object]]) -> dict[str, object]:
    """Inner leave-one-round-out on ``train_records`` only."""

    best_params = HP_GRID[0]
    best_score = -1.0
    for params in HP_GRID:
        scored = leave_one_round_out(train_records, params)
        score = scored["accuracy"]
        if score is None:
            continue
        if float(score) > best_score:
            best_score = float(score)
            best_params = params
    return {"params": best_params, "inner_accuracy": best_score}


def holdout_with_search(records: list[dict[str, object]]) -> dict[str, object]:
    """Outer round holdout. The grid is fit only on the training rounds."""

    rounds = sorted({str(record["round"]) for record in records})
    per_round = []
    for held in rounds:
        train = [record for record in records if str(record["round"]) != held]
        test = [record for record in records if str(record["round"]) == held]
        chosen = select_hyperparameters(train)
        accuracy = score_split(train, test, chosen["params"])
        per_round.append(
            {
                "round": held,
                "n_test": len(test),
                "accuracy": accuracy,
                "params": {
                    "max_depth": chosen["params"]["max_depth"],
                    "min_samples_leaf": chosen["params"]["min_samples_leaf"],
                },
                "inner_accuracy": chosen["inner_accuracy"],
            }
        )
    mean = float(np.mean([row["accuracy"] for row in per_round])) if per_round else None
    return {"accuracy": mean, "per_round": per_round}


def shuffled_control(
    records: list[dict[str, object]],
    params: dict[str, object],
    seed: int = 0,
) -> dict[str, object]:
    """Same splits, labels permuted across traces. Near 1/n_sites if the split is honest."""

    labels = [str(record["label"]) for record in records]
    rng = np.random.default_rng(seed)
    shuffled = labels.copy()
    rng.shuffle(shuffled)
    cloned = []
    for record, label in zip(records, shuffled):
        copied = dict(record)
        copied["label"] = label
        cloned.append(copied)
    scored = leave_one_round_out(cloned, params)
    n_sites = len(set(labels))
    scored["chance"] = (1.0 / n_sites) if n_sites else None
    scored["n_sites"] = n_sites
    return scored


def bytes_only_vectors(records: list[dict[str, object]]) -> list[dict[str, object]]:
    """Replace the feature vector with total bytes. A volume leak shows up here."""

    cloned = []
    for record in records:
        copied = dict(record)
        total = float(np.asarray(record["length"]).sum())
        copied["bytes_only"] = np.array([total], dtype=np.float64)
        cloned.append(copied)
    return cloned


def xgboost_leave_one_round_out(records: list[dict[str, object]]) -> dict[str, object] | None:
    """Fixed XGBoost, no scaling. None when xgboost is not installed."""

    try:
        from xgboost import XGBClassifier
    except ImportError:
        return None
    rounds = sorted({str(record["round"]) for record in records})
    per_round = []
    for held in rounds:
        train = [record for record in records if str(record["round"]) != held]
        test = [record for record in records if str(record["round"]) == held]
        x_train, y_train = _xy(train)
        x_test, y_test = _xy(test)
        labels = sorted(set(y_train.tolist()))
        index = {label: i for i, label in enumerate(labels)}
        model = XGBClassifier(
            n_estimators=100,
            max_depth=4,
            random_state=0,
            n_jobs=1,
            verbosity=0,
        )
        model.fit(x_train, np.array([index[label] for label in y_train]))
        predicted_i = model.predict(x_test)
        predicted = np.array([labels[int(i)] for i in predicted_i])
        per_round.append({"round": held, "n_test": len(test), "accuracy": float(accuracy_score(y_test, predicted))})
    mean = float(np.mean([row["accuracy"] for row in per_round])) if per_round else None
    return {"accuracy": mean, "per_round": per_round, "n_estimators": 100, "max_depth": 4}


def _templates(records: list[dict[str, object]]) -> list:
    from proxy.candidates import Template, hilod_select

    items = []
    for record in records:
        direction = np.asarray(record["direction"])
        length = np.asarray(record["length"])
        directions = tuple(1 if int(value) > 0 else -1 for value in direction.tolist())
        lengths = tuple(int(value) for value in length.tolist())
        items.append(Template(f"{record['round']}/{record['label']}", directions, lengths, str(record["label"])))
    return hilod_select(items)


def defense_leave_one_round_out(records: list[dict[str, object]], mode: int) -> dict[str, object]:
    """Retrain on defended training rounds and score the defended held-out round.

    The morphing pool is built from the training rounds only. Overhead is the
    mean over held-out traces. This is an offline simulation, not a second capture.
    """

    from eval.defense_aware import simulate_visit
    from eval.overhead import overhead_from_traces
    from features.extract import extract_vector

    fixed = {"max_depth": None, "min_samples_leaf": 1}
    rounds = sorted({str(record["round"]) for record in records})
    per_round = []
    bandwidths: list[float] = []
    times: list[float] = []
    for held in rounds:
        train = [record for record in records if str(record["round"]) != held]
        test = [record for record in records if str(record["round"]) == held]
        templates = _templates(train) if mode == 2 else []

        def _defend(group: list[dict[str, object]], seed0: int) -> list[dict[str, object]]:
            defended = []
            for index, record in enumerate(group):
                ts, direction, length = simulate_visit(
                    record["ts"],
                    record["direction"],
                    record["length"],
                    mode,
                    seed=seed0 + index,
                    templates=templates,
                )
                copied = dict(record)
                copied["vector"] = extract_vector(ts, direction, length)
                copied["def_ts"] = ts
                copied["def_length"] = length
                defended.append(copied)
            return defended

        def_train = _defend(train, 1000)
        def_test = _defend(test, 5000)
        retrained = score_split(def_train, def_test, fixed)
        raw_model = _forest(fixed)
        x_train, y_train = _xy(train)
        raw_model.fit(x_train, y_train)
        x_def, y_def = _xy(def_test)
        zero_shot = float(accuracy_score(y_def, raw_model.predict(x_def)))
        fold_bo = []
        fold_to = []
        for raw, defended in zip(test, def_test):
            overhead = overhead_from_traces(raw["ts"], raw["length"], defended["def_ts"], defended["def_length"])
            if overhead["bandwidth_overhead"] is not None:
                fold_bo.append(float(overhead["bandwidth_overhead"]))
                bandwidths.append(float(overhead["bandwidth_overhead"]))
            if overhead["time_overhead"] is not None:
                fold_to.append(float(overhead["time_overhead"]))
                times.append(float(overhead["time_overhead"]))
        per_round.append(
            {
                "round": held,
                "retrained_accuracy": retrained,
                "zero_shot_accuracy": zero_shot,
                "bandwidth_overhead": float(np.mean(fold_bo)) if fold_bo else None,
                "time_overhead": float(np.mean(fold_to)) if fold_to else None,
            }
        )
    return {
        "mode": mode,
        "retrained_accuracy": float(np.mean([row["retrained_accuracy"] for row in per_round])),
        "zero_shot_accuracy": float(np.mean([row["zero_shot_accuracy"] for row in per_round])),
        "bandwidth_overhead": float(np.mean(bandwidths)) if bandwidths else None,
        "time_overhead": float(np.mean(times)) if times else None,
        "per_round": per_round,
        "simulated": True,
    }


def summary(records: list[dict[str, object]]) -> dict[str, object]:
    rounds = sorted({str(record["round"]) for record in records})
    sites = sorted({str(record["label"]) for record in records})
    return {
        "n_traces": len(records),
        "n_rounds": len(rounds),
        "n_sites": len(sites),
        "rounds": rounds,
        "sites": sites,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Leave-one-round-out on veth traces")
    parser.add_argument("--traces", default="data/traces/veth")
    parser.add_argument("--out", default="results/veth_holdout.json")
    args = parser.parse_args()
    raw = load_rounds(Path(args.traces))
    records = consistent_sites(raw)
    fixed = {"max_depth": None, "min_samples_leaf": 1}
    payload = {
        "dataset": summary(records),
        "dropped_inconsistent_traces": len(raw) - len(records),
        "fixed_forest": leave_one_round_out(records, fixed),
        "searched_forest": holdout_with_search(records),
        "shuffled_label_fixed_forest": shuffled_control(records, fixed),
        "bytes_only_fixed_forest": leave_one_round_out(bytes_only_vectors(records), fixed, column="bytes_only"),
        "xgboost_fixed": xgboost_leave_one_round_out(records),
        "defense_mode1": defense_leave_one_round_out(records, 1),
        "defense_mode2": defense_leave_one_round_out(records, 2),
        "note": (
            "Leave-one-round-out. Inner hyperparameter search never sees the held-out round. "
            "No feature scaling. A small round count is a preliminary number, not a finding."
        ),
    }
    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: payload[k] for k in ("dataset", "fixed_forest", "searched_forest", "shuffled_label_fixed_forest", "bytes_only_fixed_forest")}, indent=2))


if __name__ == "__main__":
    main()
