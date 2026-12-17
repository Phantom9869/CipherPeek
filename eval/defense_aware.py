"""Defense-aware evaluation: retrain on the defended traces, then score them.

A website-fingerprinting result is not "the old model gets confused".
The attacker is allowed to train on the defense. This module does that
for modes 0, 1, and 2 and writes the table the dashboard already reads.

Two ways in:

- ``--simulate data/traces/mode0`` (the default when that directory exists)
  replays each collected visit through the same defense classes the proxy
  uses, offline. No browser. The JSON field ``source`` is ``simulated``.
- ``--live data/traces`` reads directories ``mode0``, ``mode1``, and
  ``mode2`` that you collected with the proxy actually in that mode.
  ``source`` is ``live``.

Simulated and live numbers are not interchangeable. Neither is a finding
when the trace count is small. The ``detail`` string and ``unreliable``
flag say so. The percentages in the game-plan PDF are not used here.

Bandwidth and time overhead are the ratios in ``eval/overhead.py``,
averaged over visits paired by site name and file name with mode 0.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from eval.overhead import overhead_from_traces
from features.extract import extract_vector, load_trace
from models.train import cross_validated, make_forest, save_confusion
from proxy.candidates import hilod_select, load_templates
from proxy.defenses import ChameleonMorphing, bucket_size
from proxy.framing import F_CONTROL, make_data, parse_control, wire_size

_NOTE = (
    "Retrained (defense-aware) accuracy. unreliable means the set is too small to quote. "
    "A loopback capture is not a NIC capture even when unreliable is false. "
    "Percentages in the game-plan PDF are hypotheses, not these numbers. See RESULTS.md."
)


def simulate_visit(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    mode: int,
    seed: int,
    templates: list | None = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Apply one defense to one mode-0 visit. Mode 0 returns the visit unchanged."""

    if mode == 0 or len(ts) == 0:
        return ts, direction, length
    if mode == 1:
        return _simulate_padding(ts, direction, length)
    if mode == 2:
        return _simulate_chameleon(ts, direction, length, seed, templates or [])
    raise ValueError(f"unknown mode {mode}")


def _simulate_padding(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    bucket: int = 1400,
    interval: float = 0.05,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Same bucket rule as NaivePadding, plus both ends' idle dummies.

    Dummies are laid on the original clock, once per ``interval`` from each
    side. They do not extend the visit unless a dummy would fall past the
    last real packet, which this placement does not do.
    """

    rows: list[tuple[float, int, int]] = []
    for stamp, way, size in zip(ts, direction, length):
        rows.append((float(stamp), int(way), bucket_size(max(1, int(size)), bucket)))
    if len(ts) >= 2 and interval > 0:
        start = float(ts[0]) + interval
        stop = float(ts[-1])
        cursor = start
        while cursor < stop:
            rows.append((cursor, 1, bucket))
            rows.append((cursor + 1e-6, -1, bucket))
            cursor += interval
    rows.sort()
    return _columns(rows)


def _simulate_chameleon(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
    seed: int,
    templates: list,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Replay the visit through a client defense and a relay defense.

    The client emits a TARGET control frame when it picks a template.
    The relay's defense receives that id, which is what the live tunnel does.
    """

    import random

    client = ChameleonMorphing(templates=templates, rng=random.Random(seed), role="client", bucket=512)
    relay = ChameleonMorphing(templates=templates, rng=random.Random(seed), role="relay", bucket=512)
    rows: list[tuple[float, int, int]] = []
    clock = float(ts[0])
    previous = clock
    for stamp, way, size in zip(ts, direction, length):
        gap = float(stamp) - previous
        if gap < 0:
            gap = 0.0
        clock += gap
        previous = float(stamp)
        side = client if int(way) > 0 else relay
        if int(way) < 0:
            client.observe(-1)
        # The live relay writes at most 16KB per frame. Loopback captures
        # can be larger than a uint16, so replay in the same chunk size.
        payload = bytes(max(1, min(int(size) - 7, 1_000_000)))
        view = payload
        while view:
            piece, view = view[:16384], view[16384:]
            produced = side.transform(make_data(1, piece))
            for frame in produced:
                if frame.ftype == F_CONTROL:
                    verb, args = parse_control(frame.body)
                    if verb == "TARGET" and args:
                        relay.set_target(args[0])
                    continue
                clock += frame.delay
                rows.append((clock, int(way), wire_size(frame)))
    # Dummies that finish the template are sent after the real bytes.
    for _ in range(40):
        progressed = False
        for side, way in ((client, 1), (relay, -1)):
            for frame in side.idle_frames(0.0):
                progressed = True
                clock += 0.001
                rows.append((clock, way, wire_size(frame)))
        if not progressed:
            break
    if not rows:
        return _simulate_padding(ts, direction, length, bucket=512, interval=0.0)
    return _columns(rows)


def _columns(rows: list[tuple[float, int, int]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    return (
        np.array([row[0] for row in rows], dtype=np.float64),
        np.array([row[1] for row in rows], dtype=np.int8),
        np.array([row[2] for row in rows], dtype=np.int32),
    )


def _visits(root: Path) -> list[tuple[str, str, Path]]:
    found = []
    for path in sorted(root.rglob("*.csv")):
        found.append((path.parent.name, path.name, path))
    return found


def run_simulated(traces: Path, results_path: Path, plot_dir: Path) -> dict:
    """Replay ``traces`` through modes 0, 1, and 2 and write the dashboard JSON."""

    visits = _visits(traces)
    if len(visits) < 2:
        raise SystemExit(f"need at least two traces under {traces}")
    templates = hilod_select(load_templates(traces))
    per_mode: dict[int, list[tuple[str, str, np.ndarray, np.ndarray, np.ndarray]]] = {0: [], 1: [], 2: []}
    for index, (label, name, path) in enumerate(visits):
        ts, direction, length = load_trace(path)
        if ts.size == 0:
            continue
        for mode in (0, 1, 2):
            out = simulate_visit(ts, direction, length, mode, seed=1000 + index, templates=templates)
            per_mode[mode].append((label, name, *out))
    return _report(
        per_mode,
        results_path,
        plot_dir,
        source="simulated",
        dataset=f"{traces} ({len(per_mode[0])} traces, simulated defenses, not a fresh capture)",
    )


def run_live(root: Path, results_path: Path, plot_dir: Path) -> dict:
    """Score directories mode0, mode1, and mode2 that were captured live."""

    per_mode: dict[int, list[tuple[str, str, np.ndarray, np.ndarray, np.ndarray]]] = {0: [], 1: [], 2: []}
    for mode in (0, 1, 2):
        folder = root / f"mode{mode}"
        if not folder.exists():
            raise SystemExit(f"missing {folder}. Collect it, or run with --simulate.")
        for label, name, path in _visits(folder):
            ts, direction, length = load_trace(path)
            if ts.size:
                per_mode[mode].append((label, name, ts, direction, length))
    return _report(
        per_mode,
        results_path,
        plot_dir,
        source="live",
        dataset=f"{root}/mode{{0,1,2}} (captured with the proxy in that mode)",
    )


def _report(
    per_mode: dict[int, list[tuple[str, str, np.ndarray, np.ndarray, np.ndarray]]],
    results_path: Path,
    plot_dir: Path,
    source: str,
    dataset: str,
) -> dict:
    names = {0: "passthrough", 1: "naive_padding", 2: "chameleon"}
    raw = {(label, name): (ts, length) for label, name, ts, _direction, length in per_mode[0]}
    mode0_vectors = []
    mode0_labels = []
    for label, _name, ts, direction, length in per_mode[0]:
        mode0_vectors.append(extract_vector(ts, direction, length))
        mode0_labels.append(label)
    mode0_x = np.vstack(mode0_vectors)
    mode0_y = np.asarray(mode0_labels)
    baseline = make_forest()
    baseline.fit(mode0_x, mode0_y)

    rows = []
    plot_dir.mkdir(parents=True, exist_ok=True)
    for mode in (0, 1, 2):
        samples = per_mode[mode]
        vectors = [extract_vector(ts, direction, length) for _l, _n, ts, direction, length in samples]
        labels = [label for label, _n, _ts, _d, _l in samples]
        x = np.vstack(vectors)
        y = np.asarray(labels)
        counts: dict[str, int] = defaultdict(int)
        for label in labels:
            counts[label] += 1
        min_count = min(counts.values()) if counts else 0
        n_splits = min(5, min_count)
        unreliable = len(y) < 30 or n_splits < 5 or len(counts) <= 3
        if n_splits >= 2 and len(counts) >= 2:
            folded = cross_validated(x, y, n_splits)
            predicted = folded.pop("predicted")
            accuracy = float(folded["accuracy"])
            top3 = float(folded["top3_accuracy"])
            macro_f1 = float(folded["macro_f1"])
            split = f"{n_splits}-fold retrained CV"
            save_confusion(plot_dir / f"confusion_mode{mode}.png", y, np.asarray(predicted), sorted(counts))
        else:
            accuracy = top3 = macro_f1 = 0.0
            split = "too few traces to split"
        zero = _zero_shot(baseline, x, y) if mode else accuracy
        overheads = _mean_overhead(raw, samples) if mode else {"bandwidth_overhead": 0.0, "time_overhead": 0.0}
        detail = (
            f"{source}. {split} on {len(y)} traces, {len(counts)} sites. "
            f"Retrained accuracy {accuracy:.3f}. Zero-shot from the mode 0 model {zero:.3f}. "
        )
        if len(counts) <= 3:
            detail += "Top-3 is uninformative with 3 or fewer sites. "
        if unreliable:
            detail += "Too small to quote as a finding."
        rows.append(
            {
                "mode": mode,
                "name": names[mode],
                "accuracy": accuracy,
                "top3_accuracy": top3,
                "macro_f1": macro_f1,
                "zero_shot_accuracy": zero,
                "bandwidth_overhead": overheads["bandwidth_overhead"],
                "time_overhead": overheads["time_overhead"],
                "n_traces": int(len(y)),
                "unreliable": unreliable,
                "source": source,
                "detail": detail.strip(),
            }
        )
    document = {
        "note": _NOTE,
        "source": source,
        "dataset": dataset,
        "updated": datetime.now(timezone.utc).isoformat(),
        "modes": rows,
    }
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    _plot(rows, plot_dir / "defense_aware.png")
    print(json.dumps(document, indent=2))
    return document


def _zero_shot(model: object, x: np.ndarray, y: np.ndarray) -> float:
    predicted = model.predict(x)
    return float(np.mean(predicted == y))


def _mean_overhead(
    raw: dict[tuple[str, str], tuple[np.ndarray, np.ndarray]],
    defended: list[tuple[str, str, np.ndarray, np.ndarray, np.ndarray]],
) -> dict[str, float | None]:
    bos: list[float] = []
    tos: list[float] = []
    for label, name, ts, _direction, length in defended:
        pair = raw.get((label, name))
        if pair is None:
            continue
        raw_ts, raw_len = pair
        stats = overhead_from_traces(raw_ts, raw_len, ts, length)
        if stats["bandwidth_overhead"] is not None:
            bos.append(float(stats["bandwidth_overhead"]))
        if stats["time_overhead"] is not None:
            tos.append(float(stats["time_overhead"]))
    return {
        "bandwidth_overhead": float(np.mean(bos)) if bos else None,
        "time_overhead": float(np.mean(tos)) if tos else None,
    }


def _plot(rows: list[dict], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    labels = [row["name"] for row in rows]
    accuracy = [0.0 if row["accuracy"] is None else row["accuracy"] for row in rows]
    overhead = [
        0.0 if row["bandwidth_overhead"] is None else row["bandwidth_overhead"] for row in rows
    ]
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.5))
    axes[0].bar(labels, accuracy, color="#3d6b8c")
    axes[0].set_ylim(0, 1)
    axes[0].set_ylabel("retrained accuracy")
    axes[0].set_title("Defense-aware accuracy")
    axes[1].bar(labels, overhead, color="#d9974c")
    axes[1].set_ylabel("bandwidth overhead")
    axes[1].set_title("Bandwidth overhead")
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Defense-aware comparison of modes 0, 1, and 2")
    parser.add_argument("--simulate", default="data/traces/mode0", help="mode-0 traces to replay")
    parser.add_argument("--live", default="", help="directory that contains mode0, mode1, and mode2")
    parser.add_argument("--results", default="results/latest.json")
    parser.add_argument("--plots", default="results")
    args = parser.parse_args()
    if args.live:
        document = run_live(Path(args.live), Path(args.results), Path(args.plots))
    else:
        document = run_simulated(Path(args.simulate), Path(args.results), Path(args.plots))
    copy = Path(args.plots) / "defense_aware.json"
    if copy.resolve() != Path(args.results).resolve():
        copy.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
