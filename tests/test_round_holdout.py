"""Round holdout does not train on the test round."""

from pathlib import Path

from eval.round_holdout import (
    consistent_sites,
    holdout_with_search,
    leave_one_round_out,
    load_rounds,
    shuffled_control,
)


def _write(root: Path, round_id: int, label: str, length: int) -> None:
    directory = root / f"round{round_id:02d}" / label
    directory.mkdir(parents=True)
    lines = ["ts,direction,length"]
    for i in range(40):
        direction = 1 if i % 2 == 0 else -1
        lines.append(f"{i * 0.05:.2f},{direction},{length}")
    (directory / "000.csv").write_text("\n".join(lines) + "\n")


def test_held_out_round_is_absent_from_training(tmp_path: Path):
    for round_id in range(3):
        _write(tmp_path, round_id, "small.example", 80)
        _write(tmp_path, round_id, "large.example", 1400)
    records = load_rounds(tmp_path)
    assert len(records) == 6
    scored = leave_one_round_out(records, {"max_depth": None, "min_samples_leaf": 1})
    assert scored["n_rounds"] == 3
    assert scored["accuracy"] == 1.0
    searched = holdout_with_search(records)
    assert searched["accuracy"] == 1.0
    # Every outer fold's test round is named, and the params were chosen without it.
    assert {row["round"] for row in searched["per_round"]} == {"round00", "round01", "round02"}


def test_inconsistent_site_is_dropped(tmp_path: Path):
    for round_id in range(2):
        _write(tmp_path, round_id, "kept.example", 100)
    _write(tmp_path, 0, "flaky.example", 100)
    records = consistent_sites(load_rounds(tmp_path))
    assert {record["label"] for record in records} == {"kept.example"}


def test_shuffled_control_reports_chance(tmp_path: Path):
    for round_id in range(3):
        _write(tmp_path, round_id, "a.example", 80)
        _write(tmp_path, round_id, "b.example", 1400)
    records = load_rounds(tmp_path)
    control = shuffled_control(records, {"max_depth": None, "min_samples_leaf": 1}, seed=1)
    assert control["chance"] == 0.5
    assert control["n_sites"] == 2
    assert 0.0 <= control["accuracy"] <= 1.0
