"""Visit windows and resume skips. No browser and no tshark."""

from pathlib import Path

import numpy as np

from collector.capture import visit_done
from models.infer_live import rows_between


def test_rows_between_keeps_one_visit():
    ts = np.array([1.0, 2.0, 3.0, 4.0])
    direction = np.array([1, -1, 1, -1])
    length = np.array([10, 20, 30, 40])
    cut_ts, cut_dir, cut_len = rows_between(ts, direction, length, 2.0, 3.0)
    assert list(cut_ts) == [2.0, 3.0]
    assert list(cut_dir) == [-1, 1]
    assert list(cut_len) == [20, 30]


def test_rows_between_open_end():
    ts = np.array([1.0, 5.0])
    direction = np.array([1, -1])
    length = np.array([8, 9])
    cut_ts, _, _ = rows_between(ts, direction, length, 4.0, None)
    assert list(cut_ts) == [5.0]


def test_visit_done_skips_only_a_real_trace(tmp_path: Path):
    assert visit_done(tmp_path, 0) is False
    short = tmp_path / "000.csv"
    short.write_text("ts,direction,length\n1,1,40\n")
    assert visit_done(tmp_path, 0) is False
    lines = ["ts,direction,length"] + [f"{i},1,100" for i in range(5)]
    (tmp_path / "001.csv").write_text("\n".join(lines) + "\n")
    assert visit_done(tmp_path, 1) is True
