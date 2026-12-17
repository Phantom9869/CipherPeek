"""BO and TO use the formulas in the game plan, as ratios."""

import pytest

from eval.overhead import bandwidth_overhead, overhead_from_traces, time_overhead


def test_ratios():
    assert bandwidth_overhead(100, 150) == pytest.approx(0.5)
    assert time_overhead(10, 12) == pytest.approx(0.2)


def test_zero_raw_is_an_error():
    with pytest.raises(ValueError):
        bandwidth_overhead(0, 10)
    with pytest.raises(ValueError):
        time_overhead(0, 1)


def test_overhead_from_trace_columns():
    result = overhead_from_traces(
        [0.0, 1.0, 3.0],
        [10, 10, 10],
        [0.0, 2.0, 6.0],
        [20, 20, 20],
    )
    assert result["raw_bytes"] == 30
    assert result["defended_bytes"] == 60
    assert result["bandwidth_overhead"] == pytest.approx(1.0)
    assert result["raw_seconds"] == pytest.approx(3.0)
    assert result["defended_seconds"] == pytest.approx(6.0)
    assert result["time_overhead"] == pytest.approx(1.0)


def test_single_packet_has_no_time_overhead():
    result = overhead_from_traces([5.0], [10], [5.0], [40])
    assert result["bandwidth_overhead"] == pytest.approx(3.0)
    assert result["time_overhead"] is None
