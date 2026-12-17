"""Top-5 probabilities and incremental pcap replay."""

import asyncio
from pathlib import Path

import numpy as np
import pytest

import dashboard.app as dashboard
from dashboard.app import ReplayIn, _arm_replay, _cancel_replay, _replay, _rows_for_replay
from dashboard.replay import reveal_times
from models.infer_live import classify_window, load_model

SAMPLE = Path("data/samples/hotspot_one_client.pcapng")


def test_short_trace_is_stretched_and_long_gaps_are_capped():
    short = reveal_times([0.0, 0.125, 0.5, 0.75])
    assert short[0] == 0.0
    assert short[-1] == pytest.approx(6.0)
    assert all(short[i] < short[i + 1] for i in range(len(short) - 1))
    long = reveal_times([0.0, 1.0, 8.0])
    assert long[1] == pytest.approx(0.4)
    assert long[2] - long[1] == pytest.approx(0.4)


def test_top_five_are_sorted_probabilities():
    bundle = load_model("models/artifacts/model.joblib")
    ts = np.arange(20, dtype=np.float64) * 0.05
    direction = np.array([1, -1] * 10, dtype=np.int8)
    length = np.full(20, 200, dtype=np.int32)
    top = classify_window(bundle, ts, direction, length, k=5)
    assert len(top) == 5
    confidences = [float(row["confidence"]) for row in top]
    assert confidences == sorted(confidences, reverse=True)
    assert all(0.0 <= value <= 1.0 for value in confidences)
    assert all(isinstance(row["label"], str) and row["label"] for row in top)


def test_replay_reads_rows_and_a_filtered_pcap():
    try:
        parsed = _rows_for_replay(ReplayIn(rows=[[0, 1, 120], [0.2, -1, 400], [0.5, 1, 1500], [0.8, -1, 80]]))
        assert parsed[0] == (0.0, 1, 120)
        assert len(parsed) == 4
        with pytest.raises(ValueError):
            _rows_for_replay(ReplayIn())
        kept = _rows_for_replay(
            ReplayIn(
                pcap=str(SAMPLE),
                client_ip="192.168.137.42",
                client_mac="02:11:22:33:44:55",
            )
        )
        assert len(kept) == 4
        token = _arm_replay(kept, "sample")
        assert _replay["status"] == "running"
        assert _replay["shown"] == 0
        assert token == _replay["token"]
    finally:
        _cancel_replay()
        assert _replay["status"] == "idle"


def test_play_replay_locks_when_every_packet_is_shown(monkeypatch):
    monkeypatch.setattr(dashboard, "reveal_times", lambda stamps: [0.0] * len(stamps))
    rows = [(0.0, 1, 120), (0.2, -1, 400), (0.5, 1, 1500), (0.8, -1, 80)]
    try:
        token = _arm_replay(rows, "fast")
        asyncio.run(dashboard._play_replay(token))
        assert _replay["status"] == "done"
        assert _replay["shown"] == 4
    finally:
        _cancel_replay()
