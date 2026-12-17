"""Bandwidth and time overhead of a defended trace relative to a raw one.

Definitions used by this project (a ratio, not a percentage):

    BO = (bytes_defended - bytes_raw) / bytes_raw
    TO = (seconds_defended - seconds_raw) / seconds_raw

``bytes`` is the sum of the length column. ``seconds`` is the timestamp of
the last row minus the timestamp of the first row. A one-packet trace has
duration 0, and time overhead is reported as null rather than invented.

Compare a packet capture with a packet capture, or a frame log with a frame
log. The two length scales are not the same quantity.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from features.extract import load_trace


def bandwidth_overhead(raw_bytes: float, defended_bytes: float) -> float:
    """Return BO. ``raw_bytes`` must be > 0."""

    if raw_bytes <= 0:
        raise ValueError("raw_bytes must be positive")
    return (defended_bytes - raw_bytes) / raw_bytes


def time_overhead(raw_seconds: float, defended_seconds: float) -> float:
    """Return TO. ``raw_seconds`` must be > 0."""

    if raw_seconds <= 0:
        raise ValueError("raw_seconds must be positive")
    return (defended_seconds - raw_seconds) / raw_seconds


def trace_totals(ts: np.ndarray, length: np.ndarray) -> tuple[float, float]:
    """Return ``(total_bytes, duration_seconds)`` for one trace."""

    ts = np.asarray(ts, dtype=np.float64)
    length = np.asarray(length, dtype=np.float64)
    total = float(length.sum()) if length.size else 0.0
    if ts.size < 2:
        return total, 0.0
    return total, float(ts[-1] - ts[0])


def overhead_from_traces(
    raw_ts: np.ndarray,
    raw_length: np.ndarray,
    defended_ts: np.ndarray,
    defended_length: np.ndarray,
) -> dict[str, float | None]:
    """BO and TO for a paired raw visit and defended visit.

    Time overhead is null when the raw trace has no measurable duration.
    """

    raw_bytes, raw_seconds = trace_totals(raw_ts, raw_length)
    defended_bytes, defended_seconds = trace_totals(defended_ts, defended_length)
    bo = bandwidth_overhead(raw_bytes, defended_bytes) if raw_bytes > 0 else None
    to = time_overhead(raw_seconds, defended_seconds) if raw_seconds > 0 else None
    return {
        "raw_bytes": raw_bytes,
        "defended_bytes": defended_bytes,
        "bandwidth_overhead": bo,
        "raw_seconds": raw_seconds,
        "defended_seconds": defended_seconds,
        "time_overhead": to,
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Compute BO and TO for two trace CSVs")
    parser.add_argument("raw_csv")
    parser.add_argument("defended_csv")
    args = parser.parse_args()
    raw_ts, _raw_dir, raw_len = load_trace(args.raw_csv)
    def_ts, _def_dir, def_len = load_trace(args.defended_csv)
    print(json.dumps(overhead_from_traces(raw_ts, raw_len, def_ts, def_len), indent=2))


if __name__ == "__main__":
    main()
