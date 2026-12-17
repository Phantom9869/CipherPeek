"""Pace a finished trace so the dashboard can score it as it grows.

Short captures are stretched to a few seconds so a four-packet sample is
visible on stage. Longer captures keep their own gaps, with a cap so a
quiet stretch does not freeze the race.
"""

from __future__ import annotations

MIN_SPAN = 6.0
MAX_GAP = 0.4


def reveal_times(
    timestamps: list[float],
    *,
    min_span: float = MIN_SPAN,
    max_gap: float = MAX_GAP,
) -> list[float]:
    """Seconds from the start of the replay when each packet becomes visible.

    ``timestamps`` must be sorted. The first packet is visible at 0.
    """

    count = len(timestamps)
    if count == 0:
        return []
    if count == 1:
        return [0.0]
    gaps = [max(0.0, float(timestamps[i]) - float(timestamps[i - 1])) for i in range(1, count)]
    if sum(gaps) < min_span:
        step = min_span / (count - 1)
        return [index * step for index in range(count)]
    times = [0.0]
    for gap in gaps:
        times.append(times[-1] + min(gap, max_gap))
    return times


def rows_visible(rows: list[tuple[float, int, int]], shown: int) -> list[tuple[float, int, int]]:
    """The prefix of ``rows`` currently on screen."""

    if shown <= 0:
        return []
    return list(rows[:shown])
