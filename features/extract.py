"""Turn a trace into one numeric vector.

A trace is three parallel columns: timestamp (seconds), direction
(+1 client to relay, -1 relay to client), and length (bytes).

The families below are the ones used by classical website-fingerprinting
classifiers. This is a readable subset, not a byte-for-byte port of
either paper:

- k-fingerprinting (Hayes and Danezis, USENIX Security 2016) feeds a
  random forest with counts, size statistics, burst statistics, and
  inter-arrival statistics. The count, size, burst, and iat features
  are that idea.
- CUMUL (Panchenko et al., "Website Fingerprinting at Internet Scale",
  NDSS 2016) represents a trace as the cumulative sum of signed packet
  sizes, sampled down to a fixed length. ``cumul_00`` .. ``cumul_19``
  are that idea. ``first_00`` .. ``first_19`` keep the raw signed sizes
  of the first packets, which CUMUL-style models also use as a cousin
  feature (the early packets carry a lot of the signal).

Packet captures (tshark) and the proxy frame log are different length
scales. TCP ACKs and headers show up only in a capture, and a capture
splits large writes at the MTU. Do not train on a mix of the two.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

# Right edges of the size histogram. The last bin is "larger than a typical
# Ethernet MTU", which is where a frame log (pre-segmentation) piles up
# and a packet capture usually does not.
_HIST_EDGES = np.array([0, 64, 128, 256, 512, 1024, 1500, np.inf], dtype=np.float64)
_HIST_NAMES = (
    "hist_lt64",
    "hist_64_128",
    "hist_128_256",
    "hist_256_512",
    "hist_512_1024",
    "hist_1024_1500",
    "hist_ge1500",
)
_N_PREFIX = 20


def load_trace(path: Path | str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Load a CSV written by the collector or the live frame log.

    Returns ``(ts, direction, length)``. The header row is skipped.
    An empty file yields three length-0 arrays.
    """

    ts: list[float] = []
    direction: list[int] = []
    length: list[int] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("ts"):
            continue
        a, b, c = line.split(",")
        ts.append(float(a))
        direction.append(int(b))
        length.append(int(c))
    return (
        np.asarray(ts, dtype=np.float64),
        np.asarray(direction, dtype=np.int8),
        np.asarray(length, dtype=np.int32),
    )


def extract_features(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
) -> dict[str, float]:
    """Map one trace to a name -> value dict. Empty traces are all zeros."""

    ts = np.asarray(ts, dtype=np.float64)
    direction = np.asarray(direction, dtype=np.int8)
    length = np.asarray(length, dtype=np.int32)
    if not (ts.shape == direction.shape == length.shape):
        raise ValueError("ts, direction, and length must be the same shape")
    if ts.size:
        order = np.argsort(ts, kind="mergesort")
        ts = ts[order]
        direction = direction[order]
        length = length[order]

    outgoing = direction > 0
    incoming = ~outgoing
    n_pkt = int(ts.size)
    n_out = int(np.count_nonzero(outgoing))
    n_in = int(np.count_nonzero(incoming))
    bytes_total = float(length.sum()) if n_pkt else 0.0
    bytes_out = float(length[outgoing].sum()) if n_out else 0.0
    bytes_in = float(length[incoming].sum()) if n_in else 0.0

    feats: dict[str, float] = {
        "n_pkt": float(n_pkt),
        "n_out": float(n_out),
        "n_in": float(n_in),
        "frac_out": (n_out / n_pkt) if n_pkt else 0.0,
        "bytes_total": bytes_total,
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "byte_ratio_out_in": (bytes_out / bytes_in) if bytes_in else 0.0,
        "n_unique_sizes": float(np.unique(length).size) if n_pkt else 0.0,
        "size_out_mean": _mean(length[outgoing]),
        "size_out_std": _std(length[outgoing]),
        "size_out_max": _max(length[outgoing]),
        "size_in_mean": _mean(length[incoming]),
        "size_in_std": _std(length[incoming]),
        "size_in_max": _max(length[incoming]),
    }

    iat = np.diff(ts) if ts.size >= 2 else np.array([], dtype=np.float64)
    feats["iat_mean"] = _mean(iat)
    feats["iat_std"] = _std(iat)
    feats["iat_max"] = _max(iat)

    bursts, burst_pkts_mean, burst_pkts_max, burst_bytes_mean = _bursts(direction, length)
    feats["burst_count"] = float(bursts)
    feats["burst_pkts_mean"] = burst_pkts_mean
    feats["burst_pkts_max"] = float(burst_pkts_max)
    feats["burst_bytes_mean"] = burst_bytes_mean

    hist, _edges = np.histogram(length, bins=_HIST_EDGES) if n_pkt else (np.zeros(7), None)
    for name, count in zip(_HIST_NAMES, hist):
        feats[name] = float(count)

    signed = direction.astype(np.float64) * length.astype(np.float64)
    first = np.zeros(_N_PREFIX, dtype=np.float64)
    if signed.size:
        take = min(_N_PREFIX, signed.size)
        first[:take] = signed[:take]
    for i, value in enumerate(first):
        feats[f"first_{i:02d}"] = float(value)
    for i, value in enumerate(_cumul(signed, _N_PREFIX)):
        feats[f"cumul_{i:02d}"] = float(value)
    return feats


def extract_vector(
    ts: np.ndarray,
    direction: np.ndarray,
    length: np.ndarray,
) -> np.ndarray:
    """Same features as ``extract_features``, in ``FEATURE_NAMES`` order."""

    feats = extract_features(ts, direction, length)
    return np.array([feats[name] for name in FEATURE_NAMES], dtype=np.float64)


def _mean(values: np.ndarray) -> float:
    if values.size == 0:
        return 0.0
    return float(np.mean(values))


def _std(values: np.ndarray) -> float:
    # One sample has no spread. Avoid numpy's nan/warning on that case.
    if values.size < 2:
        return 0.0
    return float(np.std(values))


def _max(values: np.ndarray) -> float:
    if values.size == 0:
        return 0.0
    return float(np.max(values))


def _bursts(direction: np.ndarray, length: np.ndarray) -> tuple[int, float, int, float]:
    """A burst is a maximal run of packets with the same direction.

    Returns (count, mean packets per burst, max packets, mean bytes per burst).
    """

    if direction.size == 0:
        return 0, 0.0, 0, 0.0
    changes = np.flatnonzero(direction[1:] != direction[:-1]) + 1
    starts = np.concatenate((np.array([0]), changes))
    ends = np.concatenate((changes, np.array([direction.size])))
    pkts = ends - starts
    byte_sums = np.array([length[s:e].sum() for s, e in zip(starts, ends)], dtype=np.float64)
    return int(pkts.size), float(pkts.mean()), int(pkts.max()), float(byte_sums.mean())


def _cumul(signed: np.ndarray, n: int) -> np.ndarray:
    """Sample the cumulative signed size at ``n`` points, including the end.

    A short trace repeats its final total so the tail of the vector still
    says "this is how many bytes the trace moved". An empty trace is zeros.
    """

    out = np.zeros(n, dtype=np.float64)
    if signed.size == 0:
        return out
    cumulative = np.cumsum(signed)
    index = np.linspace(0, cumulative.size - 1, n).astype(int)
    out[:] = cumulative[index]
    return out


# Built once from an empty trace so the names cannot drift from the dict.
FEATURE_NAMES: list[str] = list(
    extract_features(
        np.zeros(0, dtype=np.float64),
        np.zeros(0, dtype=np.int8),
        np.zeros(0, dtype=np.int32),
    )
)
