"""Pick the morphing pool from collected traces.

Chameleon Section IV-A (Algorithm 1, HiLoD) keeps traces that are far
from their own class and close to other classes, then both sides morph
toward that shared pool. The score is:

    intra - inter + mislead

``intra`` is the mean distance to same-class neighbors (larger means the
class is more spread out). ``inter`` is the mean distance to other-class
neighbors (smaller means the classes overlap). ``mislead`` is the fraction
of neighbors that belong to a different class.

Simplification: the paper's feature vector is volume, inter-packet times,
and a burst descriptor (mean, std, median, 90th, short and long burst
shares). This file uses a shorter vector: packet count, mean size, burst
count, mean burst length, and the first eight signed sizes. It is the
same idea (direction structure plus size), small enough to read, and
good enough to build a pool from a student dataset. With fewer than four
traces, HiLoD has no neighbors worth trusting, so every trace is kept.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np

from features.extract import load_trace


@dataclass(frozen=True)
class Template:
    """One real visit used as a morphing target. ``id`` is not the site name."""

    id: str
    directions: tuple[int, ...]
    lengths: tuple[int, ...]
    label: str


def load_templates(root: Path) -> list[Template]:
    """Read every non-empty trace CSV under ``root``."""

    templates: list[Template] = []
    root = Path(root)
    if not root.exists():
        return templates
    for path in sorted(root.rglob("*.csv")):
        _ts, direction, length = load_trace(path)
        if direction.size < 4:
            continue
        directions = tuple(1 if int(d) > 0 else -1 for d in direction.tolist())
        lengths = tuple(int(n) for n in length.tolist())
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        templates.append(Template(rel, directions, lengths, path.parent.name))
    return templates


def hilod_select(templates: list[Template], k: int = 3, rho: float = 0.5) -> list[Template]:
    """Return the top ``rho`` fraction by the HiLoD score. Stable order."""

    if len(templates) < 4:
        return list(templates)
    matrix = np.vstack([_vector(item) for item in templates])
    scale = matrix.std(axis=0)
    scale[scale < 1e-6] = 1.0
    normed = (matrix - matrix.mean(axis=0)) / scale
    labels = [item.label for item in templates]
    n = len(templates)
    k_eff = min(max(3, k), n - 1)
    dists = np.sqrt(((normed[:, None, :] - normed[None, :, :]) ** 2).sum(axis=2))
    # argsort puts self (distance 0) first. Skip it.
    order = np.argsort(dists, axis=1)[:, 1 : k_eff + 1]
    scores = np.zeros(n)
    for i in range(n):
        nbrs = order[i]
        nbr_dist = dists[i, nbrs]
        same = [j for j, nbr in enumerate(nbrs) if labels[int(nbr)] == labels[i]]
        other = [j for j, nbr in enumerate(nbrs) if labels[int(nbr)] != labels[i]]
        intra = float(nbr_dist[same].mean()) if same else float(nbr_dist.max())
        inter = float(nbr_dist[other].mean()) if other else float(nbr_dist.max())
        mislead = len(other) / k_eff
        scores[i] = intra - inter + mislead
    keep = max(1, min(n, int(np.ceil(rho * n))))
    chosen = list(np.argsort(-scores)[:keep])
    return [templates[i] for i in chosen]


def _vector(template: Template) -> np.ndarray:
    directions = np.asarray(template.directions, dtype=np.int8)
    lengths = np.asarray(template.lengths, dtype=np.float64)
    bursts = 1
    for i in range(1, len(directions)):
        if directions[i] != directions[i - 1]:
            bursts += 1
    signed = np.zeros(8, dtype=np.float64)
    take = min(8, len(directions))
    if take:
        signed[:take] = directions[:take].astype(np.float64) * lengths[:take]
    return np.array(
        [
            float(len(directions)),
            float(lengths.mean()) if lengths.size else 0.0,
            float(bursts),
            float(len(directions) / bursts),
            *signed.tolist(),
        ],
        dtype=np.float64,
    )
