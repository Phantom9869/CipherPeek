"""Defenses that reshape frames before they are written to the tunnel.

Both the client and the relay construct a Defense and run it on frames
*they are about to send*. Incoming frames were already shaped by the peer.
Do not shape them again.

Mode 0 is pass-through. Mode 1 pads to a fixed bucket and can emit
constant-rate dummies. Mode 2 is Chameleon-style many-to-many morphing.
docs/DEFENSES.md explains both algorithms, including what was simplified.

A mode change builds a *new* instance. Keep per-flow state on ``self``.
"""

from __future__ import annotations

import inspect
import os
import random
import threading
from pathlib import Path

from proxy.candidates import Template, hilod_select, load_templates
from proxy.framing import (
    F_CONTROL,
    F_DATA,
    MAX_BODY,
    Frame,
    control_body,
    make_data,
    make_dummy,
    parse_data,
)
from proxy.radix_trie import RadixTrie

# Body size of a padded DATA frame. 1400 is near an Ethernet MTU once the
# 7-byte frame header and the TLS record overhead are added on the wire.
DEFAULT_BUCKET = 1400


def bucket_size(size: int, bucket: int) -> int:
    """Round ``size`` up to a multiple of ``bucket``. ``size`` must be positive."""

    if bucket < 1:
        raise ValueError("bucket must be positive")
    if size <= bucket:
        return bucket
    return ((size + bucket - 1) // bucket) * bucket


class Defense:
    """Transform outgoing frames, and optionally delay them or emit idle chaff.

    ``transform`` returns the frames to write instead of ``frame``.
    Leave CONTROL frames untouched: they open streams and switch modes.

    ``delay`` on a returned frame is seconds to sleep before that frame.
    ``delay_seconds`` is the fallback when ``delay`` is 0.

    ``idle_frames`` is polled by the tunnel about 50 times a second so a
    defense can emit dummies while the application is quiet. Return frames
    that are already shaped. They are not passed through ``transform`` again.

    ``observe`` records a packet direction the peer sent. ``set_target``
    is how the relay learns the template the client picked.
    """

    mode: int
    name: str
    implemented: bool
    role: str = "client"

    def transform(self, frame: Frame) -> list[Frame]:
        return [frame]

    def delay_seconds(self, frame: Frame) -> float:
        return 0.0

    def idle_frames(self, now: float) -> list[Frame]:
        return []

    def observe(self, direction: int) -> None:
        return None

    def set_target(self, template_id: str) -> None:
        return None


class NoDefense(Defense):
    """Mode 0. Frames are written as the proxy built them."""

    mode = 0
    name = "passthrough"
    implemented = True


class NaivePadding(Defense):
    """Mode 1. Every DATA body is rounded up to a fixed bucket.

    A bucket of 1400 bytes is the default: one frame lands near an
    Ethernet MTU after the frame header and TLS. A payload that does not
    fit in one bucket is split into several DATA frames, each of bucket
    size, so the receiver's ``parse_data`` calls concatenate to the
    original bytes.

    ``dummy_interval`` seconds, when positive, emits one DUMMY of the
    bucket size on that cadence even if the application is idle. Set it
    to 0 to turn chaff off. The peer drops DUMMY frames. They still cost
    bytes on the tunnel, which is the point.

    CONTROL frames are not padded and are not delayed. Padding them would
    break OPEN and mode switches.
    """

    mode = 1
    name = "naive_padding"
    implemented = True

    def __init__(self, bucket: int | None = None, dummy_interval: float | None = None) -> None:
        if bucket is None:
            bucket = int(os.environ.get("CIPHERPEEK_PAD_BUCKET", str(DEFAULT_BUCKET)))
        if dummy_interval is None:
            dummy_interval = float(os.environ.get("CIPHERPEEK_PAD_INTERVAL", "0.05"))
        if bucket < 4 or bucket > MAX_BODY:
            raise ValueError(f"bucket must be between 4 and {MAX_BODY}")
        self.bucket = bucket
        self.dummy_interval = dummy_interval
        self._next_dummy = 0.0

    def transform(self, frame: Frame) -> list[Frame]:
        if frame.ftype != F_DATA:
            return [frame]
        return self._pad(frame.stream_id, parse_data(frame))

    def idle_frames(self, now: float) -> list[Frame]:
        if self.dummy_interval <= 0 or now < self._next_dummy:
            return []
        self._next_dummy = now + self.dummy_interval
        # Stream 0 is fine: the receiver drops every DUMMY regardless of id.
        return [make_dummy(0, self.bucket)]

    def _pad(self, stream_id: int, data: bytes) -> list[Frame]:
        frames: list[Frame] = []
        view = data
        # A bucket must hold the 2-byte length prefix plus at least one byte
        # when there is payload. An empty payload still gets a full bucket.
        step = max(1, self.bucket - 2)
        while True:
            piece = view[:step]
            view = view[len(piece) :]
            target = min(MAX_BODY, bucket_size(2 + len(piece), self.bucket))
            frames.append(make_data(stream_id, piece, pad_to=target))
            if not view:
                return frames


class ChameleonMorphing(Defense):
    """Mode 2. Many-to-many morphing toward a shared pool of real traces.

    The pool is the HiLoD subset of ``data/traces/mode0`` (or the templates
    passed in). Directions go into the radix trie. After a short prefix,
    the client picks one remaining template at random and tells the relay
    with a CONTROL ``TARGET`` frame inside the TLS tunnel. Both ends then
    pad, split, or insert a dummy so the packets they send follow that
    template's packets in their own direction.

    The live behavior is full-trace morphing with a cap (paper Section IV-C,
    strategy i, bounded): the client picks a template from the first two
    directions so the candidate set stays shared across sites, both ends
    follow that template's packets in their own direction, and if real
    bytes remain when the template ends the client picks another template,
    at most three times. After that, leftover bytes are bucket-padded.
    Dummies fill any template slots that had no real bytes. That tail is
    what makes a short page look like the template instead of like itself.

    An earlier cut-off version only reshaped packets while real bytes
    lasted, so packet count still identified the site. docs/DEFENSES.md
    records that comparison.
    """

    mode = 2
    name = "chameleon"
    implemented = True

    def __init__(
        self,
        templates: list[Template] | None = None,
        rng: random.Random | None = None,
        role: str = "client",
        bucket: int = 512,
        max_candidates: int = 10,
        traces_dir: str | None = None,
    ) -> None:
        self.role = role
        self.out_dir = 1 if role == "client" else -1
        self.bucket = bucket
        self.max_candidates = max_candidates
        self.rng = rng or random.Random()
        self.prefix: list[int] = []
        self.target_id: str | None = None
        self._plan: list[int] = []
        self._cursor = 0
        self._sync: bytes | None = None
        self._reassign_left = 3
        self.plan_cap = 48
        if templates is None:
            templates = template_pool(traces_dir)
        self.templates = {item.id: item for item in templates}
        self.trie = RadixTrie()
        for item in templates:
            self.trie.insert(list(item.directions), item.id)

    def observe(self, direction: int) -> None:
        self.prefix.append(1 if direction > 0 else -1)
        if self.role == "client":
            self._maybe_choose()

    def set_target(self, template_id: str) -> None:
        # A later TARGET means the client started a new template for the
        # bytes that did not fit in the previous one.
        self.target_id = None
        self._arm(template_id)

    def idle_frames(self, now: float) -> list[Frame]:
        """Fill unused template slots with dummies so the trace can finish the template."""

        del now
        if not self._plan or self._cursor >= len(self._plan):
            return []
        frames: list[Frame] = []
        for _ in range(8):
            if self._cursor >= len(self._plan):
                break
            slot = self._plan[self._cursor]
            frames.append(make_dummy(0, min(slot, self.bucket)))
            self._cursor += 1
        return frames

    def transform(self, frame: Frame) -> list[Frame]:
        if frame.ftype != F_DATA:
            return [frame]
        if self.role == "client":
            self.observe(self.out_dir)
        shaped = self._shape(frame.stream_id, parse_data(frame))
        if self._sync is not None:
            notice = Frame(F_CONTROL, 0, self._sync)
            self._sync = None
            return [notice, *shaped]
        return shaped

    def _maybe_choose(self) -> None:
        if self.target_id is not None or len(self.prefix) < 2:
            return
        # A long prefix collapses to one site's traces. The first two
        # directions still match many sites, which is the shared-target case.
        found = self.trie.match(self.prefix[:2])
        if len(found) < 4:
            found = sorted(self.templates)
        if not found:
            return
        self._arm(self.rng.choice(found))
        if self.target_id is not None:
            self._sync = control_body("TARGET", self.target_id)

    def _arm(self, template_id: str) -> None:
        template = self.templates.get(template_id)
        if template is None or self.target_id is not None:
            return
        self.target_id = template_id
        raw = [
            length
            for direction, length in zip(template.directions, template.lengths)
            if direction == self.out_dir
        ]
        self._plan = [min(1400, max(64, int(n))) for n in raw[: self.plan_cap]]
        self._cursor = 0

    def _shape(self, stream_id: int, data: bytes) -> list[Frame]:
        if self.target_id is None:
            return NaivePadding(self.bucket, dummy_interval=0)._pad(stream_id, data)
        frames: list[Frame] = []
        view = data
        while view:
            if self._cursor >= len(self._plan):
                if self._reassign_left > 0 and self.templates:
                    self._reassign_left -= 1
                    nxt = self.rng.choice(sorted(self.templates))
                    self.target_id = None
                    self._arm(nxt)
                    if not self._plan:
                        frames.extend(NaivePadding(self.bucket, dummy_interval=0)._pad(stream_id, view))
                        break
                    if self.role == "client" and self.target_id:
                        frames.append(Frame(F_CONTROL, 0, control_body("TARGET", self.target_id)))
                    continue
                frames.extend(NaivePadding(self.bucket, dummy_interval=0)._pad(stream_id, view))
                break
            slot = self._plan[self._cursor]
            piece_len = min(len(view), max(1, slot - 9))
            piece = view[:piece_len]
            view = view[piece_len :]
            target = min(MAX_BODY, max(2 + len(piece), slot))
            frames.append(make_data(stream_id, piece, pad_to=target))
            self._cursor += 1
        return frames


def _longest_hit(trie: RadixTrie, prefix: list[int]) -> list[str]:
    """Shorten the prefix until some template matches. Stand-in for Appendix C."""

    trimmed = list(prefix)
    while trimmed:
        trimmed.pop()
        found = trie.match(trimmed)
        if found:
            return found
    return []


_POOL_LOCK = threading.Lock()
_POOL: dict[str, list[Template]] = {}


def template_pool(traces_dir: str | None = None) -> list[Template]:
    """HiLoD pool for mode 2, loaded once per directory.

    The first mode switch otherwise re-reads every training CSV on the
    control-port thread. The dashboard used to time out while that ran.
    """

    directory = traces_dir or os.environ.get("CIPHERPEEK_TEMPLATES", "data/traces/mode0")
    key = str(Path(directory).resolve()) if Path(directory).exists() else str(directory)
    with _POOL_LOCK:
        cached = _POOL.get(key)
        if cached is not None:
            return list(cached)
        try:
            loaded = hilod_select(load_templates(Path(directory)))
        except OSError:
            loaded = []
        chosen = loaded or _fallback_templates()
        _POOL[key] = chosen
        return list(chosen)


def warm_template_pool() -> None:
    """Load the default pool. Safe to call from a daemon thread at startup."""

    template_pool()


def _fallback_templates() -> list[Template]:
    """Used when no collected traces exist, so mode 2 still carries bytes."""

    pattern_a = tuple(([1, -1] * 16))
    pattern_b = tuple(([1, 1, -1, -1] * 8))
    lengths_a = tuple([400 if d > 0 else 900 for d in pattern_a])
    lengths_b = tuple([700 if d > 0 else 500 for d in pattern_b])
    return [
        Template("fallback-a", pattern_a, lengths_a, "fallback"),
        Template("fallback-b", pattern_b, lengths_b, "fallback"),
    ]


_BY_MODE: dict[int, type[Defense]] = {
    0: NoDefense,
    1: NaivePadding,
    2: ChameleonMorphing,
}


def make_defense(mode: int, role: str = "client") -> Defense:
    """Return a fresh defense for ``mode``. ``role`` is ``client`` or ``relay``."""

    try:
        cls = _BY_MODE[mode]
    except KeyError as exc:
        raise ValueError(f"unknown defense mode {mode}") from exc
    if cls is ChameleonMorphing:
        defense: Defense = ChameleonMorphing(role=role)
    else:
        defense = cls()
    defense.role = role
    return defense


def stub_message(mode: int) -> str:
    """The text shown when someone selects a mode you have not built yet."""

    defense = make_defense(mode)
    return _stub_message(defense)


def _stub_message(defense: Defense) -> str:
    doc = inspect.getdoc(defense) or "not implemented"
    # The first paragraph is enough on the HTTP error; the full text is the class doc.
    first = doc.split("\n\n", 1)[0].replace("\n", " ")
    return (
        f"{defense.name} (mode {defense.mode}) is not implemented yet. "
        f"See the class docstring in proxy/defenses.py. {first}"
    )


def require_implemented(mode: int, role: str = "client") -> Defense:
    """Return the defense, or raise NotImplementedError with the stub text."""

    defense = make_defense(mode, role=role)
    if not defense.implemented:
        raise NotImplementedError(_stub_message(defense))
    return defense


def list_modes() -> list[dict[str, object]]:
    """Metadata for the control endpoint and the dashboard toggle."""

    rows = []
    for mode, cls in _BY_MODE.items():
        rows.append({"mode": mode, "name": cls.name, "implemented": cls.implemented})
    return rows
