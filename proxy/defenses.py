"""Defenses that reshape frames before they are written to the tunnel.

Both the client and the relay construct a Defense and run it on frames
*they are about to send*. Incoming frames were already shaped by the peer.
Do not shape them again.

Mode 0 is implemented. Mode 1 and Mode 2 are stubs: the classes, the
hook points, and the helpers exist, and the methods raise NotImplementedError.
Switching the live proxy to an unimplemented mode is refused (HTTP 501)
so a half-written defense cannot corrupt a demo mid-flow.

A mode change builds a *new* instance. Keep per-flow state on ``self``,
not on the class.
"""

from __future__ import annotations

import inspect

from proxy.framing import Frame

class Defense:
    """Transform outgoing frames, and optionally delay them.

    ``transform`` returns the frames to write instead of ``frame``.
    Return ``[frame]`` to send it unchanged. You may replace it with a
    padded DATA frame, append DUMMY frames, or return several frames.
    Returning an empty list drops the frame (almost never what you want).

    Leave CONTROL frames untouched: they open streams and switch modes.
    If you pad or delay them, the tunnel stalls or the relay parses garbage.

    ``delay_seconds`` is applied in send order, while holding the tunnel
    write lock. A long delay stalls every stream. Keep it small, and
    return 0 for CONTROL.
    """

    mode: int
    name: str
    implemented: bool

    def transform(self, frame: Frame) -> list[Frame]:
        return [frame]

    def delay_seconds(self, frame: Frame) -> float:
        return 0.0


class NoDefense(Defense):
    """Mode 0. Frames are written as the proxy built them."""

    mode = 0
    name = "passthrough"
    implemented = True


class NaivePadding(Defense):
    """Mode 1 stub. Fixed-bucket padding plus a little random chaff.

    Implement ``transform`` and ``delay_seconds``. A reasonable first cut:

    - If ``frame.ftype`` is CONTROL, return ``[frame]`` and delay 0.
    - For DATA, recover the bytes with ``parse_data``, then re-wrap them
      with ``make_data(stream_id, data, pad_to=bucket)``. Pick ``bucket``
      as the next multiple of 512 (or 1024) that can hold the real body.
      Remember ``pad_to`` is the DATA *body* size, which already includes
      the 2-byte length prefix. The on-wire size is ``wire_size(frame)``.
    - Occasionally append ``make_dummy(stream_id, size)`` so total bytes
      are not a pure function of the real payload. Dummies are dropped
      by the peer; they still show up in a packet capture as extra bytes.
    - ``delay_seconds``: a few milliseconds of jitter on DATA and DUMMY,
      and 0 on CONTROL. This is the time-overhead knob.

    The observer's capture is TCP packets, not your frames. TLS and TCP
    will segment a padded frame, so check real traces, not only the frame log.

    Acceptance checks before you move on to the trie:

    - ``curl -x http://127.0.0.1:9050 https://example.com/`` still returns a page.
    - ``POST /mode`` with ``{"mode": 1}`` returns 200, and ``GET /mode`` agrees.
    - A visit under mode 1 moves more bytes than the same visit under mode 0
      (``python -m eval.overhead raw.csv defended.csv``).
    - Turning the mode back to 0 restores the old sizes.
    """

    mode = 1
    name = "naive_padding"
    implemented = False

    def transform(self, frame: Frame) -> list[Frame]:
        raise NotImplementedError(_stub_message(self))

    def delay_seconds(self, frame: Frame) -> float:
        raise NotImplementedError(_stub_message(self))


class ChameleonMorphing(Defense):
    """Mode 2 stub. Many-to-many morphing toward shared traffic templates.

    Read ``proxy/radix_trie.py`` and Chameleon (arXiv:2608.20160) before
    writing code. The paper's setting is Tor bridges; you are adapting the
    idea to this tunnel, not re-running their experiment. Do not copy
    accuracy numbers from the game-plan PDF into comments or the dashboard.
    Those are hypotheses.

    Shape of the defense this repo is set up for:

    - Build templates from real Mode 0 traces (direction sequence and
      packet lengths). Insert the direction prefixes into the radix trie.
    - As you send, look up the direction prefix observed so far. The trie
      returns every template that still matches. Pick one of those at
      random. Random among the matches is the point: many sites share a
      template, so the mapping is not one site to one shape.
    - Pad, split, or insert dummies, and delay, so the next burst moves
      toward the chosen template. Use ``make_data(..., pad_to=)`` and
      ``make_dummy``. Cap the delay; a template that asks for seconds of
      stall will time out real page loads.
    - You only control frames this process sends. The client shapes
      browser-to-relay traffic; the relay shapes relay-to-browser traffic.
      Start with each side morphing its own direction independently.
      If a retrained classifier still separates sites, coordinate the
      template id (a CONTROL message, or a seed both sides derive) so
      the two directions come from the same template.

    Pass CONTROL frames through unchanged.

    Acceptance checks:

    - The trie unit checks in ``radix_trie.py`` pass.
    - A page load works in mode 2, and ``GET /mode`` reports mode 2.
    - ``eval/defense_aware.py`` (your other stub) can train on mode 2
      traces and write a row into ``results/latest.json``.
    - You can say, from your own numbers, whether mode 2 beats mode 1
      against a retrained model, and what bandwidth and time that cost.
    """

    mode = 2
    name = "chameleon"
    implemented = False

    def transform(self, frame: Frame) -> list[Frame]:
        raise NotImplementedError(_stub_message(self))

    def delay_seconds(self, frame: Frame) -> float:
        raise NotImplementedError(_stub_message(self))


_BY_MODE: dict[int, type[Defense]] = {
    0: NoDefense,
    1: NaivePadding,
    2: ChameleonMorphing,
}


def make_defense(mode: int) -> Defense:
    """Return a fresh defense for ``mode``. Does not check ``implemented``."""

    try:
        cls = _BY_MODE[mode]
    except KeyError as exc:
        raise ValueError(f"unknown defense mode {mode}") from exc
    return cls()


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


def require_implemented(mode: int) -> Defense:
    """Return the defense, or raise NotImplementedError with the stub text."""

    defense = make_defense(mode)
    if not defense.implemented:
        raise NotImplementedError(_stub_message(defense))
    return defense


def list_modes() -> list[dict[str, object]]:
    """Metadata for the control endpoint and the dashboard toggle."""

    rows = []
    for mode, cls in _BY_MODE.items():
        rows.append({"mode": mode, "name": cls.name, "implemented": cls.implemented})
    return rows
