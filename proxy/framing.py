"""Length-prefixed frames carried inside the TLS tunnel.

The browser never sees this format. It sits on the link between the client
proxy and the exit relay, which is the only link the observer records.

Wire layout, big-endian, after TLS has done its own job:

    uint32 body_len     bytes that follow
    uint8  frame_type   DATA=1, DUMMY=2, CONTROL=3
    uint16 stream_id    0 is the tunnel control stream
    bytes  body         body_len - 3 bytes

DATA body (so a defense can append padding without corrupting the bytes):

    uint16 real_len
    bytes  real_len of application data
    bytes  ignored padding

DUMMY body is discarded by the receiver. CONTROL body is UTF-8
``verb\\narg1\\narg2``. Verbs: OPEN, OK, FAIL, CLOSE, MODE, MODE_OK, MODE_FAIL.

A TCP read is not one frame. FrameDecoder keeps the leftover bytes.
"""

from __future__ import annotations

from dataclasses import dataclass

F_DATA = 1
F_DUMMY = 2
F_CONTROL = 3

# type byte + stream id. body_len counts these plus the body.
_PREFIX = 3
# 4-byte length + type + stream id.
HEADER_SIZE = 4 + _PREFIX
MAX_BODY = 32 * 1024
MAX_BODY_LEN = _PREFIX + MAX_BODY


@dataclass(slots=True)
class Frame:
    """One tunnel frame. ``body`` is the raw body, not the inner DATA bytes.

    ``delay`` is local only. It is not written on the wire. The sender
    sleeps that long before this frame. Decoding always yields delay 0.
    """

    ftype: int
    stream_id: int
    body: bytes
    delay: float = 0.0


def wire_size(frame: Frame) -> int:
    """Bytes this frame occupies on the tunnel, before TLS and TCP headers."""

    return HEADER_SIZE + len(frame.body)


def encode(frame: Frame) -> bytes:
    """Serialize one frame. Raises ValueError if it does not fit the format."""

    if not 0 <= frame.stream_id <= 0xFFFF:
        raise ValueError(f"stream id out of range: {frame.stream_id}")
    if frame.ftype not in (F_DATA, F_DUMMY, F_CONTROL):
        raise ValueError(f"unknown frame type: {frame.ftype}")
    if len(frame.body) > MAX_BODY:
        raise ValueError(f"frame body is {len(frame.body)} bytes; max is {MAX_BODY}")
    body_len = _PREFIX + len(frame.body)
    return (
        body_len.to_bytes(4, "big")
        + bytes((frame.ftype,))
        + frame.stream_id.to_bytes(2, "big")
        + frame.body
    )


def _decode_one(raw: bytes) -> Frame:
    ftype = raw[0]
    stream_id = int.from_bytes(raw[1:3], "big")
    return Frame(ftype, stream_id, raw[3:])


class FrameDecoder:
    """Reassemble frames from a byte stream. One decoder per tunnel connection."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[Frame]:
        """Append ``data`` and return every frame that is now complete."""

        self._buf.extend(data)
        frames: list[Frame] = []
        while True:
            if len(self._buf) < 4:
                break
            body_len = int.from_bytes(self._buf[:4], "big")
            if body_len < _PREFIX or body_len > MAX_BODY_LEN:
                raise ValueError(f"impossible frame length {body_len}")
            total = 4 + body_len
            if len(self._buf) < total:
                break
            frames.append(_decode_one(bytes(self._buf[4:total])))
            del self._buf[:total]
        return frames


def make_data(stream_id: int, data: bytes, pad_to: int | None = None) -> Frame:
    """Build a DATA frame. ``pad_to`` is the body size, including the 2-byte length.

    The peer returns exactly ``data`` from parse_data and ignores the extra bytes.
    Naive padding should call this instead of editing the body by hand.
    """

    if len(data) > 0xFFFF:
        raise ValueError("DATA chunk longer than uint16")
    body = len(data).to_bytes(2, "big") + data
    if pad_to is not None:
        if pad_to < len(body):
            raise ValueError("pad_to is smaller than the real DATA body")
        body = body + bytes(pad_to - len(body))
    return Frame(F_DATA, stream_id, body)


def parse_data(frame: Frame) -> bytes:
    """Return the application bytes inside a DATA frame, without padding."""

    if frame.ftype != F_DATA:
        raise ValueError("parse_data on a non-DATA frame")
    if len(frame.body) < 2:
        raise ValueError("DATA frame is missing its length prefix")
    real = int.from_bytes(frame.body[:2], "big")
    data = frame.body[2 : 2 + real]
    if len(data) != real:
        raise ValueError("DATA length prefix does not fit in the frame")
    return data


def make_dummy(stream_id: int, size: int) -> Frame:
    """A chaff frame. ``size`` is the dummy body size, not the on-wire size."""

    if size < 0:
        raise ValueError("dummy size is negative")
    return Frame(F_DUMMY, stream_id, bytes(size))


def control_body(verb: str, *args: str) -> bytes:
    """Encode a CONTROL body. Fields must not contain newlines."""

    parts = (verb, *args)
    for part in parts:
        if "\n" in part or "\r" in part:
            raise ValueError("control field contains a newline")
    return "\n".join(parts).encode()


def parse_control(body: bytes) -> tuple[str, list[str]]:
    """Inverse of control_body. Returns (verb, args)."""

    if not body:
        return "", []
    lines = body.decode("utf-8").split("\n")
    return lines[0], lines[1:]
