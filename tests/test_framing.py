"""Frame codec, padding prefix, and the tunnel's treatment of DUMMY frames."""

import asyncio

from proxy.defenses import NoDefense
from proxy.framing import (
    FrameDecoder,
    encode,
    make_data,
    make_dummy,
    parse_control,
    parse_data,
    control_body,
)
from proxy.tunnel import Tunnel


def test_roundtrip_and_split_reads():
    first = make_data(4, b"abc", pad_to=16)
    second = make_dummy(4, 8)
    third = control_body("OPEN", "example.com", "443")
    from proxy.framing import F_CONTROL, Frame

    control = Frame(F_CONTROL, 0, third)
    raw = encode(first) + encode(second) + encode(control)
    decoder = FrameDecoder()
    assert decoder.feed(raw[:3]) == []
    frames = decoder.feed(raw[3:])
    assert frames == [first, second, control]
    assert parse_data(frames[0]) == b"abc"
    assert len(frames[0].body) == 16
    assert parse_control(frames[2].body) == ("OPEN", ["example.com", "443"])


def test_decoder_rejects_a_corrupt_length():
    decoder = FrameDecoder()
    try:
        decoder.feed((1).to_bytes(4, "big") + b"xx")
    except ValueError as exc:
        assert "impossible" in str(exc)
    else:
        raise AssertionError("expected ValueError")


class _Sink:
    def write(self, data: bytes) -> None:
        return None

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None


def test_dummy_frames_are_not_delivered():
    async def run() -> None:
        reader = asyncio.StreamReader()
        payload = encode(make_dummy(1, 8)) + encode(make_data(1, b"hi"))
        reader.feed_data(payload)
        reader.feed_eof()
        tunnel = Tunnel(reader, _Sink(), NoDefense(), out_sign=1)  # type: ignore[arg-type]
        seen: list = []

        async def on_frame(frame) -> None:
            seen.append(frame)

        await tunnel.recv_loop(on_frame)
        assert len(seen) == 1
        assert parse_data(seen[0]) == b"hi"

    asyncio.run(run())
