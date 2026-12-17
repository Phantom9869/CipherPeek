"""One TLS connection's frame reader and writer.

The client and the relay each wrap their TLS streams in a Tunnel.
Sending applies the current Defense. Receiving drops DUMMY frames
and hands DATA and CONTROL to the caller.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from proxy.defenses import Defense
from proxy.framing import F_DUMMY, Frame, FrameDecoder, encode, wire_size

log = logging.getLogger(__name__)

OnFrame = Callable[[Frame], Awaitable[None]]


class LiveLog:
    """Append-only CSV of frames this process put on, or took off, the tunnel.

    Columns are ``ts,direction,length``. Direction is +1 for client-to-relay
    and -1 for relay-to-client, from either side: the client passes
    ``out_sign=1`` and the relay would pass ``out_sign=-1``. Only the client
    writes this file, so each frame is logged once.

    ``length`` is the frame size before TLS and TCP. A tshark capture of the
    same visit will not match these numbers. Do not mix the two in one dataset.
    """

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._file = path.open("w", buffering=1, encoding="utf-8")
        self._file.write("ts,direction,length\n")
        self.path = path

    def write(self, direction: int, length: int) -> None:
        if self._file.closed:
            return
        self._file.write(f"{time.time():.6f},{direction},{length}\n")

    def close(self) -> None:
        self._file.close()


class Tunnel:
    """Bidirectional frame pipe over an already-encrypted stream pair."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        defense: Defense,
        *,
        out_sign: int,
        live_log: LiveLog | None = None,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.defense = defense
        self.out_sign = out_sign
        self.live_log = live_log
        self.closed = False
        self._decoder = FrameDecoder()
        # Created on first send so importing this module does not need a running loop.
        self._lock: asyncio.Lock | None = None
        self._idle_task: asyncio.Task[None] | None = None

    def set_defense(self, defense: Defense) -> None:
        self.defense = defense

    async def send(self, frame: Frame) -> None:
        """Shape ``frame`` with the defense and write the results, in order."""

        self._ensure_idle()
        await self._write(self.defense.transform(frame))

    async def _write(self, frames: list[Frame]) -> None:
        if not frames:
            return
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            for item in frames:
                delay = item.delay or self.defense.delay_seconds(item)
                if delay > 0:
                    await asyncio.sleep(delay)
                self.writer.write(encode(item))
                self._log(self.out_sign, wire_size(item))
            await self.writer.drain()

    def _ensure_idle(self) -> None:
        if self._idle_task is not None and not self._idle_task.done():
            return
        self._idle_task = asyncio.create_task(self._idle_loop())

    async def _idle_loop(self) -> None:
        """Let the defense emit constant-rate dummies while the app is quiet."""

        try:
            while not self.closed:
                await asyncio.sleep(0.02)
                if self.closed:
                    return
                frames = self.defense.idle_frames(time.monotonic())
                if frames:
                    await self._write(frames)
        except asyncio.CancelledError:
            return
        except (ConnectionError, OSError):
            return

    async def recv_loop(self, on_frame: OnFrame) -> None:
        """Read until EOF. DUMMY frames are logged and swallowed.

        Several DATA frames that were one application write, split by a
        defense, arrive in order. The caller writes each ``parse_data``
        result to the socket, which is the reassembly.
        """

        self._ensure_idle()
        try:
            while True:
                data = await self.reader.read(65536)
                if not data:
                    break
                for frame in self._decoder.feed(data):
                    self._log(-self.out_sign, wire_size(frame))
                    if frame.ftype == F_DUMMY:
                        continue
                    await on_frame(frame)
        finally:
            self.closed = True

    def close(self) -> None:
        self.closed = True
        if self._idle_task is not None and not self._idle_task.done():
            self._idle_task.cancel()
        try:
            self.writer.close()
        except OSError as exc:
            log.debug("tunnel close: %s", exc)

    def _log(self, direction: int, length: int) -> None:
        if self.live_log is not None:
            self.live_log.write(direction, length)
