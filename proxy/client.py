"""Client proxy. Browsers connect here; the relay is the other end of the tunnel.

Ports, and why they are split:

- ``--listen`` (9050) is SOCKS5 / HTTP CONNECT for the browser. Cleartext.
  A capture of this port includes hostnames. Do not use it as the dataset.
- ``--relay`` (9051) is the TLS tunnel. Capture this port.
- ``--control`` (9052) is a tiny HTTP API so the dashboard can read and set
  the defense mode without restarting Chrome.

``var/live_trace.csv`` is the proxy frame log, for debugging padding.
The dashboard scores ``var/live_packets.csv`` (tshark on the tunnel), not this file.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import ssl
import threading
from pathlib import Path

from proxy.browser_proxy import handle_browser
from proxy.certs import ensure_certs
from proxy.defenses import Defense, list_modes, require_implemented
from proxy.exposure import warn_if_exposed
from proxy.framing import F_CONTROL, F_DATA, Frame, control_body, make_data, parse_control, parse_data
from proxy.tunnel import LiveLog, Tunnel

log = logging.getLogger(__name__)

_CHUNK = 16 * 1024


class Stream:
    """One browser socket multiplexed onto the tunnel."""

    def __init__(
        self,
        stream_id: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.stream_id = stream_id
        self.reader = reader
        self.writer = writer
        self.ready: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self.inbound: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=64)
        self.finished = False
        self.close_sent = False
        # Started only after the SOCKS/HTTP success reply, so origin bytes
        # cannot reach the browser before that reply.
        self.drain_task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self.drain_task is None and not self.finished:
            self.drain_task = asyncio.create_task(self._drain())

    async def _drain(self) -> None:
        try:
            while True:
                chunk = await self.inbound.get()
                if chunk is None:
                    break
                self.writer.write(chunk)
                await self.writer.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            return
        try:
            self.writer.close()
        except OSError:
            pass

    async def finish(self) -> None:
        """Queue the sentinel that ends ``_drain``. Safe to call twice."""

        if self.finished:
            return
        self.finished = True
        await self.inbound.put(None)


class Client:
    """Holds the tunnel, the stream table, and the current defense."""

    def __init__(
        self,
        relay_host: str,
        relay_port: int,
        cert_path: Path,
        defense: Defense,
        live_log: LiveLog | None,
    ) -> None:
        self.relay_host = relay_host
        self.relay_port = relay_port
        self.cert_path = cert_path
        self.defense = defense
        self.mode = defense.mode
        self.live_log = live_log
        self.tunnel: Tunnel | None = None
        self.streams: dict[int, Stream] = {}
        self._next_id = 1
        self.ready = asyncio.Event()
        self._pending_mode: asyncio.Future[tuple[bool, str]] | None = None
        self._stopping = False

    async def connect_forever(self) -> None:
        """Keep a tunnel up. Reconnect if the relay restarts."""

        ctx = _client_ssl(self.cert_path)
        while not self._stopping:
            try:
                reader, writer = await asyncio.open_connection(
                    self.relay_host,
                    self.relay_port,
                    ssl=ctx,
                    server_hostname=self.relay_host,
                )
            except (OSError, ssl.SSLError) as exc:
                log.warning("relay %s:%s not up (%s)", self.relay_host, self.relay_port, exc)
                await asyncio.sleep(0.5)
                continue
            _set_nodelay(writer)
            tunnel = Tunnel(reader, writer, self.defense, out_sign=1, live_log=self.live_log)
            self.tunnel = tunnel
            self._pending_mode = asyncio.get_running_loop().create_future()
            recv_task = asyncio.create_task(tunnel.recv_loop(self._on_frame))
            try:
                await tunnel.send(Frame(F_CONTROL, 0, control_body("MODE", str(self.mode))))
                ok, detail = await asyncio.wait_for(self._pending_mode, timeout=5)
                if not ok:
                    log.error("relay rejected mode %s: %s", self.mode, detail)
                else:
                    self.ready.set()
                    log.info("tunnel up at %s:%s mode %s", self.relay_host, self.relay_port, self.mode)
                    await recv_task
            except asyncio.CancelledError:
                tunnel.close()
                raise
            except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError) as exc:
                log.warning("tunnel ended: %s", exc)
            finally:
                self.ready.clear()
                self.tunnel = None
                tunnel.close()
                if not recv_task.done():
                    recv_task.cancel()
                await self._fail_open_streams()
            if not self._stopping:
                await asyncio.sleep(0.5)

    def stop(self) -> None:
        self._stopping = True
        if self.tunnel is not None:
            self.tunnel.close()

    async def open_stream(
        self,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> Stream | None:
        """Ask the relay to connect to ``host:port``. None means it did not."""

        try:
            await asyncio.wait_for(self.ready.wait(), timeout=5)
        except asyncio.TimeoutError:
            log.warning("no tunnel for %s:%s", host, port)
            return None
        tunnel = self.tunnel
        if tunnel is None:
            return None
        stream = Stream(self._alloc_id(), reader, writer)
        self.streams[stream.stream_id] = stream
        try:
            await tunnel.send(
                Frame(F_CONTROL, stream.stream_id, control_body("OPEN", host, str(port)))
            )
            ok = await asyncio.wait_for(stream.ready, timeout=10)
        except (OSError, asyncio.TimeoutError, ValueError) as exc:
            log.info("open %s:%s failed: %s", host, port, exc)
            ok = False
        if not ok:
            await self._drop_local(stream)
            return None
        log.info("stream %s open %s:%s", stream.stream_id, host, port)
        return stream

    async def send_upload(self, stream: Stream, data: bytes) -> None:
        """Write browser bytes that were already read during the handshake."""

        view = data
        while view and self.tunnel is not None and not self.tunnel.closed:
            chunk, view = view[:_CHUNK], view[_CHUNK:]
            await self.tunnel.send(make_data(stream.stream_id, chunk))

    async def pump_upload(self, stream: Stream) -> None:
        """Copy the browser socket onto the tunnel until one side closes."""

        try:
            while True:
                chunk = await stream.reader.read(_CHUNK)
                if not chunk:
                    break
                tunnel = self.tunnel
                if tunnel is None or tunnel.closed:
                    break
                await tunnel.send(make_data(stream.stream_id, chunk))
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            await self._local_close(stream)

    async def switch_mode(self, mode: int) -> tuple[int, dict[str, object]]:
        """Ask the relay to change defense. Returns an HTTP status and a JSON body."""

        try:
            defense = await asyncio.to_thread(require_implemented, mode, self.defense.role)
        except ValueError as exc:
            return 400, {"error": str(exc), "mode": self.mode}
        except NotImplementedError as exc:
            return 501, {"error": str(exc), "mode": self.mode, "modes": list_modes()}
        if not self.ready.is_set() or self.tunnel is None:
            return 503, {"error": "tunnel is not connected", "mode": self.mode}
        loop = asyncio.get_running_loop()
        self._pending_mode = loop.create_future()
        try:
            await self.tunnel.send(Frame(F_CONTROL, 0, control_body("MODE", str(mode))))
            ok, detail = await asyncio.wait_for(self._pending_mode, timeout=15)
        except (OSError, asyncio.TimeoutError) as exc:
            return 504, {"error": f"relay did not confirm: {exc}", "mode": self.mode}
        if not ok:
            return 501, {"error": detail, "mode": self.mode}
        self.mode = mode
        self.defense = defense
        self.tunnel.set_defense(defense)
        return 200, self.mode_payload()

    def mode_payload(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "name": self.defense.name,
            "implemented": self.defense.implemented,
            "tunnel": self.ready.is_set(),
            "modes": list_modes(),
        }

    async def _on_frame(self, frame: Frame) -> None:
        if frame.ftype == F_CONTROL:
            await self._on_control(frame)
        elif frame.ftype == F_DATA:
            # Incoming direction, in observer coordinates. Mode 2 uses this
            # prefix to pick a template. Other modes ignore it.
            self.defense.observe(-1)
            stream = self.streams.get(frame.stream_id)
            if stream is None:
                return
            await stream.inbound.put(parse_data(frame))

    async def _on_control(self, frame: Frame) -> None:
        verb, args = parse_control(frame.body)
        if verb in ("MODE_OK", "MODE_FAIL"):
            pending = self._pending_mode
            if pending is not None and not pending.done():
                pending.set_result((verb == "MODE_OK", " ".join(args)))
            return
        stream = self.streams.get(frame.stream_id)
        if stream is None:
            return
        if verb == "OK":
            if not stream.ready.done():
                stream.ready.set_result(True)
        elif verb == "FAIL":
            if not stream.ready.done():
                stream.ready.set_result(False)
        elif verb == "CLOSE":
            stream.close_sent = True
            await stream.finish()
            self.streams.pop(frame.stream_id, None)

    async def _local_close(self, stream: Stream) -> None:
        if stream.close_sent:
            await stream.finish()
            self.streams.pop(stream.stream_id, None)
            return
        stream.close_sent = True
        tunnel = self.tunnel
        if tunnel is not None and not tunnel.closed:
            try:
                await tunnel.send(Frame(F_CONTROL, stream.stream_id, control_body("CLOSE")))
            except (ConnectionError, OSError):
                pass
        await stream.finish()
        self.streams.pop(stream.stream_id, None)

    async def _drop_local(self, stream: Stream) -> None:
        """Give up on a stream that never opened. Do not CLOSE the browser writer."""

        stream.close_sent = True
        stream.finished = True
        if stream.drain_task is not None:
            stream.drain_task.cancel()
        self.streams.pop(stream.stream_id, None)
        if not stream.ready.done():
            stream.ready.set_result(False)

    async def _fail_open_streams(self) -> None:
        for stream in list(self.streams.values()):
            if not stream.ready.done():
                stream.ready.set_result(False)
            await stream.finish()
        self.streams.clear()

    def _alloc_id(self) -> int:
        stream_id = self._next_id
        self._next_id += 1
        if self._next_id > 0xFFFF:
            self._next_id = 1
        return stream_id


async def _read_control_request(reader: asyncio.StreamReader) -> bytes:
    """Read one HTTP request, including a body that arrives in a later packet."""

    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(reader.read(65536), timeout=5)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > 65536:
            break
    head, sep, rest = bytes(buf).partition(b"\r\n\r\n")
    if not sep:
        return bytes(buf)
    length = 0
    for line in head.decode("iso-8859-1", errors="replace").split("\r\n")[1:]:
        if line.lower().startswith("content-length:"):
            length = int(line.split(":", 1)[1].strip() or "0")
    while len(rest) < length:
        chunk = await asyncio.wait_for(reader.read(65536), timeout=5)
        if not chunk:
            break
        rest += chunk
    return head + b"\r\n\r\n" + rest[:length]


async def _control_client(client: Client, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """HTTP for ``GET /mode``, ``GET /health``, and ``POST /mode``."""

    try:
        data = await _read_control_request(reader)
        status, payload = await _control_dispatch(client, data)
        body = json.dumps(payload).encode()
        reason = {
            200: "OK",
            400: "Bad Request",
            404: "Not Found",
            501: "Not Implemented",
            503: "Service Unavailable",
            504: "Gateway Timeout",
        }.get(status, "Error")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(head.encode() + body)
        await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError, json.JSONDecodeError) as exc:
        log.info("control request failed: %s", exc)
    finally:
        writer.close()


async def _control_dispatch(client: Client, data: bytes) -> tuple[int, dict[str, object]]:
    head, _, body = data.partition(b"\r\n\r\n")
    try:
        request_line = head.decode("iso-8859-1").split("\r\n", 1)[0]
        method, path, _version = request_line.split(" ", 2)
    except (UnicodeError, ValueError):
        return 400, {"error": "bad request"}
    path = path.split("?", 1)[0]
    if method == "GET" and path == "/health":
        return 200, {"ok": True, "tunnel": client.ready.is_set()}
    if method == "GET" and path == "/mode":
        return 200, client.mode_payload()
    if method == "POST" and path == "/mode":
        try:
            payload = json.loads(body.decode() or "{}")
            mode = int(payload["mode"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return 400, {"error": "POST JSON {\"mode\": 0|1|2}"}
        return await client.switch_mode(mode)
    return 404, {"error": "not found"}


async def serve_client(
    listen_host: str,
    listen_port: int,
    relay_host: str,
    relay_port: int,
    control_host: str,
    control_port: int,
    cert_path: Path,
    defense: Defense,
    live_log: LiveLog | None,
) -> tuple[Client, asyncio.Server, asyncio.Server, asyncio.Task[None]]:
    """Start the proxy, the control port, and the tunnel task."""

    client = Client(relay_host, relay_port, cert_path, defense, live_log)

    async def on_browser(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        _set_nodelay(writer)
        await handle_browser(client, reader, writer)

    async def on_control(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await _control_client(client, reader, writer)

    proxy = await asyncio.start_server(on_browser, listen_host, listen_port)
    control = await asyncio.start_server(on_control, control_host, control_port)
    task = asyncio.create_task(client.connect_forever())
    log.info("proxy listening on %s", [s.getsockname() for s in proxy.sockets or []])
    log.info("control listening on %s", [s.getsockname() for s in control.sockets or []])
    return client, proxy, control, task


def _client_ssl(cert_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(cert_path))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _set_nodelay(writer: asyncio.StreamWriter) -> None:
    import socket

    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        return


def _parse_hostport(value: str) -> tuple[str, int]:
    host, _, port_text = value.rpartition(":")
    if not host:
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    return host, int(port_text)


def _warm_templates() -> None:
    from proxy.defenses import warm_template_pool

    try:
        warm_template_pool()
    except Exception:
        log.exception("template pool failed to load")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    threading.Thread(target=_warm_templates, name="template-pool", daemon=True).start()
    parser = argparse.ArgumentParser(description="CipherPeek client proxy")
    parser.add_argument("--listen", default="127.0.0.1:9050")
    parser.add_argument("--relay", default="127.0.0.1:9051")
    parser.add_argument("--control", default="127.0.0.1:9052")
    parser.add_argument("--cert-dir", default="certs")
    parser.add_argument("--mode", type=int, default=0, choices=(0, 1, 2))
    parser.add_argument("--live-log", default="var/live_trace.csv")
    args = parser.parse_args()
    try:
        defense = require_implemented(args.mode)
    except NotImplementedError as exc:
        raise SystemExit(str(exc)) from exc
    cert, _key = ensure_certs(Path(args.cert_dir))
    listen = _parse_hostport(args.listen)
    relay = _parse_hostport(args.relay)
    control = _parse_hostport(args.control)
    live = LiveLog(Path(args.live_log))
    # Opt-in exposure for the two-laptop demo. The default --listen stays 127.0.0.1.
    warn_if_exposed(listen[0], listen[1])

    async def run() -> None:
        _client, proxy, control_server, task = await serve_client(
            listen[0], listen[1], relay[0], relay[1], control[0], control[1],
            cert, defense, live,
        )
        try:
            async with proxy, control_server:
                await task
        finally:
            _client.stop()
            task.cancel()
            live.close()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        log.info("client stopped")


if __name__ == "__main__":
    main()
