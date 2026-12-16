"""Exit relay. The second half of the tunnel.

Listens for one TLS connection from the client proxy, opens ordinary TCP
connections to the sites the browser asked for, and copies bytes both ways
as DATA frames. It is a separate process so it can later run on another
machine. On a single laptop, run it beside the client on a different port.

The observer who only watches the tunnel port never sees these exit
connections. An observer on the same machine who watches every interface
does. The collector filters on the tunnel port for that reason.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import socket
import ssl
import threading
from pathlib import Path

from proxy.certs import ensure_certs
from proxy.defenses import Defense, make_defense, require_implemented
from proxy.framing import (
    F_CONTROL,
    F_DATA,
    Frame,
    control_body,
    make_data,
    parse_control,
    parse_data,
)
from proxy.tunnel import Tunnel

log = logging.getLogger(__name__)

# Application bytes per DATA frame. The framing layer adds a small header.
_CHUNK = 16 * 1024


def server_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """TLS server context. TLS 1.2+ is required; the library negotiates 1.3 when it can."""

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


class _Exit:
    """One origin connection, fed by a queue so the tunnel reader never blocks on it."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.inbound: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=64)
        self.task = asyncio.create_task(self._drain())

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
        finally:
            self.writer.close()


async def handle_tunnel(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    defense: Defense,
) -> None:
    """Serve one client-proxy connection until it closes."""

    _set_nodelay(writer)
    tunnel = Tunnel(reader, writer, defense, out_sign=-1)
    exits: dict[int, _Exit] = {}

    async def close_exit(stream_id: int, tell_client: bool) -> None:
        exit_stream = exits.pop(stream_id, None)
        if exit_stream is None:
            return
        await exit_stream.inbound.put(None)
        if tell_client and not tunnel.closed:
            try:
                await tunnel.send(Frame(F_CONTROL, stream_id, control_body("CLOSE")))
            except (ConnectionError, OSError):
                return

    async def pump_origin(stream_id: int, origin: asyncio.StreamReader) -> None:
        try:
            while True:
                chunk = await origin.read(_CHUNK)
                if not chunk:
                    break
                await tunnel.send(make_data(stream_id, chunk))
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            # The origin closed, or our write to the tunnel failed.
            # close_exit is a no-op if the client already sent CLOSE.
            await close_exit(stream_id, tell_client=True)

    async def on_frame(frame: Frame) -> None:
        if frame.ftype == F_CONTROL:
            await on_control(frame)
            return
        if frame.ftype != F_DATA:
            return
        exit_stream = exits.get(frame.stream_id)
        if exit_stream is None:
            return
        await exit_stream.inbound.put(parse_data(frame))

    async def on_control(frame: Frame) -> None:
        verb, args = parse_control(frame.body)
        if verb == "OPEN":
            await open_origin(frame.stream_id, args)
        elif verb == "CLOSE":
            await close_exit(frame.stream_id, tell_client=False)
        elif verb == "MODE":
            await switch_mode(args)
        elif verb == "TARGET":
            # The client picked a morphing template. Dummies and split DATA
            # that follow are shaped toward that same template.
            if args:
                tunnel.defense.set_target(args[0])
        else:
            log.warning("ignoring control verb %r", verb)

    async def open_origin(stream_id: int, args: list[str]) -> None:
        if len(args) != 2:
            await tunnel.send(Frame(F_CONTROL, stream_id, control_body("FAIL", "bad OPEN")))
            return
        host, port_text = args
        try:
            port = int(port_text)
            origin_r, origin_w = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=10,
            )
        except (OSError, ValueError, asyncio.TimeoutError) as exc:
            log.info("stream %s origin %s:%s failed: %s", stream_id, host, port_text, exc)
            await tunnel.send(Frame(F_CONTROL, stream_id, control_body("FAIL", type(exc).__name__)))
            return
        _set_nodelay(origin_w)
        exits[stream_id] = _Exit(origin_r, origin_w)
        log.info("stream %s exit -> %s:%s", stream_id, host, port)
        await tunnel.send(Frame(F_CONTROL, stream_id, control_body("OK")))
        asyncio.create_task(pump_origin(stream_id, origin_r))

    async def switch_mode(args: list[str]) -> None:
        try:
            mode = int(args[0])
            new_defense = await asyncio.to_thread(require_implemented, mode, tunnel.defense.role)
        except (ValueError, IndexError, NotImplementedError) as exc:
            await tunnel.send(Frame(F_CONTROL, 0, control_body("MODE_FAIL", str(exc))))
            return
        tunnel.set_defense(new_defense)
        log.info("defense mode is now %s (%s)", new_defense.mode, new_defense.name)
        await tunnel.send(Frame(F_CONTROL, 0, control_body("MODE_OK", str(new_defense.mode))))

    log.info("tunnel connection from %s", writer.get_extra_info("peername"))
    try:
        await tunnel.recv_loop(on_frame)
    finally:
        for stream_id in list(exits):
            await close_exit(stream_id, tell_client=False)
        tunnel.close()
        log.info("tunnel connection closed")


def _set_nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        return


async def serve_relay(
    host: str,
    port: int,
    cert_path: str,
    key_path: str,
    mode: int,
) -> asyncio.Server:
    """Start the TLS listener. The caller keeps the returned server open."""

    # Fail at startup if the chosen mode is still a stub.
    initial = require_implemented(mode)
    ctx = server_ssl_context(cert_path, key_path)

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # A fresh instance per connection. Mode switches do not leak into the next one
        # until the client sends MODE again, which it does on every reconnect.
        await handle_tunnel(reader, writer, make_defense(initial.mode, role="relay"))

    server = await asyncio.start_server(handler, host, port, ssl=ctx)
    sockets = ", ".join(str(s.getsockname()) for s in (server.sockets or []))
    log.info("relay listening on %s (mode %s)", sockets, initial.name)
    return server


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
    parser = argparse.ArgumentParser(description="CipherPeek exit relay")
    parser.add_argument("--listen", default="127.0.0.1:9051", help="TLS tunnel address")
    parser.add_argument("--cert-dir", default="certs", help="where relay.crt and relay.key live")
    parser.add_argument("--mode", type=int, default=0, choices=(0, 1, 2))
    args = parser.parse_args()
    host, port = _parse_hostport(args.listen)
    cert, key = ensure_certs(Path(args.cert_dir))

    async def run() -> None:
        server = await serve_relay(host, port, str(cert), str(key), args.mode)
        async with server:
            await server.serve_forever()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        log.info("relay stopped")
    except NotImplementedError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
