"""Browser-facing proxy on the plaintext port (default 9050).

Speaks just enough SOCKS5 (no auth, CONNECT) and HTTP proxy (CONNECT, plus
absolute-form GET/POST) to satisfy curl and Chromium. Hostnames are visible
on this port. Capture the TLS tunnel port, never this one.

After the handshake, bytes are an opaque pipe on one tunnel stream.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Protocol
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


class _Opened(Protocol):
    def start(self) -> None:
        """Begin writing downloaded bytes to the browser socket."""


class BrowserApp(Protocol):
    """The methods ``handle_browser`` needs. ``Client`` satisfies this."""

    async def open_stream(
        self,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> _Opened | None: ...

    async def send_upload(self, stream: _Opened, data: bytes) -> None: ...

    async def pump_upload(self, stream: _Opened) -> None: ...


def socks_reply(rep: int) -> bytes:
    """SOCKS5 reply with a dummy IPv4 bind address. ``rep`` 0 means success."""

    return bytes((5, rep, 0, 1, 0, 0, 0, 0, 0, 0))


async def handle_browser(
    app: BrowserApp,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """Dispatch one accepted browser connection."""

    try:
        first = await reader.read(1)
        if not first:
            return
        if first == b"\x05":
            await _handle_socks(app, reader, writer)
        else:
            await _handle_http(app, reader, writer, first)
    except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
        log.info("browser connection ended: %s", exc)
    except Exception:
        log.exception("browser connection failed")
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _handle_socks(
    app: BrowserApp,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    nmethods = (await reader.readexactly(1))[0]
    await reader.readexactly(nmethods)
    writer.write(b"\x05\x00")  # no authentication
    await writer.drain()
    ver, cmd, _rsv, atyp = await reader.readexactly(4)
    if ver != 5 or cmd != 1:
        writer.write(socks_reply(7))  # command not supported
        await writer.drain()
        return
    host, port = await _read_socks_addr(reader, atyp)
    stream = await app.open_stream(host, port, reader, writer)
    if stream is None:
        writer.write(socks_reply(5))  # connection refused
        await writer.drain()
        return
    writer.write(socks_reply(0))
    await writer.drain()
    stream.start()
    await app.pump_upload(stream)


async def _read_socks_addr(reader: asyncio.StreamReader, atyp: int) -> tuple[str, int]:
    if atyp == 1:
        raw = await reader.readexactly(4)
        host = ".".join(str(b) for b in raw)
    elif atyp == 3:
        length = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(length)).decode("idna")
    elif atyp == 4:
        import ipaddress

        raw = await reader.readexactly(16)
        host = str(ipaddress.IPv6Address(raw))
    else:
        raise ValueError(f"unsupported SOCKS address type {atyp}")
    port = int.from_bytes(await reader.readexactly(2), "big")
    return host, port


async def _handle_http(
    app: BrowserApp,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    first: bytes,
) -> None:
    raw = await _read_headers(reader, first)
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        await _http_error(writer, 400, "bad request")
        return
    try:
        lines = head.decode("iso-8859-1").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
    except (UnicodeError, ValueError):
        await _http_error(writer, 400, "bad request")
        return

    if method == "CONNECT":
        host, port = _split_hostport(target, 443)
        stream = await app.open_stream(host, port, reader, writer)
        if stream is None:
            await _http_error(writer, 502, "tunnel could not connect")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        stream.start()
        if rest:
            await app.send_upload(stream, rest)
        await app.pump_upload(stream)
        return

    try:
        host, port, rewritten = _rewrite_http(method, target, version, lines, rest)
    except ValueError as exc:
        await _http_error(writer, 400, str(exc))
        return
    stream = await app.open_stream(host, port, reader, writer)
    if stream is None:
        await _http_error(writer, 502, "tunnel could not connect")
        return
    stream.start()
    await app.send_upload(stream, rewritten)
    await app.pump_upload(stream)


def _rewrite_http(
    method: str,
    target: str,
    version: str,
    lines: list[str],
    rest: bytes,
) -> tuple[str, int, bytes]:
    """Turn an absolute-form proxy request into an origin-form request.

    Forces ``Connection: close`` so a single stream maps to a single origin
    response. Chromium opens a new proxy connection for the next request.
    """

    parts = urlsplit(target)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError("only CONNECT and http:// absolute-form are supported")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    port = parts.port or 80
    kept = [f"{method} {path} {version}"]
    saw_connection = False
    for line in lines[1:]:
        name = line.split(":", 1)[0].strip().lower()
        if name == "proxy-connection":
            continue
        if name == "connection":
            kept.append("Connection: close")
            saw_connection = True
            continue
        kept.append(line)
    if not saw_connection:
        kept.append("Connection: close")
    rewritten = ("\r\n".join(kept) + "\r\n\r\n").encode("iso-8859-1") + rest
    return parts.hostname, port, rewritten


def _split_hostport(authority: str, default: int) -> tuple[str, int]:
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default
    if authority.count(":") == 1:
        host, port_text = authority.rsplit(":", 1)
        return host, int(port_text)
    return authority, default


async def _read_headers(reader: asyncio.StreamReader, first: bytes) -> bytes:
    buf = bytearray(first)
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > 65536 and b"\r\n\r\n" not in buf:
            raise ValueError("request headers too large")
    return bytes(buf)


async def _http_error(writer: asyncio.StreamWriter, status: int, message: str) -> None:
    body = message.encode()
    head = (
        f"HTTP/1.1 {status} {message}\r\n"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    )
    writer.write(head.encode() + body)
    await writer.drain()
