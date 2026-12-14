"""Fetch a local http.server page through the client and the relay."""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

from proxy.certs import ensure_certs
from proxy.client import serve_client
from proxy.defenses import NoDefense, NaivePadding
from proxy.framing import make_data
from proxy.relay import serve_relay


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        body = b"cipherpeek-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def test_fetch_through_tunnel(tmp_path: Path):
    asyncio.run(asyncio.wait_for(_run(tmp_path), timeout=30))


def test_padding_stub_raises():
    frame = make_data(1, b"abc")
    try:
        NaivePadding().transform(frame)
    except NotImplementedError as exc:
        assert "naive_padding" in str(exc)
    else:
        raise AssertionError("expected NotImplementedError")


async def _run(tmp_path: Path) -> None:
    cert, key = ensure_certs(tmp_path / "certs")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    origin = httpd.server_address[1]
    relay = await serve_relay("127.0.0.1", 0, str(cert), str(key), 0)
    relay_port = relay.sockets[0].getsockname()[1]
    _client, proxy, control, tunnel_task = await serve_client(
        "127.0.0.1",
        0,
        "127.0.0.1",
        relay_port,
        "127.0.0.1",
        0,
        cert,
        NoDefense(),
        None,
    )
    proxy_port = proxy.sockets[0].getsockname()[1]
    control_port = control.sockets[0].getsockname()[1]
    try:
        await _wait_until_up(control_port)
        body = await asyncio.to_thread(_fetch, proxy_port, origin)
        assert body == b"cipherpeek-ok"
        socks_body = await _socks_get(proxy_port, "127.0.0.1", origin)
        assert b"cipherpeek-ok" in socks_body
        status, payload = await _request(control_port, "POST", "/mode", {"mode": 1})
        assert status == 501
        assert "not implemented" in payload["error"].lower()
        status, payload = await _request(control_port, "GET", "/mode", None)
        assert status == 200
        assert payload["mode"] == 0
    finally:
        _client.stop()
        tunnel_task.cancel()
        await asyncio.gather(tunnel_task, return_exceptions=True)
        proxy.close()
        control.close()
        relay.close()
        await proxy.wait_closed()
        await control.wait_closed()
        await relay.wait_closed()
        await asyncio.to_thread(httpd.shutdown)
        httpd.server_close()


def _fetch(proxy_port: int, origin: int) -> bytes:
    opener = build_opener(ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"}))
    with opener.open(f"http://127.0.0.1:{origin}/", timeout=8) as resp:
        return resp.read()


async def _socks_get(proxy_port: int, host: str, origin: int) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x00"
    host_b = host.encode()
    writer.write(b"\x05\x01\x00\x03" + bytes((len(host_b),)) + host_b + origin.to_bytes(2, "big"))
    await writer.drain()
    reply = await reader.readexactly(10)
    assert reply[1] == 0, reply
    request = b"GET / HTTP/1.1\r\nHost: " + host_b + b"\r\nConnection: close\r\n\r\n"
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=8)
    writer.close()
    return data


async def _wait_until_up(control_port: int) -> None:
    for _ in range(50):
        try:
            status, payload = await _request(control_port, "GET", "/health", None)
        except OSError:
            status, payload = 0, {}
        if status == 200 and payload.get("tunnel"):
            return
        await asyncio.sleep(0.05)
    raise RuntimeError("tunnel did not come up")


async def _request(port: int, method: str, path: str, body: dict | None) -> tuple[int, dict]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    raw = b"" if body is None else json.dumps(body).encode()
    head = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    if body is not None:
        head += f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n"
    head += "\r\n"
    writer.write(head.encode() + raw)
    await writer.drain()
    blob = await asyncio.wait_for(reader.read(), timeout=3)
    writer.close()
    header, _, resp = blob.partition(b"\r\n\r\n")
    status = int(header.split(b" ", 2)[1])
    return status, json.loads(resp.decode() or "{}")
