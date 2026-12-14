"""Collect one trace per visit: headless Chromium through the proxy, tshark on the tunnel.

Start the relay and the client first. This script checks the control port,
asks the proxy to select ``--mode``, then for each site and each visit:

1. Starts a capture filtered to the tunnel TCP port.
2. Opens a new browser context (empty cache, no cookies) and loads the site.
3. Stops the capture and writes ``<out>/<host>/<visit>.csv`` plus ``.npz``
   and ``.meta.json``.

The CSV columns are ``ts,direction,length``. Direction +1 means the packet
was going to the tunnel port (client proxy to relay). Direction -1 means
it was leaving that port. Length is ``frame.len`` from tshark, which
includes headers. That is the series the observer is allowed to see.

Port 9050 is the browser proxy and still carries hostnames in CONNECT
lines. Do not point ``--tunnel-port`` at it.

On ``lo`` the MTU is large, so packet lengths are not cut at 1500 bytes
the way they are on Ethernet. Traces from loopback and traces from a
real NIC are different distributions. Train and demo on the same one.

Permissions
-----------
tshark needs permission to open the interface. On Ubuntu and WSL2::

    sudo setcap cap_net_raw,cap_net_admin+eip $(which dumpcap)

or run this script with sudo -E so it can see your user-installed Python
packages. Capture on ``lo`` when the relay is on 127.0.0.1. If loopback
is silent under WSL2, retry with ``--iface any``.

If tshark cannot start, the script tries scapy's AsyncSniffer. Scapy is
optional (``pip install scapy``) and needs the same privileges.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np

log = logging.getLogger(__name__)

PERMISSION_HELP = """
tshark could not capture.

On Ubuntu or WSL2, grant dumpcap the raw-socket capability:

    sudo setcap cap_net_raw,cap_net_admin+eip $(which dumpcap)

Or run the collector as root, keeping your environment:

    sudo -E python -m collector.capture ...

Then confirm the interface list with:  dumpcap -D
Use --iface lo for a relay on 127.0.0.1. If lo shows nothing, try --iface any.

Capture the tunnel port (default 9051), not the browser proxy port (9050).
"""


class CaptureError(RuntimeError):
    """The sniffer did not produce a usable capture."""


def load_sites(path: Path, limit: int | None) -> list[str]:
    """Return site lines with comments removed."""

    sites = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sites.append(line)
        if limit is not None and len(sites) >= limit:
            break
    if not sites:
        raise SystemExit(f"no sites in {path}")
    return sites


def site_url(line: str) -> tuple[str, str]:
    """Return ``(host_label, url)`` for a sites.txt line."""

    if "://" in line:
        parts = urlsplit(line)
        host = parts.hostname or line
        return host, line
    return line, f"https://{line}/"


def check_proxy(control_port: int, mode: int) -> None:
    """Fail early, with the stub text, if the proxy is down or the mode is unimplemented."""

    url = f"http://127.0.0.1:{control_port}/health"
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            health = json.load(resp)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise SystemExit(
            f"control port {control_port} is not answering ({exc}). "
            "Start the relay, then the client."
        ) from exc
    if not health.get("tunnel"):
        raise SystemExit("the client is up but the tunnel to the relay is not.")
    body = json.dumps({"mode": mode}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{control_port}/mode",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise SystemExit(f"proxy refused mode {mode}: {detail}") from exc


def parse_tshark(text: str, tunnel_port: int) -> list[tuple[float, int, int]]:
    """Parse tshark field output into ``(ts, direction, length)`` rows."""

    rows: list[tuple[float, int, int]] = []
    for line in text.splitlines():
        parts = line.strip().split(",")
        if len(parts) < 4:
            continue
        try:
            ts = float(parts[0])
            src = int(parts[1])
            dst = int(parts[2])
            length = int(float(parts[3]))
        except ValueError:
            continue
        if dst == tunnel_port:
            direction = 1
        elif src == tunnel_port:
            direction = -1
        else:
            continue
        rows.append((ts, direction, length))
    rows.sort()
    return rows


async def _read_stream(stream: asyncio.StreamReader, sink: list[bytes]) -> None:
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return
        sink.append(chunk)


async def capture_with_tshark(iface: str, tunnel_port: int, browse) -> list[tuple[float, int, int]]:
    """Run ``browse`` while tshark records the tunnel port. ``browse`` is a coroutine function."""

    if shutil.which("tshark") is None:
        raise CaptureError("tshark is not installed. " + PERMISSION_HELP)
    cmd = [
        "tshark",
        "-i",
        iface,
        "-n",
        "-l",
        "-f",
        f"tcp port {tunnel_port}",
        "-T",
        "fields",
        "-e",
        "frame.time_epoch",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "frame.len",
        "-E",
        "separator=,",
        "-E",
        "occurrence=f",
    ]
    # stderr is fully buffered when it is a pipe, which hides "Capturing on ..."
    # until tshark exits. stdbuf makes that line show up so we don't start the
    # browser before dumpcap is armed.
    if shutil.which("stdbuf"):
        cmd = ["stdbuf", "-oL", "-eL", *cmd]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    stdout: list[bytes] = []
    stderr: list[bytes] = []
    out_task = asyncio.create_task(_read_stream(proc.stdout, stdout))
    err_task = asyncio.create_task(_read_stream(proc.stderr, stderr))
    try:
        ready = await _wait_until_capturing(proc, stderr)
        if not ready:
            detail = b"".join(stderr).decode(errors="replace")
            raise CaptureError(detail + PERMISSION_HELP)
        await browse()
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
        await out_task
        await err_task
    text = b"".join(stdout).decode(errors="replace")
    err_text = b"".join(stderr).decode(errors="replace")
    if proc.returncode not in (0, -15, 143, None) and not text.strip():
        raise CaptureError(err_text + PERMISSION_HELP)
    return parse_tshark(text, tunnel_port)


async def _wait_until_capturing(proc: asyncio.subprocess.Process, stderr: list[bytes]) -> bool:
    """Give dumpcap a moment to arm, and fail fast if it exits immediately."""

    for _ in range(30):
        if proc.returncode is not None:
            return False
        blob = b"".join(stderr).decode(errors="replace").lower()
        if "permission" in blob or "don't have permission" in blob:
            return False
        if "capturing" in blob:
            await asyncio.sleep(0.2)
            return True
        await asyncio.sleep(0.1)
    # The banner never showed up, but the process is still alive. Capture anyway.
    return proc.returncode is None


async def capture_with_scapy(iface: str, tunnel_port: int, browse) -> list[tuple[float, int, int]]:
    """Fallback sniffer. Needs the same privileges as tshark, plus the scapy package."""

    try:
        from scapy.all import AsyncSniffer
    except ImportError as exc:
        raise CaptureError(
            "scapy is not installed. pip install scapy, or fix tshark. " + PERMISSION_HELP
        ) from exc
    sniffer = AsyncSniffer(iface=iface, filter=f"tcp port {tunnel_port}", store=True)
    await asyncio.to_thread(sniffer.start)
    try:
        await browse()
    finally:
        packets = await asyncio.to_thread(sniffer.stop)
    rows: list[tuple[float, int, int]] = []
    for pkt in packets or []:
        if not pkt.haslayer("TCP"):
            continue
        tcp = pkt["TCP"]
        if int(tcp.dport) == tunnel_port:
            direction = 1
        elif int(tcp.sport) == tunnel_port:
            direction = -1
        else:
            continue
        rows.append((float(pkt.time), direction, int(len(pkt))))
    rows.sort()
    return rows


async def browse(url: str, proxy_port: int) -> None:
    """Load ``url`` through the proxy in a fresh Chromium context.

    A new context has an empty HTTP cache and an empty cookie jar. Closing
    it before the next visit is what "clear the cache" means here. Chromium
    is launched with ``--no-sandbox`` because headless Chrome in WSL and in
    many lab VMs refuses to start otherwise. This browser is a collector,
    not the browser you use for anything else.
    """

    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        launch_args = {
            "headless": True,
            "proxy": {"server": f"http://127.0.0.1:{proxy_port}"},
            "args": ["--no-sandbox", "--disable-dev-shm-usage"],
        }
        try:
            browser = await playwright.chromium.launch(channel="chrome", **launch_args)
        except Exception as exc:  # playwright raises its own Error types
            log.warning("system Chrome did not start (%s); trying bundled Chromium", exc)
            browser = await playwright.chromium.launch(**launch_args)
        context = await browser.new_context()
        page = await context.new_page()
        try:
            # "load" rather than "networkidle": busy sites never go idle.
            await page.goto(url, wait_until="load", timeout=45000)
            await page.wait_for_timeout(1500)
        finally:
            await context.clear_cookies()
            await context.close()
            await browser.close()


def save_trace(directory: Path, visit: int, rows: list[tuple[float, int, int]], meta: dict) -> Path:
    """Write CSV, npz, and meta JSON. Returns the CSV path."""

    directory.mkdir(parents=True, exist_ok=True)
    stem = f"{visit:03d}"
    csv_path = directory / f"{stem}.csv"
    with csv_path.open("w") as handle:
        handle.write("ts,direction,length\n")
        for ts, direction, length in rows:
            handle.write(f"{ts:.6f},{direction},{length}\n")
    np.savez(
        directory / f"{stem}.npz",
        ts=np.array([row[0] for row in rows], dtype=np.float64),
        direction=np.array([row[1] for row in rows], dtype=np.int8),
        length=np.array([row[2] for row in rows], dtype=np.int32),
        label=np.array(meta["label"]),
    )
    (directory / f"{stem}.meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return csv_path


async def run(args: argparse.Namespace) -> None:
    if args.tunnel_port == args.proxy_port:
        raise SystemExit("tunnel port and proxy port are the same. Capture the TLS port, not 9050.")
    check_proxy(args.control_port, args.mode)
    sites = load_sites(Path(args.sites), args.limit)
    out = Path(args.out)
    failures: list[str] = []
    saved = 0
    for line in sites:
        host, url = site_url(line)
        for visit in range(args.visits):
            log.info("visit %s %s/%s", url, visit + 1, args.visits)

            async def one_browse(url: str = url) -> None:
                await browse(url, args.proxy_port)

            try:
                if args.backend == "scapy":
                    rows = await capture_with_scapy(args.iface, args.tunnel_port, one_browse)
                    backend = "scapy"
                else:
                    rows = await capture_with_tshark(args.iface, args.tunnel_port, one_browse)
                    backend = "tshark"
            except CaptureError as exc:
                if args.backend == "auto":
                    log.warning("tshark failed (%s); trying scapy", exc)
                    try:
                        rows = await capture_with_scapy(args.iface, args.tunnel_port, one_browse)
                        backend = "scapy"
                    except CaptureError as second:
                        raise SystemExit(str(second)) from second
                else:
                    raise SystemExit(str(exc)) from exc
            except Exception as exc:
                log.error("%s visit %s failed: %s", host, visit, exc)
                failures.append(f"{host} visit {visit}: {exc}")
                continue
            meta = {
                "label": host,
                "url": url,
                "mode": args.mode,
                "visit": visit,
                "backend": backend,
                "iface": args.iface,
                "tunnel_port": args.tunnel_port,
                "n_packets": len(rows),
            }
            path = save_trace(out / host, visit, rows, meta)
            saved += 1
            log.info("wrote %s (%s packets)", path, len(rows))
    print(f"saved {saved} traces under {out}")
    if failures:
        print("failed visits:")
        for item in failures:
            print(f"  {item}")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Collect tunnel traces with Chromium and tshark")
    parser.add_argument("--sites", default="collector/sites.txt")
    parser.add_argument("--visits", type=int, default=3)
    parser.add_argument("--limit", type=int, default=0, help="use only the first N sites; 0 means all")
    parser.add_argument("--proxy-port", type=int, default=9050)
    parser.add_argument("--control-port", type=int, default=9052)
    parser.add_argument("--tunnel-port", type=int, default=9051)
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--mode", type=int, default=0, choices=(0, 1, 2))
    parser.add_argument("--out", default="data/traces/mode0")
    parser.add_argument("--backend", choices=("auto", "tshark", "scapy"), default="auto")
    args = parser.parse_args()
    if args.limit == 0:
        args.limit = None
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
