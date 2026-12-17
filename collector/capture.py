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

On macOS there is no setcap. Install Wireshark (brew install --cask wireshark),
which installs the ChmodBPF helper so members of the access_bpf group can
capture, then log out and back in. Loopback is lo0 on macOS, not lo.
"""


class CaptureError(RuntimeError):
    """The sniffer did not produce a usable capture."""


def load_sites(path: Path, limit: int | None) -> list[str]:
    """Return site lines with comments removed."""

    sites = []
    for line in path.read_text(encoding="utf-8").splitlines():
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
    last_error = "no response"
    for _ in range(5):
        req = urllib.request.Request(
            f"http://127.0.0.1:{control_port}/mode",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                json.load(resp)
            return
        except urllib.error.HTTPError as exc:
            last_error = exc.read().decode(errors="replace")
        except urllib.error.URLError as exc:
            last_error = str(exc)
    raise SystemExit(f"proxy refused mode {mode}: {last_error}")


def tshark_command(iface: str, tunnel_port: int) -> list[str]:
    """The field list the training CSVs and the live capture both use.

    ``stdbuf`` is prepended when it exists so "Capturing on ..." and packet
    lines are not stuck in a block buffer when stderr/stdout is a pipe.
    """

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
    if shutil.which("stdbuf"):
        return ["stdbuf", "-oL", "-eL", *cmd]
    return cmd


def visit_done(directory: Path, visit: int, min_packets: int = 5) -> bool:
    """True when this visit already has a usable CSV, so a rerun can skip it.

    A header-only file, or a handful of packets from a crashed browser, is
    not done. The next run overwrites it.
    """

    path = directory / f"{visit:03d}.csv"
    if not path.exists():
        return False
    rows = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("ts"):
            rows += 1
            if rows >= min_packets:
                return True
    return False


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
    cmd = tshark_command(iface, tunnel_port)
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
    many lab VMs refuses to start otherwise. The flag is accepted on macOS
    too, where it is not needed. This browser is a collector,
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
    with csv_path.open("w", encoding="utf-8") as handle:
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
    (directory / f"{stem}.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return csv_path


def _clock(seconds: float) -> str:
    whole = int(seconds)
    return f"{whole // 60}m{whole % 60:02d}s"


async def run(args: argparse.Namespace) -> None:
    if args.tunnel_port == args.proxy_port:
        raise SystemExit("tunnel port and proxy port are the same. Capture the TLS port, not 9050.")
    if args.lab and args.iface.lower() in {"lo", "loopback", "any"}:
        raise SystemExit(LAB_HELP)
    check_proxy(args.control_port, args.mode)
    sites = load_sites(Path(args.sites), args.limit)
    out = Path(args.out)
    total = len(sites) * args.visits
    print(
        f"collecting {len(sites)} sites x {args.visits} visits = {total} "
        f"iface={args.iface} out={out} (existing visits with >={MIN_PACKETS} packets are skipped)",
        flush=True,
    )
    failures: list[str] = []
    saved = 0
    skipped = 0
    index = 0
    started = asyncio.get_running_loop().time()
    for line in sites:
        host, url = site_url(line)
        for visit in range(args.visits):
            index += 1
            prefix = f"[{index}/{total}] {host} visit {visit + 1}/{args.visits}"
            if visit_done(out / host, visit, MIN_PACKETS):
                skipped += 1
                print(f"{prefix} skip (already captured) | {_clock(asyncio.get_running_loop().time() - started)}", flush=True)
                continue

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
                log.error("%s failed: %s", prefix, exc)
                failures.append(f"{host} visit {visit}: {exc}")
                print(f"{prefix} FAILED {exc}", flush=True)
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
                "lab": bool(args.lab),
            }
            path = save_trace(out / host, visit, rows, meta)
            saved += 1
            print(
                f"{prefix} {len(rows)} packets -> {path} | saved {saved} skipped {skipped} "
                f"failed {len(failures)} | {_clock(asyncio.get_running_loop().time() - started)}",
                flush=True,
            )
    print(f"done: saved {saved}, skipped {skipped}, failed {len(failures)}, under {out}", flush=True)
    if failures:
        print("failed visits:", flush=True)
        for item in failures:
            print(f"  {item}", flush=True)


LAB_HELP = """
--lab refuses lo, loopback, and any.

The tunnel packets show up on a NIC only when the client is not talking to
127.0.0.1. Bind the relay to the lab address and point the client at it:

    python -m proxy.relay --listen 0.0.0.0:9051
    python -m proxy.client --relay <lab-ip>:9051

The certificate must name that address. Delete certs/ and regenerate:

    python scripts/gen_certs.py --force --san IP:<lab-ip>

Find the NIC that carries that flow (not the one that merely reaches the internet):

    ip route get <lab-ip>
    dumpcap -D

Then, with the relay and client already up:

    python -m collector.capture --lab --iface eth0

Traces land in data/traces/lab. Train that directory on its own.
Do not mix it with a loopback collection: packet sizes differ.

Same laptop, relay still on 127.0.0.1: the tunnel is on lo even on lab
Wi-Fi. Recollect there with --iface lo --out data/traces/lab so the set
stays separate, and expect the timing to change because the exit path changed.
"""

MIN_PACKETS = 5


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Collect tunnel traces with Chromium and tshark")
    parser.add_argument("--sites", default="collector/sites.txt")
    parser.add_argument("--visits", type=int, default=30, help="visits per site (default 30)")
    parser.add_argument("--limit", type=int, default=0, help="use only the first N sites; 0 means all")
    parser.add_argument("--proxy-port", type=int, default=9050)
    parser.add_argument("--control-port", type=int, default=9052)
    parser.add_argument("--tunnel-port", type=int, default=9051)
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--mode", type=int, default=0, choices=(0, 1, 2))
    parser.add_argument("--out", default=None, help="default data/traces/mode0, or data/traces/lab with --lab")
    parser.add_argument("--backend", choices=("auto", "tshark", "scapy"), default="auto")
    parser.add_argument(
        "--lab",
        action="store_true",
        help="capture on a real NIC into data/traces/lab; refuses lo",
    )
    args = parser.parse_args()
    if args.limit == 0:
        args.limit = None
    if args.out is None:
        args.out = "data/traces/lab" if args.lab else "data/traces/mode0"
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
