"""Collect tunnel traces on a veth, one visit per site per round.

The relay lives in a network namespace. The client proxy stays on the
host and dials the relay across ``veth-host``. tshark on that interface,
snaplen 96, keeps ``frame.time_epoch``, the two IP addresses, and
``frame.len``. Direction is +1 when the packet's source is the client
proxy's veth address, and -1 when the packet is going to that address.
Length is the on-wire length, not the 96 captured bytes.

This is not a Docker bridge and not a Wi-Fi hotspot. The browser and the
proxy are on the same machine. Only the tunnel crosses the veth, and the
BPF filter is ``tcp port 9051``, so the relay's exit connections are not
in the trace.

Run ``scripts/veth_up.sh`` first. Rounds are independent passes over the
site list. A later eval holds out whole rounds.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

from collector.capture import browse, save_trace, site_url

CLIENT_IP = "10.88.0.1"
RELAY_IP = "10.88.0.2"
IFACE = "veth-host"
TUNNEL_PORT = 9051
PROXY_PORT = 9050
NS = "cp-relay"
MIN_PACKETS = 30


def tshark_command(iface: str, port: int) -> list[str]:
    cmd = [
        "tshark",
        "-i",
        iface,
        "-s",
        "96",
        "-n",
        "-l",
        "-f",
        f"tcp port {port}",
        "-T",
        "fields",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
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


def parse_fields(text: str, client_ip: str) -> list[tuple[float, int, int]]:
    """Rows are ``(ts, direction, length)``. Length is ``frame.len``."""

    rows: list[tuple[float, int, int]] = []
    for line in text.splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 4 or not parts[0]:
            continue
        try:
            ts = float(parts[0])
            src = parts[1]
            dst = parts[2]
            length = int(float(parts[3]))
        except ValueError:
            continue
        if src == client_ip:
            direction = 1
        elif dst == client_ip:
            direction = -1
        else:
            continue
        rows.append((ts, direction, length))
    rows.sort()
    return rows


def _wait_until_capturing(proc: subprocess.Popen[str], stderr: list[str]) -> bool:
    deadline = time.time() + 6
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        blob = "".join(stderr).lower()
        if "permission" in blob or "don't have permission" in blob:
            return False
        if "capturing" in blob:
            time.sleep(0.2)
            return True
        time.sleep(0.1)
    return proc.poll() is None


def capture_visit(url: str, iface: str, client_ip: str, tunnel_port: int, proxy_port: int) -> list[tuple[float, int, int]]:
    """Browse ``url`` through the proxy while tshark records the veth."""

    if shutil.which("tshark") is None:
        raise RuntimeError("tshark is not installed")
    proc = subprocess.Popen(
        tshark_command(iface, tunnel_port),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stderr: list[str] = []

    def _read_err() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            stderr.append(line)

    import threading

    thread = threading.Thread(target=_read_err, daemon=True)
    thread.start()
    try:
        if not _wait_until_capturing(proc, stderr):
            raise RuntimeError("tshark did not start: " + "".join(stderr))
        asyncio.run(browse(url, proxy_port))
        time.sleep(0.4)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
    assert proc.stdout is not None
    text = proc.stdout.read()
    thread.join(timeout=1)
    return parse_fields(text, client_ip)


def load_sites(path: Path, only: list[str] | None) -> list[str]:
    sites = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host, _url = site_url(line)
        if only and host not in only:
            continue
        sites.append(line)
    if not sites:
        raise SystemExit(f"no sites selected from {path}")
    return sites


def _ensure_relay_cert(root: Path, relay_ip: str) -> None:
    """The client checks the relay IP. localhost-only certs fail that check."""

    from proxy.certs import ensure_certs

    cert = root / "certs" / "relay.crt"
    if cert.exists():
        inspected = subprocess.run(
            ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"],
            capture_output=True,
            text=True,
            check=False,
        )
        if relay_ip in (inspected.stdout or ""):
            return
    ensure_certs(root / "certs", extra_sans=[f"IP:{relay_ip}"], force=True)


def _start_relay(root: Path, relay_ip: str, port: int, ns: str, log_path: Path) -> subprocess.Popen[str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("w", encoding="utf-8")
    return subprocess.Popen(
        [
            "sudo",
            "-n",
            "ip",
            "netns",
            "exec",
            ns,
            sys.executable,
            "-m",
            "proxy.relay",
            "--listen",
            f"{relay_ip}:{port}",
            "--mode",
            "0",
        ],
        cwd=root,
        stdout=handle,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _start_client(root: Path, relay_ip: str, relay_port: int, proxy_port: int, log_path: Path) -> subprocess.Popen[str]:
    handle = log_path.open("w", encoding="utf-8")
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "proxy.client",
            "--listen",
            f"127.0.0.1:{proxy_port}",
            "--relay",
            f"{relay_ip}:{relay_port}",
            "--control",
            "127.0.0.1:9052",
            "--mode",
            "0",
        ],
        cwd=root,
        stdout=handle,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _wait_health() -> None:
    import urllib.request

    deadline = time.time() + 20
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:9052/health", timeout=0.5) as resp:
                if json.load(resp).get("tunnel"):
                    return
        except Exception as exc:
            last = str(exc)
        time.sleep(0.3)
    raise SystemExit(f"tunnel did not come up ({last}). see var/veth_relay.log and var/veth_client.log")


def _stop(proc: subprocess.Popen[str] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()


def run(args: argparse.Namespace) -> None:
    root = Path(args.root).resolve()
    out = Path(args.out)
    sites = load_sites(Path(args.sites), args.sites_only)
    iface = args.iface
    print(
        f"veth rounds={args.rounds} sites={len(sites)} iface={iface} "
        f"client_ip={args.client_ip} snaplen=96 min_packets={MIN_PACKETS}",
        flush=True,
    )
    relay = client = None
    try:
        _ensure_relay_cert(root, args.relay_ip)
        relay = _start_relay(root, args.relay_ip, args.tunnel_port, args.ns, root / "var" / "veth_relay.log")
        time.sleep(0.8)
        client = _start_client(root, args.relay_ip, args.tunnel_port, args.proxy_port, root / "var" / "veth_client.log")
        _wait_health()
        print("tunnel up", flush=True)
        for round_id in range(args.round_start, args.round_start + args.rounds):
            for line in sites:
                host, url = site_url(line)
                prefix = f"round {round_id} {host}"
                try:
                    rows = capture_visit(url, iface, args.client_ip, args.tunnel_port, args.proxy_port)
                except Exception as exc:
                    print(f"{prefix} FAILED {exc}", flush=True)
                    continue
                lengths = [row[2] for row in rows]
                if len(rows) < MIN_PACKETS:
                    print(f"{prefix} SHORT {len(rows)} packets", flush=True)
                    continue
                meta = {
                    "label": host,
                    "url": url,
                    "round": round_id,
                    "iface": iface,
                    "client_ip": args.client_ip,
                    "snaplen": 96,
                    "n_packets": len(rows),
                    "max_length": max(lengths),
                    "bytes": int(sum(lengths)),
                    "capture": "veth tcp port 9051, direction from client IP, frame.len",
                }
                path = save_trace(out / f"round{round_id:02d}" / host, 0, rows, meta)
                print(
                    f"{prefix} {len(rows)} packets max {max(lengths)} bytes {sum(lengths)} -> {path}",
                    flush=True,
                )
    finally:
        _stop(client)
        _stop(relay)



LINUX_ONLY_HELP = (
    "veth round evaluation requires Linux network namespaces (ip netns / ethtool) "
    "and is not available on {system}. Use the dashboard replay demo, or run this on Linux/WSL."
)


def require_linux() -> None:
    """Exit early on macOS and other non-Linux systems, before any netns command."""

    if not sys.platform.startswith("linux"):
        raise SystemExit(LINUX_ONLY_HELP.format(system=sys.platform))


def main() -> None:
    require_linux()
    parser = argparse.ArgumentParser(description="Collect veth tunnel rounds")
    parser.add_argument("--root", default=".")
    parser.add_argument("--sites", default="collector/sites.txt")
    parser.add_argument("--sites-only", nargs="*", default=None, help="hostnames to keep")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--round-start", type=int, default=0)
    parser.add_argument("--out", default="data/traces/veth")
    parser.add_argument("--iface", default=IFACE)
    parser.add_argument("--client-ip", default=CLIENT_IP)
    parser.add_argument("--relay-ip", default=RELAY_IP)
    parser.add_argument("--tunnel-port", type=int, default=TUNNEL_PORT)
    parser.add_argument("--proxy-port", type=int, default=PROXY_PORT)
    parser.add_argument("--ns", default=NS)
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
