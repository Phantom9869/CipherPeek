"""Turn a hotspot capture into the trace the classifier already consumes.

The demo capture point is a Windows Mobile Hotspot adapter. The
teammate's Mac joins that hotspot and browses. dumpcap/Npcap on the
Windows host records Ethernet frames (pcapng). Analysis runs in WSL2,
which reads the file from ``/mnt/c/...``. This module does not sniff
radio and it does not need the client to be any particular OS. It only
needs that device's IP and/or MAC on the hotspot.

Direction matches the existing traces:

- ``+1`` the frame came from the client (client toward the network)
- ``-1`` the frame was going to the client

``length`` is the on-wire frame length (tshark ``frame.len``), including
headers. A snaplen of 96 still keeps that original length in the file
header. A model trained on loopback tunnel traces will not match these
lengths. Retrain on captures from this hotspot.

The defense block is an offline simulation of the CipherPeek tunnel
defenses on those lengths. It is not a live morph of the Mac's traffic.
The proxy only shapes bytes that go through it.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import urllib.error
import urllib.request
from pathlib import Path

import numpy as np

from collector.pcap_parse import (
    CaptureParseError,
    Packet,
    _canon_ip,
    _canon_mac,
    load_capture,
    write_pcapng,
)

# Synthetic stand-in for the Windows demo. The gateway address Windows
# Mobile Hotspot usually hands out is 192.168.137.1; the client is .42.
# These frames were not captured from a Mac.
DEMO_CLIENT_IP = "192.168.137.42"
DEMO_CLIENT_MAC = "02:11:22:33:44:55"
DEMO_OTHER_IP = "192.168.137.43"
DEMO_OTHER_MAC = "02:11:22:33:44:66"
DEMO_HOST_MAC = "02:00:00:00:00:01"
DEMO_WEB_IP = "93.184.216.34"
DEMO_BASE_TS = 1_700_000_000.0
SAMPLE_PCAP = Path("data/samples/hotspot_one_client.pcapng")

MODEL_NOTE = (
    "This prediction is whatever closed-world model is in the model file, "
    "applied to on-wire frame lengths. The model shipped with CipherPeek was "
    "trained on loopback tunnel traces, not on a Windows hotspot. The label "
    "is one of those trained sites even when the traffic is none of them. "
    "Retrain on captures from this hotspot before treating a label as a result."
)

DEFENSE_NOTE = (
    "Modes 1 and 2 are an offline simulation of the CipherPeek tunnel defenses "
    "on these lengths, scored by the same model without retraining (zero-shot). "
    "They are not a live morph of the device's traffic. The defense only shapes "
    "bytes that pass through the CipherPeek proxy. A retrained attacker is a "
    "different measurement; see RESULTS.md."
)


def normalize_ip(value: str) -> str:
    """Return a canonical IP string, or raise ValueError."""

    import ipaddress

    canon = _canon_ip(value)
    if canon is None:
        raise ValueError(f"not an IP address: {value}")
    try:
        ipaddress.ip_address(canon)
    except ValueError as exc:
        raise ValueError(f"not an IP address: {value}") from exc
    return canon


def normalize_mac(value: str) -> str:
    """Accept ``aa:bb:cc:dd:ee:ff``, dashes, or 12 hex digits."""

    mac = _canon_mac(value, strict=True)
    if mac is None:
        raise ValueError(f"not a MAC address: {value}")
    return mac


def select_client(
    packets: list[Packet],
    client_ip: str | None = None,
    client_mac: str | None = None,
) -> tuple[list[tuple[float, int, int]], int]:
    """Keep one device. Return ``(rows, dropped)``.

    Rows are ``(timestamp, direction, length)`` sorted by time. Direction
    +1 is from the client, -1 is to the client.

    With both an IP and a MAC, a frame is kept only when that same end of
    the frame matches both. A shared hotspot IP with a different MAC, or
    the client's MAC with a different IP, is dropped. With only one of
    the two, that identifier is enough.
    """

    if client_ip is None and client_mac is None:
        raise ValueError("pass a client IP, a client MAC, or both")
    ip = normalize_ip(client_ip) if client_ip else None
    mac = normalize_mac(client_mac) if client_mac else None
    rows: list[tuple[float, int, int]] = []
    dropped = 0
    for packet in packets:
        from_client = _endpoint(packet.src_ip, packet.src_mac, ip, mac)
        to_client = _endpoint(packet.dst_ip, packet.dst_mac, ip, mac)
        if from_client and not to_client:
            rows.append((packet.ts, 1, packet.length))
        elif to_client and not from_client:
            rows.append((packet.ts, -1, packet.length))
        else:
            dropped += 1
    rows.sort()
    return rows, dropped


def _endpoint(ip: str | None, mac: str | None, client_ip: str | None, client_mac: str | None) -> bool:
    if client_ip is not None and ip != client_ip:
        return False
    if client_mac is not None and mac != client_mac:
        return False
    return True


def write_trace(path: Path | str, rows: list[tuple[float, int, int]], meta: dict) -> Path:
    """Write ``ts,direction,length`` plus a sidecar ``.meta.json``."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        handle.write("ts,direction,length\n")
        for ts, direction, length in rows:
            handle.write(f"{ts:.6f},{int(direction)},{int(length)}\n")
    path.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return path


def windows_dumpcap_command(
    iface: str,
    out: str,
    client_ip: str | None = None,
    client_mac: str | None = None,
) -> str:
    """A cmd.exe dumpcap line for the Mobile Hotspot adapter.

    ``-s 96`` is the snaplen. The original frame length stays in the
    pcapng header; ingest uses that, not the truncated bytes.
    """

    parts: list[str] = []
    if client_ip:
        parts.append(f"host {normalize_ip(client_ip)}")
    if client_mac:
        parts.append(f"ether host {normalize_mac(client_mac)}")
    command = f'dumpcap -i "{iface}" -s 96 -w "{out}"'
    if parts:
        command += f' -f "{" or ".join(parts)}"'
    return command


def missing_capture_message(path: Path) -> str:
    """Point a WSL2 user at ``/mnt/<drive>/...`` when they passed ``C:\\...``."""

    text = str(path)
    if len(text) >= 2 and text[1] == ":":
        drive = text[0].lower()
        rest = text[2:].lstrip("\\/").replace("\\", "/")
        return (
            f"{path} is a Windows path. Under WSL2 open the same file as "
            f"/mnt/{drive}/{rest}"
        )
    return f"no such capture: {path}"


def predict_trace(
    rows: list[tuple[float, int, int]],
    model_path: Path | str,
) -> dict[str, object]:
    """Score the raw trace and the offline mode 0/1/2 simulations."""

    from eval.defense_aware import simulate_visit
    from eval.overhead import overhead_from_traces
    from models.infer_live import classify_window, load_model
    from proxy.defenses import template_pool

    bundle = load_model(model_path)
    if not rows:
        return {"prediction": [], "defense": [], "model_note": MODEL_NOTE, "defense_note": DEFENSE_NOTE}
    ts = np.array([row[0] for row in rows], dtype=np.float64)
    direction = np.array([row[1] for row in rows], dtype=np.int8)
    length = np.array([row[2] for row in rows], dtype=np.int32)
    names = {0: "passthrough", 1: "naive_padding", 2: "chameleon"}
    templates = template_pool()
    defense: list[dict[str, object]] = []
    for mode in (0, 1, 2):
        sim_ts, sim_dir, sim_len = simulate_visit(
            ts, direction, length, mode, seed=0, templates=templates
        )
        overhead = overhead_from_traces(ts, length, sim_ts, sim_len)
        defense.append(
            {
                "mode": mode,
                "name": names[mode],
                "packets": int(sim_ts.size),
                "top": classify_window(bundle, sim_ts, sim_dir, sim_len, k=3),
                "bandwidth_overhead": overhead["bandwidth_overhead"],
                "time_overhead": overhead["time_overhead"],
            }
        )
    return {
        "prediction": defense[0]["top"],
        "defense": defense,
        "model_note": MODEL_NOTE,
        "defense_note": DEFENSE_NOTE,
    }


def ingest(
    pcap: Path | str,
    out: Path | str,
    client_ip: str | None = None,
    client_mac: str | None = None,
    backend: str = "auto",
    model: Path | str | None = None,
    predict: bool = True,
) -> dict[str, object]:
    """Filter one device, write the trace, and optionally score it."""

    pcap_path = Path(pcap)
    if not pcap_path.is_file():
        raise CaptureParseError(missing_capture_message(pcap_path))
    packets, used = load_capture(pcap_path, backend=backend)
    rows, dropped = select_client(packets, client_ip, client_mac)
    meta = {
        "pcap": str(pcap_path),
        "backend": used,
        "client_ip": client_ip,
        "client_mac": client_mac,
        "kept": len(rows),
        "dropped": dropped,
        "length": "on-wire frame length (tshark frame.len / pcap orig_len)",
        "direction": "+1 from the client, -1 to the client",
        "note": MODEL_NOTE,
    }
    trace = write_trace(out, rows, meta)
    report: dict[str, object] = {
        "trace": str(trace),
        "backend": used,
        "client_ip": client_ip,
        "client_mac": client_mac,
        "kept": len(rows),
        "dropped": dropped,
        "model_note": MODEL_NOTE,
    }
    if predict:
        if model is None:
            raise ValueError("predict requires a model path")
        model_path = Path(model)
        if not model_path.is_file():
            report["prediction_error"] = f"model file not found: {model_path}"
        else:
            report.update(predict_trace(rows, model_path))
    return report


def demo_frames() -> list[tuple[float, int, bytes]]:
    """Synthetic Ethernet frames: one client, one distractor, one short snaplen."""

    base = DEMO_BASE_TS
    web = DEMO_WEB_IP
    spec = [
        (base, DEMO_CLIENT_MAC, DEMO_HOST_MAC, DEMO_CLIENT_IP, web, 120, 120),
        (base + 0.125, DEMO_HOST_MAC, DEMO_CLIENT_MAC, web, DEMO_CLIENT_IP, 400, 400),
        (base + 0.25, DEMO_OTHER_MAC, DEMO_HOST_MAC, DEMO_OTHER_IP, web, 200, 200),
        (base + 0.5, DEMO_CLIENT_MAC, DEMO_HOST_MAC, DEMO_CLIENT_IP, web, 1500, 96),
        (base + 0.75, DEMO_HOST_MAC, DEMO_CLIENT_MAC, web, DEMO_CLIENT_IP, 80, 80),
        (base + 1.0, DEMO_CLIENT_MAC, DEMO_HOST_MAC, "192.168.137.99", web, 100, 100),
    ]
    frames: list[tuple[float, int, bytes]] = []
    for ts, src_mac, dst_mac, src_ip, dst_ip, orig, cap in spec:
        full = _ethernet_ipv4(src_mac, dst_mac, src_ip, dst_ip, orig)
        frames.append((ts, orig, full[:cap]))
    return frames


def demo_client_rows() -> list[tuple[float, int, int]]:
    """Rows for ``DEMO_CLIENT_IP`` and ``DEMO_CLIENT_MAC`` together."""

    base = DEMO_BASE_TS
    return [
        (base, 1, 120),
        (base + 0.125, -1, 400),
        (base + 0.5, 1, 1500),
        (base + 0.75, -1, 80),
    ]


def build_demo_capture(path: Path | str) -> Path:
    """Write the committed sample: nanosecond pcapng, hotspot-style interface name."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_pcapng(
        path,
        demo_frames(),
        tsresol=9,
        if_name="Local Area Connection* 12",
        if_desc="Mobile Hotspot",
    )
    return path


def _ethernet_ipv4(src_mac: str, dst_mac: str, src_ip: str, dst_ip: str, frame_len: int) -> bytes:
    if frame_len < 34:
        raise ValueError("frame_len must cover Ethernet and IPv4 headers")
    payload_len = frame_len - 34
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + payload_len,
        0,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    frame = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + b"\x08\x00" + ip + (b"\x00" * payload_len)
    if len(frame) != frame_len:
        raise RuntimeError("ethernet builder length mismatch")
    return frame


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(part, 16) for part in normalize_mac(mac).split(":"))


def push_replay(rows: list[tuple[float, int, int]], dashboard: str) -> None:
    """Ask the dashboard to play ``rows`` into the top-5 race.

    The one-shot JSON prediction is unchanged. If the page is down, say how
    to score the file without the race.
    """

    payload = json.dumps({"rows": [[ts, direction, length] for ts, direction, length in rows]}).encode()
    request = urllib.request.Request(
        dashboard.rstrip("/") + "/api/replay",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = json.load(response)
    except urllib.error.URLError as exc:
        raise SystemExit(
            f"dashboard replay failed ({exc}). "
            "Start bash scripts/demo.sh and open the page, or rerun without --replay. "
            "The trace CSV and the printed prediction are the fallback."
        ) from exc
    print(f"replaying {body.get('packets')} packets on {dashboard}", flush=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Filter a hotspot pcap/pcapng to one device and score the trace"
    )
    parser.add_argument("--pcap", help="pcap or pcapng path (under WSL2: /mnt/c/...)")
    parser.add_argument("--client-ip", help="hotspot IP of the device to keep")
    parser.add_argument("--client-mac", help="MAC of the device to keep")
    parser.add_argument("--out", default="var/hotspot_trace.csv")
    parser.add_argument("--model", default="models/artifacts/model.joblib")
    parser.add_argument("--backend", choices=("auto", "tshark", "builtin"), default="auto")
    parser.add_argument("--no-predict", action="store_true", help="write the trace and stop")
    parser.add_argument(
        "--replay",
        action="store_true",
        help="stream the trace to the dashboard top-5 race, packet by packet",
    )
    parser.add_argument(
        "--dashboard",
        default=None,
        help="dashboard base URL for --replay (default CIPHERPEEK_DASHBOARD or http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--suggest-iface",
        metavar="IFACE",
        help='print a Windows dumpcap command for this adapter (for example "Local Area Connection* 12") and exit',
    )
    args = parser.parse_args(argv)
    if args.suggest_iface:
        try:
            print(
                windows_dumpcap_command(
                    args.suggest_iface,
                    args.out if args.out.endswith(".pcapng") else "C:\\Users\\Public\\hotspot.pcapng",
                    args.client_ip,
                    args.client_mac,
                )
            )
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        return
    if not args.pcap:
        raise SystemExit("pass --pcap, or --suggest-iface to print a dumpcap command")
    if not args.client_ip and not args.client_mac:
        raise SystemExit("pass --client-ip, --client-mac, or both")
    try:
        report = ingest(
            args.pcap,
            args.out,
            client_ip=args.client_ip,
            client_mac=args.client_mac,
            backend=args.backend,
            model=args.model,
            predict=not args.no_predict,
        )
    except (CaptureParseError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(report, indent=2))
    if args.replay and int(report["kept"]) > 0:
        base = args.dashboard or os.environ.get("CIPHERPEEK_DASHBOARD", "http://127.0.0.1:8080")
        from features.extract import load_trace

        ts, direction, length = load_trace(args.out)
        rows = [(float(a), int(b), int(c)) for a, b, c in zip(ts, direction, length)]
        push_replay(rows, base)
    if report.get("prediction_error"):
        raise SystemExit(1)
    if int(report["kept"]) == 0:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
