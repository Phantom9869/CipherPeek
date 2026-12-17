"""Append a live tshark capture of the tunnel to one CSV.

The file has the same columns as a training trace: ``ts,direction,length``,
and ``length`` is tshark's ``frame.len``. The dashboard scores this file,
one visit at a time. It does not score ``var/live_trace.csv``, which is the
proxy's frame log (a different series, useful only for debugging padding).

    python -m collector.live_capture --iface lo --out var/live_packets.csv

Ctrl+C stops tshark. ``scripts/demo.sh`` starts this process and tears it down.
"""

from __future__ import annotations

import argparse
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from collector.capture import PERMISSION_HELP, parse_tshark, tshark_command


def stream(iface: str, tunnel_port: int, out: Path) -> None:
    """Run until the process is signalled. Raises SystemExit if tshark cannot start."""

    if shutil.which("tshark") is None:
        raise SystemExit("tshark is not installed." + PERMISSION_HELP)
    cmd = tshark_command(iface, tunnel_port)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    errors: list[str] = []

    def _stderr() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            errors.append(line)
            sys.stderr.write(line)
            sys.stderr.flush()

    threading.Thread(target=_stderr, daemon=True).start()

    def _stop(_signum: int, _frame: object) -> None:
        proc.terminate()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    deadline = time.time() + 4
    while time.time() < deadline:
        if proc.poll() is not None:
            time.sleep(0.2)
            raise SystemExit("".join(errors) + PERMISSION_HELP)
        blob = "".join(errors).lower()
        if "permission" in blob or "don't have permission" in blob:
            proc.terminate()
            raise SystemExit("".join(errors) + PERMISSION_HELP)
        if "capturing" in blob:
            break
        time.sleep(0.1)
    if proc.poll() is not None:
        raise SystemExit("".join(errors) + PERMISSION_HELP)

    out.parent.mkdir(parents=True, exist_ok=True)
    assert proc.stdout is not None
    try:
        with out.open("w", buffering=1, encoding="utf-8") as handle:
            handle.write("ts,direction,length\n")
            for line in proc.stdout:
                for ts, direction, length in parse_tshark(line, tunnel_port):
                    handle.write(f"{ts:.6f},{direction},{length}\n")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream tunnel packets to a CSV")
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--tunnel-port", type=int, default=9051)
    parser.add_argument("--out", default="var/live_packets.csv")
    args = parser.parse_args()
    try:
        stream(args.iface, args.tunnel_port, Path(args.out))
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
