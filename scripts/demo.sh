#!/usr/bin/env bash
# Start the relay, the client, a live tshark capture, and the dashboard.
# Ctrl+C stops all four. See DEMO.md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
IFACE="${IFACE:-lo}"
mkdir -p var

port_busy() {
  python3 - "$1" << 'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.2)
code = s.connect_ex(("127.0.0.1", int(sys.argv[1])))
s.close()
sys.exit(0 if code == 0 else 1)
PY
}

for port in 9050 9051 9052 8080; do
  if port_busy "$port"; then
    echo "127.0.0.1:${port} is already in use. Stop the other CipherPeek processes, then run this again." >&2
    exit 1
  fi
done

pids=()
stopped=0
cleanup() {
  if [[ "$stopped" == 1 ]]; then
    return
  fi
  stopped=1
  echo
  echo "stopping demo processes"
  for pid in "${pids[@]}"; do
    kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 0.4
  for pid in "${pids[@]}"; do
    kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

# Own process group per service, so cleanup can take tshark down with live_capture.
set -m

echo "starting relay"
python3 -m proxy.relay --listen 127.0.0.1:9051 --mode 0 >var/relay.log 2>&1 &
pids+=($!)

python3 - << 'PY'
import socket, sys, time
for _ in range(50):
    s = socket.socket()
    s.settimeout(0.2)
    try:
        s.connect(("127.0.0.1", 9051))
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
    finally:
        s.close()
sys.exit("relay did not listen on 9051. see var/relay.log")
PY

echo "starting client"
python3 -m proxy.client --listen 127.0.0.1:9050 --relay 127.0.0.1:9051 --control 127.0.0.1:9052 --mode 0 >var/client.log 2>&1 &
pids+=($!)

python3 - << 'PY'
import json, sys, time, urllib.request
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9052/health", timeout=0.5) as resp:
            if json.load(resp).get("tunnel"):
                sys.exit(0)
    except Exception:
        time.sleep(0.2)
sys.exit("tunnel did not come up. see var/relay.log and var/client.log")
PY

echo "starting tshark on ${IFACE} (port 9051)"
python3 -m collector.live_capture --iface "$IFACE" --tunnel-port 9051 --out var/live_packets.csv >var/sniff.log 2>&1 &
pids+=($!)

ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if ! kill -0 "${pids[2]}" 2>/dev/null; then
    echo "live capture exited. var/sniff.log:" >&2
    cat var/sniff.log >&2 || true
    exit 1
  fi
  if [[ -f var/live_packets.csv ]]; then
    ready=1
    break
  fi
  sleep 0.25
done
if [[ "$ready" != 1 ]]; then
  echo "tshark did not open var/live_packets.csv. var/sniff.log:" >&2
  cat var/sniff.log >&2 || true
  exit 1
fi

echo "starting dashboard"
python3 -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080 >var/dashboard.log 2>&1 &
pids+=($!)

python3 - << 'PY'
import sys, time, urllib.request
for _ in range(40):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/", timeout=0.5) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.25)
sys.exit("dashboard did not answer. see var/dashboard.log")
PY

echo
echo "CipherPeek is up."
echo "  page    http://127.0.0.1:8080"
echo "  visit   scripts/visit.sh example.com"
echo "  iface   ${IFACE}   (set IFACE=eth0 only if the relay is not on 127.0.0.1)"
echo "Ctrl+C stops the relay, the client, tshark, and the dashboard."
echo

while true; do
  for pid in "${pids[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "a demo process exited (pid ${pid}). logs are in var/." >&2
      exit 1
    fi
  done
  sleep 1
done
