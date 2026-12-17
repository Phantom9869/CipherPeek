#!/usr/bin/env bash
# Start the relay, the client, a live tshark capture, and the dashboard.
# Ctrl+C stops all four. See PRESENTING.md for the stage order.
#
# Defaults match a single laptop with the relay on 127.0.0.1. Override
# them when a port or the interface is different on your machine:
#   CIPHERPEEK_BIND, CIPHERPEEK_PROXY_BIND, CIPHERPEEK_PROXY_PORT, CIPHERPEEK_RELAY_PORT,
#   CIPHERPEEK_CONTROL_PORT, CIPHERPEEK_DASHBOARD_HOST, CIPHERPEEK_DASHBOARD_PORT,
#   IFACE, PYTHON
#
# CIPHERPEEK_BIND sets the bind address for the relay, the client proxy, and
# the control port (default 127.0.0.1). CIPHERPEEK_PROXY_BIND overrides it for
# the browser proxy (9050) only, so the two-laptop demo can expose just that
# port. Anything other than loopback prints a loud open-proxy warning.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

BIND="${CIPHERPEEK_BIND:-127.0.0.1}"
PROXY_BIND="${CIPHERPEEK_PROXY_BIND:-$BIND}"
PROXY_PORT="${CIPHERPEEK_PROXY_PORT:-9050}"
RELAY_PORT="${CIPHERPEEK_RELAY_PORT:-9051}"
CONTROL_PORT="${CIPHERPEEK_CONTROL_PORT:-9052}"
DASH_HOST="${CIPHERPEEK_DASHBOARD_HOST:-127.0.0.1}"
DASH_PORT="${CIPHERPEEK_DASHBOARD_PORT:-8080}"
OS="$(uname -s)"
# Loopback is "lo" on Linux and "lo0" on macOS. An explicit IFACE always wins.
if [[ -z "${IFACE:-}" ]]; then
  if [[ "$OS" == "Darwin" ]]; then
    IFACE="lo0"
  else
    IFACE="lo"
  fi
fi

# Health checks dial a real address. 0.0.0.0 is only a bind address.
check_host() {
  if [[ "$1" == "0.0.0.0" || "$1" == "::" ]]; then
    echo "127.0.0.1"
  else
    echo "$1"
  fi
}
RELAY_CHECK="$(check_host "$BIND")"
PROXY_CHECK="$(check_host "$PROXY_BIND")"
DASH_CHECK="$(check_host "$DASH_HOST")"

export CIPHERPEEK_CONTROL="${BIND}:${CONTROL_PORT}"
export CIPHERPEEK_PROXY="${PROXY_PORT}"
export CIPHERPEEK_DASHBOARD="http://${DASH_CHECK}:${DASH_PORT}"

mkdir -p var
cat > var/demo.env << EOF
CIPHERPEEK_DASHBOARD=${CIPHERPEEK_DASHBOARD}
CIPHERPEEK_PROXY=${CIPHERPEEK_PROXY}
CIPHERPEEK_CONTROL=${CIPHERPEEK_CONTROL}
EOF

if ! "$PY" -c 'import fastapi, uvicorn, playwright' 2>/dev/null; then
  echo "Python dependencies are missing for ${PY}." >&2
  echo "From the repo root: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python -m playwright install chromium" >&2
  exit 1
fi

port_busy() {
  "$PY" - "$1" "$2" << 'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket()
s.settimeout(0.2)
code = s.connect_ex((host, port))
s.close()
sys.exit(0 if code == 0 else 1)
PY
}

for spec in "${PROXY_CHECK}:${PROXY_PORT}" "${RELAY_CHECK}:${RELAY_PORT}" "${RELAY_CHECK}:${CONTROL_PORT}" "${DASH_CHECK}:${DASH_PORT}"; do
  host="${spec%:*}"
  port="${spec##*:}"
  if port_busy "$host" "$port"; then
    echo "${host}:${port} is already in use. Stop the other CipherPeek processes, then run this again." >&2
    exit 1
  fi
done

# Git Bash / MSYS on Windows is not the supported path; the bash demo is for Linux, WSL2, and macOS.
case "$OS" in
  MINGW*|MSYS*|CYGWIN*)
    echo "note: ${OS} detected. The bash tunnel demo is supported on Linux, WSL2, and macOS."
    echo "      On Windows, run the dashboard replay demo in PowerShell (docs/WINDOWS.md), or use WSL2 (docs/LINUX.md)."
    ;;
esac

# Live capture needs tshark. Fail early with an install hint, not a cryptic log.
if ! command -v tshark >/dev/null 2>&1; then
  echo "tshark was not found. The live demo captures the tunnel with it." >&2
  if [[ "$OS" == "Darwin" ]]; then
    echo "On macOS install Wireshark (it includes tshark and the ChmodBPF helper):" >&2
    echo "    brew install --cask wireshark" >&2
    echo "Then open a new terminal so tshark is on PATH, or add /Applications/Wireshark.app/Contents/MacOS." >&2
  else
    echo "On Ubuntu or WSL2:  sudo apt install tshark" >&2
  fi
  echo "To watch the dashboard without tshark, use the replay demo instead (see README 'Install & run on your OS')." >&2
  exit 1
fi

if [[ "$OS" == "Darwin" ]]; then
  # macOS has no setcap. Loopback capture goes through /dev/bpf, which the
  # Wireshark installer's ChmodBPF helper opens to the access_bpf group.
  if [[ ! -r /dev/bpf0 ]]; then
    echo "note: /dev/bpf0 is not readable by this user. If tshark reports a permission error,"
    echo "      install Wireshark with 'brew install --cask wireshark' (ChmodBPF), then log out and back in."
  fi
fi

if [[ ! -f models/artifacts/model.joblib ]]; then
  echo "No model at models/artifacts/model.joblib. The page will come up, but the guess stays empty until you train."
fi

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

echo "starting relay on ${BIND}:${RELAY_PORT}"
"$PY" -m proxy.relay --listen "${BIND}:${RELAY_PORT}" --mode 0 >var/relay.log 2>&1 &
pids+=($!)

"$PY" - "$RELAY_CHECK" "$RELAY_PORT" << 'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
for _ in range(50):
    s = socket.socket()
    s.settimeout(0.2)
    try:
        s.connect((host, port))
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
    finally:
        s.close()
sys.exit(f"relay did not listen on {host}:{port}. see var/relay.log")
PY

echo "starting client on ${PROXY_BIND}:${PROXY_PORT}"
"$PY" -m proxy.client --listen "${PROXY_BIND}:${PROXY_PORT}" --relay "${BIND}:${RELAY_PORT}" --control "${BIND}:${CONTROL_PORT}" --mode 0 >var/client.log 2>&1 &
pids+=($!)

"$PY" - "$RELAY_CHECK" "$CONTROL_PORT" << 'PY'
import json, sys, time, urllib.request
host, port = sys.argv[1], sys.argv[2]
url = f"http://{host}:{port}/health"
for _ in range(50):
    try:
        with urllib.request.urlopen(url, timeout=0.5) as resp:
            if json.load(resp).get("tunnel"):
                sys.exit(0)
    except Exception:
        time.sleep(0.2)
sys.exit("tunnel did not come up. see var/relay.log and var/client.log")
PY

echo "starting tshark on ${IFACE} (port ${RELAY_PORT})"
"$PY" -m collector.live_capture --iface "$IFACE" --tunnel-port "$RELAY_PORT" --out var/live_packets.csv >var/sniff.log 2>&1 &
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

echo "starting dashboard on ${DASH_HOST}:${DASH_PORT}"
"$PY" -m uvicorn dashboard.app:app --host "$DASH_HOST" --port "$DASH_PORT" >var/dashboard.log 2>&1 &
pids+=($!)

"$PY" - "$DASH_CHECK" "$DASH_PORT" << 'PY'
import sys, time, urllib.request
host, port = sys.argv[1], sys.argv[2]
url = f"http://{host}:{port}/"
for _ in range(40):
    try:
        with urllib.request.urlopen(url, timeout=0.5) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.25)
sys.exit("dashboard did not answer. see var/dashboard.log")
PY

echo
echo "CipherPeek is up."
echo "  page    ${CIPHERPEEK_DASHBOARD}"
echo "  visit   scripts/visit.sh en.wikipedia.org"
echo "          (example.com only checks the tunnel; it is not one of the 15 trained sites)"
if [[ "$PROXY_BIND" != "127.0.0.1" && "$PROXY_BIND" != "localhost" && "$PROXY_BIND" != "::1" ]]; then
  echo "  proxy   ${PROXY_BIND}:${PROXY_PORT} is reachable beyond this machine (open proxy, no auth)."
  echo "          Use it only on a hotspot or cable with the two demo laptops. Stop the demo to close it."
fi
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
