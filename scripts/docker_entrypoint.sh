#!/usr/bin/env bash
# Container entrypoint: relay + client proxy + dashboard. No tshark.
#
# The replay demo does not need a live capture: the dashboard plays saved
# traces from memory (POST /api/replay). Live capture stays on the host.
#
# Inside the container, services bind to 0.0.0.0 so Docker's port forwarding
# can reach them. Who can connect from outside is decided by the publish
# address in docker-compose.yml (127.0.0.1 by default). The relay (9051) and
# the mode-control port (9052) are never published.
#
# Any arguments replace the default command, e.g.
#   docker compose run --rm cipherpeek python -m pytest -q
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -gt 0 ]]; then
  exec "$@"
fi

PY="${PYTHON:-python}"
BIND="${CIPHERPEEK_CONTAINER_BIND:-0.0.0.0}"
PROXY_PORT="${CIPHERPEEK_PROXY_PORT:-9050}"
RELAY_PORT="${CIPHERPEEK_RELAY_PORT:-9051}"
CONTROL_PORT="${CIPHERPEEK_CONTROL_PORT:-9052}"
DASH_PORT="${CIPHERPEEK_DASHBOARD_PORT:-8080}"

mkdir -p var certs
# The dashboard reaches the control port over the container's own loopback.
export CIPHERPEEK_CONTROL="127.0.0.1:${CONTROL_PORT}"
export CIPHERPEEK_PROXY="${PROXY_PORT}"

pids=()
stopped=0
cleanup() {
  if [[ "$stopped" == 1 ]]; then
    return
  fi
  stopped=1
  echo "stopping container processes"
  for pid in "${pids[@]}"; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

wait_for() {
  # wait_for URL name logfile
  "$PY" - "$1" "$2" "$3" <<'PY'
import sys, time, urllib.request
url, name, log = sys.argv[1:4]
for _ in range(60):
    try:
        with urllib.request.urlopen(url, timeout=0.5) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.25)
try:
    print(open(log, encoding="utf-8", errors="replace").read(), file=sys.stderr)
except OSError:
    pass
sys.exit(f"{name} did not come up at {url}")
PY
}

echo "starting relay on ${BIND}:${RELAY_PORT}"
"$PY" -m proxy.relay --listen "${BIND}:${RELAY_PORT}" --mode 0 >var/relay.log 2>&1 &
pids+=($!)

echo "starting client proxy on ${BIND}:${PROXY_PORT} (control stays on 127.0.0.1:${CONTROL_PORT})"
# The proxy binds 0.0.0.0 in here so Docker's port forward can reach it. The
# host publish address is the real boundary, and it is 127.0.0.1 by default.
CIPHERPEEK_SUPPRESS_EXPOSE_WARNING=1 "$PY" -m proxy.client --listen "${BIND}:${PROXY_PORT}" --relay "127.0.0.1:${RELAY_PORT}" \
  --control "127.0.0.1:${CONTROL_PORT}" --mode 0 >var/client.log 2>&1 &
pids+=($!)

wait_for "http://127.0.0.1:${CONTROL_PORT}/health" "tunnel" var/client.log

echo "starting dashboard on ${BIND}:${DASH_PORT}"
"$PY" -m uvicorn dashboard.app:app --host "$BIND" --port "$DASH_PORT" >var/dashboard.log 2>&1 &
pids+=($!)

wait_for "http://127.0.0.1:${DASH_PORT}/" "dashboard" var/dashboard.log

cat <<MSG

CipherPeek container is up.
  dashboard   http://127.0.0.1:${DASH_PORT}   (published on the host's 127.0.0.1 by default)
  proxy       port ${PROXY_PORT}              (published on the host's 127.0.0.1 by default)

Replay the synthetic sample into the equalizer (from the host):
  docker compose exec cipherpeek python -m collector.hotspot --pcap data/samples/hotspot_one_client.pcapng --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 --out var/hotspot_sample.csv --replay

No live tshark capture runs in this container. The Visit button needs the
host live demo (scripts/demo.sh). See docs/DOCKER.md.
MSG

while true; do
  for pid in "${pids[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "a container process exited (pid ${pid}). logs:" >&2
      cat var/relay.log var/client.log var/dashboard.log >&2 2>/dev/null || true
      exit 1
    fi
  done
  sleep 1
done
