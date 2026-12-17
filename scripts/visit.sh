#!/usr/bin/env bash
# Ask the dashboard to load one site through the proxy, then print the guess.
# scripts/demo.sh must already be running.
set -euo pipefail

cd "$(dirname "$0")/.."

# Prefer the repo venv, like scripts/demo.sh, so a Mac without a system
# "python3" on PATH still works once .venv exists.
if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY="python3"
fi
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "${PY} was not found. Create the venv first: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

site="${1:-example.com}"
if [[ -f var/demo.env ]]; then
  # shellcheck disable=SC1091
  source var/demo.env
fi
base="${CIPHERPEEK_DASHBOARD:-http://127.0.0.1:8080}"
case "$site" in
  example.com|http://example.com|https://example.com|https://example.com/|http://example.com/)
    echo "example.com checks the tunnel. It is not one of the 15 trained sites, so the guess cannot be example.com."
    ;;
esac
payload="$("$PY" -c 'import json,sys; print(json.dumps({"url": sys.argv[1]}))' "$site")"

echo "visiting ${site}"
curl -fsS -X POST "${base}/api/visit" \
  -H "Content-Type: application/json" \
  -d "$payload"
echo

last=""
for _ in $(seq 1 90); do
  body="$(curl -fsS "${base}/api/visit")"
  status="$("$PY" -c 'import json,sys; print(json.load(sys.stdin)["visit"]["status"])' <<<"$body")"
  if [[ "$body" != "$last" ]]; then
    echo "$body"
    last="$body"
  fi
  if [[ "$status" == "done" ]]; then
    exit 0
  fi
  if [[ "$status" == "error" ]]; then
    exit 1
  fi
  sleep 1
done

echo "timed out waiting for the visit" >&2
exit 1
