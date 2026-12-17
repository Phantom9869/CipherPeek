#!/usr/bin/env bash
# Ask the dashboard to load one site through the proxy, then print the guess.
# scripts/demo.sh must already be running.
set -euo pipefail

cd "$(dirname "$0")/.."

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
payload="$(python3 -c 'import json,sys; print(json.dumps({"url": sys.argv[1]}))' "$site")"

echo "visiting ${site}"
curl -fsS -X POST "${base}/api/visit" \
  -H "Content-Type: application/json" \
  -d "$payload"
echo

last=""
for _ in $(seq 1 90); do
  body="$(curl -fsS "${base}/api/visit")"
  status="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["visit"]["status"])' <<<"$body")"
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
