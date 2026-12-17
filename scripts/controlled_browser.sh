#!/usr/bin/env bash
# Linux / macOS / WSL2 wrapper for the controlled browser.
#   scripts/controlled_browser.sh en.wikipedia.org [--proxy-host IP] [--headless] [--no-hold]
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY="python3"
fi
if [[ $# -lt 1 ]]; then
  echo "usage: scripts/controlled_browser.sh SITE [--proxy-host IP] [--headless] [--no-hold]" >&2
  exit 2
fi
exec "$PY" -m collector.controlled_browser "$@"
