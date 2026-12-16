"""FastAPI console for the expo demo.

Serves one HTML page and a WebSocket. Scoring uses a tshark capture of the
tunnel (``var/live_packets.csv`` by default): the same ``frame.len`` series
``models/train.py`` was fit on. The proxy frame log is not scored.

``POST /api/visit`` loads one site through the proxy in a fresh Chromium
context. The guess uses only packets from that visit, so a later page does
not dilute it.

Run from the repo root, after the relay, the client, and live_capture:

    python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import numpy as np
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from collector.capture import browse, site_url
from models.infer_live import classify_window, load_model

ROOT = Path(__file__).resolve().parents[1]
PACKETS = Path(os.environ.get("CIPHERPEEK_PACKETS", ROOT / "var" / "live_packets.csv"))
RESULTS = ROOT / "results" / "latest.json"
MODEL = ROOT / "models" / "artifacts" / "model.joblib"
STATIC = Path(__file__).resolve().parent / "static" / "index.html"
CONTROL = os.environ.get("CIPHERPEEK_CONTROL", "127.0.0.1:9052")
PROXY_PORT = int(os.environ.get("CIPHERPEEK_PROXY", "9050"))
# A guess needs a handful of packets. Fewer than this stays "still collecting".
MIN_PACKETS = 8

app = FastAPI(title="CipherPeek")
_model_cache: dict[str, object] = {"mtime": None, "bundle": None}
# One visit at a time. t0/t1 are epoch seconds matching tshark's timestamps.
_visit: dict[str, object] = {
    "status": "idle",
    "url": "",
    "host": "",
    "t0": None,
    "t1": None,
    "error": "",
}
_visit_task: asyncio.Task[None] | None = None


class ModeIn(BaseModel):
    mode: int


class VisitIn(BaseModel):
    url: str


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC)


@app.get("/api/results")
async def api_results() -> JSONResponse:
    return JSONResponse(_read_results())


@app.post("/api/mode")
async def api_mode(body: ModeIn) -> JSONResponse:
    # Mode 2's first use loads the template pool. Give it longer than a health check.
    status, payload = await _control(
        "POST", "/mode", {"mode": body.mode}, connect_timeout=2.0, read_timeout=20.0
    )
    return JSONResponse(payload, status_code=status)


@app.get("/api/visit")
async def api_visit_status() -> JSONResponse:
    snap = await snapshot()
    return JSONResponse(
        {
            "visit": snap["visit"],
            "prediction": snap["prediction"],
            "message": snap["message"],
            "score_note": snap["score_note"],
        }
    )


@app.post("/api/visit")
async def api_visit(body: VisitIn) -> JSONResponse:
    global _visit_task
    if _visit["status"] == "running":
        return JSONResponse({"error": "a visit is already running"}, status_code=409)
    try:
        host, url = site_url(body.url.strip())
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if not host or any(ch.isspace() for ch in body.url):
        return JSONResponse({"error": "pass a host or a single url"}, status_code=400)
    _visit.update({"status": "running", "url": url, "host": host, "t0": None, "t1": None, "error": ""})
    _visit_task = asyncio.create_task(_run_visit(url))
    return JSONResponse({"status": "running", "url": url, "host": host})


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(await snapshot())
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return


async def _run_visit(url: str) -> None:
    """Load ``url`` and freeze the packet window when the browser closes.

    ``t0`` starts a little early so the TCP handshake is inside the window.
    ``t1`` stays open while the visit runs, then closes after a short pause
    so tshark can flush the last lines.
    """

    _visit["t0"] = time.time() - 0.3
    _visit["t1"] = None
    try:
        await browse(url, PROXY_PORT)
        await asyncio.sleep(0.5)
        _visit["t1"] = time.time() + 0.2
        _visit["status"] = "done"
    except Exception as exc:
        _visit["t1"] = time.time() + 0.2
        _visit["status"] = "error"
        _visit["error"] = str(exc)


async def snapshot() -> dict[str, object]:
    """One console frame. The guess is the current visit's tunnel packets only."""

    mode_status, mode_body = await _control("GET", "/mode", None)
    recent = _tail_packets(PACKETS, limit=4000)
    t0 = _visit["t0"]
    t1 = _visit["t1"]
    if isinstance(t0, float):
        window = [row for row in recent if row["ts"] >= t0 and (t1 is None or row["ts"] <= t1)]
        shown = window[-120:]
    else:
        window = []
        shown = recent[-80:]
    prediction: dict[str, object] | None = None
    message = _status_message(window)
    mode_num = mode_body.get("mode") if mode_status == 200 and isinstance(mode_body, dict) else None
    results = _read_results()
    if len(window) >= MIN_PACKETS:
        bundle = _cached_model()
        if bundle is None:
            message = "No model yet. Run make train on tshark traces, then restart the dashboard."
        else:
            ts, direction, length = _columns(window)
            guesses = classify_window(bundle, ts, direction, length, k=3)
            prediction = {"top": guesses, "window": len(window)}
    return {
        "proxy_up": mode_status == 200,
        "mode": mode_body if mode_status == 200 else None,
        "mode_error": None if mode_status == 200 else mode_body,
        "packets": shown,
        "prediction": prediction,
        "message": message,
        "score_note": _score_note(mode_num, results),
        "visit": {
            "status": _visit["status"],
            "url": _visit["url"],
            "host": _visit["host"],
            "packets": len(window),
            "error": _visit["error"],
        },
        "capture": str(PACKETS),
        "results": results,
    }


def _score_note(mode_num: object, results: dict) -> str:
    """The live guess is always the mode-0 model. Say so when a defense is on."""

    if mode_num not in (1, 2):
        return ""
    zero_shot = None
    for row in results.get("modes") or []:
        if row.get("mode") == mode_num and isinstance(row.get("zero_shot_accuracy"), (int, float)):
            zero_shot = float(row["zero_shot_accuracy"])
    measured = f" On the measured set, mode {mode_num} zero-shot accuracy is {zero_shot:.3f}." if zero_shot is not None else ""
    return (
        "Zero-shot: this is the mode-0 model scoring defended packets, not a retrained attacker."
        + measured
        + " One visit can still be right. The Retrained column is the attacker who trains on the defense."
    )


def _status_message(window: list[dict[str, float | int]]) -> str:
    status = str(_visit["status"])
    host = str(_visit["host"] or _visit["url"] or "the site")
    if status == "idle":
        if not PACKETS.exists():
            return "No tshark capture yet. scripts/demo.sh writes var/live_packets.csv."
        return "Trigger a visit. The guess uses only that visit's packets on port 9051."
    if status == "running":
        return f"Visiting {host}. {len(window)} packets so far."
    if status == "error":
        return f"Visit failed: {_visit['error']}"
    if len(window) < MIN_PACKETS:
        return f"Visit to {host} captured {len(window)} packets. Too few to score."
    return f"Visit to {host}. {len(window)} packets."


def _columns(packets: list[dict[str, float | int]]) -> tuple:
    ts = np.array([row["ts"] for row in packets], dtype=np.float64)
    direction = np.array([row["direction"] for row in packets], dtype=np.int8)
    length = np.array([row["length"] for row in packets], dtype=np.int32)
    return ts, direction, length


def _tail_packets(path: Path, limit: int) -> list[dict[str, float | int]]:
    if not path.exists():
        return []
    # A long browsing session should not be re-parsed from byte 0 every tick.
    text = path.read_bytes()[-200_000:].decode(errors="ignore")
    rows: list[dict[str, float | int]] = []
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) != 3 or parts[0] == "ts":
            continue
        try:
            rows.append(
                {
                    "ts": float(parts[0]),
                    "direction": int(parts[1]),
                    "length": int(parts[2]),
                }
            )
        except ValueError:
            continue
    return rows[-limit:]


def _cached_model() -> dict | None:
    if not MODEL.exists():
        return None
    mtime = MODEL.stat().st_mtime
    if _model_cache["mtime"] != mtime:
        try:
            _model_cache["bundle"] = load_model(MODEL)
            _model_cache["mtime"] = mtime
        except (OSError, ValueError, KeyError):
            return None
    bundle = _model_cache["bundle"]
    return bundle if isinstance(bundle, dict) else None


def _read_results() -> dict:
    if not RESULTS.exists():
        return {"note": "No results/latest.json yet.", "modes": []}
    try:
        return json.loads(RESULTS.read_text())
    except json.JSONDecodeError:
        return {"note": "results/latest.json is not valid JSON.", "modes": []}


async def _control(
    method: str,
    path: str,
    payload: dict | None,
    connect_timeout: float = 0.4,
    read_timeout: float = 0.8,
) -> tuple[int, dict]:
    """Speak the proxy's tiny HTTP control port. Short timeouts, so a down proxy just shows offline."""

    host, _, port_text = CONTROL.rpartition(":")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port_text)),
            timeout=connect_timeout,
        )
    except (OSError, asyncio.TimeoutError, ValueError):
        return 503, {"error": "proxy control port is not up"}
    try:
        body = b"" if payload is None else json.dumps(payload).encode()
        head = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        if payload is not None:
            head += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
        head += "\r\n"
        writer.write(head.encode() + body)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=read_timeout)
    except (OSError, asyncio.TimeoutError):
        return 504, {"error": "proxy control port timed out"}
    finally:
        writer.close()
    header, _, resp_body = raw.partition(b"\r\n\r\n")
    try:
        status = int(header.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 502, {"error": "bad response from proxy"}
    try:
        parsed = json.loads(resp_body.decode() or "{}")
    except json.JSONDecodeError:
        parsed = {"error": resp_body.decode(errors="replace")}
    return status, parsed
