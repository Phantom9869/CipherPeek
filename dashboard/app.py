"""FastAPI console for the expo demo.

Serves one HTML page and a WebSocket. The page does not capture packets.
It tails ``var/live_trace.csv`` (frame sizes the client proxy logged) and
asks the proxy control port which defense is active. Scoring uses the
random forest in ``models/artifacts/model.joblib`` when that file exists.

Run from the repo root:

    python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import numpy as np
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from models.infer_live import classify_window, load_model

ROOT = Path(__file__).resolve().parents[1]
LIVE_LOG = ROOT / "var" / "live_trace.csv"
RESULTS = ROOT / "results" / "latest.json"
MODEL = ROOT / "models" / "artifacts" / "model.joblib"
STATIC = Path(__file__).resolve().parent / "static" / "index.html"
# host:port of proxy/client.py's control listener.
CONTROL = os.environ.get("CIPHERPEEK_CONTROL", "127.0.0.1:9052")

app = FastAPI(title="CipherPeek")
_model_cache: dict[str, object] = {"mtime": None, "bundle": None}


class ModeIn(BaseModel):
    mode: int


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC)


@app.get("/api/results")
async def api_results() -> JSONResponse:
    return JSONResponse(_read_results())


@app.post("/api/mode")
async def api_mode(body: ModeIn) -> JSONResponse:
    status, payload = await _control("POST", "/mode", {"mode": body.mode})
    return JSONResponse(payload, status_code=status)


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(await snapshot())
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return


async def snapshot() -> dict[str, object]:
    """One console frame: mode, recent frames, top-3, and the results table."""

    packets = _tail_packets(LIVE_LOG, limit=120)
    mode_status, mode_body = await _control("GET", "/mode", None)
    prediction: dict[str, object] | None = None
    message = ""
    if len(packets) < 8:
        message = "Waiting for tunnel traffic."
    else:
        bundle = _cached_model()
        if bundle is None:
            message = "No model yet. Run make train after you have traces."
        else:
            ts, direction, length = _columns(packets)
            guesses = classify_window(bundle, ts, direction, length, k=3)
            prediction = {"top": guesses, "window": len(packets)}
    return {
        "proxy_up": mode_status == 200,
        "mode": mode_body if mode_status == 200 else None,
        "mode_error": None if mode_status == 200 else mode_body,
        "packets": packets,
        "prediction": prediction,
        "message": message,
        "results": _read_results(),
    }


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


async def _control(method: str, path: str, payload: dict | None) -> tuple[int, dict]:
    """Speak the proxy's tiny HTTP control port. Short timeouts, so a down proxy just shows offline."""

    host, _, port_text = CONTROL.rpartition(":")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port_text)),
            timeout=0.4,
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
        raw = await asyncio.wait_for(reader.read(65536), timeout=0.8)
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
