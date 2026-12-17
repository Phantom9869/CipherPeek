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
from dashboard.replay import reveal_times
from models.infer_live import classify_window, load_model

ROOT = Path(__file__).resolve().parents[1]
PACKETS = Path(os.environ.get("CIPHERPEEK_PACKETS", ROOT / "var" / "live_packets.csv"))
RESULTS = ROOT / "results" / "latest.json"
MODEL = ROOT / "models" / "artifacts" / "model.joblib"
STATIC = Path(__file__).resolve().parent / "static" / "index.html"
CONTROL = os.environ.get("CIPHERPEEK_CONTROL", "127.0.0.1:9052")
PROXY_PORT = int(os.environ.get("CIPHERPEEK_PROXY", "9050"))
# Score from the first packet so the race can move as the trace grows.
MIN_PACKETS = 1
RACE_K = 5
# WebSocket push cadence while a visit or a replay is on screen.
TICK_SECONDS = 0.25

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
    # "dashboard": this page launched the browser, so the host is known.
    # "external": someone else drove the visit (another laptop through the
    # proxy). The dashboard does not know the site, so no correctness mark.
    "origin": "",
}
_visit_task: asyncio.Task[None] | None = None
_replay_task: asyncio.Task[None] | None = None
# A pcap replay replaces the live window until the next visit.
_replay: dict[str, object] = {
    "token": 0,
    "status": "idle",
    "rows": [],
    "shown": 0,
    "source": "",
}


class ModeIn(BaseModel):
    mode: int


class VisitIn(BaseModel):
    url: str


class ObserveIn(BaseModel):
    action: str


class ReplayIn(BaseModel):
    pcap: str | None = None
    client_ip: str | None = None
    client_mac: str | None = None
    rows: list[list[float]] | None = None
    source: str | None = None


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
            "truth": snap["truth"],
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
    _cancel_replay()
    _visit.update(
        {"status": "running", "url": url, "host": host, "t0": None, "t1": None, "error": "", "origin": "dashboard"}
    )
    _visit_task = asyncio.create_task(_run_visit(url))
    return JSONResponse({"status": "running", "url": url, "host": host})


@app.post("/api/observe")
async def api_observe(body: ObserveIn) -> JSONResponse:
    """Score a visit that another device drives through the proxy.

    ``start`` opens the packet window now; ``stop`` closes it. The dashboard
    never learns which site was opened, so it shows the guess with no
    correctness mark. The presenter says the real site aloud.
    """

    action = body.action.strip().lower()
    if action == "start":
        if _visit["status"] == "running":
            return JSONResponse({"error": "a visit is already running"}, status_code=409)
        _cancel_replay()
        _visit.update(
            {
                "status": "running",
                "url": "",
                "host": "",
                "t0": time.time() - 0.3,
                "t1": None,
                "error": "",
                "origin": "external",
            }
        )
        return JSONResponse({"status": "running", "origin": "external"})
    if action == "stop":
        if _visit["status"] != "running" or _visit["origin"] != "external":
            return JSONResponse({"error": "no external visit is running"}, status_code=409)
        _visit["t1"] = time.time() + 0.2
        _visit["status"] = "done"
        return JSONResponse({"status": "done", "origin": "external"})
    return JSONResponse({"error": "action must be start or stop"}, status_code=400)


@app.post("/api/replay")
async def api_replay(body: ReplayIn) -> JSONResponse:
    """Play a finished trace back, packet by packet, into the live race."""

    global _replay_task
    if _visit["status"] == "running":
        return JSONResponse({"error": "a visit is already running"}, status_code=409)
    try:
        rows = _rows_for_replay(body)
    except (OSError, ValueError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if not rows:
        return JSONResponse({"error": "the replay has no packets"}, status_code=400)
    token = _arm_replay(rows, body.source or body.pcap or "replay")
    _replay_task = asyncio.create_task(_play_replay(token))
    return JSONResponse({"status": "running", "packets": len(rows), "source": _replay["source"]})


@app.get("/api/replay")
async def api_replay_status() -> JSONResponse:
    rows = _replay["rows"]
    total = len(rows) if isinstance(rows, list) else 0
    return JSONResponse(
        {
            "status": _replay["status"],
            "shown": _replay["shown"],
            "packets": total,
            "source": _replay["source"],
        }
    )


@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(await snapshot())
            await asyncio.sleep(TICK_SECONDS)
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


def _cancel_replay() -> None:
    _replay["token"] = int(_replay["token"]) + 1
    _replay["status"] = "idle"
    _replay["rows"] = []
    _replay["shown"] = 0
    _replay["source"] = ""


def _arm_replay(rows: list[tuple[float, int, int]], source: str) -> int:
    token = int(_replay["token"]) + 1
    _replay["token"] = token
    _replay["status"] = "running"
    _replay["rows"] = rows
    _replay["shown"] = 0
    _replay["source"] = source
    _visit.update({"status": "idle", "url": "", "host": "", "t0": None, "t1": None, "error": "", "origin": ""})
    return token


async def _play_replay(token: int) -> None:
    rows = _replay["rows"]
    if not isinstance(rows, list):
        return
    stamps = [float(row[0]) for row in rows]
    reveal = reveal_times(stamps)
    loop = asyncio.get_running_loop()
    start = loop.time()
    for index, when in enumerate(reveal):
        if _replay["token"] != token:
            return
        delay = start + when - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)
        if _replay["token"] != token:
            return
        _replay["shown"] = index + 1
    if _replay["token"] == token:
        _replay["status"] = "done"
        _replay["shown"] = len(rows)


def _rows_for_replay(body: ReplayIn) -> list[tuple[float, int, int]]:
    if body.rows:
        parsed: list[tuple[float, int, int]] = []
        for item in body.rows:
            if len(item) != 3:
                raise ValueError("each replay row is ts, direction, length")
            parsed.append((float(item[0]), int(item[1]), int(item[2])))
        parsed.sort()
        return parsed
    if not body.pcap:
        raise ValueError("pass rows or a pcap path")
    from collector.hotspot import select_client
    from collector.pcap_parse import load_capture

    packets, _backend = load_capture(body.pcap)
    rows, _dropped = select_client(packets, body.client_ip, body.client_mac)
    return rows


def _replay_packets() -> list[dict[str, float | int]]:
    rows = _replay["rows"]
    shown = int(_replay["shown"])
    if not isinstance(rows, list) or shown <= 0:
        return []
    visible = rows[:shown]
    return [
        {"ts": float(row[0]), "direction": int(row[1]), "length": int(row[2])}
        for row in visible
    ]


def _replay_message() -> str:
    rows = _replay["rows"]
    total = len(rows) if isinstance(rows, list) else 0
    shown = int(_replay["shown"])
    if _replay["status"] == "done":
        return f"Replay locked. {total} packets. Closed world: trained classes only."
    return f"Replaying {shown} of {total} packets. Closed world: trained classes only."


async def snapshot() -> dict[str, object]:
    """One console frame. The guess is the current visit's tunnel packets only."""

    mode_status, mode_body = await _control("GET", "/mode", None)
    recent = _tail_packets(PACKETS, limit=4000)
    t0 = _visit["t0"]
    t1 = _visit["t1"]
    replaying = _replay["status"] in ("running", "done")
    if replaying:
        window = _replay_packets()
        shown = window[-120:]
        locked = _replay["status"] == "done"
    elif isinstance(t0, float):
        window = [row for row in recent if row["ts"] >= t0 and (t1 is None or row["ts"] <= t1)]
        shown = window[-120:]
        locked = _visit["status"] == "done"
    else:
        window = []
        shown = recent[-80:]
        locked = False
    prediction: dict[str, object] | None = None
    message = _replay_message() if replaying else _status_message(window)
    mode_num = mode_body.get("mode") if mode_status == 200 and isinstance(mode_body, dict) else None
    results = _read_results()
    if len(window) >= MIN_PACKETS:
        bundle = _cached_model()
        if bundle is None:
            message = "No model yet. Run make train on tshark traces, then restart the dashboard."
        else:
            ts, direction, length = _columns(window)
            guesses = classify_window(bundle, ts, direction, length, k=RACE_K)
            prediction = {"top": guesses, "window": len(window), "locked": locked}
    return {
        "proxy_up": mode_status == 200,
        "mode": mode_body if mode_status == 200 else None,
        "mode_error": None if mode_status == 200 else mode_body,
        "packets": shown,
        "prediction": prediction,
        "message": message,
        "score_note": _score_note(mode_num, results),
        "truth": _truth(prediction, replaying, locked),
        "visit": {
            "status": _visit["status"],
            "url": _visit["url"],
            "host": _visit["host"],
            "origin": _visit["origin"],
            "packets": len(window),
            "error": _visit["error"],
        },
        "capture": str(PACKETS),
        "results": results,
    }


def _truth(prediction: dict[str, object] | None, replaying: bool, locked: bool) -> dict[str, object]:
    """Correctness mark, only when the dashboard itself knows the real site.

    The dashboard knows the site only for a visit it launched (``POST
    /api/visit``). A replay carries no label, and an external visit is driven
    by another device, so both get ``mark: None`` and a note saying so.
    A mark is shown only once the trace is locked.
    """

    unknown = {
        "known": False,
        "actual": None,
        "mark": None,
    }
    if replaying:
        return {**unknown, "note": "Replay: the saved trace carries no site label, so there is no correct/wrong mark."}
    origin = _visit["origin"]
    if origin == "external":
        return {
            **unknown,
            "note": "External visit: the dashboard does not know which site was opened, so there is no correct/wrong mark. Say the real site aloud.",
        }
    if origin != "dashboard" or _visit["status"] == "idle":
        return {**unknown, "note": ""}
    host = str(_visit["host"] or "")
    known = {**unknown, "known": True, "actual": host}
    if not locked or _visit["status"] != "done":
        return {**known, "note": f"Dashboard visit to {host}. The correct/wrong mark appears when the trace locks."}
    labels = _model_labels()
    if labels is not None and host not in labels:
        return {**known, "note": f"Dashboard visit to {host}, which is not one of the trained sites, so there is no correct/wrong mark."}
    top = prediction.get("top") if isinstance(prediction, dict) else None
    if not isinstance(top, list) or not top:
        return {**known, "note": f"Dashboard visit to {host}. No guess to check."}
    guess = str(top[0].get("label", ""))
    if guess == host:
        return {**known, "mark": "correct", "note": f"\u2713 Correct: the guess matches {host}, the site this dashboard loaded."}
    return {**known, "mark": "wrong", "note": f"\u2717 Wrong: the guess was {guess}; this dashboard loaded {host}."}


def _model_labels() -> set[str] | None:
    bundle = _cached_model()
    if bundle is None:
        return None
    model = bundle.get("model")
    classes = getattr(model, "classes_", None)
    if classes is None:
        return None
    return {str(label) for label in classes}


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
    if _visit["origin"] == "external":
        if status == "running":
            return f"External visit in progress. {len(window)} packets so far. Press Stop when the page has loaded."
        if len(window) < MIN_PACKETS:
            return f"External visit captured {len(window)} packets. Too few to score."
        return f"External visit. {len(window)} packets."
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
        return json.loads(RESULTS.read_text(encoding="utf-8"))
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
