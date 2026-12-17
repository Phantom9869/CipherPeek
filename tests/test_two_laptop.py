"""Opt-in proxy exposure warning, controlled-browser flags, and ground-truth marks."""

import asyncio

import dashboard.app as dashboard
from collector.capture import browse
from collector import controlled_browser
from dashboard.app import ObserveIn, ReplayIn, _visit, api_observe, snapshot
from proxy.exposure import exposure_warning, is_loopback


def test_loopback_binds_are_not_flagged():
    for host in ("127.0.0.1", "127.0.0.5", "localhost", "::1", "[::1]"):
        assert is_loopback(host), host
        assert exposure_warning(host, 9050) is None


def test_lan_and_wildcard_binds_warn_loudly():
    for host in ("0.0.0.0", "::", "192.168.137.1", "10.0.0.8"):
        text = exposure_warning(host, 9050)
        assert text is not None
        assert "OPEN PROXY" in text
        assert "NO authentication" in text


def test_controlled_browser_uses_training_flags():
    import inspect

    source = inspect.getsource(browse)
    for flag in controlled_browser.TRAINING_ARGS:
        assert f'"{flag}"' in source
    assert controlled_browser.SETTLE_MS == 1500


def _reset():
    dashboard._cancel_replay()
    _visit.update({"status": "idle", "url": "", "host": "", "t0": None, "t1": None, "error": "", "origin": ""})


def test_external_visit_never_gets_a_correctness_mark():
    async def run():
        _reset()
        started = await api_observe(ObserveIn(action="start"))
        assert started.status_code == 200
        assert _visit["origin"] == "external"
        stopped = await api_observe(ObserveIn(action="stop"))
        assert stopped.status_code == 200
        snap = await snapshot()
        truth = snap["truth"]
        assert truth["mark"] is None
        assert truth["known"] is False
        assert "External visit" in truth["note"]
        again = await api_observe(ObserveIn(action="stop"))
        assert again.status_code == 409
        bad = await api_observe(ObserveIn(action="pause"))
        assert bad.status_code == 400

    try:
        asyncio.run(run())
    finally:
        _reset()


def test_replay_has_no_correctness_mark():
    async def run():
        _reset()
        dashboard._arm_replay([(0.0, 1, 120), (0.2, -1, 400)], "sample")
        dashboard._replay["status"] = "done"
        dashboard._replay["shown"] = 2
        snap = await snapshot()
        assert snap["truth"]["mark"] is None
        assert "Replay" in snap["truth"]["note"]

    try:
        asyncio.run(run())
    finally:
        _reset()


def test_dashboard_visit_marks_only_when_locked_and_known():
    async def run():
        _reset()
        _visit.update({"status": "done", "host": "en.wikipedia.org", "origin": "dashboard", "t0": 0.0, "t1": 1.0})
        right = dashboard._truth({"top": [{"label": "en.wikipedia.org", "confidence": 0.9}]}, False, True)
        assert right["mark"] == "correct" and right["note"].startswith("\u2713")
        wrong = dashboard._truth({"top": [{"label": "github.com", "confidence": 0.9}]}, False, True)
        assert wrong["mark"] == "wrong" and wrong["note"].startswith("\u2717")
        early = dashboard._truth({"top": [{"label": "github.com", "confidence": 0.9}]}, False, False)
        assert early["mark"] is None
        untrained = _visit.update({"host": "example.com"})
        del untrained
        other = dashboard._truth({"top": [{"label": "github.com", "confidence": 0.9}]}, False, True)
        assert other["mark"] is None
        assert "not one of the trained sites" in other["note"]

    try:
        asyncio.run(run())
    finally:
        _reset()


def test_replay_input_model_unchanged():
    assert ReplayIn(rows=[[0, 1, 2]]).rows == [[0, 1, 2]]
