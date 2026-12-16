"""Hotspot pcap/pcapng ingest: one device, direction, trace shape, prediction."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from collector.hotspot import (
    DEMO_CLIENT_IP,
    DEMO_CLIENT_MAC,
    DEMO_OTHER_IP,
    SAMPLE_PCAP,
    build_demo_capture,
    demo_client_rows,
    demo_frames,
    ingest,
    main,
    missing_capture_message,
    select_client,
    windows_dumpcap_command,
)
from collector.pcap_parse import load_capture, write_classic_pcap, write_pcapng
from features.extract import load_trace

SAMPLE = Path(__file__).resolve().parents[1] / SAMPLE_PCAP


def _rows(rows):
    return [(round(ts, 6), direction, length) for ts, direction, length in rows]


def test_committed_sample_keeps_one_device_and_the_original_length():
    packets, _backend = load_capture(SAMPLE, backend="builtin")
    rows, dropped = select_client(packets, DEMO_CLIENT_IP, DEMO_CLIENT_MAC)
    assert _rows(rows) == _rows(demo_client_rows())
    assert dropped == 2
    assert any(length == 1500 for _ts, _direction, length in rows)


def test_ip_only_and_mac_only_filters():
    packets, _backend = load_capture(SAMPLE, backend="builtin", decoder="struct")
    ip_rows, ip_dropped = select_client(packets, client_ip=DEMO_CLIENT_IP)
    mac_rows, mac_dropped = select_client(packets, client_mac=DEMO_CLIENT_MAC)
    other_rows, _other_dropped = select_client(packets, client_ip=DEMO_OTHER_IP)
    assert _rows(ip_rows) == _rows(demo_client_rows())
    assert ip_dropped == 2
    # The last frame uses the client MAC with a different IP, so MAC-only keeps it.
    assert len(mac_rows) == 5
    assert mac_rows[-1][1] == 1
    assert mac_rows[-1][2] == 100
    assert mac_dropped == 1
    assert len(other_rows) == 1
    assert other_rows[0][1] == 1
    assert other_rows[0][2] == 200


def test_both_filters_drop_mac_with_the_wrong_ip():
    packets, _backend = load_capture(SAMPLE, backend="builtin", decoder="dpkt")
    rows, dropped = select_client(packets, DEMO_CLIENT_IP, DEMO_CLIENT_MAC)
    assert all(length != 100 for _ts, _direction, length in rows)
    assert dropped == 2


def test_struct_and_dpkt_agree_on_the_sample():
    struct_packets, _backend = load_capture(SAMPLE, backend="builtin", decoder="struct")
    dpkt_packets, _backend = load_capture(SAMPLE, backend="builtin", decoder="dpkt")
    assert struct_packets == dpkt_packets


def test_trace_csv_matches_the_feature_loader(tmp_path: Path):
    report = ingest(
        SAMPLE,
        tmp_path / "000.csv",
        client_ip=DEMO_CLIENT_IP,
        client_mac=DEMO_CLIENT_MAC,
        backend="builtin",
        predict=False,
    )
    ts, direction, length = load_trace(tmp_path / "000.csv")
    assert ts.shape == direction.shape == length.shape
    assert list(direction) == [1, -1, 1, -1]
    assert list(length) == [120, 400, 1500, 80]
    assert report["kept"] == 4
    text = (tmp_path / "000.csv").read_text().splitlines()
    assert text[0] == "ts,direction,length"
    assert len(text) == 5


def test_classic_pcap_and_nanosecond_pcapng(tmp_path: Path):
    frames = demo_frames()
    classic = tmp_path / "hotspot.pcap"
    nanosecond = tmp_path / "npcap.pcapng"
    write_classic_pcap(classic, frames)
    write_pcapng(
        nanosecond,
        frames,
        tsresol=9,
        if_name="Local Area Connection* 12",
        if_desc="Mobile Hotspot",
    )
    for path in (classic, nanosecond):
        packets, backend = load_capture(path, backend="builtin")
        assert backend == "builtin"
        rows, _dropped = select_client(packets, DEMO_CLIENT_IP, DEMO_CLIENT_MAC)
        assert _rows(rows) == _rows(demo_client_rows())


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not installed")
def test_tshark_and_wireshark_writer_match_builtin(tmp_path: Path):
    rewritten = tmp_path / "dumpcap_style.pcapng"
    proc = subprocess.run(
        ["tshark", "-r", str(SAMPLE), "-F", "pcapng", "-w", str(rewritten)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    tshark_rows, _dropped = select_client(
        load_capture(rewritten, backend="tshark")[0], DEMO_CLIENT_IP, DEMO_CLIENT_MAC
    )
    builtin_rows, _dropped = select_client(
        load_capture(rewritten, backend="builtin")[0], DEMO_CLIENT_IP, DEMO_CLIENT_MAC
    )
    assert _rows(tshark_rows) == _rows(builtin_rows) == _rows(demo_client_rows())


def test_shipped_model_is_the_15_site_forest():
    """The live demo model matches the closed world in RESULTS.md, not a 3-site smoke fit."""

    from models.infer_live import load_model

    bundle = load_model("models/artifacts/model.joblib")
    labels = {str(label) for label in bundle["model"].classes_}
    assert len(labels) == 15
    assert "en.wikipedia.org" in labels
    assert "example.com" not in labels


def test_prediction_chain_uses_the_existing_model(tmp_path: Path):
    report = ingest(
        SAMPLE,
        tmp_path / "trace.csv",
        client_ip=DEMO_CLIENT_IP,
        client_mac=DEMO_CLIENT_MAC,
        backend="builtin",
        model=Path("models/artifacts/model.joblib"),
        predict=True,
    )
    prediction = report["prediction"]
    assert prediction
    assert isinstance(prediction[0]["label"], str)
    assert 0.0 <= float(prediction[0]["confidence"]) <= 1.0
    modes = {row["mode"]: row for row in report["defense"]}
    assert set(modes) == {0, 1, 2}
    assert modes[0]["bandwidth_overhead"] == 0.0
    assert modes[2]["top"]
    assert "retrain" in str(report["model_note"]).lower()
    assert "zero-shot" in str(report["defense_note"]).lower()


def test_main_exits_when_the_filter_matches_nobody(tmp_path: Path):
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--pcap",
                str(SAMPLE),
                "--client-ip",
                "10.9.9.9",
                "--out",
                str(tmp_path / "empty.csv"),
                "--no-predict",
                "--backend",
                "builtin",
            ]
        )
    assert exc.value.code == 2
    text = (tmp_path / "empty.csv").read_text()
    assert text == "ts,direction,length\n"


def test_windows_dumpcap_command_and_wsl_path_hint():
    command = windows_dumpcap_command(
        "Local Area Connection* 12",
        r"C:\Users\Public\hotspot.pcapng",
        DEMO_CLIENT_IP,
        DEMO_CLIENT_MAC,
    )
    assert "dumpcap -i" in command
    assert "-s 96" in command
    assert DEMO_CLIENT_IP in command
    assert DEMO_CLIENT_MAC in command
    assert "Local Area Connection* 12" in command
    hint = missing_capture_message(Path(r"C:\Users\Public\hotspot.pcapng"))
    assert hint.endswith("/mnt/c/Users/Public/hotspot.pcapng")


def test_select_requires_an_address():
    with pytest.raises(ValueError):
        select_client([], None, None)


def test_sample_file_matches_the_builder(tmp_path: Path):
    rebuilt = tmp_path / "rebuilt.pcapng"
    build_demo_capture(rebuilt)
    left, _backend = load_capture(SAMPLE, backend="builtin")
    right, _backend = load_capture(rebuilt, backend="builtin")
    assert left == right
