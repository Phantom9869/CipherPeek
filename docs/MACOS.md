# Running CipherPeek on macOS

> **Status:** these steps were written from the code and checked for portability on Linux only. The project has **not** been run on a real Mac yet. If a step fails on your Mac, please send the exact error.

CipherPeek was first built for Linux/WSL2 and Windows. On a Mac, the **dashboard replay demo** and the **live local tunnel demo** are meant to work. The Linux-only and Windows-only evaluation pieces are listed at the bottom.

## What works on macOS

| Part | macOS |
| --- | --- |
| Dashboard + trained model (replay a saved capture, Signal Equalizer race) | Yes. Pure Python. No tshark, tunnel, or sudo. |
| Pcap / hotspot **parsing** (`collector.hotspot`, `collector.pcap_parse`) on a saved file | Yes. Pure Python (uses the built-in parser when tshark is absent). |
| Live local tunnel demo (`scripts/demo.sh` + `scripts/visit.sh`) | Intended to work with Wireshark/tshark installed. Not yet confirmed on a Mac. |
| Offline evaluation on saved traces (`models.train`, `eval.defense_aware --simulate`, `eval.round_holdout` on the committed `data/traces/veth`) | Pure Python, so expected to work. |
| **Collecting** veth rounds (`scripts/veth_up.sh`, `collector.veth_rounds`) | **No.** Needs Linux network namespaces (`ip netns`, `ethtool`). The scripts stop with a clear message on macOS. |
| Windows Mobile Hotspot **capture** (dumpcap on the hotspot adapter) | **No.** That capture step is Windows-only. A saved hotspot file can still be parsed on a Mac. |

## 1. Install Python 3.11 and the dependencies

Use **Python 3.11**. The committed model `models/artifacts/model.joblib` is a scikit-learn pickle, and `requirements.txt` pins `scikit-learn>=1.3,<1.8` for that reason. A newer Python (for example 3.13/3.14) can pull a newer scikit-learn or fail to find a matching wheel, and a model pickled by one scikit-learn version is not guaranteed to load on another.

```bash
brew install python@3.11 git
git clone https://github.com/Phantom9869/CipherPeek.git
cd CipherPeek
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Check that the model loads:

```bash
python -c "import joblib, sklearn; joblib.load('models/artifacts/model.joblib'); print('model ok, scikit-learn', sklearn.__version__)"
```

## 2. Dashboard replay demo (no tshark, no tunnel, no sudo)

Terminal 1, from the repo root with the venv active:

```bash
python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080 in a browser. Then start a replay from terminal 2. Either post to the replay API:

```bash
curl -s -X POST http://127.0.0.1:8080/api/replay \
  -H "Content-Type: application/json" \
  -d '{"pcap":"data/samples/hotspot_one_client.pcapng","client_ip":"192.168.137.42","client_mac":"02:11:22:33:44:55"}'
```

or use the hotspot ingest command, which parses the file, prints the prediction, and starts the replay:

```bash
python -m collector.hotspot --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv --replay
```

The dashboard then plays the Signal Equalizer race. `data/samples/hotspot_one_client.pcapng` is a small **synthetic** sample (four kept packets). It checks that the pipeline runs. The label it produces is **not** a real site identification.

To stop the dashboard, press Ctrl+C in terminal 1.

## 3. Live local tunnel demo

This runs the relay, the client proxy, a live tshark capture of the tunnel on loopback, and the dashboard.

1. Install Wireshark, which includes `tshark` and the **ChmodBPF** helper. ChmodBPF lets your user open `/dev/bpf*`, which macOS uses for packet capture:

   ```bash
   brew install --cask wireshark
   ```

   Log out and back in afterwards so the group change applies. Open a new terminal and check `tshark -v`. If `tshark` is not found, it may be at `/Applications/Wireshark.app/Contents/MacOS/tshark`; add that folder to `PATH`.

2. Install the browser Playwright uses for the automated visit:

   ```bash
   python -m playwright install chromium
   ```

3. Start the demo:

   ```bash
   bash scripts/demo.sh
   ```

   On macOS the script picks the loopback interface `lo0` by itself (Linux uses `lo`). Set `IFACE=...` only if you need a different interface. It skips Linux-only `setcap` steps. If tshark is missing it stops with the install line above.

4. Open http://127.0.0.1:8080, then in a second terminal visit a trained site:

   ```bash
   bash scripts/visit.sh en.wikipedia.org
   ```

5. Ctrl+C in the first terminal stops the relay, client, tshark, and dashboard.

If tshark reports a permission error on `lo0`, the ChmodBPF helper is probably not active: reinstall the Wireshark cask and log out and back in.

## Not supported on macOS

- `scripts/veth_up.sh` and `python -m collector.veth_rounds`: Linux network namespaces only. On macOS they exit with "veth round evaluation requires Linux network namespaces ...". Run them on Linux or WSL2. Scoring the already-collected `data/traces/veth` traces with `python -m eval.round_holdout` is plain Python and does not need namespaces.
- Recording a Windows Mobile Hotspot capture: Windows-only (see [HOTSPOT_DEMO.md](HOTSPOT_DEMO.md)).
