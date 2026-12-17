# Running CipherPeek on Linux (including WSL2 Ubuntu)

Linux and WSL2 Ubuntu are the platforms CipherPeek was developed on. Every part of the tool runs here, except recording a Windows Mobile Hotspot capture, which happens on the Windows side.

## What works on Linux

| Part | Linux / WSL2 |
| --- | --- |
| Dashboard + trained model (replay a saved capture, Signal Equalizer race) | Yes |
| Live local tunnel demo (`scripts/demo.sh` + `scripts/visit.sh`) | Yes, with tshark |
| Collecting training traces (`make collect`) | Yes, with tshark |
| veth round collection and evaluation (`scripts/veth_up.sh`, `collector.veth_rounds`, `eval.round_holdout`) | Yes, needs root for the namespace setup |
| Pcap / hotspot parsing on a saved file | Yes |
| Recording a Windows Mobile Hotspot capture | No. Record on Windows with dumpcap/Npcap, then analyse the file here (WSL2 paths under `/mnt/c/`). |

## 1. Install Python and the dependencies

Python 3.10 or newer. Python 3.11 is a safe choice. `requirements.txt` pins `scikit-learn>=1.3,<1.8` because the committed `models/artifacts/model.joblib` is a scikit-learn 1.7 pickle.

```bash
sudo apt update
sudo apt install -y python3 python3-venv git tshark
git clone https://github.com/Phantom9869/CipherPeek.git
cd CipherPeek
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium
```

Let your user capture packets without root (needed for the live demo):

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"
```

## 2. Dashboard replay demo (no tshark, no tunnel, no sudo)

```bash
python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080, then in a second terminal start a replay:

```bash
curl -s -X POST http://127.0.0.1:8080/api/replay \
  -H "Content-Type: application/json" \
  -d '{"pcap":"data/samples/hotspot_one_client.pcapng","client_ip":"192.168.137.42","client_mac":"02:11:22:33:44:55"}'
```

or:

```bash
python -m collector.hotspot --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv --replay
```

The sample is a small **synthetic** capture. It checks the pipeline; its label is not a real site identification.

## 3. Live local tunnel demo

```bash
bash scripts/demo.sh
```

This starts the relay, the client proxy, a live tshark capture on loopback (`lo`), and the dashboard. Open http://127.0.0.1:8080, then in a second terminal:

```bash
bash scripts/visit.sh en.wikipedia.org
```

Click **2 Chameleon** on the dashboard and visit the same site again to see the defense. Ctrl+C in the first terminal stops everything. Stage order: [PRESENTING.md](../PRESENTING.md).

## 4. Other Linux flows

- Windows hotspot file: [HOTSPOT_DEMO.md](HOTSPOT_DEMO.md).
- veth round evaluation: [VETH_EVAL.md](VETH_EVAL.md).
- Collect and train: see "Collect, train, evaluate" in the [README](../README.md#quickstart).
