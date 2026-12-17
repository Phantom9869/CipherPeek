# Running CipherPeek on Windows

> **Status:** the Windows steps below were written from the code and checked for portability on Linux only. The project has **not** been run on native Windows yet. If a step fails, please send the exact error.

On native Windows (PowerShell), the pure-Python parts are meant to work: the dashboard, the model, replaying a saved capture, and parsing a saved pcap/pcapng. The bash live tunnel demo is not a native-Windows script; run it inside **WSL2**. Recording a Mobile Hotspot capture is done on Windows with dumpcap/Npcap.

## What works on Windows

| Part | Native Windows (PowerShell) | WSL2 Ubuntu |
| --- | --- | --- |
| Dashboard + trained model (replay a saved capture, Signal Equalizer race) | Yes. Pure Python. | Yes |
| Pcap / hotspot **parsing** on a saved file (`collector.hotspot`) | Yes. Pure Python; uses the built-in parser when tshark is absent. | Yes |
| Live local tunnel demo (`scripts/demo.sh`, `scripts/visit.sh`) | No. These are bash scripts that capture with tshark on Linux loopback. | Yes, see [LINUX.md](LINUX.md) |
| veth round evaluation (`scripts/veth_up.sh`, `collector.veth_rounds`) | **No.** Linux network namespaces only. | Yes |
| Recording a Mobile Hotspot capture | Yes, with Wireshark/Npcap dumpcap. See [HOTSPOT_DEMO.md](HOTSPOT_DEMO.md). | No. WSL2 cannot see the hotspot adapter. |

## 1. Install Python 3.11 and the dependencies

Use **Python 3.11**. `requirements.txt` pins `scikit-learn>=1.3,<1.8` because the committed `models/artifacts/model.joblib` is a scikit-learn pickle, and a model pickled by one scikit-learn version is not guaranteed to load on another.

Install Python 3.11 from https://www.python.org/downloads/windows/ (tick "Add python.exe to PATH") or with:

```powershell
winget install Python.Python.3.11
winget install Git.Git
```

Then, in PowerShell, from the folder where you want the project:

```powershell
git clone https://github.com/Phantom9869/CipherPeek.git
cd CipherPeek
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If `Activate.ps1` is blocked by the execution policy, either run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or skip activation and call the venv's Python directly: `.\.venv\Scripts\python.exe -m ...`.

Check that the model loads:

```powershell
python -c "import joblib, sklearn; joblib.load('models/artifacts/model.joblib'); print('model ok, scikit-learn', sklearn.__version__)"
```

## 2. Dashboard replay demo (works natively)

Terminal 1 (PowerShell), in the repo folder with the venv active:

```powershell
python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080 in a browser. In terminal 2, start a replay. Use `curl.exe` (not `curl`, which is an alias for `Invoke-WebRequest` in Windows PowerShell 5.1):

```powershell
curl.exe -s -X POST http://127.0.0.1:8080/api/replay -H "Content-Type: application/json" --data-raw '{"pcap":"data/samples/hotspot_one_client.pcapng","client_ip":"192.168.137.42","client_mac":"02:11:22:33:44:55"}'
```

Or let the hotspot ingest command parse the file, print the prediction, and start the replay:

```powershell
python -m collector.hotspot --pcap data/samples/hotspot_one_client.pcapng --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 --out var/hotspot_sample.csv --replay
```

The JSON body is in single quotes, which PowerShell passes through unchanged. If quoting still gets in the way, the second command avoids JSON entirely. PowerShell 7 passes arguments to native programs differently from Windows PowerShell 5.1, which is one more reason the second command is the safer choice.

The sample is a small **synthetic** capture (four kept packets). It checks the pipeline; its label is not a real site identification.

Stop the dashboard with Ctrl+C in terminal 1.

To replay your own hotspot capture, pass its path, for example `--pcap C:\Users\you\Desktop\wiki-000.pcapng`, with that device's IP and MAC.

## 3. Live tunnel demo: use WSL2

The live demo (`bash scripts/demo.sh`) needs bash and tshark on Linux loopback. On Windows, run it inside WSL2:

```powershell
wsl --install -d Ubuntu
```

Then inside Ubuntu follow [LINUX.md](LINUX.md). Keep the clone inside the Linux filesystem (for example `~/CipherPeek`), not under `/mnt/c/`, for speed. Open http://127.0.0.1:8080 from the Windows browser; WSL2 forwards localhost.

## 4. Mobile Hotspot capture

Turn on the Windows Mobile Hotspot, record the hotspot adapter with dumpcap (Npcap), then parse the saved `.pcapng`. The full runbook is [HOTSPOT_DEMO.md](HOTSPOT_DEMO.md); it describes analysis in WSL2, but the parse command is plain Python and can also be run in PowerShell as in section 2.

The shipped model was trained on loopback tunnel traces, not hotspot traces. A label on a hotspot file is a pipeline check until the model is retrained on that setup.

## Not supported on native Windows

- `scripts/demo.sh` and `scripts/visit.sh` (bash). Use WSL2.
- veth round collection (`scripts/veth_up.sh`, `python -m collector.veth_rounds`): Linux network namespaces only. `collector.veth_rounds` exits with a clear message on non-Linux systems.
