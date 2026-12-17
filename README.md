# CipherPeek

**CipherPeek: Encrypted Traffic Side-Channel Fingerprinting and Traffic-Morphing Defense.**

Even when web traffic is encrypted with HTTPS/TLS or carried inside a VPN-style tunnel, the *shape* of that traffic leaks. CipherPeek is a lab that shows this leak: a passive observer who sees only packet **time, direction, and length** guesses which website is being visited. It then shows a traffic-morphing defense, **Chameleon**, that reshapes the traffic to confuse that guess, and measures how well the defense holds up.

<p align="center">
  <img src="docs/images/equalizer_locked.png" alt="CipherPeek Signal Equalizer locked on its top guess" width="820">
</p>

> The equalizer screenshots in this README come from a replay of `data/samples/hotspot_one_client.pcapng`, a small **synthetic** sample file (four packets). They show what the dashboard looks like. They are **not** a recording of a real device, and the `www.imdb.com` label in them is not a real site identification.

## Contents

- [What it does and the threat model](#what-it-does-and-the-threat-model)
- [How it works](#how-it-works)
- [The Chameleon defense](#the-chameleon-defense)
- [Architecture and ports](#architecture-and-ports)
- [Install & run on your OS](#install--run-on-your-os)
- [Docker](#docker)
- [Two-laptop demo](#two-laptop-demo)
- [Quickstart](#quickstart)
- [Results](#results)
- [Latency](#latency)
- [Limitations](#limitations)
- [Repo layout](#repo-layout)
- [Trace format](#trace-format)
- [More docs](#more-docs)

## What it does and the threat model

**What it reveals:** *which* website (from a fixed list) someone is visiting. It does this from packet metadata alone: when each packet arrives, which way it travels, and how big it is. Encryption hides the content, but it does not hide the sizes and timing of the packets that carry a page.

**What it does not do:** it does **not** decrypt anything, and it does **not** read page content, login tokens, passwords, or cookies.

**Who the attacker is:** a passive observer on the network path, for example an **evil-twin / rogue access point** or anyone else who can see the encrypted flow between the victim and the tunnel endpoint. The observer records `(timestamp, direction, length)` and nothing else: no payload, no DNS name, and no TLS SNI from the real site, because that handshake is inside the tunnel or happens on the far side of the relay.

**Closed world:** the model only recognizes the **15 sites it was trained on**. It always answers with one of those 15 labels. It cannot name an arbitrary or unseen site, and it has no "none of these" option.

The 15 sites: `en.wikipedia.org`, `github.com`, `stackoverflow.com`, `news.ycombinator.com`, `www.bbc.com`, `www.nytimes.com`, `www.theguardian.com`, `www.reddit.com`, `www.amazon.com`, `www.cloudflare.com`, `www.mozilla.org`, `www.apple.com`, `www.microsoft.com`, `www.imdb.com`, `archive.org`.

## How it works

1. **Capture** the encrypted flow. In the lab this is the TLS tunnel on port 9051, recorded with tshark. For the hotspot path, it is a pcap/pcapng from the hotspot adapter.
2. **Extract features** from the packet series: counts, byte totals, bursts, inter-arrival times, a size histogram, the first 20 signed sizes, and 20 CUMUL-style samples (`features/extract.py`).
3. **Classify** with a **200-tree Random Forest** over the **15 site classes** (`models/train.py`).
4. **Show it live** on the dashboard's **Signal Equalizer**. As a page loads, the model re-predicts on the packets seen so far (a growing prefix of the trace), so the top-5 bars move as evidence arrives and settle by the end. When the visit or replay finishes, the leading channel is marked **LOCKED**.

| Mid-race: still listening | End of the trace: locked |
| :---: | :---: |
| ![Signal Equalizer mid-race, leading guess www.imdb.com at 72%](docs/images/equalizer_midrace.png) | ![Signal Equalizer locked, leading guess www.imdb.com at 82%](docs/images/equalizer_locked.png) |
| *Mid-race. The leading channel is at 72% and the status reads LISTENING.* | *Finished. The leading channel is at 82% and is marked LOCKED.* |

Both screenshots are from the synthetic four-packet sample replay described above.

**How to read the percentage:** the number on each channel is the **share of the forest's 200 trees that voted for that site**. It is an internal classifier score, **not a calibrated probability**. A channel at 82% does not mean "82% chance this is the site".

## The Chameleon defense

The tunnel supports three modes, switchable from the dashboard without restarting the browser:

| Mode | Name | What it does |
| --- | --- | --- |
| 0 | Passthrough | No defense. The baseline leak. |
| 1 | Naive padding | Pads packets to fixed size buckets and can add dummy packets. |
| 2 | **Chameleon** | A cut-down Chameleon-style morphing defense. It reshapes the flow toward a template chosen from other sites' traces: sizes are clamped, unused template slots are filled with dummies, and bucket padding is applied after that. |

The live dashboard always scores with the **mode-0 model**. So when a defense is on, the live guess is a **zero-shot** test: the old attacker looking at reshaped traffic. A **retrained** attacker is one who trains on traffic that already has the defense applied. On the measured sets, Chameleon lowers the zero-shot attacker's accuracy but **does not hold up against a retrained attacker** (see [Results](#results)). Mode 2 is a simplified version of Chameleon, not a reproduction of the paper's Tor experiment; [READ_FIRST.md](READ_FIRST.md) lists the simplifications.

<p align="center">
  <img src="docs/images/defense_effect.png" alt="Defense-aware accuracy and bandwidth overhead for passthrough, naive padding, and chameleon" width="760">
</p>

*Defense-aware (retrained) accuracy and bandwidth overhead for the three modes, on the simulated 450-trace loopback set (`results/latest.json`). The retrained accuracy stays near 0.99 for every mode. Chameleon costs about +32% bandwidth on this set. This chart does **not** show the zero-shot drop; those numbers are in the table below.*

## Architecture and ports

```mermaid
flowchart LR
  browser[Browser]
  proxy["Client proxy :9050<br/>SOCKS5 / HTTP CONNECT"]
  tunnel["TLS tunnel :9051<br/>length-prefixed frames"]
  relay[Exit relay]
  site[Website]
  observer["Observer<br/>tshark: time, direction, length"]
  control["Mode control :9052<br/>GET /mode, POST /mode"]
  dash["Dashboard :8080<br/>FastAPI + WebSocket"]

  browser --> proxy
  proxy --> tunnel
  tunnel --> relay
  relay --> site
  observer -.-> tunnel
  dash -- "switch mode 0/1/2" --> control
  control -.-> proxy
  observer -. "var/live_packets.csv" .-> dash
```

| Port | Role |
| --- | --- |
| **9050** | Client proxy the browser talks to (SOCKS5 / HTTP CONNECT). Cleartext on purpose, because the browser has to name a host. **Do not capture here**: `CONNECT` lines contain hostnames. |
| **9051** | TLS tunnel (TLS 1.2 or 1.3, self-signed certificate) carrying length-prefixed frames. **This is the port the observer captures.** |
| **9052** | Small HTTP control API (`GET /mode`, `POST /mode`) so the dashboard can switch defenses. |
| **8080** | FastAPI dashboard: guess, packet strip, Signal Equalizer, Visit box, mode toggle, results table. |

The tunnel, collector, features, random-forest baseline, both defenses, and the defense-aware evaluation are all in the tree.

## Install & run on your OS

CipherPeek runs on Linux, macOS, and Windows, but not every part runs everywhere. Pick your system:

| Your system | Instructions | Dashboard replay demo | Live tunnel demo (`scripts/demo.sh`) | veth evaluation | Hotspot capture |
| --- | --- | --- | --- | --- | --- |
| Linux / WSL2 Ubuntu | [docs/LINUX.md](docs/LINUX.md) | Yes | Yes | Yes | Analyse saved files only |
| macOS | [docs/MACOS.md](docs/MACOS.md) | Yes | Intended, with Wireshark/tshark | No (Linux namespaces) | No (Windows capture) |
| Windows (native, PowerShell) | [docs/WINDOWS.md](docs/WINDOWS.md) | Yes | Use WSL2 | No (Linux namespaces) | Yes (dumpcap/Npcap) |

The **dashboard replay demo** is pure Python and needs no tshark, tunnel, or sudo on any of the three systems. It replays a saved capture through the Signal Equalizer.

The macOS and native-Windows paths were made portable in the code and checked on Linux. They have **not** been run on a real Mac or Windows machine yet; please report any error you hit there.

Use **Python 3.11** on macOS and Windows. `requirements.txt` pins `scikit-learn>=1.3,<1.8` because the committed `models/artifacts/model.joblib` is a scikit-learn 1.7 pickle, and a pickle from one scikit-learn version is not guaranteed to load on another.

## Docker

`Dockerfile` and `docker-compose.yml` run the dashboard, the replay demo, and the tunnel proxy in a container, which Docker Desktop can run on Linux, macOS, and Windows. Published ports stay on `127.0.0.1` by default. Live tshark capture stays on the host. The image has **not been built yet**; see [docs/DOCKER.md](docs/DOCKER.md) for commands and a verification checklist.

```bash
docker compose build
docker compose up        # then open http://127.0.0.1:8080
```

## Two-laptop demo

To let a second laptop browse through this machine's proxy, see [docs/TWO_LAPTOP_DEMO.md](docs/TWO_LAPTOP_DEMO.md). In short: expose only port 9050, and only on purpose (`CIPHERPEEK_PROXY_BIND=0.0.0.0`, default stays `127.0.0.1`); use the controlled browser launcher (`scripts/controlled_browser.sh`, `.ps1`, or `.bat`); use a phone hotspot or a direct cable with only the two laptops, never venue Wi-Fi; and for a visit driven from the other laptop, use **Start scoring** on the dashboard, which shows the guess with no ✓/✗ because the dashboard does not know the site.

## Quickstart

### Install (WSL2 Ubuntu, or any Linux)

From the repo root, with Python 3.10+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium   # or rely on a system Chrome, which the collector tries first
sudo apt install tshark
sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"
```

The `setcap` line lets your user capture packets without running the collector as root. If `setcap` is not available, `sudo -E` works as a fallback. While the relay is on `127.0.0.1`, capture the loopback interface (`IFACE` defaults to `lo`).

### Stage / tunnel demo

```bash
bash scripts/demo.sh                   # relay, client, live tshark capture, dashboard. Ctrl+C stops all four
```

Open http://127.0.0.1:8080, then in a second terminal:

```bash
bash scripts/visit.sh en.wikipedia.org  # mode 0: watch the equalizer race and lock
```

Click **2 Chameleon** in the dashboard and run the same visit again to see whether the guess breaks. One visit can still be right, because zero-shot accuracy does not fall to chance. You can also type a host in the **Visit** box on the page.

Use a host from the 15-site list. `example.com` only checks that the tunnel fetches a page; it is not a class, so the model cannot guess it.

### Windows hotspot ingest

Record a pcapng on the Windows Mobile Hotspot adapter (dumpcap/Npcap) while the client device browses, then analyse it in WSL2 (paths under `/mnt/c/`):

```bash
python -m collector.hotspot --pcap <file> --client-ip <ip> --client-mac <mac> --out <csv> --replay
```

`--replay` streams the trace to the dashboard's top-5 race, packet by packet. The shipped model was trained on loopback tunnel traces, not hotspot traces, so retrain on the hotspot setup before quoting a label. The chain check with the synthetic sample:

```bash
python -m collector.hotspot --pcap data/samples/hotspot_one_client.pcapng --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 --out var/hotspot_sample.csv --replay
```

Full runbook: [docs/HOTSPOT_DEMO.md](docs/HOTSPOT_DEMO.md).

### Dashboard only

```bash
python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8080
```

`POST /api/replay` starts a replay on the dashboard, which triggers the equalizer race. `collector.hotspot --replay` calls it for you. The body takes either `pcap` (with optional `client_ip` / `client_mac`) or `rows` (a list of `[ts, direction, length]`), plus an optional `source` label.

### Collect, train, evaluate

```bash
make test
make relay && make client    # or use scripts/demo.sh
make collect                 # 15 sites x 30 visits, resume on. VISITS=3 LIMIT=2 for a smoke run
make train                   # fit the forest on data/traces/mode0
python -m eval.defense_aware --simulate data/traces/mode0   # replay defenses offline; JSON says "simulated"
```

## Results

All numbers below are **loopback or offline** measurements. None of them come from a live hotspot capture.

| Evaluation | Set | Number |
| --- | --- | --- |
| Closed-world, loopback, mode 0 | 450 traces (15 sites x 30), 5-fold cross-validation | accuracy **0.993** (in-sample loopback, not a live-hotspot number) |
| veth tunnel, mode 0, leave-one-round-out | 75 traces (15 sites x 5 rounds), MTU 1500 | Random Forest **0.973**; bytes-only baseline **0.653**; shuffled-label control **0.027** (chance 0.067) |
| veth tunnel, Chameleon (mode 2), defenses simulated offline | same 75 traces, round hold-out | retrained attacker **0.907**; zero-shot attacker **0.400**; bandwidth overhead **+46.5%** |

<p align="center">
  <img src="docs/images/confusion_mode0.png" alt="Cross-validated confusion matrix for mode 0 on the 450-trace loopback set" width="720">
</p>

*Cross-validated confusion matrix, mode 0, 450 loopback traces. Almost every trace lands on the diagonal.*

More loopback numbers, from [RESULTS.md](RESULTS.md):

| Mode (loopback) | Retrained accuracy | Zero-shot | Bandwidth overhead |
| --- | --- | --- | --- |
| 0 passthrough, 450 traces | 0.993 | 0.993 | 0 |
| 1 naive padding, simulated on 450 | 0.989 | 0.860 | +71% |
| 2 Chameleon, simulated on 450 | 0.987 | 0.649 | +32% |
| 1 naive padding, live 120 traces | 1.000 | 0.608 | +103% |
| 2 Chameleon, live 120 traces | 0.983 | 0.683 | +35% |

On the loopback mode-0 set, a model that sees **only total bytes** scores 0.980, because the 15 homepages differ a lot in size. The veth capture, where packets are cut at 1500 bytes, brings that bytes-only baseline down to 0.653.

**How to read the defense numbers:** Chameleon confuses an attacker who has not seen defended traffic (zero-shot drops), but an attacker who retrains on defended traffic stays highly accurate. The drop from 0.973 to 0.907 on the veth set is about one trace in fifteen over five rounds, which is too small to call evidence that the defense works against a retrained attacker.

## Latency

- **Inference** takes a few milliseconds per guess. A re-check on the build machine measured medians of about **3.8 ms** (51-packet trace), **4.5 ms** (640 packets) and **5.4 ms** (2,126 packets) for `classify_window` (feature extraction plus the 200-tree forest over 15 classes). So expect roughly 4-5 ms, growing a little with trace length.
- **When the guess settles:** on the 450 loopback mode-0 traces, the leading guess typically stops changing at a median of about **64% of the packets** through a page load. That is why the race shows real early uncertainty resolving, rather than an animation.
- **The "~6 second lock" on short replays is not real latency.** Replays shorter than 6 seconds are stretched to a 6-second minimum span so the bars are visible on stage (`dashboard/replay.py`, `MIN_SPAN = 6.0`). That is playback padding.

## Limitations

- **All current accuracy numbers are loopback or offline**, not from a live hotspot. Loopback packets are not cut at 1500 bytes the way Ethernet frames are, so a loopback-trained model will not match a real-NIC or hotspot capture.
- The 450-trace loopback accuracy (0.993) is **in-sample** cross-validation, where folds can split visits from the same session. The veth round hold-out is a stricter split, but it has only 75 traces over 5 rounds, so treat it as preliminary.
- **Real-hotspot accuracy is pending** a real capture and a retrain on that setup.
- **Closed world:** 15 trained sites, and no "none of these" class.
- **The defense is limited:** Chameleon lowers zero-shot accuracy but does not hold against a retrained attacker on the measured sets.
- The defenses only shape traffic that goes through the CipherPeek proxy and tunnel. You control both ends. This does not defend traffic on a tunnel you do not control.
- **No over-the-air Wi-Fi sniffing.** The hotspot path reads a capture file from the hotspot adapter, which needs the device joined to that hotspot. Sniffing over the air would need a radio and consent, and is not supported.
- On a single machine, a privileged observer could watch the relay's exit connections or read the client log instead. The experiment's observer is the capture filtered to the tunnel port.
- The self-signed certificate is valid only for `localhost` and `127.0.0.1`. It is not a substitute for a real CA.
- Headless Chromium is blocked by some sites; those visits are logged and skipped.
- There is no CNN and no LLM-topic collector.

## Repo layout

| Path | Role |
| --- | --- |
| `proxy/framing.py` | Length-prefixed frames. DATA carries a real-length prefix so padding can be stripped. |
| `proxy/defenses.py` | Mode 0 passthrough, mode 1 buckets, mode 2 Chameleon morphing. |
| `proxy/radix_trie.py`, `proxy/candidates.py` | Direction-prefix trie and template pool for mode 2. |
| `proxy/tunnel.py` | Read and write frames. Applies the defense on the way out and drops dummies on the way in. |
| `proxy/relay.py` | Exit side. Opens the real TCP connections. |
| `proxy/client.py` | Browser side, multiplexed streams, control port, frame log. |
| `proxy/browser_proxy.py` | SOCKS5 CONNECT and HTTP proxy. |
| `collector/capture.py` | Chromium via Playwright, tshark, one CSV per visit. Resume and `--lab`. |
| `collector/live_capture.py` | One growing tshark CSV for the live page. |
| `collector/hotspot.py` | pcap/pcapng from a hotspot adapter to the same trace format, then the existing model. |
| `collector/pcap_parse.py` | tshark, or a builtin reader, for pcap and pcapng. Uses on-wire length, not snaplen. |
| `collector/veth_rounds.py` | Tunnel capture on a veth (MTU 1500), one visit per site per round. |
| `features/extract.py` | k-FP / CUMUL-style feature vectors. |
| `models/train.py` | 200-tree random forest, optional XGBoost, confusion matrix, `results/latest.json`. |
| `models/infer_live.py` | Top-k guesses on a trace, including one visit window. |
| `eval/defense_aware.py` | Retrain-on-the-defense evaluation, simulated or live. |
| `eval/round_holdout.py` | Leave-one-round-out, inner hyperparameter search, shuffled-label control. |
| `eval/overhead.py` | Bandwidth and time overhead. |
| `dashboard/` | FastAPI page: guess, packet strip, Signal Equalizer, Visit box, mode toggle, results table. `dashboard/replay.py` paces replays. |
| `scripts/demo.sh`, `scripts/visit.sh` | One-command stage demo, and a visit from the terminal. |
| `scripts/controlled_browser.*`, `collector/controlled_browser.py` | Opens one site in the collector's browser setup, optionally through another machine's proxy. |
| `Dockerfile`, `docker-compose.yml`, `scripts/docker_entrypoint.sh` | Container for the dashboard, replay demo, and tunnel proxy (not built yet). |
| `scripts/gen_certs.py`, `scripts/veth_up.sh` | Self-signed tunnel certificate, and the veth network namespace. |
| `data/traces/` | Collected traces (`mode0`, `mode1`, `mode2`, `veth`). |
| `data/samples/` | Synthetic hotspot sample pcapng for chain checks. |
| `results/` | Metrics JSON and figures. |
| `docs/` | Hotspot and veth runbooks, and the README images (`docs/images/`). |

## Trace format

CSV header: `ts,direction,length`.

- `direction` is `+1` for client-proxy to relay and `-1` for relay to client-proxy. A hotspot trace uses the same signs for from-the-device and to-the-device. Those lengths are Ethernet frame lengths, so do not mix them with a loopback tunnel set.
- Collector lengths, and the live page, are tshark `frame.len` (headers included).
- `var/live_packets.csv` is that same series, written by `collector/live_capture.py`. The dashboard scores one visit out of it.
- `var/live_trace.csv` is the proxy's frame log, for debugging padding. Do not train on it.
- Labels are the directory name: `data/traces/mode0/github.com/000.csv`.

## More docs

- [READ_FIRST.md](READ_FIRST.md): reading order, and how modes 1 and 2 work.
- [PRESENTING.md](PRESENTING.md): stage order and what to say.
- [DEMO.md](DEMO.md): one-command demo notes.
- [RESULTS.md](RESULTS.md): full loopback results.
- [docs/HOTSPOT_DEMO.md](docs/HOTSPOT_DEMO.md): Windows hotspot capture and WSL2 analysis.
- [docs/LINUX.md](docs/LINUX.md), [docs/MACOS.md](docs/MACOS.md), [docs/WINDOWS.md](docs/WINDOWS.md): per-OS install and run instructions.
- [docs/DOCKER.md](docs/DOCKER.md): Docker setup, replay test, and what stays on the host.
- [docs/TWO_LAPTOP_DEMO.md](docs/TWO_LAPTOP_DEMO.md): second-laptop demo runbook (opt-in proxy exposure, controlled browser, network, ground truth).
- [docs/VETH_EVAL.md](docs/VETH_EVAL.md): veth capture and round hold-out.

The game-plan PDF is the original brief. Its accuracy and overhead percentages are hypotheses; nothing in this repo measured them.

## Credits

Built for the Team Secura Project Expo. The mode-2 morphing defense is named **Chameleon** after the Chameleon traffic-morphing approach, and is a simplified version of it. The features follow the k-FP and CUMUL website-fingerprinting feature families.
