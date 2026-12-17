# How to present CipherPeek

Closed-world website fingerprinting on a TLS tunnel you control, then the same attack after padding and morphing. The numbers you may say out loud are in [RESULTS.md](RESULTS.md). They are loopback, 15 sites. The game-plan PDF's percentages are hypotheses. Do not put them on a slide.

The live guess is the mode-0 forest. When a defense is on, that guess is zero-shot: the old model looking at new shapes. On the measured loopback set, mode 2 zero-shot is 0.649 simulated and 0.683 live. It does not fall to chance (about 0.07 with 15 sites). Retraining brings accuracy back to about 0.99. One visit on stage can still be named correctly. If it is, say so and point at the Zero-shot column. Do not promise a miss, and do not say the defense survived a retrained attacker.

The hotspot path (Windows Mobile Hotspot, a teammate's Mac, analysis in WSL2) is a separate beat. It needs that hardware. [docs/HOTSPOT_DEMO.md](docs/HOTSPOT_DEMO.md) is the runbook. The shipped model will not identify that Mac's site until you retrain on captures from that setup.

## Once, before you walk on stage

From the repo root, on the machine that will run the demo (WSL2 Ubuntu is the usual one):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium
sudo apt install tshark
sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"
```

`dumpcap -D` should list `lo`. If `setcap` is unavailable, run the demo as root with `sudo -E` only as a fallback; the venv's packages must stay visible.

Confirm the model is the loopback one: `models/artifacts/model.joblib` exists and `results/latest.json` is the simulated 450-trace table. Do not replace that file with a hotspot training run before this demo.

Ports 9050, 9051, 9052, and 8080 must be free. If they are not, set `CIPHERPEEK_PROXY_PORT`, `CIPHERPEEK_RELAY_PORT`, `CIPHERPEEK_CONTROL_PORT`, and `CIPHERPEEK_DASHBOARD_PORT`. `IFACE` defaults to `lo`, which is correct while the relay is on `127.0.0.1`. `IFACE=eth0` in that setup records nothing.

`scripts/demo.sh` uses `.venv/bin/python` when that file exists, otherwise `python3`. `PYTHON=/path/to/python` overrides it.

## On stage, in this order

Terminal A:

```bash
cd CipherPeek
bash scripts/demo.sh
```

Leave it running. It starts the relay, the client, tshark on `lo`, and the page. Ctrl+C stops all four.

Browser: the URL the script prints, by default http://127.0.0.1:8080. You should see "tunnel up" and mode 0 pressed. The table is retrained accuracy, zero-shot, overhead, and trace counts. The footer says the live guess is the mode-0 model. Under the packet strip, Top 5 is a closed-world race: five trained classes, updated about four times a second as packets arrive, then marked Locked when the visit ends.

Terminal B:

```bash
bash scripts/visit.sh en.wikipedia.org
```

`en.wikipedia.org` is in the 15-site training set. `example.com` is not. A visit to `example.com` only proves the tunnel; the guess cannot be `example.com`.

What this shows: the page names a site from packet time, direction, and length on port 9051, and the Top 5 bars move while the page is still loading. The bytes on that port are TLS. The hostname is not in the capture. Say the observer is passive and on-path on the tunnel, and that this is a closed world of 15 sites collected on loopback. The race cannot name a site that was not trained. Total bytes alone score 0.980 on that set, because the pages are very different sizes.

Wait until the visit status is done. Then click **2 Chameleon**. The button can take a moment the first time; it is loading the template pool, not hung. Visit the same site again:

```bash
bash scripts/visit.sh en.wikipedia.org
```

What this shows: the tunnel is now morphing, and the guess is still the mode-0 model (the line under the confidence says zero-shot). Point at the table. Mode 2 retrained accuracy on the 450-trace simulation is 0.987. Zero-shot is 0.649. Bandwidth overhead is 0.32. The live 120-trace capture is in RESULTS.md (zero-shot 0.683, retrained 0.983). If this particular visit is still correct, that is allowed by 0.649. If it is wrong, that is also one draw, not a new measurement.

Mode 1 (naive padding) is the same story with a smaller zero-shot drop. Use it if you want a middle beat. Do not claim either defense "breaks" the attack after retraining.

## If something fails

| What you see | What to do |
| --- | --- |
| `scripts/demo.sh` exits, `var/sniff.log` says permission | `sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"`, then start again. `lo` silent under WSL: `IFACE=any bash scripts/demo.sh`. |
| A port is in use | Stop the other demo. Or set the `CIPHERPEEK_*_PORT` variables and start again. |
| Visit ends in `error` | The site blocked headless Chromium, or it timed out. Try `github.com`, then `www.cloudflare.com`, then `www.mozilla.org`. All three are in the training set. |
| Guess stays "—" | `models/artifacts/model.joblib` is missing, or the visit captured no packets. Check `var/sniff.log` and `var/live_packets.csv`. |
| Top 5 bars freeze or never move | Use the single guess and the numbered list above the race. Refresh the page. The visit command still prints the final JSON. |
| Mode button shows an error | Read `var/client.log` and `var/relay.log`. The control port is 9052 unless you moved it. |
| You cannot get a browser up | The table in `results/latest.json` and RESULTS.md is the measured before/after. Say you are showing the recorded loopback run, not a live visit. |
| Page loads but the chart is empty bars | Chart.js comes from a CDN. The fallback is plain bars. Either is fine. |

Logs: `var/relay.log`, `var/client.log`, `var/sniff.log`, `var/dashboard.log`.

## What still needs the owner's laptop

- The Windows Mobile Hotspot, the teammate's Mac, Npcap/dumpcap on the hotspot adapter, and a pcapng saved where WSL can read it. This VM has no Wi-Fi radio and cannot do that capture.
- A retrained hotspot model, which does not exist until those traces are collected. Do not quote a hotspot accuracy.
- A lab NIC collection (`make lab IFACE=...`) if you want the tunnel numbers off loopback. The current table is loopback. Packet sizes will not match.

## Sample hotspot chain, no radio

This only proves pcapng → one device → trace → a prediction. The prediction is not a real site identification.

```bash
python -m collector.hotspot \
  --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 \
  --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv
```
