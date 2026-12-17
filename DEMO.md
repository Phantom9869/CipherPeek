# Demo

The stage order, what to say, and the fallbacks are in [PRESENTING.md](PRESENTING.md). This file is the one-command note. The Windows hotspot plus a Mac client is [docs/HOTSPOT_DEMO.md](docs/HOTSPOT_DEMO.md), and it is a different capture from this tunnel.

One command brings the tunnel, the live packet capture, and the page up. Ctrl+C tears them down.

```bash
sudo setcap cap_net_raw,cap_net_admin+eip "$(which dumpcap)"   # once
bash scripts/demo.sh
```

Then either type a host in the Visit box on http://127.0.0.1:8080 and press Visit, or from another terminal:

```bash
bash scripts/visit.sh en.wikipedia.org
```

Use a host from the 15-site training set (`en.wikipedia.org`, `github.com`, `www.cloudflare.com`, …). `example.com` only checks that the tunnel fetches a page. It is not a class, so the model cannot guess it.

Click mode 2 and visit the same host again for the zero-shot comparison. The guess is still the mode-0 model. The table's Retrained column is the attacker who trains on the defense. One visit can still be right. [RESULTS.md](RESULTS.md) has the measured drop.

The page scores only the packets from that visit. They are tshark lengths on port 9051, the same series `make train` uses. The guess should move as the page loads, then hold when the browser closes. A second visit replaces the window.

`IFACE` defaults to `lo`, which is correct when the relay is on `127.0.0.1`. Setting `IFACE=eth0` while both ends are on localhost records nothing: those packets never touch the NIC.

Ports and the bind address are `CIPHERPEEK_BIND`, `CIPHERPEEK_PROXY_PORT`, `CIPHERPEEK_RELAY_PORT`, `CIPHERPEEK_CONTROL_PORT`, `CIPHERPEEK_DASHBOARD_HOST`, and `CIPHERPEEK_DASHBOARD_PORT`. `scripts/visit.sh` reads `var/demo.env`, which `scripts/demo.sh` writes, so a moved dashboard port follows.

Logs, if something does not come up: `var/relay.log`, `var/client.log`, `var/sniff.log`, `var/dashboard.log`.

The model on disk may be a small smoke test. If `results/latest.json` says `unreliable`, do not quote the accuracy on a slide. For the expo, train on a lab collection and leave that `model.joblib` in `models/artifacts/` before you start `demo.sh`.

The mode buttons switch the live tunnel. Mode 1 pads to a fixed bucket. Mode 2 morphs toward a shared template. The page should keep working across the switch.
