# Two-laptop demo runbook

One laptop ("observer laptop") runs CipherPeek: the tunnel, the capture, and
the dashboard. A second laptop is the "victim" and browses through the
observer laptop's proxy on port 9050. The observer still watches only the
encrypted tunnel on 9051.

```text
second laptop browser --proxy--> observer laptop :9050 == TLS tunnel :9051 ==> relay --> internet
                                                        ^ tshark captures here
```

This setup has **not been measured**. Nothing below claims an accuracy for a
second laptop or for another operating system's browser.

## 1. Let the second laptop reach the proxy (opt-in)

By default every port binds to `127.0.0.1`, so another laptop cannot connect.
Expose **only** the browser proxy, and only on purpose:

```bash
# Host demo (Linux, WSL2, macOS). Relay 9051 and control 9052 stay on 127.0.0.1.
CIPHERPEEK_PROXY_BIND=0.0.0.0 bash scripts/demo.sh

# Or bind to the observer laptop's hotspot/cable address only:
CIPHERPEEK_PROXY_BIND=192.168.137.1 bash scripts/demo.sh

# Docker:
CIPHERPEEK_PROXY_PUBLISH=0.0.0.0 docker compose up
```

`CIPHERPEEK_PROXY_BIND` overrides `CIPHERPEEK_BIND` for port 9050 only. If you
set neither, the proxy stays on `127.0.0.1`.

When 9050 is bound beyond loopback, the client prints a loud warning: the
proxy has **no authentication**, so anyone who can reach it can use the
observer laptop as an **open proxy**. Stop the demo to close it. Allow port
9050 through the observer laptop's firewall only for the private link.

The Docker caveat: in Docker the tunnel is captured inside the container's
network, and the default container does not run tshark (see
[DOCKER.md](DOCKER.md)). For the live two-laptop demo use the host demo.

Note for WSL2: ports inside WSL2 are not automatically reachable from another
machine on the LAN. The second laptop would need Windows port forwarding
(`netsh interface portproxy`), which has not been tested. Running the observer
side natively on macOS or Linux avoids that.

## 2. Use the controlled browser on the second laptop

The model was trained on visits made by `collector.capture.browse`:
Playwright's Chromium (system Chrome first if Playwright can start it),
headless, flags `--no-sandbox --disable-dev-shm-usage`, a fresh context with an
empty cache and cookies for each visit, then 1.5 s after the page loads.

Launch that same setup on the second laptop:

```bash
# Linux / macOS / WSL2, from the repo root on the second laptop
scripts/controlled_browser.sh en.wikipedia.org --proxy-host <observer-laptop-ip>
```

```powershell
# Windows PowerShell
.\scripts\controlled_browser.ps1 en.wikipedia.org -ProxyHost <observer-laptop-ip>
```

```bat
rem Windows cmd
scripts\controlled_browser.bat en.wikipedia.org --proxy-host <observer-laptop-ip>
```

The second laptop needs the repo, the Python environment, and
`python -m playwright install chromium` (see the per-OS docs). The window is
headed by default so the person can see the page; add `--headless`
(`-Headless` in PowerShell) to match the headless training browser exactly.

**Honest claim:** a normal everyday browser (different version, cached files,
extensions, sync, Safe Browsing, address-bar suggestions) makes traffic the
model was **not** trained on. Accuracy on such a browser is **UNMEASURED**,
and so is accuracy for a browser on another operating system. Until that is
measured, the honest claim stays: "works on the capturing machine's
controlled browser."

## 3. Network

- Use a **phone hotspot** or a **direct Ethernet cable** with **only the two
  laptops** on it.
- Do **not** use the venue or expo Wi-Fi:
  - venue networks often stop laptops from talking to each other;
  - the exposed proxy would be open to everyone on that shared network;
  - the hop from the second laptop to the proxy is **not** inside the tunnel,
    and a browser proxy request names the site (HTTP `CONNECT host:443` or
    SOCKS5), so site names would be visible to the venue network.

## 4. Ground truth on the dashboard

The dashboard knows the real site only for a visit **it launched itself**
(the Visit box or `scripts/visit.sh`). Only then, once the trace locks, it
shows **✓ Correct** or **✗ Wrong** under the guess.

For anything else it shows the prediction with **no ✓/✗**:

- **Replay** of a saved capture: "Replay: the saved trace carries no site label, so there is no correct/wrong mark."
- **External visit** from the second laptop: "External visit: the dashboard does not know which site was opened, so there is no correct/wrong mark. Say the real site aloud."

For an external visit:

1. On the dashboard, under the Visit box, click **Start scoring** ("Visit
   driven from another laptop"). Or:
   `curl -X POST http://127.0.0.1:8080/api/observe -H "Content-Type: application/json" -d '{"action":"start"}'`
2. On the second laptop, open one site with the controlled browser.
3. Click **Stop** (or send `"action":"stop"`) when the page has loaded. The
   trace locks and the guess stays on screen without a mark.
4. The person on the second laptop says which site they opened.

Demo habits: one site at a time, in a fresh controlled-browser window, about
3 seconds of quiet between sites, and no typing in the address bar.
