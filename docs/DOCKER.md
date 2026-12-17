# Run CipherPeek with Docker

Docker Desktop runs on Linux, macOS, and Windows, so the container is one way
to run the dashboard replay demo and the tunnel proxy without installing
Python, scikit-learn, or openssl yourself.

> **Verification status: the image has NOT been built or run yet.**
> The Docker files were written and checked statically on a Linux machine that
> has no Docker daemon: `hadolint Dockerfile` reports no findings, and
> `docker compose config` parses the compose file and shows both published
> ports bound to `127.0.0.1` by default (and `9050` moving to `0.0.0.0` only
> when `CIPHERPEEK_PROXY_PUBLISH=0.0.0.0` is set). The container entrypoint
> (`scripts/docker_entrypoint.sh`) was run **directly on Linux, outside
> Docker**, and the replay demo worked there. Build and run it on a machine
> with Docker before relying on it (checklist at the end).

## What runs in the container, and what does not

| Part | In the container? |
| --- | --- |
| Dashboard on 8080, Signal Equalizer | Yes |
| Replay demo (saved pcap played into the equalizer) | Yes, headless |
| Tunnel: relay (9051), client proxy (9050), mode control (9052) | Yes. Only 8080 and 9050 are published to the host. |
| Committed model `models/artifacts/model.joblib` | Yes, loaded under Python 3.11 with scikit-learn 1.7.x |
| Live tshark capture of the tunnel (`scripts/demo.sh`, Visit button scoring) | **No.** Needs raw sockets and the host network. Run it on the host. |
| Visit button in the dashboard | The browser would need Playwright's Chromium, which the image does not install, and the scoring needs the live capture. Use the host demo for visits. |
| veth evaluation | No. Linux network namespaces. |
| Windows hotspot capture | No. Windows/Npcap. Capture on Windows, then replay the file. |

## Build and start

From the repo root, with Docker Desktop running:

```bash
docker compose build
docker compose up
```

Open http://127.0.0.1:8080.

Stop with Ctrl+C, or `docker compose down` from another terminal.

## Replay test

In a second terminal, from the repo root:

```bash
docker compose exec cipherpeek python -m collector.hotspot \
  --pcap data/samples/hotspot_one_client.pcapng \
  --client-ip 192.168.137.42 --client-mac 02:11:22:33:44:55 \
  --out var/hotspot_sample.csv --replay
```

The equalizer plays the four packets of the **synthetic** sample and locks.
That sample is only a chain check: its `www.imdb.com` label is not a real site
identification, and the replay shows no correct/wrong mark because a saved
trace carries no label.

Or call the dashboard directly from the host:

```bash
curl -X POST http://127.0.0.1:8080/api/replay \
  -H "Content-Type: application/json" \
  -d '{"pcap": "data/samples/hotspot_one_client.pcapng", "client_ip": "192.168.137.42", "client_mac": "02:11:22:33:44:55"}'
```

Run the test suite inside the image:

```bash
docker compose run --rm cipherpeek python -m pytest -q
```

## Ports and exposure

- Inside the container the services listen on `0.0.0.0`, because Docker's port
  forwarding reaches the container's network interface, not its loopback.
- On the **host**, `docker-compose.yml` publishes `8080` and `9050` on
  `127.0.0.1` only. Nothing on the network can reach them by default.
- `9051` (relay) and `9052` (mode control, no authentication) are not published.
- Two-laptop demo, opt-in: `CIPHERPEEK_PROXY_PUBLISH=0.0.0.0 docker compose up`
  publishes **only** the browser proxy 9050 on all host interfaces. The proxy
  has no authentication, so this is an open proxy. Read
  [TWO_LAPTOP_DEMO.md](TWO_LAPTOP_DEMO.md) first. On Docker Desktop for macOS
  and Windows the container runs in a VM; whether a published port is reachable
  from another laptop depends on the host firewall, and has not been tested.

## Live capture

Live capture stays on the host: `bash scripts/demo.sh` (Linux, WSL2, macOS).

On **Linux only**, a container can capture if it shares the host network and
gets raw-socket capability, for example:

```bash
docker build -t cipherpeek:local .
docker run --rm -it --network host --cap-add NET_RAW --user root cipherpeek:local bash
# inside the container:
apt-get update && apt-get install -y tshark
bash scripts/demo.sh
```

This option is **not tested** and the image does not ship tshark. `--network
host` also bypasses the publish-address rules above, so every listening port
is on the host network. On Docker Desktop for macOS and Windows, host
networking does not expose the host's real interfaces the same way, so live
capture there belongs on the host or in WSL2.

## Checklist for a machine with Docker

1. `docker compose build` finishes.
2. `docker compose up` prints "CipherPeek container is up."
3. http://127.0.0.1:8080 loads.
4. The replay test above plays 4 packets and locks.
5. `docker compose run --rm cipherpeek python -m pytest -q` passes.
6. `docker compose ps` shows 8080 and 9050 published on 127.0.0.1.
7. On macOS and Windows with Docker Desktop, repeat 1 to 6.
