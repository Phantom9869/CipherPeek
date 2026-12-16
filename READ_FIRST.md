# Read this first

You have about 45 minutes for a first pass over the code. The defenses and the defense-aware eval are already implemented. The section at the bottom is how to study them before the finale on 18 Dec. The stage script is [PRESENTING.md](PRESENTING.md). The Windows hotspot runbook is [docs/HOTSPOT_DEMO.md](docs/HOTSPOT_DEMO.md).

The game-plan PDF is the original pitch. Its accuracy numbers and overhead ranges are hypotheses. Do not copy them into the dashboard, the README, or a slide as if this repo had produced them. When you have measurements, write those, and say how many traces they came from.

Run commands from the repo root. `README.md` has the install and the `make` targets. This file is the map.

## How the pieces fit

A browser connects to `127.0.0.1:9050`. The client proxy opens one TLS connection to the relay on `127.0.0.1:9051` and multiplexes many browser sockets onto it as numbered streams. Each website request is one stream: a CONTROL `OPEN`, then DATA frames both ways, then `CLOSE`. DUMMY frames are padding or chaff. The receiver throws them away.

Both processes run `Defense.transform` on frames they are about to send. Mode 0 returns the frame unchanged. Mode 1 and mode 2 are implemented; the section at the bottom is how they work. The dashboard talks to port 9052, which forwards a MODE control frame so the relay switches on the same TLS session.

The observer does not see frames. They see TCP packets on port 9051. `collector/capture.py` records one CSV per visit. `collector/live_capture.py` appends the same columns to `var/live_packets.csv` for the page. The dashboard scores only the packets from the visit you trigger, so two sites do not get mixed into one guess. `var/live_trace.csv` is still written: it is the proxy's frame sizes, for when you are debugging padding. It is a different series. Do not train on it.

## Reading order

Skim each module docstring, then the functions named below. The SOCKS and tshark details are ordinary parsing; read them when you change them, not before you understand the tunnel.

1. `proxy/framing.py` (about 8 minutes). This is the contract. `encode` / `FrameDecoder.feed` put a 4-byte length in front of each frame so a TCP read can contain half a frame or several frames. `make_data` / `parse_data` are the padding hook: the first two body bytes are the real length, and bytes after that are ignored. `make_dummy` builds a frame the peer will drop. CONTROL text is `verb\narg\narg` via `control_body`.

2. `proxy/defenses.py` (about 8 minutes). Read `Defense`, then `NoDefense`, then `NaivePadding._pad` and `ChameleonMorphing._maybe_choose` / `_shape`. `proxy/candidates.py` is the HiLoD pool.

3. `proxy/radix_trie.py` (about 4 minutes). `insert` and `match`. Edges are runs of +1/-1. `match` returns every template id that starts with the prefix.

4. `proxy/tunnel.py` (about 5 minutes). `send` holds a lock, applies `transform`, sleeps for `delay_seconds`, writes bytes. `recv_loop` logs every frame, skips DUMMY, and hands you the rest. A delay stalls every stream, because the lock is shared. That is intentional and easy to forget.

5. `proxy/relay.py` (about 6 minutes). `handle_tunnel` is the whole exit. OPEN becomes `asyncio.open_connection`. DATA is written to that socket. Bytes coming back become DATA frames. MODE calls `require_implemented` and answers MODE_OK or MODE_FAIL. Each connection gets its own defense instance.

6. `proxy/client.py` (about 10 minutes). `Stream` is one browser socket. `connect_forever` redials the relay and sends the current mode. `open_stream` / `pump_upload` move bytes. `switch_mode` is what port 9052 calls. `start()` on a stream is delayed until after the SOCKS or CONNECT success line, so downloaded bytes cannot overtake that line.

7. `proxy/browser_proxy.py` (about 5 minutes). You need this only to see where a browser socket becomes a stream. HTTP absolute-form requests are rewritten to origin-form and forced to `Connection: close`, so one proxy connection is one origin response. HTTPS is CONNECT, and the bytes after the 200 are an opaque pipe (that pipe is the real site's TLS).

8. `collector/capture.py` and `collector/live_capture.py` (about 6 minutes). `run` is the overnight collector: 15 sites by 30 visits, and `visit_done` skips a CSV that already has packets. `--lab` refuses `lo` and writes `data/traces/lab`. `live_capture.py` is the same tshark fields, one growing file, which is what the page scores. `DEMO.md` is the presenter script. `--tunnel-port` must stay 9051.

9. `features/extract.py` (about 5 minutes). `extract_features` is the whole vector. The names are the API. The comments name k-fingerprinting (Hayes and Danezis, USENIX Security 2016) and CUMUL (Panchenko et al., NDSS 2016). This is the same families, not a full reproduction of either paper. Add features here if you want them, then retrain. `infer_live.py` refuses a model whose feature list does not match.

10. `eval/overhead.py` (about 3 minutes). Two functions, `bandwidth_overhead` and `time_overhead`. Ratios, not percentages. `overhead_from_traces` pairs one raw visit with one defended visit.

11. `models/train.py` and `models/infer_live.py` (about 6 minutes). `load_dataset` uses the parent directory as the label. The saved forest is fit on every row so the live page has a model. The accuracy in `results/latest.json` is cross-validated, and small runs set `unreliable` to true. `classify_window` scores a trace. `rows_between` is how a visit is cut out of the live CSV. Point both at tshark files, not the frame log.

12. `eval/defense_aware.py` (about 4 minutes). `simulate_visit` replays a trace through the defense classes. `run_simulated` is the offline path. `run_live` reads real `mode0`/`mode1`/`mode2` captures. `source` in the JSON says which one you ran.

13. `dashboard/app.py` and `dashboard/static/index.html` (about 6 minutes). The page tails `var/live_packets.csv`, scores the open visit, and proxies `/api/mode` to port 9052. `POST /api/visit` is the Visit button and `scripts/visit.sh`. The strip is Chart.js when the CDN loads, and plain divs when it does not.

Tests in `tests/` are the executable version of the contracts: frames round-trip, a dummy is dropped, a local `http.server` page comes back through both the HTTP proxy and SOCKS, features match a hand-built trace, overhead matches the formulas, and a tiny synthetic training run separates two obvious classes.

## HOW THE RESEARCH PARTS WORK

The paper is Cui et al., "Chameleon: Robust Defense Against Tor Website Fingerprinting via Many-to-Many Traffic Morphing", arXiv:2608.20160. It is a Tor pluggable-transport paper. This tunnel is not Tor. The notes below say where the code follows the paper and where it does not. Do not quote the paper's accuracy or overhead numbers as if they were measured here.

### Mode 1, fixed buckets

`NaivePadding._pad` in `proxy/defenses.py`. A DATA body is the 2-byte real length plus the bytes. `bucket_size` rounds that length up (default bucket 1400) and the extra bytes are zeros. `parse_data` on the other side returns only the real bytes.

Worked example. Payload `b"hello"`, bucket 64. The real body is 2 + 5 = 7 bytes. `bucket_size(7, 64)` is 64, so one frame goes out and `parse_data` returns `b"hello"`. A 100-byte payload with bucket 32 does not fit in one frame. `_pad` walks it in steps of 30. The receiver writes each piece in order. That concatenation is the reassembly. `tests/test_defenses.py` checks both.

`idle_frames` emits one DUMMY of the bucket size every `dummy_interval` seconds (default 0.05) even when the browser is quiet. `Tunnel._idle_loop` polls it. Set `CIPHERPEEK_PAD_INTERVAL=0` to turn chaff off. CONTROL frames are never padded.

### The trie

`RadixTrie.insert` and `match` in `proxy/radix_trie.py`. Directions are only +1 and -1. An edge label is a run of them, and a partial overlap splits the edge. Every node stores the set of template ids that pass through it.

Worked example, also the test:

- insert `[+1, -1, +1]` as `a`, `[+1, -1, -1]` as `b`, `[-1, +1]` as `c`
- `match([+1, -1])` is `a` and `b`. Two traces share a prefix, so one prefix is not one site.
- `match([+1, -1, +1])` is only `a`
- `match([+1, +1])` is empty
- inserting `a` again does not duplicate it

`match([])` is every id. That is the root.

### Mode 2, many-to-many morphing

`ChameleonMorphing` in `proxy/defenses.py`. The pool is built by `hilod_select` in `proxy/candidates.py`.

Offline: load mode-0 traces, score them with HiLoD (far from their own class, close to other classes), keep the top half, insert their direction sequences into one trie. The same files must be on the client and the relay. The template id is the relative path, not the site name.

Online: the client appends each DATA direction it sends or receives (`observe`). From two directions onward, `match` returns the traces that still fit. If more than 10 remain, it waits, up to 8 directions, then picks one remaining id at random. Random is the many-to-many part. The same site can land on a different template next visit, and different sites can land on one template.

The client sends `CONTROL TARGET <id>` on the tunnel. The relay's `set_target` keeps the template lengths whose direction is -1. The client keeps the +1 lengths. Each side follows that subsequence: pad or split real bytes into the next slot (`_shape`). Slots are capped at 48 packets and clamped to 64–1400 bytes. If real bytes remain when the template ends, the client picks another template, at most three times, and sends a new `TARGET`. After that, leftover bytes are bucket-padded so the page still finishes. `idle_frames` fills unused slots with dummies, which is the tail of full-trace morphing. The first version of this class stopped at the end of the real bytes (trace cut-off). That left packet count intact, so a retrained forest still scored 97.3% on the 450-trace set. The reassignment and the dummy tail are the change. They lowered bandwidth overhead and did not lower retrained accuracy. The numbers are in RESULTS.md.

`parse_data` on each DATA frame, written in order, is the reassembly. DUMMY frames are dropped in `Tunnel.recv_loop` and never touch the socket.

### What was simplified, and why

- HiLoD uses packet count, mean size, burst count, mean burst length, and eight signed sizes. The paper also uses inter-packet-time quartiles and short/long burst shares. The short vector is the same kind of signal and stays readable. With fewer than four traces the score has no real neighbors, so every trace is kept.
- If the exact prefix misses, the code shortens it until `match` hits. The paper's Appendix C uses a z-score and an L2 embedding for that case.
- The paper synchronizes the chosen template with a run of dummy packets, because a Tor pluggable transport has no side channel. This tunnel already has CONTROL frames inside TLS. The observer sees a packet and cannot read the verb. Dummy-count sync races with real traffic on a multiplexed link, so the code sends `TARGET` instead.
- The paper's Algorithm 2 flips one direction bit in the template so real packets do not have to sit in a buffer. This code does not flip directions. It reassigns to a new template at most three times, then bucket-pads.
- Each endpoint morphs only the template packets in its own direction. The paper shapes the combined sequence. We cannot emit the peer's direction.
- No open-world class, no defense-aware autoencoder, no Tor cells.

### Defense-aware numbers

`python -m eval.defense_aware --simulate data/traces/mode0` replays each visit through the same classes and writes `results/latest.json` plus `results/defense_aware.png`. `source` is `simulated`. `--live data/traces` reads `mode0`, `mode1`, and `mode2` captured with the proxy actually in that mode. Do not mix the two stories.

For each mode the script trains a new forest on that mode and cross-validates it. That is the retrained attacker. It also scores the mode-0 forest on the defended traces without retraining. That is zero-shot, stored as `zero_shot_accuracy` and mentioned in `detail`. The dashboard's accuracy column is the retrained number. Overhead is the mean of `eval.overhead` against the paired mode-0 visit.

A row with `unreliable: true`, or a `detail` that says the set is too small, is a pipeline check. It is not a result. The game-plan PDF's percentages are not a substitute.

### Questions a judge may ask

Why doesn't DNS or SNI already name the site? On a normal HTTPS connection, yes. Here the browser only talks to 127.0.0.1:9050, and the capture is filtered to the tunnel port 9051. The hostname is inside the TLS tunnel. Someone watching every interface on this laptop can still see the relay's exit. Say that.

Why doesn't padding stop the attack? Fixed buckets and steady dummies can leave the order of bursts and the rough timing in place. An attacker who retrains on padded traces is learning that new shape. Whether it works is an empirical question on a real dataset. A handful of loopback traces does not answer it.

How do the two ends pick the same template? The client picks from the trie and sends `TARGET` inside the tunnel. The observer's capture has no verb, only lengths. The paper uses dummy counts for the same job because a Tor bridge cannot add our control frame.

Is the overhead practical? Read the bandwidth and time columns and the `n_traces` next to them. If the flag says unreliable, say the sample is too small and what you would collect on the lab network.

Why would Barracuda care? Most enterprise traffic is encrypted. Metadata still leaks which site a session was. The product story is what an on-path observer can learn, and what it costs to reduce that.

### What the 15-site run showed

Closed world, loopback, not a lab NIC. Mode 0 is 15 sites × 30 visits (450 traces). Total bytes alone, with no other feature, score 98.0% under the same 5-fold split. The sites span about 0.03 MB (imdb) to 18 MB (amazon). A defense that still delivers the page cannot hide that gap unless it pads the small sites up to the large ones.

Padding every trace up to 2 MB and giving them a fixed direction pattern dropped retrained accuracy to 66.9%, but the mean bandwidth overhead was 8.1 because the small sites grew by orders of magnitude. That is not a sensible overhead. Within the overhead of the defenses below, retrained accuracy stays about 97–99%.

Simulated on all 450 visits, defenses applied offline:

| Mode | Retrained | Zero-shot | Bandwidth overhead | Time overhead |
| --- | --- | --- | --- | --- |
| 0 | 0.993 | 0.993 | 0 | 0 |
| 1 buckets | 0.989 | 0.860 | 0.71 | 0 |
| 2 cut-off (first version) | 0.973 | 0.469 | 0.79 | 0.18 |
| 2 full-trace (current) | 0.987 | 0.649 | 0.32 | 0.02 |

Live captures through the proxy, mode 1 and mode 2 at 15 × 8 visits (120 traces each), mode 0 the 450 above. Time overhead is higher live because the capture includes the dummy tail in wall-clock time. Simulated mode 1 places those dummies inside the original timeline, so its time overhead is 0.

| Mode | Retrained | Zero-shot | Bandwidth overhead | Time overhead | Traces |
| --- | --- | --- | --- | --- | --- |
| 0 live | 0.993 | 0.993 | 0 | 0 | 450 |
| 1 live | 1.000 | 0.608 | 1.03 | 1.61 | 120 |
| 2 live | 0.983 | 0.683 | 0.35 | 0.22 | 120 |

Zero-shot falls and retraining brings it back. That is the result. It is not the PDF's hypothesis that mode 2 stays low after retraining. Do not put the PDF's percentages on a slide.

### Before the lab

Recollect on the network you will demo. `make lab IFACE=...` if the relay is not on 127.0.0.1, otherwise capture `lo` into `data/traces/lab`, and train that directory. Do not merge it with a home loopback set. Rehearse mode 0, then mode 1 with the retrained number, then mode 2 with the retrained number and the overhead. If a beat is weak, say what you measured.
