# Read this first

You have about 45 minutes for a first pass over the code, then about a day and a half (16 Dec afternoon through 17 Dec) to build the three research pieces before the expo on 18 Dec. The plumbing already runs. Your job is the defenses and the experiment that measures them.

The game-plan PDF is the original pitch. Its accuracy numbers and overhead ranges are hypotheses. Do not copy them into the dashboard, the README, or a slide as if this repo had produced them. When you have measurements, write those, and say how many traces they came from.

Run commands from the repo root. `README.md` has the install and the `make` targets. This file is the map.

## How the pieces fit

A browser connects to `127.0.0.1:9050`. The client proxy opens one TLS connection to the relay on `127.0.0.1:9051` and multiplexes many browser sockets onto it as numbered streams. Each website request is one stream: a CONTROL `OPEN`, then DATA frames both ways, then `CLOSE`. DUMMY frames are padding or chaff. The receiver throws them away.

Both processes run `Defense.transform` on frames they are about to send. Mode 0 returns the frame unchanged. Your mode 1 and mode 2 replace that function. The dashboard talks to port 9052, which forwards a MODE control frame so the relay switches too. A stub mode is refused. The live mode stays where it was.

The observer does not see frames. They see TCP packets on port 9051. `collector/capture.py` records one CSV per visit. `collector/live_capture.py` appends the same columns to `var/live_packets.csv` for the page. The dashboard scores only the packets from the visit you trigger, so two sites do not get mixed into one guess. `var/live_trace.csv` is still written: it is the proxy's frame sizes, for when you are debugging padding. It is a different series. Do not train on it.

## Reading order

Skim each module docstring, then the functions named below. The SOCKS and tshark details are ordinary parsing; read them when you change them, not before you understand the tunnel.

1. `proxy/framing.py` (about 8 minutes). This is the contract. `encode` / `FrameDecoder.feed` put a 4-byte length in front of each frame so a TCP read can contain half a frame or several frames. `make_data` / `parse_data` are the padding hook: the first two body bytes are the real length, and bytes after that are ignored. `make_dummy` builds a frame the peer will drop. CONTROL text is `verb\narg\narg` via `control_body`.

2. `proxy/defenses.py` (about 8 minutes). Read `Defense`, then `NoDefense`, then the two class docstrings in full. Those docstrings are the assignment. `require_implemented` is why the proxy will not load your class until you set `implemented = True`.

3. `proxy/radix_trie.py` (about 4 minutes). Docstring and two methods. Nothing in the running proxy calls them yet.

4. `proxy/tunnel.py` (about 5 minutes). `send` holds a lock, applies `transform`, sleeps for `delay_seconds`, writes bytes. `recv_loop` logs every frame, skips DUMMY, and hands you the rest. A delay stalls every stream, because the lock is shared. That is intentional and easy to forget.

5. `proxy/relay.py` (about 6 minutes). `handle_tunnel` is the whole exit. OPEN becomes `asyncio.open_connection`. DATA is written to that socket. Bytes coming back become DATA frames. MODE calls `require_implemented` and answers MODE_OK or MODE_FAIL. Each connection gets its own defense instance.

6. `proxy/client.py` (about 10 minutes). `Stream` is one browser socket. `connect_forever` redials the relay and sends the current mode. `open_stream` / `pump_upload` move bytes. `switch_mode` is what port 9052 calls. `start()` on a stream is delayed until after the SOCKS or CONNECT success line, so downloaded bytes cannot overtake that line.

7. `proxy/browser_proxy.py` (about 5 minutes). You need this only to see where a browser socket becomes a stream. HTTP absolute-form requests are rewritten to origin-form and forced to `Connection: close`, so one proxy connection is one origin response. HTTPS is CONNECT, and the bytes after the 200 are an opaque pipe (that pipe is the real site's TLS).

8. `collector/capture.py` and `collector/live_capture.py` (about 6 minutes). `run` is the overnight collector: 15 sites by 30 visits, and `visit_done` skips a CSV that already has packets. `--lab` refuses `lo` and writes `data/traces/lab`. `live_capture.py` is the same tshark fields, one growing file, which is what the page scores. `DEMO.md` is the presenter script. `--tunnel-port` must stay 9051.

9. `features/extract.py` (about 5 minutes). `extract_features` is the whole vector. The names are the API. The comments name k-fingerprinting (Hayes and Danezis, USENIX Security 2016) and CUMUL (Panchenko et al., NDSS 2016). This is the same families, not a full reproduction of either paper. Add features here if you want them, then retrain. `infer_live.py` refuses a model whose feature list does not match.

10. `eval/overhead.py` (about 3 minutes). Two functions, `bandwidth_overhead` and `time_overhead`. Ratios, not percentages. `overhead_from_traces` pairs one raw visit with one defended visit.

11. `models/train.py` and `models/infer_live.py` (about 6 minutes). `load_dataset` uses the parent directory as the label. The saved forest is fit on every row so the live page has a model. The accuracy in `results/latest.json` is cross-validated, and small runs set `unreliable` to true. `classify_window` scores a trace. `rows_between` is how a visit is cut out of the live CSV. Point both at tshark files, not the frame log.

12. `eval/defense_aware.py` (about 4 minutes). Read the module docstring. That is the experiment. The function raises until you replace it.

13. `dashboard/app.py` and `dashboard/static/index.html` (about 6 minutes). The page tails `var/live_packets.csv`, scores the open visit, and proxies `/api/mode` to port 9052. `POST /api/visit` is the Visit button and `scripts/visit.sh`. The strip is Chart.js when the CDN loads, and plain divs when it does not.

Tests in `tests/` are the executable version of the contracts: frames round-trip, a dummy is dropped, a local `http.server` page comes back through both the HTTP proxy and SOCKS, features match a hand-built trace, overhead matches the formulas, and a tiny synthetic training run separates two obvious classes.

## YOUR PARTS

Do these in order. Each one has a hook that already exists. Do not start the later ones by rewriting the tunnel.

### 1. Naive padding (mode 1) — first half-day

File: `proxy/defenses.py`, class `NaivePadding`.

The class docstring is the spec. Short version:

- Return CONTROL frames unchanged, and return 0 from `delay_seconds` for them.
- For DATA, `parse_data` to get the real bytes, then `make_data(stream_id, data, pad_to=bucket)`. Pick the bucket yourself (a multiple of 512 bytes is the usual first try). `pad_to` includes the 2-byte length prefix.
- Append some `make_dummy(...)` frames so the total size is not a pure function of the real payload.
- Add a few milliseconds of jitter on DATA and DUMMY only.
- Set `implemented = True` only when a page load works. Until then the control port keeps returning 501, which is what you want.

Acceptance:

- `curl -x http://127.0.0.1:9050 https://example.com/` still returns a page.
- `curl -s -X POST localhost:9052/mode -d '{"mode":1}' -H 'Content-Type: application/json'` returns 200, and `GET /mode` reports mode 1.
- Collect a few visits in mode 0 and the same visits in mode 1. `python -m eval.overhead data/traces/mode0/<site>/000.csv data/traces/mode1/<site>/000.csv` prints a positive bandwidth overhead.
- Switching back to mode 0 brings sizes back down.
- `pytest` still passes. Add a unit test that a padded DATA frame still `parse_data`s to the original bytes.

Hint: TCP will segment a big frame, and TLS adds its own bytes. Check a tshark CSV, not only `var/live_trace.csv`, before you decide the buckets are working. The frame log is allowed to look cleaner than the capture.

### 2. Radix trie — next block, before morphing

File: `proxy/radix_trie.py`.

Implement `insert` and `match` as the module docstring describes. A plain binary trie (one direction, +1 or -1, per edge) is enough for a few dozen templates. A compressed radix trie is optional. Paper: https://arxiv.org/abs/2608.20160 . Use it for the algorithm. The PDF's summary is only a summary.

Acceptance, as a new test:

- Insert `[+1, -1, +1]` as `"a"`, `[+1, -1, -1]` as `"b"`, `[-1, +1]` as `"c"`.
- `match([+1, -1])` returns a and b.
- `match([+1, -1, +1])` returns only a.
- `match([+1, +1])` returns `[]`.
- Inserting the same id twice does not duplicate it.

### 3. Chameleon morphing (mode 2) — after the trie tests pass

File: `proxy/defenses.py`, class `ChameleonMorphing`. Use the trie. The class docstring has the shape:

- Templates come from real mode 0 traces (direction sequence and lengths), not from the site label.
- On each send, `match` the direction prefix so far and pick one remaining template at random. Random among the matches is the many-to-many part. A deterministic map from site to template gives the forest an easy feature.
- Shape what you send toward that template with `make_data(..., pad_to=)` , `make_dummy`, and `delay_seconds`. Cap the delay. A template that asks for a long stall will make Chromium time out, and the trace you collect will be a failure, not a morphed page.
- You only shape frames this process sends. The client shapes browser-to-relay traffic. The relay shapes the reverse. Start with each side doing that independently. If a retrained forest still separates the sites, coordinate the template id with a CONTROL message so both directions come from one template.
- Pass CONTROL through unchanged.
- A mode switch builds a new instance. Keep flow state on `self`.

Acceptance:

- The trie tests still pass, and a page load works with mode 2 selected.
- `GET /mode` reports mode 2.
- You can collect a mode 2 directory with the same sites as mode 0.

### 4. Defense-aware experiment — after you can collect mode 1 and mode 2

File: `eval/defense_aware.py`. Replace `run_experiment`. The docstring lists the steps. Use `models.train.load_dataset` and `models.train.cross_validated` rather than a second training script. Use `eval.overhead.overhead_from_traces` on paired visits (same site, same index).

Write `results/latest.json` with one row per mode you actually ran. Keys the dashboard already reads: `accuracy`, `top3_accuracy`, `bandwidth_overhead`, `time_overhead`, `n_traces`. Leave a mode out if you did not collect it.

Two numbers per defended mode matter:

- Zero-shot: the mode 0 model scored on defended traces.
- Retrained: a new model trained and tested on the defended traces.

The demo is the gap between them. A defense that only fools the old model is not the result the PDF is claiming, and you should not describe it that way.

Acceptance:

- `python -m eval.defense_aware --traces data/traces` finishes and updates the JSON.
- The table on http://127.0.0.1:8080 shows your rows.
- You can say, from your numbers, whether mode 2 beats mode 1 against a retrained model, and what bandwidth and time that cost. If it does not, say that. A measured failure is a better expo slide than a borrowed percentage.

There is no CNN and no LLM-topic capture in this tree. Leave both out unless the three items above already work and you still have time on the 17th.

## Suggested cut of the day and a half

16 Dec, after you have read this file and run `make test`, `make relay`, `make client`, and `make fetch`:

- Implement naive padding and the padding unit test.
- Collect a small mode 0 batch and a small mode 1 batch (same sites, same visit count).
- Run `eval.overhead` on one pair so you trust the sign of the number.

17 Dec morning:

- Trie, then its test, then mode 2.
- One page load under mode 2 before you collect a batch.

17 Dec afternoon:

- `defense_aware.py`, fill the results file, reload the dashboard.
- Rehearse the three beats: mode 0 guess, mode 1 with the retrained number, mode 2 with the retrained number and the overhead. If a beat is weak on the lab network, say what you measured.

Collect a short calibration batch on the network you will actually use in the Barracuda lab. A model trained on your home link can miss on a different link, and the `unreliable` flag exists so a nine-trace run is not presented as a finding.

## Things that will waste the afternoon

- Editing the frame format. The prefix and the DATA length are the hooks you need.
- Training on a mix of tshark CSVs and `var/live_trace.csv`.
- Pointing tshark at port 9050.
- Quoting the PDF. Quote `results/latest.json`, and read the `detail` string next to the number.
- Setting `implemented = True` before `curl` through the proxy works. The 501 is there so a half-written `transform` cannot kill a demo that was happily running in mode 0.
