# How CipherPeek works

The tunnel, the observer, and the two defenses (modes 1 and 2), with what was simplified and what the 15-site run measured.

## How the pieces fit

A browser connects to `127.0.0.1:9050`. The client proxy opens one TLS connection to the relay on `127.0.0.1:9051` and multiplexes many browser sockets onto it as numbered streams. Each website request is one stream: a CONTROL `OPEN`, then DATA frames both ways, then `CLOSE`. DUMMY frames are padding or chaff. The receiver throws them away.

Both processes run `Defense.transform` on frames they are about to send. Mode 0 returns the frame unchanged. Mode 1 and mode 2 are implemented; the sections below explain how they work. The dashboard talks to port 9052, which forwards a MODE control frame so the relay switches on the same TLS session.

The observer does not see frames. They see TCP packets on port 9051. `collector/capture.py` records one CSV per visit. `collector/live_capture.py` appends the same columns to `var/live_packets.csv` for the page. The dashboard scores only the packets from the visit you trigger, so two sites do not get mixed into one guess. `var/live_trace.csv` is still written: it is the proxy's frame sizes, for when you are debugging padding. It is a different series. Do not train on it.

## The defenses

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

A row with `unreliable: true`, or a `detail` that says the set is too small, is a pipeline check. It is not a result.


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

Zero-shot falls and retraining brings it back. That is the result. Mode 2 does not stay low after retraining.
