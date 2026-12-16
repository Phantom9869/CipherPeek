# Veth capture, round hold-out

Preliminary. 15 sites, 5 rounds, 75 traces, one visit per site per round. Every site in `collector/sites.txt` produced a trace in every round. None were dropped and none were invented. This is not a finding you should put next to someone else's headline as a win.

## How it was captured

The relay runs in a network namespace. A veth pair (`veth-host` 10.88.0.1, `veth-relay` 10.88.0.2, MTU 1500) carries the TLS tunnel. TSO, GSO, and GRO are off, so the capture is not one 32KB segment. tshark on `veth-host` uses snaplen 96 and the filter `tcp port 9051`. Each row is `frame.time_epoch`, direction, and `frame.len` (the on-wire length, not the 96 stored bytes). Direction is +1 when the source IP is the client proxy (10.88.0.1) and -1 when the packet is addressed to that IP.

Headless Chromium on the same machine loads the site through the local proxy. The relay in the namespace makes the real connection. The longest frame in the set is 1514 bytes.

`scripts/veth_up.sh` builds the namespace. `python -m collector.veth_rounds` does the visits. Traces are under `data/traces/veth/roundNN/<host>/000.csv`.

This is not the teammate's Docker-bridge capture. There is no Docker. The two ends are a host and a netns, not two containers on a bridge.

This is not a hotspot. There is no second device and no Wi-Fi. The browser is on the capturing machine. The trace is only the CipherPeek tunnel, not the Mac's whole traffic, not DNS, and not the relay's exit connections. A real hotspot capture still has to be done on the Windows adapter. See [HOTSPOT_DEMO.md](HOTSPOT_DEMO.md).

This is also not the loopback collection behind the 0.993 number. Loopback packets are not cut at 1500 bytes. These are.

## Evaluation

Leave-one-round-out. A whole round is the test set. The forest is fit only on the other rounds. No scaling. The inner search, when used, is another leave-one-round-out on the training rounds only.

Chance for 15 sites is 0.067.

| Procedure | Held-out accuracy |
| --- | --- |
| Random forest, fixed (200 trees, depth unlimited, `min_samples_leaf=1`) | 0.973 |
| Same forest, inner hyperparameter search | 0.933 |
| XGBoost, fixed (100 trees, depth 4), no scaling | 0.840 |
| Bytes only (one feature: total length) | 0.653 |
| Shuffled labels, same fixed forest and same round splits | 0.027 |

Per-round fixed-forest accuracy was 1.00, 1.00, 0.933, 1.00, 0.933. The shuffle (0.027) is at or under chance (0.067), so the split is not memorizing labels from the same round.

The 0.973 figure is one description of this 75-trace set. It is not the 0.993 loopback cross-validation (450 traces, folds that can split visits from the same session). It is not comparable to a reported ~55.6% that is 12-way and within-group on a Docker-bridge capture. Bytes alone score 0.653 here because these 15 homepages are different sizes. A within-group task would be harder. This run did not do that task.

## Refinements that were not kept

Inner search over `max_depth` in {6, 12, unlimited} and `min_samples_leaf` in {1, 2}. Held-out accuracy went from 0.973 to 0.933. The search fit the tiny inner rounds and did worse on the round it had not seen. The fixed forest stays.

XGBoost at the fixed settings above scored 0.840, below the forest. It is not the saved demo model. `xgboost` is not a required dependency; the eval skips it when the import fails.

No feature was added. The existing vector already beats bytes-only by a wide margin on this set (0.973 vs 0.653). Adding features on 75 traces would be fitting noise.

## Defense cost (simulated on these traces)

Offline replay of the existing defenses. The mode-2 template pool for each test round is built only from the other rounds. Not a second live capture. Mode 1's simulated time overhead is 0 because the dummies are placed inside the original time span. That is a property of the simulator.

| Mode | Retrained accuracy | Zero-shot | Bandwidth overhead | Time overhead |
| --- | --- | --- | --- | --- |
| 0, the capture itself | 0.973 | 0.973 | 0 | 0 |
| 1 naive padding | 0.960 | 0.267 | 1.77 | 0 (simulator) |
| 2 Chameleon | 0.907 | 0.400 | 0.465 | 0.005 |

Mode 2's retrained accuracy is 0.066 below the undefended forest, about one trace in fifteen, on five rounds. That is too small to treat as evidence the defense works against a retrained attacker. Zero-shot does fall (0.973 to 0.400). Bandwidth overhead is +46.5%, not a ~+682% figure from a different system. The defense code was not changed.

Numbers are in `results/veth_holdout.json`.
