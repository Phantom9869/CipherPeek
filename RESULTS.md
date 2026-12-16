# Results

Closed-world website fingerprinting on the CipherPeek tunnel. The observer's features are the ones in `features/extract.py` (counts, byte totals, bursts, inter-arrival times, a size histogram, the first 20 signed sizes, and 20 CUMUL samples). The classifier is a random forest, 5-fold stratified cross-validation, retrained on the defended traces. Zero-shot is the mode-0 forest scored on the defended traces without retraining.

All of this was captured on loopback (`lo`), with the relay on `127.0.0.1:9051`. Loopback packets are not cut at 1500 bytes, and total bytes alone score **0.980** on the mode-0 set. A capture on a real NIC will not match these lengths. Recollect with `make lab` before treating any number as a lab result. The game-plan PDF's percentages are not these numbers.

`unreliable` is false because each reported row has at least 30 traces, at least 5 per site, and 5 folds. The loopback caveat is separate from that flag.

## Dataset

| Set | How it was made | Sites | Visits | Traces | Failures |
| --- | --- | --- | --- | --- | --- |
| Mode 0 | Live browser through the tunnel, no defense | 15 | 30 | 450 | 0 |
| Mode 1 and 2, simulated | Same 450 visits, defenses applied offline by `eval/defense_aware.py --simulate` | 15 | 30 | 450 |  |
| Mode 1 live | Browser through the tunnel with naive padding | 15 | 8 | 120 | 0 |
| Mode 2 live | Browser through the tunnel with full-trace morphing | 15 | 8 | 120 | 0 |

Sites: en.wikipedia.org, github.com, stackoverflow.com, news.ycombinator.com, www.bbc.com, www.nytimes.com, www.theguardian.com, www.reddit.com, www.amazon.com, www.cloudflare.com, www.mozilla.org, www.apple.com, www.microsoft.com, www.imdb.com, archive.org.

Median page size on mode 0 runs from about 0.03 MB (www.imdb.com) to about 18 MB (www.amazon.com).

## Simulated, all 450 visits

This is the matched comparison. `results/latest.json` is this table. `results/baseline_cutoff.json` is the earlier mode-2 cut-off.

| Mode | Retrained accuracy | Top-3 | Zero-shot | Bandwidth overhead | Time overhead |
| --- | --- | --- | --- | --- | --- |
| 0 pass-through | 0.993 | 0.993 | 0.993 | 0 | 0 |
| 1 naive padding | 0.989 | 0.993 | 0.860 | 0.71 | 0 |
| 2 cut-off morphing | 0.973 | 0.998 | 0.469 | 0.79 | 0.18 |
| 2 full-trace morphing | 0.987 | 0.993 | 0.649 | 0.32 | 0.02 |

Simulated mode 1 places constant-rate dummies inside the original time span, so time overhead is 0 there. The live row below is the one to quote for time.

## Live captures

`results/live.json`. Mode 1 and 2 overhead is paired with the mode-0 visit of the same index (8 pairs per site).

| Mode | Traces | Retrained accuracy | Top-3 | Zero-shot | Bandwidth overhead | Time overhead |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 450 | 0.993 | 0.993 | 0.993 | 0 | 0 |
| 1 | 120 | 1.000 | 1.000 | 0.608 | 1.03 | 1.61 |
| 2 | 120 | 0.983 | 0.992 | 0.683 | 0.35 | 0.22 |

## What was changed in mode 2, and what it did

The first morphing implementation was trace cut-off: reshape packets only while real bytes were flowing. On the 450-trace simulation that left retrained accuracy at 0.973. Zero-shot fell to 0.469, which is the old model being confused, not a defense-aware result.

The current code (`ChameleonMorphing._shape` and `idle_frames`):

- Picks the template from the first two directions, or from the whole pool if that prefix matches fewer than four templates, so the target is shared across sites instead of collapsing to one site.
- Follows that template for up to 48 packets per direction, sizes clamped to 64–1400 bytes.
- If real bytes remain, picks another template, at most three times (the paper's full-trace reassignment), then bucket-pads.
- Fills unused template slots with dummies after the real bytes.

On the same 450 visits, retrained accuracy went to 0.987, zero-shot to 0.649, bandwidth overhead from 0.79 to 0.32, and time overhead from 0.18 to 0.02. Overhead improved. Defense-aware accuracy did not.

A separate probe, not shipped as the defense: total bytes alone score 0.980. Quantizing every packet to 1400 bytes, which keeps volume, still scores 0.987. Padding every trace up to 2 MB and imposing one direction pattern drops accuracy to 0.669, with a mean bandwidth overhead of 8.1 (median 0.09, because the small sites pay almost all of it). That overhead is not sensible, so it is not the mode-2 implementation.

## How to read this at the expo

The spoken order is [PRESENTING.md](PRESENTING.md). The live page's guess is the mode-0 model (zero-shot when a defense is on). The Retrained column is the defense-aware number.

Mode 0 on this set is a real leak: a retrained forest is about 99% accurate, and so is a model that sees only total bytes. Mode 1 and mode 2 both drop the zero-shot number and do not survive retraining, at overheads of roughly 0.3 to 1.0 in bandwidth. Say that the sample is closed-world, collected on loopback, and that a NIC capture is future work. Do not claim that Chameleon held against a retrained attacker. That is not what this run measured.
