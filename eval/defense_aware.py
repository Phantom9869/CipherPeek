"""Defense-aware evaluation. Stub: the experiment is yours to run.

The plumbing around it already exists. Traces live in
``data/traces/mode{0,1,2}/<site>/<visit>.csv``. Features come from
``features/extract.py``. A single-mode training run is ``models/train.py``.
Pairwise overhead is ``eval/overhead.py``. This module is the piece that
ties those together the way a defense paper has to.

What to implement
-----------------
A website-fingerprinting result is not "the old model gets confused".
An attacker who can see the defense will retrain. So:

1. Collect the same sites under mode 0, mode 1, and mode 2. Keep the
   browser path the same so the defense is the only change. Capture
   does not flip the mode for you; set it (the dashboard toggle or
   ``POST /mode``) before each batch, and pass ``--mode`` so the output
   directory matches.

2. For each mode, train a fresh classifier on that mode's traces and
   score it on held-out traces from the same mode. That number is the
   defense-aware accuracy. Also score the *mode 0* model on mode 1 and
   mode 2 traces without retraining. The gap between those two numbers
   is the demo: a defense can look strong against a stale model and
   weak against a retrained one.

3. Pair each defended visit with the mode 0 visit of the same site and
   index. Average ``bandwidth_overhead`` and ``time_overhead`` from
   ``eval/overhead.py``. Mode 0 against itself is the baseline (both
   overheads are 0 by definition).

4. Write the numbers into ``results/latest.json``, one row per mode,
   using the keys the dashboard already reads: ``accuracy``,
   ``top3_accuracy``, ``bandwidth_overhead``, ``time_overhead``,
   ``n_traces``. Leave a row out if you did not collect that mode.
   Do not fill a cell with a number you did not measure.

5. Write a few sentences, in your own words, about what the table shows.
   The percentages in the game-plan PDF are hypotheses. They are not
   targets, and they are not a fallback if a run is short.

Practical notes
---------------
- Closed world only, unless you add an "other" class yourself. This
  repo does not build an open-world threshold.
- With a handful of visits the confidence interval is wide. Say how
  many traces you actually had.
- ``models/train.py`` already refuses to pretend a tiny run is a
  result. Reuse ``load_dataset`` and ``cross_validated`` rather than
  forking a second training script.
- There is no CNN and no LLM-topic capture in this repo. Do not add
  them on the expo critical path.

Acceptance
----------
- ``python -m eval.defense_aware --traces data/traces`` returns and
  writes ``results/latest.json``.
- The dashboard table shows the rows you measured.
- You can explain zero-shot versus retrained in one sentence, and you
  can point at the overhead columns as measured ratios.
"""

from __future__ import annotations


def run_experiment(traces_root: str = "data/traces", results_path: str = "results/latest.json") -> None:
    """Run the defense-aware comparison. You implement this."""

    raise NotImplementedError(
        "Defense-aware evaluation is not implemented. Read the docstring "
        "in eval/defense_aware.py for the experiment, the output file, "
        f"and the acceptance check. traces={traces_root} results={results_path}"
    )


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Defense-aware comparison (student stub)")
    parser.add_argument("--traces", default="data/traces")
    parser.add_argument("--results", default="results/latest.json")
    args = parser.parse_args()
    try:
        run_experiment(args.traces, args.results)
    except NotImplementedError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
