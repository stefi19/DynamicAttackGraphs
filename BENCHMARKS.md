# Matched replay protocol

See the [numerical appendix and plots](research/results/README.md). Run
`python3 scripts/summarize_pilots.py` to validate the paired CSVs and
regenerate the appendix without rerunning the benchmarks.

The pre-session CSVs, plots and `legacy_benchmarks` are archived controls.
Their timers and outputs differ. Use `run_benchmarks` for new experiments.

```bash
cargo build --locked --release --example run_benchmarks
bin=target/release/examples/run_benchmarks
for engine in fresh live rebuild explicit; do
  "$bin" --engine "$engine" --topology mixed --size 4 --steps 100 \
    --seed 7 --repetitions 3 --csv "$engine.csv"
done
python3 scripts/plot_trials.py comparison.svg fresh.csv live.csv rebuild.csv explicit.csv
```

Run each engine separately on an idle host. Record Git SHA, `rustc -Vv`,
CPU, OS, memory, allocator, load and command line. The runner persists
the exact generated input and ordered batches next to each CSV as `.trace`.
Add `--replay explicit.trace` with matching generation arguments to verify byte
identity before running. Replay requires the same generator and locked RNG.
Use distinct paths. Repeat with independent seeds and counterbalance engine
order. Treat epochs and repeated measurements of one seed as dependent.
For inference use paired per-seed summaries and resample whole seeds.
The plot reports descriptive medians, including every slower epoch in the
paired ratio count. Retain all raw rows and report tails and setup separately.

## Estimands

* `live` and `fresh` maintain the same E, X, O and G sets. Delivery copies the
  ordered identities. `explicit` and `rebuild` additionally provide all enabled
  ground applications. Delivery is a complete queried slice or, with `--full`,
  an ordered copy of the complete graph. Use `--every K` for every Kth request
  or zero for update-only. A missing query time means no request. Compare
  equivalent products and schedules. Compare live and explicit update costs
  on the same trace to estimate provenance overhead.
* Setup includes initial loading and the first completed frontier. `update_ns`
  starts before applying the batch and ends when the engine can answer.
  Fresh modes validate and edit a snapshot, replace the previous worker
  and run the same DD plan. This includes rebuilding input indexes and
  retiring the previous worker. Live modes validate touched keys and
  integrate signed differences. Final teardown, trace I/O, RSS sampling
  and oracle work are outside the timer. Single worker, no concurrency.
  This compares end-to-end APIs. It does not isolate operator cost.
* `query_ns` stops when the owned answer is available, before dropping it.
  The plot sums update and requested delivery per epoch before aggregation.
  Ratios use fresh divided by incremental for each paired epoch.
  `rss_bytes` samples current process RSS before the query via `ps` in KiB
  converted to bytes. Unavailable samples stay empty. This includes DD,
  trace storage, allocator retention and previous queries. It is neither
  peak usage nor an attribution to a specific index. Use separate processes
  for independent memory trials. Sampling itself can perturb cache state.
* After all timing, a second replay checks every snapshot, query and applicable
  delta by identity against the naive closure and exhaustive grounding oracle.
  The CSV reports both signs of changes, absolute relation changes, endpoint
  union, event and net counts. J columns describe oracle workload even for
  membership-only modes. Setup is repeated per row for joining, charged once
  per run. These logical counts exclude internal joins and DD trace merges.

## Workloads

`--size N` (N ≥ 2) is leaves for star, nodes for chain and random, grid
side for mesh and mixed, web tier width for enterprise and both factor
widths for product. Alternate a patch with its inverse. Chain cuts node 1,
random picks a non-start chain node, star cuts the goal leaf. Mixed batches
change all six relations on the grid, with reversible additions and removals.
Product has N source executions and N vulnerability records yielding one
destination execution. Removing a record loses N applications while keeping
membership fixed. Small smoke runs test the apparatus. Use long runs,
several sizes and independent seeds before drawing broader conclusions.

## Compact controls

Use `--engine factorised` or `--engine indexed` with the same trace as
`explicit` and `rebuild`. See [derivation and cost model](FACTORISATION.md).
The full product test uses `--topology product --full` and two sizes, 2 and
32. Validate the entire answer outside timing even on skipped query epochs.
Compare retained factor slots analytically and process RSS empirically.
Separate readiness from delivery. Indexed mode joins on request and does
not supply change history.

## Subscribed slices

Use `--engine selective` and compare `explicit`, `factorised` and `indexed`
on the same subscribed goal at `--every 1` and `--every 5`. Full graph
delivery is unsupported by this mode. Query frequency controls delivery,
while maintenance runs every epoch. The benchmark checks the union change
against differences of scan-based slices, including false goals.

`SelectiveEngine::new` subscribes to an arbitrary set of derived roots.
`set_goals` replaces the set. `changes` is the signed change in the union
from the last operation, including subscription changes. `goal_slice`
distinguishes an unsubscribed goal from an empty answer. Shared heads have
one cached bucket. Source indexes and full truth remain available.

Correctness follows by case analysis on incoming rules. Access, Own and Goal
have unique bodies determined by the head, so a change requires a head
transition. Seed and local or remote record changes dirty their host.
Effective access changes dirty the destination, including deny transitions.
Any execution change conservatively dirties all execution buckets since it
can create a new predecessor. Every new or dirty bucket is expanded from
current indexes, including previously empty groups. Others have unchanged
incoming applications by these cases. A visited traversal from all current
roots thus finds exactly the new closure and discards unreachable cycles.
This traverses the entire subscribed region every epoch. Dense demand
can lose to reconstruction. A narrower trigger index would need to track
potential joins with currently missing rows.

## Indexed membership control

`--engine worklist` recomputes E, X, O and G from the updated snapshot.
It builds fresh effective adjacency, local privilege and destination/service
indexes, queues every starting execution and expands each distinct execution
once. This specializes semi-naive evaluation to one recursive premise.
A state is queued only from a seed or a valid rule. By induction on shortest
proof height each reachable state eventually enters the queue. The finite
state space bounds pushes even on cycles. Rebuilding after each batch drops
unsupported components. Projection of record IDs is safe for these truth
outputs only. See [Balbin and Ramamohanarao](https://doi.org/10.1016/0743-1066(87)90004-5)
and [Motik et al.](https://doi.org/10.1016/j.artint.2018.12.004).

Compare with `live` and `fresh`. The worklist is single-threaded and has
no channel or DD startup cost. This comparison asks which current API
is cheaper for a membership workload. It cannot attribute a difference
solely to maintenance strategy. It cannot support switching to a new engine
mid-trace without reconstructing the indexes and history owed to consumers.

## Accumulating stream

`bash scripts/replay_stream.sh` builds the release runner and rotates four
provenance engines through four process positions on seeds 101–104. Each
4 × 4 mesh trace has 100 batches of 1–8 operations, sampled with replacement.
A slot toggles between an insert and its inverse. Operations accumulate
instead of immediately undoing the previous batch. New start positions,
goals, local records and denies can interact with edge and remote record
deletions. The initial queried goal remains requested. A repeat within a
batch can cancel. One slice is delivered at every epoch. The default output
directory contains per-engine CSVs, full traces and an SVG. Keep these out
of version control unless deliberately archiving a run. The script requires
no external Python libraries.
