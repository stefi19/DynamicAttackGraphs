# Incremental provenance research log

[Analysis and reference keys](RESEARCH_ANALYSIS.md) · [Roadmap](RESEARCH_ROADMAP.md)

The analysis describes baseline `2164cea`. This log records changes since then. Implementation hashes appear after the corresponding commit is created. All tests are run with the locked dependencies and formatting checked at each commit. Timings are local observations.

## Baseline and decisions

Branch `research/incremental-provenance` created from `main` at `2164cea`. Baseline 51 tests passed. Existing warnings from Abomonation and two example imports. No new experimental claims.

Following Motik et al. (M0), normalize explicit updates before evaluating rules. Keep counted occurrences to preserve remove-one semantics. Reject underflow atomically. Logical facts are set members. Preserve the existing privilege guards including None. Allow is inert and invalid in a deny-only update. Following Ou et al. (A4) and Bourgaux et al. (P8), use complete immediate ground applications as the finite output and compute a single finite tree separately. Full typed structural keys avoid allocation-order and hash-collision dependencies. The oracle enumerates bodies after closure, including ones whose heads were already true.

Next up are input validation, regression fixtures and the independent oracle.

### Input contract

`src/updates.rs` stages touched keys only. `try_apply_updates` on the snapshot engines validates before mutation, and the CLI normalizes once before ingestion. The older infallible methods require valid input. Added tests for duplicate and canceled inputs, atomic failure, action mismatch and the missing-deny CLI regression. 54 tests passed. The snapshot adapter still scans its vectors. Next is the full grounding reference.

## M1 · Correctness foundation

`914d138` introduced counted atomic batches. `src/grounding.rs` now gives each application a typed structural identity with derived head, premises and absence key. `snapshot_oracle` scans rule bodies after naive closure (M0, A4). `src/provenance.rs` backtracks past cyclic candidates and distinguishes allows. Tests compare all seven golden snapshots by application identity, check an allow plus self-loop and cover all 256 tiny two-host configurations. 57 tests passed. This reference is for validation. It rescans the model and does not provide online updates.

Next, keep six sessions in a single worker thread and exchange one command and reply per epoch. This avoids returning worker-local lifetimes and separates read cost from updates. Attach probes to all four sinks (D1, D2). Retain fresh DD by creating a new session on demand.

## M2 · Persistent sessions

M1 finished in `de1d2f5`. `DifferentialEngine::commit_inputs` and `publish` in `src/engines/differential_engine.rs` retain a single Timely worker across batches. All inputs advance and flush, and a shared probe across E, X, O and G passes the submitted timestamp before the signed buffer is integrated. Empty valid batches advance too. Reload resets epoch zero. A worker failure is fatal. The live handle is no longer trivially cloneable. `src/rules.rs` exposes E internally, `recompute_dd` starts fresh. This follows the frontier and difference model of D1–D2. No concurrent commits or history retention.

58 tests passed. `tests/session.rs` checks exact changes including the golden trace and 1,000 more updates, reload and rejection. `tests/randomized_correctness.rs` adds live checks across 100 seeds without dropping cold checks.

Next, adapt firing rules (Lee et al., P6) to successful immediate applications over the stabilized recursive relation. Keep the observer outside feedback. Explicitly retain the deny absence key and every body tuple, since projection or counting loses alternatives (P3, P8).

## M3 · Explicit justifications

M2 landed in `5f355e0`. `src/justifications.rs::applications` computes all six disjoint rule relations from logical sets. The extra sink in `Runtime::start` shares the epoch barrier. `JustificationGraph::update` shares one structural key across head, positive premise and absence indexes and drops empty buckets. Only the least fixpoint determines truth. The observer retains enabled cyclic edges but cannot sustain an unseeded cycle. `facts_only()` omits this observer and `graph()` returns None in that mode. The delta in this mode carries no support information.

58 tests passed. `tests/session.rs` checks exact changes and reverse index removal, including a pure provenance deletion and replacement. `tests/randomized_correctness.rs` validates the live application set and both signs of differences at every step. Explicit storage can grow with the full join product.

Next, use rank-ordered proof selection (P7) on a cycle-safe slice. Reconstruct the preceding slice by undoing just the last signed change against the live index (limited history compared with P5). This catches unchanged edges entering or leaving a slice.

## M4 · Derivation queries

M3 landed in `151fff9`. `src/queries.rs` implements visited reverse closure, FIFO rank settlement, one proof, adjacent slice differences and structural DOT identifiers. A rule becomes eligible only when all derived premises have settled. The queue visits candidates by nondecreasing height, so selected children always have smaller rank (P7). Negative guards are recorded on Access rules and dashed in graph exports. The tree renderer prints positive facts. It can exhaust the call stack on extremely deep proofs. `src/main.rs` now uses live scenario execution. `examples/explain_goal.rs` demonstrates slice loss.

60 tests passed including `tests/queries.rs`, which validates proof bodies against the oracle, a false goal, cyclic alternatives, unchanged ancestors and the CLI. Graphviz rendered both graph and delta SVGs on the enterprise fixture. Two unused example imports removed.

Next, separate update-to-ready latency from query and delivery. Keep legacy runs isolated. Use one process per configuration to sample RSS (D6), replay an identical seeded trace, and check full results outside timed intervals. Distinguish membership-only, full graph and slice outputs.

## M5 · Matched trace benchmarks

M4 landed in `d14f73d`. `src/traces.rs` generates reversible workloads. `examples/run_benchmarks.rs` separates setup, readiness, delivery and RSS, then replays against full identities. `scripts/plot_trials.py` pairs epochs and plots raw results. The legacy runner is separate, and the historical plot label order is fixed. See [protocol](BENCHMARKS.md). 61 tests passed including 200-step reversibility per topology. The release pilot passed all replay checks and produced an SVG and [320 raw rows](research/results/m5.csv).

macOS 26.6.2 arm64, rustc 1.92.0, locked release, seed 7, 10 epochs twice, every epoch queried, engine order live, fresh, explicit, rebuild. Median paired rebuild/explicit ratios including slice delivery were 3.548 (star 32), 0.898 (chain 24), 1.758 (mixed 4) and 3.879 (product 12). Explicit was slower on 10/20 chain epochs and 0/20 per other workload. Membership was also slower on 10/20 chain epochs. One seed, fixed order, shared machine, descriptive only. No causal inference or affected-node bound.

Next, test distributivity (D8, D9) for the remote join. Maintain factors with indexed Rust updates from DD membership and normalized inputs. This avoids a second recursive computation and permits an indexed lazy control using the same inputs. Keep exact expansion optional. The chain result also warrants a fresh indexed traversal control in M8.

## M6 · Lossless remote factorisation

M5 landed in `bf6d2d5`. `EpochDelta::inputs` exposes net logical changes. `src/compact.rs` implements `CompactEngine::factorised` and `indexed` over live DD truth. [Formulation and proof](FACTORISATION.md) cover disjoint differences, actor/privilege partitions and why correlated eligibility breaks the product (D8, D9). 63 tests passed. `tests/compact.rs` compares all incoming identities, changes, slices and snapshots including simultaneous replacements and empty factors.

[Release pilot](research/results/m6.csv) used the M5 machine, seed and repetitions. Product sizes 2 and 32, full delivery each epoch, order rebuild, explicit, factorised, indexed. At 32 the unpatched group has 64 factor slots vs 1,024 remote rows. Median process RSS was 10.37 vs 12.28 decimal MB for factorised vs explicit. Median update was 205 vs 441 µs and delivery 307 vs 293 µs. Indexed took 191 µs for updates and 324 µs for delivery. Expansion consumed much of the time. At 2 the initial group used 4 slots vs 4 rows. Index design and operator placement differ, so timing alone cannot isolate compression. No universal crossover inferred.

Next, cache only the union of subscribed reverse closures over the indexed control (M4, P6–P7). Keep false roots subscribed. Use current reachability for eviction and conservative invalidation where source execution changes might open previously empty predecessor groups. Compare infrequent and frequent requests.

## M7 · Subscribed goal maintenance

M6 landed in `022a288`. `src/selective.rs::SelectiveEngine` layers cached join results on full indexed truth. `Dirty::from_epoch` covers the fixed bodies. `refresh` revisits all demanded heads and drops unreachable components. [Protocol and argument](BENCHMARKS.md) detail scope, including false subscriptions. 65 tests passed. `tests/selective.rs` checks a newly matching source, stable truth with changed reasons, shared subscriptions, cyclic eviction and a narrow star slice.

[Release pilot](research/results/m7.csv) used M5 settings for star 64, mixed 4 and product 16. Delivery every epoch in order explicit, indexed, selective, factorised and every fifth epoch in reverse order. Mean update plus requested delivery per epoch for selective vs indexed was 318 vs 335 µs on star and 817 vs 557 µs on product with frequent requests. Every fifth request gave 319 vs 339 and 559 vs 299 µs respectively. Sparse delivery still incurs cache work on every update. The extra computation for broad goals can dominate. One seed cannot resolve small differences. No general win.

Next, test whether the M5 chain reversal persists against a fresh indexed, semi-naive worklist (M1 in the analysis bibliography). This is a fixed positive linear recursion after deny filtering. Compare membership only. The pilot has insufficient independent data for a switching policy. Avoid claims of superiority to DRed or B/F without equivalent implementations.

## M8 · Indexed semi-naive control

M7 landed in `7f118db`. `src/engines/worklist.rs::evaluate_worklist` specializes delta evaluation to a FIFO of newly reached states. It builds indexes afresh and processes each execution once. [Algorithm and argument](BENCHMARKS.md) cover denial, projection and termination (M1, M0). No DD truth engine was replaced. 66 tests passed, including comparisons across all 256 tiny graphs, 100 randomized seeds, golden deletions and failed-batch recovery.

[Release pilot](research/results/m8.csv) used M5 settings in order worklist, live, fresh. Median update plus delivery on chain 24 for worklist/live/fresh was 38/1615/875 µs on cuts and 53/1619/2236 µs on restoration. Worklist/live medians on stars changed from 73/242 µs at 32 leaves to 2303/1147 µs at 1,024 leaves. The worklist is a competitive membership baseline. It has no J output or persistent indexes.

Decision after reviewing M0 and M5–M7 in the bibliography. Prioritize a wider paired study before more engines. A nonrecursive support counter would miss unseeded cycles. Indexed DRed is the next control for recursive deletion studies. Measure its overdeletion before adding backward searches (B/F, FBF), split counters (DRedᶜ) or a recursive round trace. None of these algorithms or an adaptive switch is claimed here. Two star sizes and a deterministic head cut cannot validate a switch, particularly when rebuilding provenance and current differences is required. Remaining work includes independent workload replication, operator instrumentation and generalization beyond this fixed program.

## Follow-up · accumulating mixed updates

M8 landed in `bd54b9f`. Immediate cut/restore pairs revisit the same state and
can hide index drift. `src/traces.rs::stream` generates accumulated toggles.
`tests/compact.rs` checks accumulated slices, changes and incoming identities.
67 tests passed. `scripts/replay_stream.sh` ran on the M5 machine with four
100-epoch traces (seeds 101–104), alternating process order by cyclic rotation.
All validation replays passed. The [1,600 raw observations](research/results/stream.csv)
cover four engines on 400 batches. Of 55 batches leaving M unchanged, two
changed J. Median update plus delivery across the four traces was 422, 328,
334 and 311 µs for explicit, factorised, indexed and selective respectively.
Ranks vary by seed. The workload is a small grid with one queried goal.
A wider independent replication and an explicit count of empty slices are
needed to separate cache benefits from query selectivity. See [protocol](BENCHMARKS.md).

## Manuscript and reproducibility review

Accumulating traces landed in `6f68bd1`. The [current paper](paper/main.pdf)
and `paper/main.tex` now report the finite application contract, proof and
slice semantics, factor differences, controls and experimental limitations.
The separate earlier PDF, site and teaching materials remain historical.
README and roadmap map the public Rust APIs and implementation revisions.
The [protocol](BENCHMARKS.md) and [factorisation note](FACTORISATION.md)
give the assumptions needed to interpret the data.

Final validation on the research branch passed `cargo fmt --check` and
`cargo test --locked` (67 tests). Twelve existing non-local implementation
warnings originate in the Abomonation derives. No dependency changes.
The paper built with pdfLaTeX and BibTeX, with seven cited references.
Checked all three rendered pages and recomputed summary statistics from
the CSVs. Independent replication remains open.
The next steps remain those listed in the [roadmap](RESEARCH_ROADMAP.md).

## Numerical appendix

The manuscript update landed in `a5d16a2`. `scripts/summarize_pilots.py`
checks paired logical counts, cadence, duplicate trial keys and the expected
engine matrix across all 2,800 raw rows. Two runs produced byte-identical
[summary tables and SVGs](research/results/README.md). All five SVGs rendered.
The unrounded indexed update median for product 32 was 191.479 µs. Corrected
the one-unit double rounding in Table III and this log, then rebuilt the PDF.
67 tests passed and formatting is clean. The archived runs remain unchanged.
