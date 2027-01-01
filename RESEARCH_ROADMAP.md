# Research roadmap for dynamic attack graphs

**Baseline** · [2164cea](https://github.com/stefi19/DynamicAttackGraphs/tree/2164cea64ea2562cd0a93b6c89dd3860a4a7fe97) · [Implementation status](RESEARCH_PROGRESS.md)
See [RESEARCH_ANALYSIS.md](RESEARCH_ANALYSIS.md) for the execution trace, reproduced defects, full references (A, M, D, P identifiers) and three local benchmark runs.

## Implementation status

The eight implementation milestones below group the original design steps
that follow. The original plan records hypotheses and possible extensions.
The [log](RESEARCH_PROGRESS.md) records the actual scope and limitations.

| Milestone | Implemented and validated | Revision |
|---|---|---|
| 1 | Atomic counts, independent grounding, proof regressions | `914d138`, `de1d2f5` |
| 2 | Persistent DD sessions and signed membership | `5f355e0` |
| 3 | Explicit application stream and indexes | `151fff9` |
| 4 | Finite witnesses, slices, adjacent differences and DOT | `d14f73d` |
| 5 | Matched trace replay and process RSS | `bf6d2d5` |
| 6 | Factorised remote support and indexed control | `022a288` |
| 7 | Goal-selective cache with conservative invalidation | `7f118db` |
| 8 | Indexed semi-naive membership baseline | `bd54b9f` |
| Replication | Accumulating mixed traces and rotated engine order | `6f68bd1` |

**Next decision.** Extend the [pilot](paper/main.pdf) with independently
varied join widths, demand and deletion locality. Count operator work and
separate retained index bytes from whole-process RSS. Prioritize indexed
DRed before claiming a comparison with recursive maintenance algorithms.
FBF, recursive counting, SCC shortcuts and switching remain conditional.
The broader publication gate in step 10 remains open.

## Original design plan

## Decision and first milestone

Keep the existing fixed rule set and Differential Dataflow (DD) while testing a stronger output contract. At epoch t, `B_t` is the logical input set, `M_t` contains effective access, execution, ownership and goals, and `J_t` contains every enabled ground application of the six rules. A goal slice follows all incoming applications transitively. A witness is one finite grounded proof. They are distinct products.

**Implement the specification fixtures and independent snapshot oracle first.** A passing membership comparison cannot detect a lost alternative. A DD implementation and its test can also share the same erroneous projection. The first reviewable change should demonstrate exactly which identities survive, disappear and appear on paper and in a small evaluator. Avoid a rule-language rewrite and storage optimization until this reference exists.

| Priority | Deliverable | Exit condition |
|---|---|---|
| P0 · essential | 1. Contracts and failing fixtures, 2. Snapshot reference and repairs | Legal inputs are unambiguous. Every true tiny-case target has a checked finite witness. |
| P0 · essential | 3. Persistent membership, 4. Explicit J and one published epoch | Both outputs and their signed differences agree with the reference at every tested epoch. |
| P0 · essential | 5. Query and change semantics, 6. Matched experiments and corrected artifacts | Before/after goal support is inspectable. Timings compare identical completed outputs. |
| P1 · principal research | 7. Exact grouped storage, 8. Selective maintenance comparison | Prove equivalence and characterize memory, query and update crossovers. |
| P2 · conditional | 9. Alternative truth engines and adaptive policy, 10. Generalization | Pursue only where earlier measurements identify a limitation or an untested boundary. |

Steps 1–5 form the semantic dependency chain. Step 6's plot and documentation repairs can start immediately. Its final benchmark contract depends on Steps 3–5. Names of new files and types below are suggestions. Existing files are linked. The plan does not require changing the repository layout.

## 1. Freeze input, proof and batch semantics · P0

**Why.** [M0, Sections 3–5](https://doi.org/10.1016/j.artint.2018.12.004) requires valid explicit updates. [P8](https://proceedings.kr.org/2022/10/kr2022-0010-bourgaux-et-al.pdf) shows why the choice of proof semantics matters. Today [src/main.rs:263–335](src/main.rs#L263) can emit a negative input count, [src/engine.rs](src/engine.rs#L64) silently ignores missing removals and a test helper removes all duplicates.

**Change.** In [src/schema.rs](src/schema.rs), [src/parser.rs](src/parser.rs) and [src/engine.rs](src/engine.rs) define a common typed base key and conversions from `InputFact` and `FactUpdate`. Add a staged `BaseStore`, `Batch`, `Epoch` and explicit input error type. Prefer a counted source model consistent with the existing remove-one unit test.

- Keep checked nonnegative counts, with logical presence iff count is positive. Validate ordered operations against a staged per-key map. Reject the entire batch on underflow or overflow before sending any changes. Send one set insertion or removal per zero crossing between endpoints. A duplicate observation is not a new logical rule instance. Preserve an optional source identity outside this model.
- Define deny matching exactly. Keep `Allow` inert and preserve its type, or reject it explicitly at a deny-only API. Document whether `None` and non-increasing local changes are legitimate. Preserve current rule behavior as a versioned reference until a separate model decision is made.
- Fix rule IDs `Access, Seed, Remote, Local, Own, Goal` and complete grounding identity. Negative keys name observed absence. Put epoch on the change record, never in the identity of unchanged support. Specify finite unfolding and distinguish enabled circular edges from independent grounding.

**Acceptance.** Add proposed `tests/update_contract.rs` with duplicate starts, goals and denies, absent removal, add/remove cancellation, invalid late operation, privilege replacement and deny-plus-route edits. Assert accepted batches preserve counts, rejected batches publish nothing, and CLI and engines agree. Benchmark normalization separately on sparse edits to a large snapshot. Cloning the whole registry per update would destroy locality.

## 2. Build an independent oracle and repair the existing explainer · P0

**Why.** [A4](https://cse.usf.edu/~xou/publications/ccs06.pdf) motivates explicit rule uses. [P7](https://doi.org/10.1145/3379446) motivates finite, shallow proofs. A deterministic first candidate can be cyclic even when another candidate is grounded.

**Change.** Keep [src/naive.rs:41–161](src/naive.rs#L41) readable. Add a separate small `enumerate_groundings(base, derived)` in a proposed `tests/common/reference.rs` or a dedicated reference module. After naive closure, independently scan all matching bodies, including those whose heads were already reached. Use complete typed tuples in a `BTreeSet`. Recomputing only successful first insertions will miss alternatives. Compute access from network and denies independently of DD. Enumerate local and remote rule uses in separate loops.

In [src/provenance.rs:263–271, 410–422, 561–772](src/provenance.rs#L561) filter actual denies, represent absence explicitly and continue on candidate failure in both nested searches. Keep the visiting set path-local and clean it on exit. Avoid globally caching a failure caused by the present path. For a durable witness baseline, compute minimum heights by repeated relaxation from true leaves. Use a deterministic logical tie order independent of allocation and hash iteration.

### Golden microtrace

Use one actor e, start `S(e,z,user)`, goal `Q(e,a)`, route `N(z,a,s)` and two records `V(a,v1,s,root)`, `V(a,v2,s,root)`. Start without a self-loop. The counts below include all four derived sets, and J includes seed and access rules. Negative guards are fields, not separate applications.

| Epoch | Accepted change | M size | J size | Required effect |
|---|---|---:|---:|---|
| 0 | Load | 5 | 6 | Two remote applications, one root execution. |
| 1 | Remove v1 | 5 | 5 | Only its remote justification disappears. |
| 2 | Replace v2 by v3 in one batch | 5 | 5 | One justification out and one in. Even the count stays fixed. |
| 3 | Add `N(a,a,s)` | 6 | 7 | New access and loop instance. Finite witness still uses z. |
| 4 | Deny `(z,a,s)` | 2 | 2 | Only seed execution and loop access remain. The loop cannot sustain execution. |
| 5 | Remove that deny | 6 | 7 | Recover both applications and the goal. |
| 6 | Remove the start | 2 | 2 | Both accesses remain, all execution disappears. |

**Acceptance.** Store expected identities as well as counts in proposed `tests/provenance_correctness.rs`. Check each true premise, absence, rule substitution and leaf. Run explicit allow and no-loop controls, two-node cycles, a second seed, a failed first local candidate and the four existing `examples/scenarios/*.facts`. Exhaustively enumerate small two-host domains and one-edit neighbors. Record oracle time separately. Its expensive scans should never be part of a timed live update.

## 3. Make the engine genuinely persistent · P0

**Why.** [D1](https://www.microsoft.com/en-us/research/wp-content/uploads/2013/11/naiad_sosp2013.pdf) and [D2](https://www.cidrdb.org/cidr2013/Papers/CIDR13_Paper111.pdf) support incremental iterations and progress. [src/engines/differential_engine.rs:18–65](src/engines/differential_engine.rs#L18) currently rebuilds on reads.

**Change.** Keep `evaluate_with_differential_dataflow` as a clearly named fresh comparator. Add a session abstraction alongside [`AttackGraphEngine`](src/engine.rs#L50), with `load`, `commit(batch) -> Result<EpochDelta, Error>`, `snapshot(epoch)` and `close`. Make [src/engines/mod.rs](src/engines/mod.rs) and [src/lib.rs](src/lib.rs) expose the distinction. The two naive wrappers in [full_recompute.rs](src/engines/full_recompute.rs) and [naive_engine.rs](src/engines/naive_engine.rs) are one comparator. Do not count them twice.

Own the Timely worker and all six input sessions within a long-lived `execute_directly` closure. A dedicated thread with bounded command/reply channels or a callback-based trace runner keeps worker-local lifetimes inside the closure. Return an output struct from [src/rules.rs:88–309](src/rules.rs#L88) including actual E. Add set semantics at the agreed boundaries. Retain the five-input convenience builder if needed. Consolidate output differences by epoch and full record. Attach progress probes downstream of **every** observed sink. Avoid a lock per record in timings.

```text
validate and stage batch against current epoch
send net set transitions at t
advance and flush every input to t+1, including idle inputs
step until every consumed output is complete through t
integrate buffered changes and assert final weights in {0,1}
publish one immutable epoch and acknowledge the caller
```

A failure after input submission must invalidate the session or recover from a committed checkpoint. Never expose a partially updated registry. A snapshot read must not create another dataflow. Keep full-copy snapshot cost outside the delta API.

**Acceptance.** Port [tests/randomized_correctness.rs](tests/randomized_correctness.rs#L12) to reuse **one** session per seed. Extend [incremental_correctness.rs](tests/incremental_correctness.rs#L45) to all twelve update kinds, mixed and empty batches, multiple actors, repeated deny toggles and adverse SCC cases. Compare all four sets after every commit and reconstruct them from emitted deltas. Count dataflow constructions, assert one per live trace, check teardown and lack of hanging probes. Run a 1,000-epoch drift and memory smoke test. Keep snapshot-only tests separately named.

## 4. Maintain all immediate justifications · P0

**Why.** The observer implements the ground-instance distinction of [M0, Definition 26](https://www.sciencedirect.com/science/article/pii/S0004370218307495), with a graph inspired by [P4](https://netdb.cis.upenn.edu/papers/sigmod018-zhou.pdf). The recursion must stay grounded even if the explanation graph contains a loop.

**Change.** Introduce proposed `src/justifications.rs` with typed `RuleId`, `FactId`, `InstanceKey` and `Justification`. Reuse [`Fact`](src/provenance.rs#L18) after fixing action conversion. Use logical keys initially, intern later with collision checks. Store one instance table and indexes `by_head`, `uses_positive` and `uses_absence`, each mapping a fact or route to a set of instance IDs. Retain blocked route inputs in the underlying access relation.

In [src/rules.rs](src/rules.rs#L178) keep full identities on an observation branch. Join **outer fixed-point X** with E and unprojected V. Retain predecessor privilege, source and vulnerability ID. Join the non-root subset with full L. Add the remaining four views from S, E with its route/absence key, root X, and Q joined with O. Use `distinct` on the complete application. Do not emit `concat(current_executions)` as evidence. Integrate changes into indexes in the same commit as M in [differential_engine.rs](src/engines/differential_engine.rs). Initially keep only adjacent history.

**Invariant.** Every enabled logical grounding appears once, and no other edge exists. Every positive premise is true and every negative key absent at that epoch. Reverse indexes exactly invert incidence. Only the membership dataflow decides truth. Dropping every observer should leave identical M.

**Acceptance.** Compare full identities and signed edge differences with Step 2 at every epoch, including when `ΔM` is empty. Test both sides of a join changing in one batch and the deletion of all external support to a cycle. Measure explicit storage and update overhead against live facts alone. Stop on any mismatch or if epoch buffering exposes transient unsupported cycles. New materialization costs are a result to measure, not a reason to silently omit alternatives.

## 5. Deliver finite witnesses and changes to goal slices · P0

**Why.** A true goal can lose a reason without changing its immediate ownership edge. [P5](https://www.vldb.org/pvldb/vol6/p49-zhou.pdf), [P7](https://doi.org/10.1145/3379446) and [P11](https://doi.org/10.1017/S147106842500002X) motivate history and query-specific explanations.

**Change.** In [src/provenance.rs](src/provenance.rs#L447) expose `explain_one`, `incoming`, `goal_slice` and `diff_goal` over immutable epoch views. Reuse the tree renderer for a witness. Add a separate DOT graph exporter with stable fact/instance IDs, shared nodes, marked guards and cycle-safe traversal. Wire [src/main.rs:23–76](src/main.rs#L23) to the live API. Update [examples/explain_goal.rs](examples/explain_goal.rs) to demonstrate before/after differences. Label [graphviz_export.rs](examples/graphviz_export.rs) and [simple_demo.rs](examples/simple_demo.rs) as simplified models or migrate them to the shared rules.

Use the rank recurrence in [analysis Section 9](RESEARCH_ANALYSIS.md#9-recommended-architecture-and-algorithm). First recompute ranks on the queried slice. For cached ranks, invalidate the downstream closure of deleted choices using old dependencies, reset the affected region, and relax against surviving boundaries. Process insertions as possible rank improvements. Recompute globally on uncertainty. A slice traversal follows all alternatives with visited IDs. Comparing old and new slices must include unchanged instances entering or leaving the queried region. Keep false goals distinguishable from expired history and implementation failures.

**Acceptance.** The chosen witness strictly descends in rank, terminates and validates against its epoch. Check a deleted unselected alternative, deleted selected branch, new shorter branch, two equal-height alternatives, an unchanged shared ancestor leaving a slice and one edge shared by two subscribed goals. Benchmark first proof, full slice, change report and rendering separately. Compare the rank baseline with a cached valid-witness policy without claiming global tree-edit optimality.


## 6. Rebuild the comparison and publication pipeline · P0

**Why.** The current harness can make a rebuild and an update appear to finish at different boundaries. M0 Section 10 motivates measuring logical work separately from timing and finding crossover points. [D6](https://www.vldb.org/pvldb/vol15/p3186-ammar.pdf) motivates instrumenting memory.

**Change.** Replace repeated setup code in [src/benchmarks.rs:807–1863](src/benchmarks.rs#L807) with common trace replay. Keep the four existing suite families as historical controls and activate the mesh. In [src/metrics.rs](src/metrics.rs#L17) maintain signed counts by relation, changed identities, affected host union and instance changes. Compare with full symmetric differences in untimed tests. Record unknown values as missing. Add `run_id, engine, product, seed, epoch, batch_id, cut, net_events, setup_ns, update_ns, query_ns, rss_bytes`, logical and instrumented work counts. Persist inputs and raw trial rows before aggregation.

In [examples/run_benchmarks.rs](examples/run_benchmarks.rs) expose seed, replay, repetition, output and product options. Print ratios with explicit denominators. Compare fresh DD, persistent DD, indexed semi-naive traversal, full J rebuild, indexed lazy reconstruction and persistent J. Include both warm kernels and complete cold operation. Use identical input semantics, workers and sinks. For bidirectional proof comparisons require equivalent history availability.

**Publication fixes.**

- [scripts/plot_benchmarks.py:91–121](scripts/plot_benchmarks.py#L91) should sort once and use that list for every axis and series. Add tiny deliberately scrambled CSV fixtures, a missing-value check and a horizontal parity line on ratio plots. Label an early cut as a broad dependency change.
- [scripts/generate_all_artifacts.sh](scripts/generate_all_artifacts.sh) should check formatting without rewriting, require the lock, fail on stale references and generate into a new run directory. Pin the Rust and plotting environments, copy `Cargo.lock` into [Dockerfile](Dockerfile), include tests in a validation stage, and add figure dependencies to [paper/Makefile](paper/Makefile). Align or retire [generate_graphs.sh](generate_graphs.sh).
- Replace unsupported claims in [README.md](README.md#L202), [BENCHMARKS.md](BENCHMARKS.md#L176), `docs/PHASE*.md`, `docs/RESEARCH_NOTES.md`, [paper/main.tex](paper/main.tex#L338), [docs/presentation.tex](docs/presentation.tex#L123), `docs/one_page_summary.tex` and [website/index.html](website/index.html#L241). Correct [paper/references.bib](paper/references.bib), add M0/A4/P4 and relevant modern citations. Version the two PDFs unambiguously. Document a non-mutating workflow in [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md).

**Acceptance.** Execute the protocol in [analysis Section 10](RESEARCH_ANALYSIS.md#10-experimental-protocol). Replay the same serialized workload across engines. Verify every published ratio from raw rows and every label against its input. Assert no-op seed cuts are labelled, duplicate enterprise edits are separated or removed and full membership and proof comparisons have passed. Chronological replay and independent starts must be distinguishable. Block interpretation of a speedup when products or probe boundaries differ.

## 7. Test a lossless factorisation · P1, main candidate

**Why.** [D8](https://www.cs.ox.ac.uk/dan.olteanu/papers/oz-icdt12.pdf), [D9](https://doi.org/10.1007/s00778-023-00817-w) and [D10](https://arxiv.org/abs/1702.06370) motivate exploiting repeated join structure and qualifying dynamic bounds. The unresolved value is in preserving recursive grounding, meaningful identities and a practical change interface under realistic update/query ratios.

**Change.** Add a proposed `FactorStore` next to the explicit store in `src/justifications.rs`. For each host/service key keep `P`, the pairs of execution and access, and `V`, the full vulnerability records. Maintain subindexes by actor and privilege. Keep the remaining rules explicit at first. [src/rules.rs](src/rules.rs#L203) should produce factor deltas directly without materializing the full product in this mode. Preserve base identities even if a separate truth-only projection coalesces equivalent privileges.

Use the disjoint product differences in [analysis Section 9.2](RESEARCH_ANALYSIS.md#92-a-concrete-compression-experiment). Track old and new factor membership until the epoch is accepted. Provide iterators for complete expansion, per-head support and changes. Bound the group storage in terms of actual factor sizes and account for reverse indexes. No general constant-time update claim follows.

**Acceptance and decision.** Prove the factor expansion equals the explicit relation for the fixed rule. Test simultaneous changes on both sides, zero-sized factors, actor separation, multiple privileges, self-loops and record replacement. Include an intentionally correlated eligibility predicate as a boundary test that must disable the optimization or refine its partition. In [src/benchmarks.rs](src/benchmarks.rs) sweep high and low products with fixed output truth. Measure retained bytes, work, time to first answer, total expansion and latency through delivery. If enumeration consumes the savings, state the query rates where compression remains useful. If the DD truth plan dominates, profile it before adding another cache.

## 8. Test selective maintenance · P1, conditional on query demand

**Why.** [M4](https://doi.org/10.1017/S1471068414000209), [P6](https://arxiv.org/abs/1701.05699) and [P7](https://doi.org/10.1145/3379446) motivate paying for relevant explanations. A cache of only the previous proof misses unchosen supports and new entrants.

**Change.** Keep full membership and indexed inputs. In [src/provenance.rs](src/provenance.rs) and proposed `src/justifications.rs` track subscribed goals, demanded heads, shared reverse dependencies and lookup keys for previously empty predecessor groups. Maintain subscriptions for a currently false goal as well. On a new matching group or guard transition, revisit demanded heads and expand newly reached premises. Initially recompute the affected subscriptions' complete reverse closures after any potentially relevant change. Evict by reachability from current subscriptions, not only local reference counts, which can retain cycles. Introduce more precise invalidation only with a proof of coverage.

**Acceptance.** Every requested slice at every epoch equals fresh traversal of full J. Test cold/hot transitions, previously blocked entry enabling a new path, removed subscriptions inside cycles and shared branches. Compare live explicit, grouped and lazy indexes at 1%, 10% and 100% subscription coverage and rotating targets. Include cold misses, invalidation costs and eviction in total time. If slices saturate the graph, prefer the simpler complete store.

## 9. Investigate alternative truth engines and switching · P2

**Why.** A chain head cut can make a fresh traversal cheap. [M0](https://doi.org/10.1016/j.artint.2018.12.004), [M5](https://www.cs.ox.ac.uk/boris.motik/pubs/mnph15incremental-BF.pdf), [M6](https://www.cs.ox.ac.uk/boris.motik/pubs/hmh18optimised-maintenance.pdf) and [M7](https://ojs.aaai.org/index.php/AAAI/article/download/4139/4017) give comparators. Promote at least indexed DRed to essential if claiming superiority over established maintenance algorithms.

**Change.** Add a proposed `src/engines/dred.rs` behind the shared session interface. Compute exact E differences first, then handle the positive execution stratum. Index by source, destination/service and head. For deletion propagate an overdeleted set against old instances, check surviving boundary supports, then rederive and propagate valid additions. Keep ownership and goals in the upper stratum. DRedᶜ needs separate recursive and nonrecursive counters. FBF needs checked/proved state and controlled backward queries. The recursive counting algorithm needs its per-round trace. Do not mix these names with a single reference counter.

For a specialized alternative, compute reachability over keyed actor/host/privilege states. Validate any SCC shortcut on component split, merge and last external support removal. Only after enough traces exist, train a policy on pre-batch fan-out, size, prior rounds and memory pressure. A rebuild must restore every retained index, emit required differences and resume the next epoch.

**Acceptance.** Validate all new engines against Steps 2–5. Measure logical work by phase, crossover surfaces and end-to-end policy cost on held-out traces. Compare always-live, always-rebuild and a hindsight lower bound including transitions. Reject policies that depend on future outputs, degrade tail latency unacceptably or cannot resume incremental updates correctly.

## 10. Longer-term research and publication gate · P2

Before moving to general Datalog, test a second rule family with two recursive premises or a prerequisite joining multiple capabilities. [M1](https://doi.org/10.1016/0743-1066(87)90004-5) and [D7](https://www.vldb.org/pvldb/vol19/p361-zhao.pdf) motivate disjoint frontier schedules and rule-level plans. A versioned rule description in [src/rules.rs](src/rules.rs), typed variables in [src/schema.rs](src/schema.rs) and eventual [parser](src/parser.rs) support would require safety checks, signed dependency SCCs, stratification, independent grounding tests and a clear rejection path for unsupported negative recursion. A specialized product optimization should declare its preconditions. A full language front end is unnecessary for the initial experiment.

**Submission criteria**

1. State the observable output and prove its connection to finite grounded derivations. Publish the exact scope of negation, duplicates and history.
2. Provide replayable minimized counterexamples, all tested seeds, matched baselines, trace-level measurements and limitations. Include the cases where incremental maintenance loses.
3. Compare the nearest systems by semantics as well as runtime. Verify additional prior art before claiming novelty, especially incremental network provenance, proof-annotated Datalog and factorised IVM.
4. Choose the article's claim from the evidence. A demonstrated storage separation with an exact query contract supports an algorithmic paper. If savings vanish under full delivery, publish the measured boundary or a comparative systems study. Avoid claiming general dynamic Datalog maintenance, universal acceleration or production security coverage.
