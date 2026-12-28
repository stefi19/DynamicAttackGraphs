# Dynamic attack graphs under changing facts

**Research analysis · 28 December 2026 · [repository snapshot 2164cea](https://github.com/stefi19/DynamicAttackGraphs/tree/2164cea64ea2562cd0a93b6c89dd3860a4a7fe97)**
Companion document · [Prioritised implementation roadmap](RESEARCH_ROADMAP.md)

## 1. Executive summary

**Keep Differential Dataflow (DD) for truth maintenance. Make the changing reasons for truth a separate, testable output.** A defender can remove one of two independent reasons for a conclusion and see no change in any derived relation. Today the system cannot report that loss from its output stream. A graph of hosts coloured by reachability and a single reconstructed proof both miss this event.

| Question | Finding and consequence |
|---|---|
| What works? | A hand-written, finite, stratified rule subset. The scenario CLI, demonstrations, selected tests and timing loops actually apply deltas to a running recursive dataflow. |
| What does the common engine interface measure? | On every read, `DifferentialEngine` constructs a fresh dataflow. Both other engines call the same naive evaluator. The randomized suite compares snapshots. It cannot catch history-dependent failures in a persistent worker. |
| Are derivations maintained? | No. Key projections discard identities, iteration thresholds execution facts, and `Explainer` later searches supplied snapshots. The explanation example starts from naive evaluation. |
| Is the present implementation correct? | All **51 tests passed**. Additional synthetic checks reproduced false explanation failures on a self-loop and an explicit allow, and an erroneous CLI retraction after removing a nonexistent deny. Valid cyclic seed removal worked in the small case checked. |
| Are the speedups defensible? | They describe specific timing windows. Across three suite invocations the median post-update rebuild/update ratio was **23.03×** on the 1,001-node star and **0.048×** on the 200-node early-cut chain. The latter means the update took roughly **21 times as long** as the rebuild. Timing boundaries differ, the plots contain a label-order error, and neither case measures provenance. |
| What should come first? | Define legal changes and a finite explanation contract. Build an independent snapshot enumerator for ground rule applications. Then maintain exactly that relation alongside DD, with one epoch barrier, before testing selective storage. |

**Research question.** How much information must be retained to report *exact changes to the justifications of selected goals* under mixed updates, even when the goals stay true? A promising experiment exploits a specific property of these rules. Several predecessor facts can combine independently with several vulnerability records. Can grouped storage preserve every combination, avoid enumerating their product on updates, and still answer proof queries at a predictable cost? Compare it with explicit edges and indexed on-demand reconstruction. This is a hypothesis, with substantial prior art in Sections 5–6.

### Scope and evidence

I audited the local `main` checkout at the commit above, initially clean and tracking `origin/main`, with 95 tracked files and 92 reachable commits. Paths and line numbers below refer to that snapshot. I inspected the tracked Rust, examples, fixtures, tests, configuration, scripts, research and presentation sources, extracted text from all four PDFs, compared generated asset copies and checked selected compiled content. I treated the bundled IEEE class/style, auxiliary build files, CSS and generated graphics as publication artifacts. This is a technical audit of the implementation and claims, not a line-by-line validation of third-party TeX machinery or a comparison with an unpinned future remote head.

**Evidence convention.** “Observed” refers to local executions in Section 4. Code findings are inspections or deductions from the referenced functions. The literature review identifies source access and scope. Proposed invariants, estimates and hypotheses are my analysis. No Rust files, generated assets or repository configuration were changed. All examples concern abstract, synthetic defensive models. A derived tuple asserts a consequence of this model only.

### Reading guide

- **Code and evidence** · [Execution](#2-what-the-interpreter-actually-computes) · [Derivations and counterexamples](#3-truth-immediate-justifications-and-finite-proofs) · [Tests and benchmarks](#4-local-validation-and-benchmark-audit)
- **Research context** · [Starting paper](#5-close-reading-of-the-starting-paper) · [Comparative literature](#6-comparative-literature-review) · [Complexity](#7-correctness-complexity-and-architectural-assessment)
- **Proposed work** · [Research questions](#8-research-gaps-and-candidate-contributions) · [Architecture](#9-recommended-architecture-and-algorithm) · [Experiments](#10-experimental-protocol) · [Roadmap](RESEARCH_ROADMAP.md)

## 2. What the interpreter actually computes

### 2.1 From input to result

1. [Cargo.toml](Cargo.toml) selects `attack-graph` at [src/main.rs](src/main.rs#L41). `Cli::parse` chooses file mode only with `--scenario`. The no-file branch runs `run_hardcoded_demo` (362–711) through Timely's argument parser after Clap. This is a four-phase demo with five inputs and no local vulnerability channel. It inserts the fixture on every worker and filters display by main worker, so it is unsuitable as a multi-worker correctness experiment.
2. [src/parser.rs](src/parser.rs#L124) `parse_fact_line` checks a terminating period, parentheses, predicate name, arity and privilege. Empty lines and whole-line `%` or `#` comments are skipped. `parse_facts_file` builds six vectors via `InputScenario::push_fact`. `parse_update_line` (225–244) maps an ordinary fact to insertion and `remove(fact).` to removal. A file is read before execution, with line-numbered errors. Comma splitting is literal. There is no full term grammar, quoted-atom escaping, rule parser, unification engine or automatic stratifier. The accepted identifiers are essentially trimmed strings.
3. [src/schema.rs](src/schema.rs) represents host, service, vulnerability and actor identifiers as owned strings. The structs derive equality, hashing, ordering, cloning and serialization traits. Record equality includes the complete tuple. Changing a privilege or service therefore requires an explicit old-record removal and new-record insertion. `None` is a value. It is distinct from absence of a fact.
4. [src/main.rs:55–232](src/main.rs#L55) `run_fact_file_scenario` uses `execute_directly`, constructs six `new_collection` inputs with `isize` weights and an outer `usize` timestamp, and calls `build_attack_graph_with_local_vulnerabilities`. The three output inspectors print signed events and attach a shared probe. `insert_scenario_facts` loads time 0. `advance_all_inputs` advances every handle to 1 and flushes it. `worker.step()` continues until the probe has passed times below 1. All update-file rows then enter **one batch at time 1** through `apply_updates` (263–336). Advancing to 2 closes that batch. Per-line intermediate snapshots are unobservable. There is no persistent server or multi-file journal.
5. [src/rules.rs:35–103](src/rules.rs#L35) selects the common builder with or without the local input. The output is three collections of changes to execution, ownership and achieved goals. Effective access is internal. The CLI has no retained graph of premise identities. `--explain` and `--export-dot` print placeholders (67–76). [src/lib.rs](src/lib.rs) re-exports all modules, including benchmarks. The binary and tests can bypass the engine trait entirely.
6. For a consumer to obtain a snapshot it must sum differences by full record through the completed epoch. A printed minus is a weight decrease. CLI lines 131–152 discard magnitude and print “TARGET COMPROMISED” even on retraction. This distinction matters for duplicates.

### 2.2 Rule reconstruction

The following notation abbreviates the Rust fields. `N` is `hacl`, `D` an exact deny, `V` a remote vulnerability, `L` a local one, `S` a start, and `Q` a goal. `E,X,O,G` denote effective access, execution, ownership and goal satisfaction. Symbols in capitals inside arguments are variables. The six rule names here are proposed stable identifiers.

```prolog
access: E(U,H,T)   :- N(U,H,T), not D(U,H,T).
seed:   X(A,H,P)   :- S(A,H,P).
remote: X(A,H,P)   :- X(A,U,B), E(U,H,T), V(H,I,T,P).
local:  X(A,H,P)   :- X(A,H,B), B != root, L(H,I,P).
own:    O(A,H)     :- X(A,H,root).
goal:   G(A,H)     :- Q(A,H), O(A,H).
```

| Stage | Rust operations and implications |
|---|---|
| Access | [`build_attack_graph_internal`, 104–149](src/rules.rs#L104) keys edges by complete route, filters `Deny`, thresholds deny keys, then antijoins. In DD 0.13 the antijoin subtracts the matching semijoin. Right-side membership must be set-valued. Duplicate network records can still contribute left-side weight. `Allow` has no effect, a deny wins, and a “zone” is compared literally to a source host. |
| Seed and indexes | [162–196](src/rules.rs#L162) maps positions to execution. Access is keyed by source. Remote records become `((host,service),privilege)` and local records `(host,privilege)`. **Both lose the vulnerability ID before the join.** Keying via `map` prepares pairs. DD joins build arrangements internally. No explicit shared arrangement plan exists. |
| Recursion | [203–261](src/rules.rs#L203) enters access and vulnerability inputs into an iterative scope. Remote propagation drops the predecessor privilege, joins access, drops the source, then joins the destination/service with vulnerabilities. Local propagation requires a non-root predecessor, joins by host and drops predecessor privilege. Union with current execution followed by `distinct` implements inflationary closure within a snapshot. The carry-forward term is operational, never a logical proof edge. |
| Ownership and goals | [270–308](src/rules.rs#L270) filters exactly `Root`, deduplicates ownership and its keys, and semijoins requested goals on actor and host. `consolidate` sums compatible differences. It does not impose set membership. Duplicate goals can have weight two. |
| Bounded variant | [`build_attack_graph_with_max_hops`, 318–414](src/rules.rs#L318) unrolls a fixed number of expansions. It omits denies and local facts. At zero hops seeds are not thresholded. It only compares to the main evaluator on a restricted common fragment with a sufficient bound and compatible multiplicities. |

For a fixed snapshot let `F(X) = X ∪ remote(X,E,V) ∪ local(X,L)`. Iterate from the seeds until stable. Once the lower stratum has fixed `E`, `F` is monotone. With `a` actors and `h` hosts there are at most `3ah` execution records. Strict-growth rounds are bounded by that number. Soundness follows by induction on a record's first round. Conversely any finite proof enters by induction on proof height. Closure from the seeds gives the **least** solution. This argument assumes valid finite inputs, exact set interpretation, and arithmetic without overflow. It establishes the intended snapshot semantics. Testing the physical update path, progress and consumers remains necessary.

A repeated fact can have many proofs. `distinct` bounds the recursive *keys*, while DD's nested logical times distinguish changes to earlier iterations from subsequent corrections. Removing a seed can retract an entire strongly connected component (SCC) even though each member used to support another. The outer update is evaluated as a difference between fixed points. Treating the old fixed point as a new set of permanent seeds would be wrong. The implementation uses one negative dependency into a lower relation. It supports neither negative recursion nor general policy precedence.

**Domain choices requiring explicit sign-off in a future specification.** Any execution, including `None`, can propagate remotely. `None` also passes the local guard. A local record may produce `None`, `User` or `Root` and need not increase privilege. A root-only host cannot fire the local rule, while a host with both user and root still can. User and root are independent facts. The model has no credential, software-version, temporal persistence or remediation-history semantics. A retraction means “no longer entailed in this snapshot.” It cannot certify that past compromise was undone.

### 2.3 Three meanings of recomputation

| Entry point | State retained between calls | Actual work |
|---|---|---|
| [src/naive.rs:22–161](src/naive.rs#L41) | None | `evaluate_attack_graph_naive_with_local_vulnerabilities` filters denied edges into a set, snapshots every known execution each round, scans matching local records, edges and remote records until no successful insertion, then projects ownership and goals. Earlier and new executions are rescanned. A useful independent implementation of the written rules, vulnerable to the same modelling errors. |
| [`NaiveEngine`](src/engines/naive_engine.rs) and [`FullRecomputeEngine`](src/engines/full_recompute.rs) | `BaseFacts` vectors | Both delegate to [`evaluate_base_facts`](src/engine.rs#L103) on every read. Comparing the two checks plumbing only. `FullRecomputeEngine::facts` also exposes its stored snapshot. |
| [`DifferentialEngine`](src/engines/differential_engine.rs#L38) | `BaseFacts` vectors | `apply_update` only edits vectors. `current_derived_facts` calls `evaluate_with_differential_dataflow`, serializes calls with a global mutex, clones inputs, builds a new worker and sends time 0. Three output vectors are summed by `positive_records`. The fourth relation is separately reconstructed by [`effective_network_access_from_base`](src/engine.rs#L121). A broken DD access result can escape a four-set comparison on unreachable routes. |
| [`measure_full_recomputation`](src/benchmarks.rs#L807) | None | Fresh DD **after** applying the update externally. Five inputs, separate counting observers, different timer boundary. This is the speedup numerator. |
| CLI and direct incremental tests/benchmarks | Live worker for that run | Mutate original sessions and reuse traces. Only these paths test incremental behavior. |

[src/engine.rs:11–103](src/engine.rs#L11) provides `BaseFacts`, `DerivedFacts`, 12 `FactUpdate` variants and the trait. `EngineRunResult` is a container, with no provenance or time. `apply_updates` is a loop. The comparison helper sorts differences and reports up to five examples per direction. Vector pushes allow duplicates, `remove_one` ignores missing facts and removes one occurrence with linear search and shifting. Inserting a firewall deny forces the action to `Deny` while removal compares the supplied action unchanged. A future adapter must resolve these differences from CLI signed updates before using either as a reference.


## 3. Truth, immediate justifications and finite proofs

### 3.1 Define the maintained object before choosing an algorithm

For legal base snapshot `B_t` and fixed rules let `M_t` be the four derived **sets**, and `I_t = B_t ∪ M_t`. Define

```text
J_t = { (rule ID, grounding, head, ordered positive premises, negative keys)
        | all positive premises are in I_t, all negative keys are absent
          from their completed lower stratum, and all guards hold }
AddedJ_t   = J_t \ J_(t-1)
RemovedJ_t = J_(t-1) \ J_t
```

An explicit fact is a leaf. A negative key records a test of absence, checked against the named epoch. Use the same key across epochs, with time in the change log. Otherwise every unchanged absence appears to change. The grounding includes variables omitted from the head, such as `I,U,B` of `remote`. This convention treats identical input records as one logical premise. Source-level duplicates require separately specified observation IDs.

| Output | Answers | Does not determine by itself |
|---|---|---|
| Membership `M` | Is the goal true? | Which support was lost or how it was inferred |
| Number of immediate instances per head | How many last steps exist? | Which steps, their shared bases, or whether a cyclic component is grounded |
| `J` as an AND/OR hypergraph | Which rule applications are enabled, including alternatives? | Historical event causality, proof probabilities or a unique preferred tree |
| One witness tree | Give a finite explanation of this fact | Whether it is the only one, or what changed elsewhere |
| Why-provenance / minimal supports | Which sets of input leaves witness an answer under a specified semantics? | The order of rule uses, and generally the full set of proof trees |

A fact is an OR over alternative instances. An instance is an AND over premises and guards. This finite graph may contain cycles. Its interpretation is by **finite grounded unfoldings**. A loop never counts as independent evidence for itself. Every true fact needs at least one finite proof. An enabled recursive instance can belong to a longer proof that repeats a fact. The graph of all instances need not be a DAG. An acyclic witness chosen by decreasing rank is a separate view. In particular, `G` may have only one last step through `O` even when its execution ancestor has thousands of reasons.

Define a goal slice `C_t(g)` by starting at a true goal and traversing *all* incoming instances, positive premises and tested negative keys, expanding each fact at most once. Use the empty slice for a false goal, reporting status separately. This syntactic dependency closure includes circular alternatives. It is not the union of simple paths or a minimal explanation. Compare `C_t(g)` with `C_(t-1)(g)`. A shared, unchanged upstream edge can leave a slice when its last connecting branch disappears. Filtering `ΔJ` only by the new slice misses this. A history of *why a fact became false* requires at least the old slice or replay data. General “why never true?” requires failed rule matches and a bounded domain, a different problem.

### 3.2 What the current explainer does

[src/provenance.rs:18–145](src/provenance.rs#L18) defines the typed `Fact` enum, a string-labelled `DerivationStep` with a vector of premises, and `ExplanationTree` with at most one derivation per occurrence. [`ProvenanceBaseFacts` and `ProvenanceDerivedFacts`](src/provenance.rs#L399) duplicate the engine's inputs in vectors. `Explainer::new` converts them to sets, without epoch or consistency checks. [`explain_fact`](src/provenance.rs#L472) accepts base leaves, rejects unknown derived facts and guards against path-local revisits. Goals require both a declared goal and ownership. Ownership requires exact root execution.

[`explain_exec_code`](src/provenance.rs#L561) prefers a start, then sorted local possibilities, then sorted remote vulnerability, access and prior execution candidates. It scans and sorts sets repeatedly. The first successful branch wins. The `?` inside the loops also returns from the **entire function** on a failed candidate (636 and 718). Thus deterministic ordering can suppress valid proofs. [`explain_effective_access`](src/provenance.rs#L738) checks the absence of the deny but records only the network premise. [`From<&FirewallRuleRecord>`](src/provenance.rs#L263) converts **every** action into `FirewallDeny`. Pretty printing shows facts. [`DotExporter::write_tree`](src/provenance.rs#L183) adds diamonds for rule uses and fresh occurrence IDs, without sharing or persistent identity.

[examples/explain_goal.rs:35–74](examples/explain_goal.rs#L35) runs the naive evaluator, copies the snapshot and exports one proof. [examples/graphviz_export.rs:29–84, 105–143](examples/graphviz_export.rs#L29) implements separate tuple reachability, ignores the vulnerability Boolean in reachability and highlights edges whenever both endpoints are in a host set. Such an edge can be unusable on the indicated service in another topology. The set also loses actor identity. [examples/simple_demo.rs:37–110](examples/simple_demo.rs#L37) uses another tuple recursion and infers ownership by joining a reached host with *any* root-granting record there, even on a different service. Neither example verifies the core proof semantics.

### 3.3 Small distinguishing experiments

These are deductions from the six rules unless marked observed. `Δ` below refers to net differences at a completed epoch.

**A. The smallest counterexample to a facts-only interface.** Use this input, with `v1` and `v2` abstract labels.

```prolog
attackerLocated(e,z,user).
hacl(z,a,s).
vulExists(a,v1,s,root).
vulExists(a,v2,s,root).
attackGoal(e,a).
```

There are five *types of rule use* here, with six ground applications in total (access, seed, two remote, ownership, goal). Remove `v1`. All four IDB sets remain identical. Exactly one remote instance disappears. Replace `v1` with `v3` atomically instead and even the support **count** stays fixed while two instance identities change. This proves that a consumer seeing only `ΔM`, or even `ΔM` and per-head counts, cannot in general recover `ΔJ`. The base delta plus rule-specific indexes is additional information that can suffice. The current snapshot explainer can select `v2` after being rebuilt. It emits no event when an unselected support disappears.

**B. Independent branches with a shared tail.** In [alternate_path.facts](examples/scenarios/alternate_path.facts) the two web predecessors converge on `db01`. Patching the record for `web_a` retracts its execution and one database rule instance. The database, ownership and goal remain true. Patching the common database record instead removes both incoming possibilities. The two paths are alternatives, with shared dependencies, so calling them probabilistically independent would be unjustified. [tests/incremental_correctness.rs:492–534](tests/incremental_correctness.rs#L492) checks survival in a related case but cannot check which support disappeared.

**C. A cycle with a real entry.** Start from A with only `v1`, then include `hacl(a,a,s).`. In shorthand the relevant rules become `x(a) :- seed(z), edge(z,a).` and `x(a) :- x(a), edge(a,a).` The seed gives a finite proof. The loop gives infinitely many finite unrollings. Removing the seed must empty the execution component. A naive inbound support count can stay at one and incorrectly preserve the loop. With the seed present the current explainer sorts source `a` before `z`, visits itself and returns `None`. Replacing the loop with `a→b→a` demonstrates the same grounding issue for two facts. A different seed into that component must preserve it.

**D. A connectivity or firewall edit.** For `E(u,h,s) :- N(u,h,s), not D(u,h,s)`, adding the first deny removes the access support and can invalidate many remote instances. Removing the last deny restores it if `N` remains. Deleting `N` while denied has no effect on `E`. Inserting a deny and deleting the route together must retract the instance at most once. In the hardcoded demo two services support one execution. The first deny removes an effective edge and an instance, with no change to the three displayed relations. This differs from A, where even access is unchanged.

**E. Privilege change and fan-out.** Suppose a user execution and a local root record produce root, and a remote record independently gives root. Removing the local record loses a root justification without changing ownership. Removing the remote root record as well retracts ownership but still permits outgoing propagation from user. Replacing user with root can change many outgoing instance identities without changing downstream executions. Conversely removing the sole first usable record in a chain breaks the whole suffix. The model recomputes reachability, not the history of earlier actions.

**F. Witness churn can exceed edge churn.** Give a hub both a direct and a longer proof, with many downstream goals depending only on the hub. Delete the shortcut. One incoming hub instance can disappear while every downstream immediate application remains present. The shortest witness for every goal grows. A cached witness must check transitive dependencies, even when its root edge survives. Storing only reverse references from a selected proof also misses a newly introduced, shorter alternative.

## 4. Local validation and benchmark audit

### 4.1 Execution record

**Observed.** Rust 1.92.0 (`ded5c06cf`), Cargo 1.92.0, `aarch64-apple-darwin`, Darwin 25.6.0. The release example uses the repository's `opt-level=3` and LTO, with one Timely worker. The machine was not isolated or pinned. CPU model and RAM were unavailable through the sandboxed system query. No memory measurements, parallel speedups, Docker verification or external engine comparisons are implied. I used temporary build and output directories. Equivalent commands from the repository root are below.

```sh
out=$(mktemp -d)
cargo test --locked --target-dir "$out/target"
cargo run --locked --release --target-dir "$out/target" --example run_benchmarks -- --csv "$out/run.csv"
"$out/target/release/examples/run_benchmarks" --csv "$out/run2.csv"
"$out/target/release/examples/run_benchmarks" --csv "$out/run3.csv"
for scenario in examples/scenarios/*.facts; do
  "$out/target/debug/attack-graph" --scenario "$scenario"
done
```

| Tests | Passed | What they establish and what remains |
|---|---:|---|
| Library unit tests | 30 | Nine generator/CSV, three base/comparison, four metric, four naive, seven parser and three proof examples. No full support-set or per-update proof oracle. |
| [attack_graph_rules.rs](tests/attack_graph_rules.rs#L20) | 3 | `run_two_step_scenario` exercises actual signed updates and selected events. Membership assertions allow unrelated extra events. |
| [engine_correctness.rs](tests/engine_correctness.rs#L29) | 6 | Snapshot loading and wrapper equivalence on small cases. One compares two names for the same evaluator. |
| [incremental_correctness.rs](tests/incremental_correctness.rs#L45) | 8 | Five live one-batch cases against a fresh dataflow and three snapshot comparisons with naive. `active_facts_before` sums weights by time. Helper `retain` at 187–205 removes **all** equal vulnerabilities, unlike `remove_one`. No local input, no long sequence. |
| [local_privilege_escalation.rs](tests/local_privilege_escalation.rs#L40) | 3 | Six-input snapshot, prerequisite and naive cross-check. No local removal or repeated epochs. |
| [randomized_correctness.rs](tests/randomized_correctness.rs#L12) | 1 | Default 100 seeds × five snapshots, 3–12 hosts, augmented random topology. Four edits in fixed categories, fresh engines at each prefix (33–43). The generated new host can be outside the initial set. No running differential state is reused. |
| Binary and doctests | 0 | No automated CLI assertions. |

All passed, with 12 non-local implementation warnings from `Abomonation` derives and two unused `Probe` imports in examples. Debug CLI runs gave a goal for `simple_enterprise.facts`, `alternate_path.facts` and `local_privilege_escalation.facts`. `firewall_block.facts` produced just the seed. The no-file demo emitted the goal at 0, no displayed changes at 1, retracted it at 2 and restored it at 3. I also ran the debug `simple_demo`, `graphviz_export` and `explain_goal` examples, with generated DOT files outside the repository.

### 4.2 Additional observed counterexamples and controls

| Probe | Expected | Observed and diagnosis |
|---|---|---|
| A plus self-loop, remove `v1` | Goal stays true | No time-1 output, consistent with membership. The remote instance for `v1` is lost for **each** applicable predecessor, invisible to the CLI. |
| Same original fixture, remove `attackerLocated(e,z,user)` instead | No grounded execution | Both executions, ownership and goal retracted at 1. This is a useful positive control for recursive deletion. |
| A with only `v1`, no loop, then separately with loop or with an explicit `Allow(z,a,s)` | A finite goal proof in all three | Naive and DD wrapper sets agreed and contained the goal in all three. `Explainer::explain` returned a tree only on the plain case. The `?` and firewall conversion bugs are independent. |
| [simple_enterprise.facts](examples/scenarios/simple_enterprise.facts) plus `remove(firewallDeny(internet,web01,https)).` | Reject or ignore absent removal | The CLI retracted three executions, ownership and the goal. The active deny weight becomes −1. DD 0.13 `distinct_core` maps a nonzero weight to one, so this invalid input acts like an inserted deny. The wrapper would ignore the missing removal. |
| A without loop, duplicate `attackGoal(e,a)`, then remove one copy | Under the vector bag contract the goal is still present | CLI printed a minus goal line. Weight 2→1 is a decrement, not a disappearance. The sign-only display obscures this. Under idempotent set inputs the second insert would instead be a no-op. |

For the third row I linked a temporary standalone Rust harness against the unmodified test build. To reproduce, construct `BaseFacts` from the listed tuples, use a literal `FirewallRuleRecord` with `rule_action = Allow` for the third variant (file syntax has no allow), compare `evaluate_base_facts` and `DifferentialEngine::current_derived_facts`, copy the base and four derived sets as in `examples/explain_goal.rs`, then query `Fact::GoalReached { attacker_id: "e".into(), target: "a".into() }`. For the other rows use one separate `--update` file per run. DD operator semantics are also visible in the locked crate's [reduce.rs](https://docs.rs/crate/differential-dataflow/0.13.0/source/src/operators/reduce.rs) (`distinct_core` lines 153–154), [join.rs](https://docs.rs/crate/differential-dataflow/0.13.0/source/src/operators/join.rs) and [iterate.rs](https://docs.rs/crate/differential-dataflow/0.13.0/source/src/operators/iterate.rs).

### 4.3 Timings actually obtained

Each time column is the median of three process-level results, rounded. `S` is the median of the three **within-run** ratios `1000 × post-update rebuild ms / update µs`. It need not equal a ratio of column medians. Last column lists the individual ratios in run order. For random cuts a run reports a ratio of means over 100 sampled positions. Its three samples differ. These are descriptive observations with no confidence or significance claim.

| Workload, nodes | Initial ms | Update µs | Rebuild ms | S | Individual S |
|---|---:|---:|---:|---:|---|
| Star 51 | 0.618 | 271.3 | 0.767 | 2.825 | 3.930, 2.825, 2.726 |
| Star 101 | 0.766 | 230.6 | 0.879 | 3.853 | 4.858, 3.812, 3.853 |
| Star 201 | 1.305 | 225.1 | 1.394 | 6.315 | 6.570, 6.191, 6.315 |
| Star 501 | 2.966 | 222.8 | 3.097 | 13.888 | 13.716, 13.901, 13.888 |
| Star 1,001 | 5.812 | 270.8 | 6.115 | 23.029 | 20.266, 27.389, 23.029 |
| Early cut 10 | 0.797 | 726.4 | 0.392 | 0.539 | 0.573, 0.414, 0.539 |
| Early cut 50 | 2.894 | 2960.3 | 0.363 | 0.121 | 0.121, 0.103, 0.127 |
| Early cut 100 | 5.815 | 5825.9 | 0.369 | 0.062 | 0.070, 0.061, 0.062 |
| Early cut 200 | 11.349 | 11658.5 | 0.552 | 0.048 | 0.048, 0.038, 0.051 |
| Random cut 50 | 2.921 | 1558.1 | 1.534 | 0.984 | 0.984, 0.941, 1.018 |
| Random cut 100 | 5.677 | 3217.6 | 2.811 | 0.874 | 1.107, 0.874, 0.829 |
| Random cut 200 | 11.230 | 5919.7 | 5.926 | 1.001 | 0.994, 1.001, 1.276 |
| Random cut 500 | 28.391 | 16188.9 | 13.922 | 0.855 | 0.855, 1.328, 0.831 |
| Enterprise 19, web | 0.526 | 301.2 | 0.553 | 1.837 | 1.984, 1.828, 1.837 |
| Enterprise 19, app | 0.492 | 293.7 | 0.509 | 1.760 | 1.790, 1.760, 1.730 |
| Enterprise 19, deny | 0.492 | 254.1 | 0.594 | 2.337 | 2.337, 2.389, 2.212 |
| Enterprise 19, batch | 0.478 | 257.2 | 0.496 | 1.933 | 1.960, 1.933, 1.930 |

The fixed chain cut removes almost all downstream executions, while the rebuilt graph can stop expansion at the start. Loading edges still costs work. This asymmetry explains why comparing against the **initial** deep closure can reverse the conclusion. The variation in the random-cut results prevents a general claim of a win.


### 4.4 What the suite measures

- **Timing boundaries.** [src/benchmarks.rs:807–924](src/benchmarks.rs#L807) copies vectors and constructs a fresh dataflow **before** starting the rebuild timer at 884. Per-record clones, input loading, evaluation and positive-weight counting via locks are timed. Only the goal stream has a probe. Incremental paths at 1025, 1267, 1555 and 1762 probe only execution, without equivalent observers. This does not certify completion of all sibling sinks in either window. Other operators can run, but how much work is included depends on scheduling. The extra `consolidate` calls follow already consolidated outputs. Neither time is a complete cold-start service cost.
- **Counting.** `measure_full_recomputation` counts positive weights across X, O and G. This is not an identity comparison, excludes E and need not equal final set cardinality in general. `BenchmarkCsvRow::from_basic_result` and `run_enterprise_benchmark_for_update` use absolute differences of counts. Replacing one fact by another gives zero that way, versus two changed facts. The fields named `number_of_attack_paths_*` (1130–31, 1857–58) are assigned from node counts, including the seed. No path enumeration occurs.
- **Metrics.** [src/metrics.rs:17–86](src/metrics.rs#L17) implements real four-relation symmetric differences and distinct mentioned hosts, including both ends of changed access. Its base count defaults to zero and depth to `None`. The benchmark CSV bypasses this code. [src/benchmarks.rs:98–221](src/benchmarks.rs#L98) fills star/chain hosts by formula, leaves detailed relation columns blank and uses zero placeholders for unknown random-cut totals. Exact for the standard fixed cases, those host formulas are not a general measurement. The enterprise deny reports 16→16 and zero changed facts despite losing at least E and a remote instance. This is a ready-made research fixture.
- **Workloads.** [Generators at 287–788](src/benchmarks.rs#L287) produce a chain, directed right/down grid (unused by the runner), star and deterministic layered graph. Star patches `leaf_0` while targeting the last leaf. Chain starts at root on node 0, patching node 1. For a uniform random cut `k=0` the seed persists and **zero** hosts lose execution. For `1≤k<n` exactly `n−k` do. The mean is `(n−1)/2` including no-ops. [1209–1445](src/benchmarks.rs#L1209) samples with replacement from `thread_rng`, reuses the positions for rebuilding, excludes restoration time, aggregates away positions and pairs, and runs rebuilds in a later block. Repeated positions are not independent generated graphs. Guard tiny inputs before reuse, including zero dimensions, unsigned subtraction and a nonexistent node 1.
- **Enterprise.** The default 8/6/3/1 layers plus entry yield 19 hosts, 77 routes and 13 vulnerability records. The deterministic score and compulsory first service per nonempty layer are not a random 75% sample. [`apply_enterprise_update_pattern`](src/benchmarks.rs#L659) always picks the first eligible item. Floor division makes the default 10% batch exactly the **same first web deletion** as the web test. The four names represent three distinct updates. No scenario measures local escalation changes, sustained mixed updates or provenance.
- **Presentation.** [examples/run_benchmarks.rs](examples/run_benchmarks.rs#L18) calls each fixed case once. Its Markdown/LaTeX star/chain tables and random table report initial/update. The CSV speedup and enterprise comparison use rebuild/update. [scripts/plot_benchmarks.py:91–121](scripts/plot_benchmarks.py#L91) sorts labels by topology then size but reads both times in CSV order. [Committed CSV](docs/assets/benchmark_results.csv) starts with star 51. Thus the first bar labelled chain 10 uses the star 51 values, and the final star 1,001 label receives chain 200. Sort **one row list** before extracting all columns. Test shuffled input by category/value pairs. The separate speedup plot functions do not share this exact defect. The scatter uses just nine deterministic star/chain rows, confounding topology, depth and size.

### 4.5 Documentation, history and reproducibility

| Material | Audit result |
|---|---|
| [README.md:5–13, 73–90, 193–203, 226–252](README.md#L193) | Fairly describes a subset and reconstruction. The host-only complexity and “only affected” statements overreach. The architecture sketch omits local inputs, goals and initial privilege. The example benchmark header differs from the runner's primary star table. |
| [docs/PHASE1_CONCEPTUAL_FRAMEWORK.md:89–182](docs/PHASE1_CONCEPTUAL_FRAMEWORK.md#L89), [PHASE2_ARCHITECTURE.md:67–129, 154–257](docs/PHASE2_ARCHITECTURE.md#L67), [RESEARCH_NOTES.md:12–43, 143–181](docs/RESEARCH_NOTES.md#L143) | Useful distinction between B/F and DD. “All paths” exceeds fact completeness. The sequential pipeline drawing puts local escalation after recursion although it participates inside the loop. Keyed joins have match costs. The 10K-host question remains open. General statements about Prolog or XSB must account for tabling and incremental tabling. |
| [BENCHMARKS.md:17–31, 73–98, 122–186, 271–283](BENCHMARKS.md#L17) | Correctly labels historical initial ratios and recommends the new baseline. The node-0 maximum-cost explanation is wrong. Min/max alone do not identify positions. Its `E×D` and `ΔE×Δd` expressions need assumptions. |
| [paper/main.tex:278–323, 338–370](paper/main.tex#L338) | Rust 1.75, DD 0.12 and median of five runs are stated. Cargo pins DD 0.13 and no five-run aggregator or raw historical repetitions are present. The semijoin listing simplifies away privilege and local rules. The claim of zero cost on unchanged regions ignores index reads, canceled messages and progress. Deny **removal** and direct E observation lack equivalent live regression coverage. |
| [paper/main.tex:385–390, 407–515, 525–581, 604–653](paper/main.tex#L525) | For positive cuts, host k itself is lost. Star history is labelled, the random table reuses historical initial ratios without equal clarity. RQ4 shows a selected final proof, with no before/after comparison. “Not observed to be worse” conflicts with the committed early-cut ratios **0.434, 0.104, 0.063, 0.042** and the reruns. The evaluated generators are synthetic. No linked real input substantiates “semi-synthetic” here. |
| [paper/main.pdf](paper/main.pdf), [older PDF](paper/DynamicAttackGraphs.pdf), [references.bib](paper/references.bib) | Main has seven pages. The separate five-page PDF last touched by `acc3e3e` still presents up-to-25× and about 2× random-cut claims. Both circulate under the same title. Cite a version and retire stale numbers. The 12-entry bibliography omits the starting 2019 paper, the logical graph paper of 2006 and modern provenance work. `ou2006mulval` actually lists 2005, correct year but misleading key. `staudt1995incremental` and `main.bbl` misdate [VLDB 1996](https://www.sigmod.org/publications/dblp/db/conf/vldb/StaudtJ96.html). `CARGen` in line 622 needs a source. |
| [docs/presentation.tex:123–169](docs/presentation.tex#L123), [one_page_summary.tex:26–38](docs/one_page_summary.tex#L26) | The 46-page PDF includes explicitly placeholder 605×/300×/233× values. Slides mention fixed seeds and mesh timing. The random-cut slide includes `graph_final.png` although the note describes a scatter plot. The one-page summary's marginal head-cut improvement is contradicted by the current comparison. Its DOT workflow needs the export example. |
| [website/index.html:241–350](website/index.html#L241), [app.js](website/app.js) and `styles.css` | Static presentation with navigation, copy and image interactions. Correctly qualifies proof reconstruction. The randomized-test evidence and “exact” host data need the qualifications above. The eight PNGs agree byte-for-byte across `docs/assets`, `paper/figures` and `website/assets`. Both CSV copies agree. The same plotting error propagates across outputs. |
| [Dockerfile](Dockerfile), [Cargo.lock](Cargo.lock), [Cargo.toml](Cargo.toml) | Rust 2021 package. Timely and DD both pinned to 0.13.0. Lock resolves Clap 4.5.53, rand 0.8.5, serde 1.0.228, abomonation 0.7.3 and derive 0.5.0. No logging calls found for log/env_logger. Lockfile is tracked despite `.gitignore`. Docker uses Rust 1.83 slim, omits the lockfile and tests and builds the example on run. It cannot certify the same dependency graph or test result. `.dockerignore` filters docs and graphics. No claim that this image currently fails to build. |
| [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md), [scripts/generate_all_artifacts.sh](scripts/generate_all_artifacts.sh), [generate_graphs.sh](generate_graphs.sh), [paper/Makefile](paper/Makefile) | Full workflow runs mutating `cargo fmt`, overwrites tracked outputs, uses unlocked commands, tolerates BibTeX failure on the fallback path and does not rebuild slides or the old PDF. I deliberately ran individual commands. Root helper writes root images, has mode 100644 and no strict failure handling. The Makefile lacks figure prerequisites. Pin tool versions and validate stale artifacts in a clean output directory. |

**Evolution matters.** `b378294` introduced the prototype. `3176aea` added random cuts before post-update comparison. `c20a057` changed the runtime. `85a72b4` and `6a167ca` introduced distinct oracle and timing baselines. `1c47f8c` and `3df397e` tested live versus fresh results and naive snapshots. `b1c0ee7` connected update files, `d9929d6` added local propagation, `ac82698`/`893f3a4`/`ca29638` introduced separate proof types, reconstruction and DOT. `bf031b1`/`dc65ef6` later added wrappers, then `72b9c42` randomized their reads. `4346262` introduced genuine difference metrics, while `c56cb40` exposed a partially populated CSV. This explains why the most recent abstraction can test less incrementality than the earlier direct tests.


## 5. Close reading of the starting paper

**M0.** Boris Motik, Yavor Nenov, Robert Piro and Ian Horrocks, [*Maintenance of Datalog Materialisations Revisited*](https://doi.org/10.1016/j.artint.2018.12.004), *Artificial Intelligence* **269** (2019), 76–136. I accessed the [publisher full text](https://www.sciencedirect.com/science/article/pii/S0004370218307495) and checked algorithm material against the [Oxford copy](https://www.cs.ox.ac.uk/people/ian.horrocks/Publications/download/2019/MNPH19a.pdf). The DOI contains 2018. The volume is from 2019.

### Problem and proof obligations

Sections 2–4 distinguish maintaining an answer relation, maintaining a whole materialisation and updating beliefs with stored reasons. The input is a fixed stratified program, explicit facts, their closure and changes to explicit facts. Changing rules, revising the database to force a desired derived answer and preserving proof identity are different tasks. Algorithm 1 separates nonrecursive entries into a stratum from recursive rounds. A new frontier triggers a rule instance. For multiple changing body atoms a disjoint scheduling convention avoids firing the same grounding once per trigger. This distinction between ground applications and complete proof trees is essential.

The logical state after a batch is computed relative to old and new interpretations. A deleted positive premise and a newly present negative atom can both disable the same instance. Conversely a deleted blocker can enable a rule. Naively processing each cause independently risks double subtraction or deriving combinations that belong to neither endpoint. For this repository, changing a route and its deny in the same epoch is the simplest concrete test. Algorithm 3's line 19 normalization is directly relevant to the absent-deny failure.

### Three algorithms, three kinds of retained state

| Paper section | Mechanism and guarantee | Translation to this project |
|---|---|---|
| Section 5, Algorithms 2–3, Theorems 10 and 12 | Store a multiset of produced heads **per stratum and semi-naive round**. Union of their supports recovers the closure. Simulate old and new frontiers together, decrement obsolete firings, add newly required ones and stop reconstructing where the remaining trace agrees. The update must reproduce the new trace, a stronger invariant than equality of final facts. | A short route may vanish, moving first derivation to a later round even though membership survives. One global counter cannot express this. DD's time-indexed operator traces are related in spirit, but the code exposes neither the specified trace nor per-instance identities. |
| Section 6, Algorithm 4, Theorem 19 | Propagate possible deletions through old rule applications. Check overdeleted heads against survivors for one-step recovery, then advance rederivation and new insertions semi-naively. Old/new and frontier restrictions eliminate repeated work within the specified firing classes. | On the diamond, overdeletion can sweep through a large shared suffix before recovery. With one entry to a cycle, overdeleting the dependent region prevents the loop from certifying itself. Efficient head-bound reverse lookup matters. |
| Section 7, Algorithm 5, Theorem 25 | FBF combines forward deletion propagation with backward investigation and forward proof propagation. Checked facts, proved facts, delayed consequences and blocked searches have different roles. Exhaustive search makes deletion precise. Aborting every backward branch recovers DRed. | Seek a surviving explanation for a contested hub before invalidating every dependent goal. An unsuccessful, deep or poorly ordered search can cost more than recovery. A “visited” flag only prevents repeated search. It does not prove a fact. |

The nonrepetition claims count instances within the paper's specified phases. An old instance considered for deletion and a new one used for recovery can share identity. Backward checks have separate costs. Appendix A establishes trace maintenance using the relationship of the two runs. Appendix B separates the validity of proved facts from coverage of deletion/recovery. The analogous DD project obligations are fixed-point equality, exact instance equality and correct witness selection. Passing the first cannot imply the other two, as Section 3 demonstrates.

### What their comparison does and does not imply

Section 8, Definition 26, measures optimality against **which ground rule instances change firing status**. In the proposed representation, with a faithful rule-to-ID mapping, this is precisely `J_old △ J_new`. This observation supplies an oracle for logical work. It does **not** make an implementation optimal just because its output is that difference. An implementation could compute every instance twice and then subtract. Conversely a membership-only index might combine many identical effects without explicitly visiting each grounding.

- Propositions 27–28 separate nonrecursive counting from reproof overhead. Propositions 29–30 provide recursive counterexamples and expose the cost of backward order. No one of the three dominates.
- Propositions 32–33 distinguish updates that preserve every previously firing instance. DRed and FBF are optimal there under the paper's metric. Recursive counting may still move work between rounds. Adding a deny is an insertion that **fails** the instance-increasing condition.
- Propositions 34–36 show why finer stratification can help and why it is unsafe to promise universal savings. Physical plans and chosen rule partitions must accompany performance claims. Section 9's membership flags, indexes and matching order can change wall time at identical logical counts.
- Section 10 uses single-threaded RDFox variants on ontology-derived workloads (ChEMBL, Claros, DBpedia, Reactome, UniProt and UOBM). Small batches of 1,000 facts are sampled with uniform and walk-based methods, with 30 sampled sets in robustness experiments. Individual timings and derivation counts were taken separately. Their deletion crossover search uses nested samples and bounded bisection. The counting baseline rebuilds counters as well. FBF often did well on small changes. Counting often sustained larger deletions before a rebuild won. Reconstruction overhead and expensive reverse matches explain why rankings change.
- These are workload-specific observations. The systems differ in storage, the datasets are not attack-graph traces, and sampling different updates estimates a different source of variation from repeating one fixed timing. A search for a single crossing can miss nonmonotone regimes. Use full sweeps and report both sources of uncertainty here.

Section 11 explicitly raises the space problem of storing derivations, specialized reasoning modules and adaptive selection. Those are precedents. A serious contribution would specify *which* finite explanation relation is preserved, prove an update or representation property and measure its cost against matched alternatives. The paper's maintenance theorems alone do not provide this output.

## 6. Comparative literature review

This is a focused technical review, not a systematic review with exhaustive citation coverage. I searched by paper title, algorithm, application and neighboring terms including incremental tabling, network provenance, recursive query maintenance, factors, justifications and dynamic logical attack graphs. I prioritized original papers and proceedings, then open author versions. **Text** means relevant sections or excerpts of a publicly accessible paper were examined. **Abstract** limits the claim to an abstract, author summary or publisher preview. **Preprint** identifies the version used when a final venue was not verified. Only M0 received the extended section-by-section treatment above. Integration suggestions in the last column are proposals. No vendor or research system was independently benchmarked.

### 6.1 Security models and dynamic graphs

| Source and access | Problem, method and scope | Relation to the Rust project |
|---|---|---|
| A1 · Sheyner et al., [Automated Generation and Analysis of Attack Graphs](https://www.cs.cmu.edu/~wing/publications/Sheyner-Wing02.pdf), IEEE S&P 2002 · Text | Symbolic model checking constructs paths to property violations in a transition system. Global state can encode order and interactions at state-space cost. | `X` forgets event order. Use this model for tiny temporal comparison cases only after defining matching properties. |
| A2 · Ammann, Wijesekera & Kaushik, [Scalable, Graph-Based Network Vulnerability Analysis](https://home.engineering.iastate.edu/~daji/seminar/papers/AWK02.ACMCCS.pdf), CCS 2002 · Text | Monotonic accumulation of capabilities enables compact dependency analysis. Consumed resources or mutually exclusive actions violate the abstraction. | Fits the within-snapshot positive recursion. Separate that monotonicity from across-epoch deletions. Reuse dependency motifs. |
| A3 · Ou, Govindavajhala & Appel, [MulVAL](https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou.pdf), USENIX Security 2005 · Text | Integrates configuration, advisories and policy using Datalog reasoning over host and network preconditions. Fidelity depends on the rules and inputs. | Define a mapped fragment and document every dropped argument. The six-predicate parser is not an interchangeable MulVAL front end. |
| A4 · Ou, Boyer & McQueen, [A Scalable Approach to Attack Graph Generation](https://cse.usf.edu/~xou/publications/ccs06.pdf), CCS 2006 · Text | Builds logical attack graphs from a derivation trace, sharing dependencies instead of enumerating global states. Its construction bound concerns its own trace and model. | Closest static graph target. Reuse the fact/rule distinction and compare normalized ground dependencies. Dynamic maintenance of this output remains a separate requirement. |
| A5 · Ingols, Lippmann & Piwowarski, [Practical Attack Graph Generation for Network Defense](https://www.ll.mit.edu/r-d/publications/practical-attack-graph-generation-network-defense), ACSAC 2006 · Abstract | NetSPA integrates reachability computation, vulnerability classification, graph construction and remediation analysis. Its simulated scale depends on those abstractions. | Here reachability inputs are supplied. Treat preprocessing and model construction as separate stages, and avoid raw cross-paper speed comparisons. |
| A6 · Hou et al., [An Ontology-Based Dynamic Attack Graph Generation Approach for the Internet of Vehicles](https://doi.org/10.3389/fenrg.2022.928919), Frontiers in Energy Research 2022, Section 3.2.3 · Text | Ontology and SWRL reasoning locate changes to entities, connectivity and properties. Domain-specific update logic limits transfer to arbitrary recursive programs. | Translate its three kinds of change into synthetic batches. Compare what is invalidated and how alternative reasons survive. |
| A7 · Tayouri et al., [A Survey of MulVAL Extensions and Their Attack Scenarios Coverage](https://doi.org/10.1109/ACCESS.2023.3257721), IEEE Access 2023 · Abstract | Classifies interaction-rule coverage using a technique taxonomy. Coverage analysis cannot establish dynamic correctness. | Use a rule-coverage matrix to state scope and choose a held-out extension that challenges the current linear rule form. |
| A8 · Salayma, [Threat modelling in IoT environments using dynamic attack graphs](https://doi.org/10.3389/friot.2024.1306465), Frontiers in the Internet of Things 2024 · Text | Models changing interconnections and paths in Neo4j, including a healthcare example. Graph path queries have different semantics from rule witnesses. | Reuse mobility and reconnect patterns. Match the reachability fragment before comparing any graph-database baseline. |
| A9 · Gao et al., [Scalable logical attack graph generation for enterprise networks through endpoint data](https://doi.org/10.1016/j.cose.2026.104982), Computers & Security 169 (2026) · Abstract | ThreatWeaver triggers applicable functions using changing endpoint evidence. The preview does not establish exact recursive deletion or provenance guarantees. | Direct prior art against a broad “first incremental attack graph” claim. Compare trigger selectivity and output contracts, pending full-text verification. |

### 6.2 Logic evaluation and materialisation

| Source and access | Problem, method and scope | Relation to the Rust project |
|---|---|---|
| M1 · Balbin & Ramamohanarao, [A generalization of the differential approach to recursive query evaluation](https://doi.org/10.1016/0743-1066(87)90004-5), J. Logic Programming 1987 · Abstract | Generalizes semi-naive evaluation to several recursive body literals. A frontier identifies fresh work within a fixed point. | Replace full rescans in a **new comparator** with a queue of new X facts. Both current recursive rules have one X premise. This alone cannot handle arbitrary deletions. |
| M2 · Gupta, Mumick & Subrahmanian, [Maintaining Views Incrementally](https://www.kirusa.com/inderpal/papers/sigmod93PubViewMaint930322.pdf), SIGMOD 1993 · Text | Maintains nonrecursive views with derivation counts and handles recursive deletion via overdelete/rederive. Simple counts do not exclude circular support. | Foundational reference for DRed. Use nonrecursive counts on the access/goal boundary, and M0's more precise formulation for recursion with negation. |
| M3 · Staudt & Jarke, [Incremental Maintenance of Externally Materialized Views](https://www.vldb.org/conf/1996/P075.PDF), VLDB 1996 · Text | Computes exact change notifications for clients holding query results externally. Exact client deltas can require internal recovery work. | Model a subscriber receiving published `ΔM` or `ΔJ`. Validate by replaying the changes outside the engine. |
| M4 · Swift, [Incremental Tabling in Support of Knowledge Representation and Reasoning](https://doi.org/10.1017/S1471068414000209), TPLP 2014 · Abstract | XSB invalidates dependent tables and supports lazy recomputation under well-founded semantics. Granularity follows calls and tables. | A demand-driven goal baseline. Table dependency is coarser than individual justification identity. Avoid asserting all XSB workflows are batch-only. |
| M5 · Motik et al., [Incremental Update of Datalog Materialisation: The Backward/Forward Algorithm](https://www.cs.ox.ac.uk/boris.motik/pubs/mnph15incremental-BF.pdf), AAAI 2015 · Text | Investigates threatened facts backward and proves forward, avoiding some cascades when alternatives exist. Reverse matching may dominate. | Use the positive core after computing effective-access deltas, or M0's stratified FBF. A query-time DFS over final facts is not B/F maintenance. |
| M6 · Hu, Motik & Horrocks, [Optimised Maintenance of Datalog Materialisations](https://www.cs.ox.ac.uk/boris.motik/pubs/hmh18optimised-maintenance.pdf), AAAI 2018 · Text | DRedᶜ separates nonrecursive and recursive counts to avoid backward matching. B/Fᶜ counts nonrecursive reasons, retaining recursive proof checks. Both require counter invariants. | Stronger baseline than naive reference counting. Track seeds separately, never authorize cycles solely by a recursive count. Neither counter names premises. |
| M7 · Hu, Motik & Horrocks, [Modular Materialisation of Datalog Programs](https://ojs.aaai.org/index.php/AAAI/article/download/4139/4017), AAAI 2019 · Text | Gives specialized rule modules responsibilities for additions, removals and recovery within a general evaluator. Custom structure helps only under the module contract. | Treat the linear execution relation as a graph module. Compare an indexed reachability kernel with DD before extending to nonlinear rules. |
| M8 · Scholz et al., [On Fast Large-Scale Program Analysis in Datalog](https://www.souffle-lang.com/cc-paper.html), CC 2016 · Abstract | Soufflé stages compilation and specializes relational structures for a fixed program. The cited work supports efficient compiled evaluation. | Add a compiled snapshot baseline. Report compilation and I/O separately. Do not silently attribute the update semantics of later research extensions to this build. |
| M9 · Zhang et al., [Optimised Storage for Datalog Reasoning](https://www.cs.ox.ac.uk/people/ian.horrocks/Publications/download/2024/Zhang0N024.pdf), AAAI 2024 · Text | Integrates compact schemes exploiting rule-implied structure with materialisation and query access. Its storage target is relational consequences. | Useful precedent for measuring decompression and lookup overhead. A compact closure still needs identities to explain alternative rule uses. |


### 6.3 Dataflow, incremental views and factorisation

| Source and access | Problem, method and scope | Relation to the Rust project |
|---|---|---|
| D1 · Murray et al., [Naiad: A Timely Dataflow System](https://www.microsoft.com/en-us/research/wp-content/uploads/2013/11/naiad_sosp2013.pdf), SOSP 2013 · Text | Logical timestamps and progress tracking coordinate iterative, streaming data-parallel computations. Progress indicates completeness at observed outputs. | Use common frontiers for epoch publication. Progress alone says nothing about the logical validity of an input or proof. |
| D2 · McSherry et al., [Differential Dataflow](https://www.cidrdb.org/cidr2013/Papers/CIDR13_Paper111.pdf), CIDR 2013 · Text | Differences indexed by partially ordered versions let iterative computation reuse earlier work. Retaining and indexing differences incurs state costs. | Direct basis for `iterate`, arrangements and signed changes. Payload choice determines which distinctions survive. Materialize support identities explicitly. |
| D3 · Ryzhyk & Budiu, [Differential Datalog](https://ceur-ws.org/Vol-2368/paper6.pdf), Datalog 2.0 workshop 2019 · Text | Compiles declarative programs into DD processing streams of inserts and deletes. Maintained relation contents depend on the specified schema. | Prior art for the core mapping. Use explicit justification predicates in a matched fragment or borrow its compiler separation instead of generalizing the parser first. |
| D4 · Ahmad et al., [DBToaster](https://www.vldb.org/pvldb/vol5/p968_yanifahmad_vldb2012.pdf), PVLDB 2012 · Text | Recursively materializes higher-order delta queries so future changes to SQL views become cheaper. Auxiliary views cost memory. | Evaluate the access–vulnerability and witness joins as auxiliary views. Higher-order deltas alone do not ground recursive X. |
| D5 · Budiu et al., [DBSP](https://docs.feldera.com/vldb23.pdf), PVLDB 16 (2023) · Text | Defines incrementalization by integrating input changes, evaluating and differentiating outputs, then transforming the plan, including nested iteration. Semantic equivalence provides no automatic latency bound. | Use this as a specification for replay and batch composition. A proof relation still has to be in the output query. |
| D6 · Ammar et al., [Optimizing Differentially-Maintained Recursive Queries on Dynamic Graphs](https://www.vldb.org/pvldb/vol15/p3186-ammar.pdf), PVLDB 15 (2022) · Text | Trades memory for work by dropping selected differences and reconstructing them when needed for graph queries. Requires recoverability. | Strong precedent for a memory-budget study. First evict reconstructible explanation indexes. Do not discard opaque DD state without an equivalent recovery protocol. |
| D7 · H. Zhao et al., [FlowLog](https://www.vldb.org/pvldb/vol19/p361-zhao.pdf), PVLDB 19(3), 361–374 (2025) · Text | Separates per-rule relational plans from recursive control on DD, with structural join optimization, early filtering and Boolean specialization. | A close systems baseline. Boolean optimizations may erase witness identities. Compare membership mode and explicit witness relations separately where its language matches. |
| D8 · Olteanu & Závodný, [Factorised Representations of Query Results: Size Bounds and Readability](https://www.cs.ox.ac.uk/dan.olteanu/papers/oz-icdt12.pdf), ICDT 2012 · Text | Exploits distributivity and repeated substructure to store join results in a nested form. Compression is query- and data-dependent. | Direct precedent for grouping independent witnesses. Measure factor sizes, reconstruction delay and repeated identifiers. |
| D9 · Kara et al., [F-IVM](https://doi.org/10.1007/s00778-023-00817-w), VLDB Journal 33 (2024, online 2023) · Text | Combines higher-order incremental views, factorisation and ring-valued payloads. Its analytical joins do not themselves resolve cyclic proof semantics. | Compare keyed factor changes with explicit ground instances. Account separately for update, lookup and expansion costs. |
| D10 · Berkholz, Keppeler & Schweikardt, [Answering Conjunctive Queries under Updates](https://arxiv.org/abs/1702.06370), PODS 2017 · Text | Relates constant update and enumeration delay to query structure, including conditional barriers outside tractable classes. Assumes specified conjunctive-query and update models. | Apply as a caution to the nonrecursive support query. The full remote join has overlapping atom sets for source and destination, neither containing the other. The positive q-hierarchical guarantee cannot simply be imported, and DD-generated changes are correlated. |

### 6.4 Proof semantics, truth maintenance and explanation systems

| Source and access | Problem, method and scope | Relation to the Rust project |
|---|---|---|
| P1 · Doyle, [A Truth Maintenance System](https://doi.org/10.1016/0004-3702(79)90008-0), Artificial Intelligence 1979 · Abstract | Records reasons for beliefs and revises their status with changing assumptions. Belief revision is broader than stratified closure. | Borrow explicit justifications, dependent indexes and revalidation. Keep least-fixed-point truth authoritative. |
| P2 · de Kleer, [An assumption-based TMS](https://doi.org/10.1016/0004-3702(86)90080-9), Artificial Intelligence 1986 · Abstract | Labels conclusions with alternative assumption environments to reason across contexts. Minimal environments can form a large antichain. | Useful for bounded “which assumptions suffice?” queries. Do not equate one immediately enabled rule with one minimal base environment. |
| P3 · Green, Karvounarakis & Tannen, [Provenance Semirings](https://www.cs.ucdavis.edu/~green/papers/pods07.pdf), PODS 2007 · Text | Annotates alternatives by addition and joint use by multiplication. Positive recursive programs motivate formal series and possible unbounded coefficients. | A Boolean projection loses how an answer arose. Integer DD differences handle subtraction of updates, not symbolic tokens, and a negative guard needs an explicit interpretation. |
| P4 · Zhou et al., [Efficient Querying and Maintenance of Network Provenance at Internet-Scale](https://doi.org/10.1145/1807167.1807234), SIGMOD 2010 · [Text](https://netdb.cis.upenn.edu/papers/sigmod018-zhou.pdf) | ExSPAN maintains tuple and rule-execution relations through distributed delta rules, including cascading deletions. Its provenance graph explicitly disallows cycles (graph representation discussion). | Very close precedent. Compare the same acyclic cases, then test grounded cycles, alternative loss and negative premises. Adding rule nodes to a network graph is already established. |
| P5 · Zhou et al., [Distributed Time-aware Provenance](https://www.vldb.org/pvldb/vol6/p49-zhou.pdf), PVLDB 6(2), 49–60 (2012) · Text | DTaP/DistTape retain event and timing dependencies to explain historical state changes. Storage, replay and causal order matter. | Use epoch logs plus checkpoints for before/after questions. A DD timestamp is not an observed causal network event. |
| P6 · Lee et al., [Efficiently Computing Provenance Graphs for Queries with Negation](https://arxiv.org/abs/1701.05699), 2017 preprint · Text | Rewrites nonrecursive Datalog to capture successes and failures relevant to a why/why-not question. Missing explanations depend on a domain. | Use question-directed filtering for the firewall stratum. Do not extrapolate its nonrecursive treatment to the X loop. |
| P7 · D. Zhao, Subotić & Scholz, [Debugging Large-Scale Datalog: A Scalable Provenance Evaluation Strategy](https://doi.org/10.1145/3379446), TOPLAS 42(2), 2020 · [Author technical version](https://www.souffle-lang.com/pdf/provenance-tr.pdf), Text | Annotates tuples with rule and proof-height information and reconstructs proof fragments on demand. Compact witnesses need not represent every alternative. | Essential comparator to an unindexed scan and to full `J`. Maintain a minimum-height witness with deterministic ties and measure height changes under deletions. |
| P8 · Bourgaux et al., [Revisiting Semiring Provenance for Datalog](https://proceedings.kr.org/2022/10/kr2022-0010-bourgaux-et-al.pdf), KR 2022 · Text | Compares all-tree, nonrecursive, minimal-depth and hereditary minimal-depth interpretations among others. Recursion separates these semantics. | State exactly which object each API exposes. The proposed decreasing-height witness is different from the full cyclic set of immediate rule instances. |
| P9 · Ramusat, Maniu & Senellart, [Efficient Provenance-Aware Querying of Graph Databases with Datalog](https://pierre.senellart.com/publications/ramusat2022efficient2.pdf), GRADES-NDA 2022 · Text | Translates Datalog provenance to dynamic programming on weighted hypergraphs for suitable semirings. The algebra determines the valid solver. | Use AND/OR structure and a worklist for best proofs. Dynamic programming in the title of the related preprint does not imply online deletion maintenance. |
| P10 · Calautti, Livshits, Pieris & Schneider, [The Complexity of Why-Provenance for Datalog Queries](https://doi.org/10.1145/3651146), PACMMOD 2(2), 2024 · [Open text](https://arxiv.org/abs/2303.12773) | Deciding whether a proposed set is exactly a proof support is NP-complete in data complexity for the recursive class, even linear Datalog. This is stronger than asking if that set entails the answer. | Do not transfer hardness to all fixed rule sets, one-witness retrieval or local-edge enumeration. Keep exact leaf-set questions as separate small tests. |
| P11 · D. Zhao et al., [Provenance Guided Rollback Suggestions](https://doi.org/10.1017/S147106842500002X), TPLP 25 (2025) · [Text](https://arxiv.org/abs/2501.09225) | An incremental Soufflé-based debugger uses proof annotations and the newly inserted part of a proof to localize changes and propose rollbacks. Its incremental provenance definition selects a different output. | Close comparator for new conclusions. A lost alternative under a still-true goal has no newly inserted goal to start from. Evaluate this case explicitly. |
| P12 · Fan, Koutris & Roy, [Circuits and Formulas for Datalog over Semirings](https://arxiv.org/abs/2504.08914), 2025 preprint · Text | Studies circuit/formula size and depth for provenance polynomials, with structural guarantees for absorptive semirings. | Supports testing sharing versus tree expansion. Such circuit results do not guarantee small dynamic state for arbitrary signed histories or negation. |
| P13 · Bogaerts et al., [Why(-Not)-Provenance for Datalog with Negation](https://doi.org/10.24963/kr.2026/19), KR 2026 · [Proceedings abstract](https://proceedings.kr.org/2026/19/) | Uses justification theory for well-founded and stable semantics, with general NP-completeness results for the defined explanation problem. | Useful boundary for future negative explanations. Recording a checked absent deny in one fixed stratum is a narrower contract. |

**Synthesis.** A4 supplies the static graph target. M0 supplies the unit of logical change. D2 supplies incremental execution. P4 already maintains rule identities in a network setting. P7 and P11 make proof-directed alternatives credible. D8–D10 constrain what can be claimed about compact updates. Taken together, these sources rule out treating “Rust + DD + a proof graph” alone as a research result. A defensible study must distinguish stored representation, maintenance work and exposed query guarantees.


## 7. Correctness, complexity and architectural assessment

DD propagates signed differences through maps, joins, thresholding, union and recursive scopes. Its indexed traces allow matching deltas against retained state. For a bilinear join the batch identity is `Δ(R ⋈ S) = ΔR ⋈ S_old + R_old ⋈ ΔS + ΔR ⋈ ΔS`. Ignoring the last term misses joint effects. Threshold and antijoin need their own maintained state. Timely tells the consumer when a result at a specified time is complete. These are strong reasons to keep this substrate (D1–D3).

DD cannot infer the intended unit of a duplicate input, invent missing proof identities, decide which alternative is shortest, validate a firewall policy or supply an historical audit trail after compaction. Generic propagation is neither M0's explicit overdeletion procedure nor M5's proof search. A purpose-built indexed traversal could win for this small linear rule fragment. Include it as a comparator.

### Costs to count

Use `b` for changed logical inputs, `a` for actors, `p≤3` for privilege values, `m` for effective routes, `v` for remote records and `l` for local records. Write `x(u)` for the number of execution tuples on host u, `x⁻(u)` for its non-root subset and `v(h,s)` for the number of vulnerability identities at a host/service. The following identities hold for a set-valued snapshot.

```text
first remote join witnesses = Σ_(u,h,s)∈E x(u)
J_remote                   = Σ_(u,h,s)∈E x(u) · v(h,s)
J_local                    = Σ_h x⁻(h) · l(h)
|X| ≤ actors · hosts · privileges
```

These are logical cardinalities under the defined identity convention. DD can project, consolidate or cancel identical payloads early. Neither raw join cardinality nor final net differences are a measurement of CPU instructions.

- **Naive evaluator.** For `r` rounds and maximum `K=|X|`, an intentionally loose expected-hashing scan bound is `O(r K (1 + l + m + m v))` plus input construction and final projections, assuming fixed-width keys and ordinary set capacity. The last term covers rescanning vulnerabilities for every matching edge. A semi-naive queue with indexes processes each newly reached execution once at build time, plus its outgoing edge matches, local matches and remote combinations examined.
- **Counterexample to host-only bounds.** Fix two hosts, one route and one actor, with `k` distinct records giving the same privilege. Removing the route retracts `k` explicit instances. The number of affected hosts is at most two. Deleting one of the k records with `k>1` changes **zero** derived hosts, yet still requires processing. With many reachable predecessors and a remaining equivalent vulnerability, one deleted record can change arbitrarily many instances and no derived facts. An explicit stream needs at least `Ω(|ΔJ|)` output operations. The analogous bound for a facts-only stream is different.
- **Cycles and depth.** A chain requires linearly many expansion rounds in this encoding. A grid can have exponentially many paths despite few facts. A physical graph can have short diameter while service filtering forces a long valid chain. A local step or changed seed may involve no edge edit. Neither `O(E×D)` nor `O(ΔE×Δd)` generally bounds the implemented plan when record multiplicity, actor count, local work, joins and traces are omitted.
- **When a host proxy helps.** Under bounded actors, privileges, outgoing and incoming degree, service and vulnerability alternatives, constant expected lookup, bounded work per visited item, no substantial proof churn or repeated rounds per item, and bounded scheduling costs, a worklist can approach `O(b + visited hosts)`. Equating visited hosts with hosts whose final truth changed needs another assumption. The current program establishes none of these bounds for DD.

For each operator and logical iteration collect input changes, arrangements probed, matching pairs if instrumentable, emitted records before/after consolidation, and retained batches/bytes. A useful **empirical model**, not a theorem, is

```text
T_epoch ≈ setup + ingestion + Σ_operator,round (lookup + matches + output + consolidation)
          + progress/merge costs + justification indexing + publication
```

Keep `|ΔM|`, `|ΔJ|`, number of changed selected witnesses, maximum depth, SCC size and `|ΔC(g)|` as explanatory variables. Time full snapshot cloning or differences separately unless required by the consumer.

**Memory.** Storing explicit edges and both incidence directions requires space proportional to stored facts plus premise occurrences for this bounded-arity program, on top of DD arrangements and any retained epoch history. Repeated string allocation, indexes on different keys, cross-round records, allocator capacity and delayed compaction matter. One witness per fact is smaller but can demand expensive recovery. Counted reasons protect truth under the relevant algorithm's invariants while losing identity. An indexed snapshot avoids maintaining unused edges yet can repeat expensive joins at query time. Measure resident and peak bytes after many epochs as well as one build.

## 8. Research gaps and candidate contributions

The original brief allows several readings of “maintain the derivation tree.” A minimum viable interpretation is one current finite proof, repaired when invalid. A stronger and more informative target is a maintained set of all *immediate* applications, from which a selected tree and changes to a chosen goal's dependency slice can be produced. I recommend the latter as the reference semantics and the former as a baseline. Enumeration of every unfolded proof would be ill-defined as a finite output on the allowed cycles.

| Priority and candidate | Prior art and unresolved issue | Rust approach, risk and discriminating experiment | Publication assessment |
|---|---|---|---|
| 1. Exact, factorised justification changes under recursion | M0, A4, P4, D8–D10 already cover constituent ideas. Can a restricted product representation preserve recursive alternatives and changing negative guards? | High feasibility after explicit reference. Maintain two keyed factors, compare expanded edges at every epoch. Vary predecessor count and identities independently. Query expansion can erase savings. | Strongest primary direction if a precise space/work separation, correctness argument and useful crossover survive matched baselines. |
| 2. Goal-selective maintenance | M4, P6–P7, D6 support demand, pruning and selective retention. A previously irrelevant branch may become the only support. | Medium. Reverse demand over current facts plus subscription changes and re-entry indexes. Compare full, indexed lazy and hybrid storage under changing goal locality. Dense slices can cover the whole model. | Strong companion if it gives exact change notifications and measured break-even regions. A simple cache alone is weak. |
| 3. Stable witnesses under frequent edits | P7–P11 distinguish minimal, incremental and other proofs. Minimizing height and avoiding gratuitous change can conflict. | Medium. Maintain ranks, retain an old valid equal-height choice, compare canonical ties, fresh shortest and any-valid strategies. Measure changed displayed nodes and recovery latency. A local tie rule need not minimize global tree edits. | Promising focused contribution with a defined stability objective and a proof or bounded approximation. |
| 4. Grounded invalidation specialized to linear X | M0, M6–M7 already address rederivation and specialization. The relevant graph is over execution states with labelled enabling conditions. | Medium. Compare indexed DRed, DRedᶜ, a region worklist and an SCC-aware variant. Split/merge and external support after deletion are hard. Measure visited instances and crossover against full traversal. | Publishable only with a demonstrable advantage tied to structural parameters. |
| 5. Adaptive rebuild decisions | M0 Section 11 anticipates portfolios. Can inexpensive pre-update features predict total cost, including reinitializing indexes? | Medium. Use fan-out, batch size, prior trace statistics and seed distance. Train/test on disjoint topologies. Charge rebuilding and switching. Compare static policies and an offline oracle. Using realized changes would leak the answer. | Secondary result unless generalization or regret is unusually strong. |
| 6. Explicit DD justification side relation | D3, A4 and P4 supply close precedents. Exact local rule deltas with negative keys are essential infrastructure. | High. Add nonrecursive observer joins above the fixed point, independent of witness extraction. Measure extra traces and peak memory. | Necessary reference implementation. The combination alone has limited novelty. |

**Novelty boundary.** I found relevant predecessors for every component. No priority claim is warranted. Before submission, follow citations from P4, P7, P11, D6–D10 and A9, inspect available artifacts and obtain full text for preview-only competitors. Record which systems maintain identical groundings, support grounded cycles and negative changes, preserve identity under stable truth and permit per-epoch replay. If an equivalent method exists, reposition as a reproducible comparative study or narrow the theorem.


## 9. Recommended architecture and algorithm

### 9.1 A common epoch, two views

```text
validated batch → counted base registry → set transitions at epoch t
                                           │
                     ┌─────────────────────┴────────────────────┐
                     │ DD access E → least X → ownership O → G │
                     └─────────────────────┬────────────────────┘
                                           │ E, X, O and full base identities
                             six support queries → J_t changes
                                           │
            all output probes past t → atomic publication of M, J, epoch
                                           │
            incoming instances / uses / absence keys / optional history
                                           │
                  finite witness, all-support slice, change comparison
```

1. **Normalize changes once.** For compatibility with `remove_one`, maintain nonnegative occurrence counts per typed input. Apply ordered operations to a staged batch, reject an underflow atomically, and forward net 0↔positive transitions. Collapse repeated reads of the same logical premise. If source attribution matters, keep a separate source registry. An alternative idempotent mode must use a separate documented contract.
2. **Maintain membership in one long-lived worker.** Reuse the six sessions and `iterate`. Return actual set-valued E, X, O and G. Retain the current snapshot implementation as an explicit rebuild comparator. Accumulate records by epoch and identity. Publish only after every relevant output frontier passes t and its deltas have been consumed. Keep selected historical changes outside DD's compactable traces.
3. **Compute J as derived views over the logical relations.** In the same DD graph and *outside* recursive feedback, join X with E and full V, preserving `(actor, source, prior privilege, destination, service, record ID, gained privilege)` as a typed grounding. Similarly join non-root X with L. Use separate seed, access-with-absence, ownership and goal queries. Feed set inputs, deduplicate complete instance keys, then consolidate. DD may pipeline these operations. The common frontier establishes the committed interpretation.
4. **Index the signed result.** Maintain incoming instances by head, outgoing uses by positive premise and users by absent route. Keep real route inputs or an index of blocked candidates to reactivate an access on deny removal. An index of currently enabled negative guards alone cannot find disabled instances. Use collision-safe interning, stable rule IDs and ordered body positions. Avoid treating the physical iteration number as proof identity.
5. **Render a finite witness.** Give true base leaves and validated absence tests height zero. Assign an instance cost `1 + max(body heights)` and a head the minimum over its enabled instances. Initialize unknowns to infinity, propagate from finite leaves, and break equal-height ties by stable logical key. A chosen proof strictly descends in height. Compute ranks on demand first. On deletion, stale finite ranks in a cycle can sustain one another during naive repair. Reset the affected dependency closure to infinity and solve again from surviving boundaries, or recompute ranks globally as a safe fallback. Keep this computation independent of truth.
6. **Answer historical queries honestly.** Emit separate events for membership, immediate support and selected-witness changes. A goal can lose alternatives without a witness change. Retain adjacent snapshots or reversible edge logs to compare slices. Do not promise arbitrary history, minimal interventions or a complete why-not service.

**Correctness argument for the proposed observer.** Assume membership is exact at a committed epoch. Each output instance is created from matched positive records and a verified lower-stratum guard, so it belongs to J. For any ground application in J, its matched tuple identities are present in those same inputs. Joining with the complete keys therefore emits it, including when its head is already true. Set projection on the full key removes duplicate physical combinations only. Consolidated differences reconstruct the new J by induction over epochs. Crucially, J does not feed back into X. This separates CPU/storage optimization from the recursive grounding proof. It is a design argument, pending implementation and tests.

### 9.2 A concrete compression experiment

For fixed destination and service `k=(h,s)` let `P_k` contain every matched pair of predecessor execution and effective access, and `V_k` every full remote vulnerability on k. The enabled remote instances are the disjoint union by k of `P_k × V_k`, interpreted through the rule. One can sub-index V by output privilege and P by actor to answer a particular head. Distinct body identities make expansion lossless. For a group with `m` pairs and `n` records, this representation uses `m+n` entries plus key/index costs versus `mn` explicit instances. This elementary identity is established algebra, not a novelty claim.

For old factors `P,V` and new factors `P′,V′` the following partitions avoid counting an instance affected on both sides twice.

```text
removed = ((P \ P′) × V) ∪ ((P ∩ P′) × (V \ V′))
added   = ((P′ \ P) × V′) ∪ ((P ∩ P′) × (V′ \ V))
```

The alternatives on each line are disjoint by predecessor membership. Their cardinalities can be computed without enumerating each product if counts of the pieces are known. With stable P, a single V deletion changes one factor entry and `m` explicit instances. Returning all `m` events still costs at least `m`. Compare compact-to-compact maintenance and exact expanded delivery in **separate** experiments. The argument bounds one output representation. It gives no general time bound for updating X, building P, ranking witnesses, expanding a slice or answering new queries. Future guards correlating source privilege and vulnerability eligibility may invalidate the product unless the grouping key changes. This makes a useful negative control.

**Separate algebra check.** I enumerated all subsets of a three-element predecessor universe and a three-element record universe, independently for old and new states. Across all 8⁴ = 4,096 transitions, both expressions equalled direct set subtraction of the expanded products. I also independently recomputed the seven expected M and J cardinality pairs in the [roadmap](RESEARCH_ROADMAP.md#golden-microtrace) by iterating reachability and counting enabled applications. These small Python checks validate the examples. They do not test a Rust implementation of the proposed observer.

The most informative first result would be a curve of resident bytes and total time per update/query mix against `m,n`, including the no-change-in-X case. If the DD truth plan still enumerates equivalent combinations, grouping the observer alone may save memory but little CPU. Ablate a second optimization that thresholds a truth-only view by `(host,service,privilege)` while keeping full identifiers for J. Prove existential equivalence for this fragment before introducing it.

## 10. Experimental protocol

### Research questions and disconfirmation criteria

| Question | Testable hypothesis | Primary test |
|---|---|---|
| RQ1. Can exact provenance be maintained across arbitrary legal batches in this fragment? | At every completed epoch the live and independent snapshot results agree on each set, each delta and every subscribed slice. | A single minimized mismatch falsifies the implementation. Require a separate proof for general correctness. |
| RQ2. What predicts update time? | Join matches, depth and support changes improve held-out prediction beyond changed hosts alone. | Compare median absolute log error on held-out topologies, and within fixed host-count strata. If it does not fall, reject. |
| RQ3. When does compact storage pay? | In high-product groups it reduces incremental resident bytes and update-plus-query time for low query rates. Dense expanded delivery shrinks the advantage. | Sweep factors independently with fixed truth. Reject an efficiency claim if paired effects disappear after charging expansion or memory. |
| RQ4. Is demand preferable? | Sparse persistent subscriptions benefit from selective storage, with a crossover as query rate, goal coverage or churn rises. | Map the latency–memory frontier at equal completeness. Report absence of a crossover as a result. |
| RQ5. When should one rebuild? | Early cuts, last-seed deletions and wide batches favor rebuild more often than comparable late cuts. | Compare matched update sequences and charge index reconstruction, publication and policy overhead. Test an adaptive policy only after fixed baselines. |

### Baselines and equal products

1. **Correctness.** Keep naive sets plus a new independent full grounding pass. For tiny domains also exhaustively enumerate reachable states or derive by height independently. Never validate the support observer using the observer's own join helper.
2. **Membership.** Fresh five-input DD for historical continuity, then fresh and persistent six-input DD with identical sinks. Include an indexed Rust semi-naive worklist, DRed per M0 and a graph traversal over the linear fragment. Add DRedᶜ, B/F or FBF and recursive counting as resources permit. Label simplifications explicitly. Compare Soufflé batch and FlowLog only on a verified common fragment.
3. **Provenance.** Rebuild M+J from scratch, live M with full post-update J rescan, live M plus indexed on-demand reconstruction, maintained selected witness, maintained explicit J, factorised J and goal-selective J. A one-witness algorithm competes for *one witness*. For full alternatives require exact expansion. Include any work needed to compare old and new slices.
4. **Ablations.** Full vs projected V for truth, shared vs separate arrangements, owned strings vs interned IDs, guard tracking, full vs selective reverse indexes and retained history depth. Change one dimension at a time on representative regimes.

### Workloads and sources

| Family | Keep or add | Controlled variables |
|---|---|---|
| Star and chain | Keep generators and deterministic common edits. Add all cut positions with seed no-op separate, target-leaf vs other leaf and true seed removal. | 10, 50, 100, 200, 500, 1K, then 5K and 10K if feasible. Separate diameter from number of records. |
| Grid, trees and layers | Activate `generate_mesh_network`. Add reverse edges, trees, repeated diamonds, bow ties, dense bipartite layers and sparse hub-heavy graphs. | Depth, degree, shared suffixes, entry count and service fan-out. Independently sweep predecessor and ID multiplicities over 1, 2, 8, 32, 128. |
| SCCs | Add self-loops, rings, tightly connected blocks with bridges, zero/one/many seeds and a shortcut. | Remove last external entry, split/merge a component, restore it, change shortest proof while preserving membership. |
| Layered enterprise | Keep the 19-host control. Scale widths and sample explicitly seeded, genuinely distinct batches. | 1, 4 and 16 actors, 1–8 services, multiple privileges, 1%, 10% and all goals subscribed. Vary density and skew separately. |
| Public model inputs | [Sadlek, Čeleda & Tovarňák, NOMS 2022 supplementary inputs and outputs](https://zenodo.org/records/6367987) offer fixed MulVAL-based examples. | Archive version and license. Translate only shared predicates, quantify records excluded, make a hand-checked mapping, and compare within that fragment. Generated outputs from a different rule set are not an oracle. |
| Public structural and temporal controls | [Internet Topology Zoo](https://topology-zoo.org/dataset.html) gives backbone shapes. [NIST NVD feeds](https://nvd.nist.gov/vuln/data-feeds) supply public record and modification data. | Use anonymized structure with synthetic service labels. Replay aggregate change frequencies or opaque IDs on invented hosts. Neither source supplies actual enterprise permissions, deployment, exploitability or patch times. Archive snapshots and assign synthetic semantics explicitly. |

The public inputs are proposals. None were imported for the reported runs. Use only published test fixtures or synthetic networks. Freeze the projection and exclude records with unrepresentable semantics rather than silently making them true.

**Traces.** For each family include insertion-only, deletion-only and mixed streams, correlated local walks and uniform whole-model edits. Include all six relations in both directions. Vary batch size 1, 10, 100, 1% and 10% with valid-size caps. Record raw events and net transitions separately. Include duplicate reports, invalid removals as negative tests, canceling batches, local privilege replacements, unchanged blocked routes, simultaneous blocker and premise edits, and changes only to unchosen reasons. Run both reset-to-snapshot comparisons and histories of 1,000 or more epochs, with selected 10K-epoch memory tests. Vary queries per update over 0, 0.01, 1 and 10 with hot and rotating goals. Use feasible subsets of this matrix, document exclusions and keep tiny exhaustive tests separate.

### Validation, measurement and statistics

- Construct an independent old and new snapshot at every epoch of small traces. Compare E/X/O/G, full J, signed differences, absence keys, incoming/outgoing indexes and subscribed slices by logical identity. Replay output changes from empty state. Recheck proof leaves, guard absence, head substitution, child order, strict rank decrease and minimal height when claimed. A rooted SCC may contain internal alternatives, an unrooted one may not survive. For large timed sequences run the same trace untimed with an indexed reference and periodic fresh rebuilds. Mark any sampled verification explicitly.
- Check permutation of independent operations, inverse updates, batch splitting with equal legal final input, renaming invariance modulo deterministic tie order and equivalence of independent actor partitions. Shrink failures to a fixed seed, shortest failing prefix and small fixture. Detect hangs with per-test timeouts. Neither hash equality alone nor equal set sizes count as correctness.
- Measure a persistent batch from acceptance to committed output, including required support indexes. Separately time raw kernel, observer, transfer, validation, full graph export, query startup, first proof and complete enumeration. For cold runs include worker/plan creation. For matched warm kernels exclude setup on both sides and use the same common probes and sinks. Record active, idle and shutdown costs separately. Prevent I/O in kernel timings. Measure end-to-end costs including I/O as another series.
- Record wall and CPU time, p50/p95/p99 when sample sizes support tails, throughput, peak RSS and retained bytes after compaction, allocation counts and bytes per stored fact/instance/factor. Use separate processes for peak comparisons. Track logical instance counts, joins, raw differences, cancellations, rounds, affected hosts, slice changes, rank changes and witness edit counts. Run expensive instrumentation separately with the identical serialized traces. Compare additional cost `T(M+J)−T(M)` and relative cost, reporting the corresponding memory difference. For query mix use `T_update + q × T_query` plus amortized startup and history costs.
- Pre-register the primary cases, timeout and memory limits before scaling. Pilot for variance, then target at least 30 independent trace seeds per stochastic cell and repeated process runs per seed (start with five). Warm up separately, randomize paired engine order and block by host/session. Bootstrap paired log ratios by **trace**, nesting repetitions, with 95% intervals. Use block resampling for temporally correlated within-trace summaries. Deterministic fixtures measure process variability, not graph-population variability. Report raw ratios and absolute times, median and tails, timeout/OOM rates and all excluded cases. Avoid interpreting 100 cuts of one graph as 100 independent networks.
- Track toolchain, locked dependencies, commit, OS/CPU/RAM, worker count, build flags, power settings, RNG implementation/seed, input and rule hashes, and an event log with run/trace/epoch IDs. Keep raw records, use missing values for unmeasured fields, derive every table and figure from versioned data, verify plot mapping and mark historical artifacts. Use no test-time future information to predict whether to rebuild.

## 11. Decision and next steps

The current prototype is a viable **membership kernel** with useful reusable fixtures. The shortest route to a meaningful result is to specify and test immediate rule-instance identity, make the engine truly persistent and implement the full support observer. The first demonstration should lose a real reason while emitting no membership change, then remove the last grounded reason in a cycle. Only after these pass should compact storage or adaptive selection be judged on cost.

The [roadmap](RESEARCH_ROADMAP.md) gives the ordered changes, acceptance tests, stop conditions and alternative directions. A negative result showing where full justification maintenance is dominated by indexed reconstruction would still answer the original research question if both provide the same deliverable and the workload boundary is explained.
