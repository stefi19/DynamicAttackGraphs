# Dynamic Attack Graphs using Differential Dataflow

**Research prototype for incremental maintenance of MulVAL-style attack graph rules using Rust and Differential Dataflow.**

The fixed program maintains effective access, recursive execution, ownership,
goals and every enabled immediate rule application across atomic updates.
The synthetic model includes stratified deny guards and local privilege changes.
See the [research log](RESEARCH_PROGRESS.md), [plan](RESEARCH_ROADMAP.md)
and [historical baseline review](RESEARCH_ANALYSIS.md). The older website,
slides, images and benchmark tables illustrate earlier prototypes.

## Live derivation queries

```bash
cargo run --locked -- --scenario examples/scenarios/simple_enterprise.facts \
  --explain 'goalReached(eve,admin01)' --export-dot live.dot
dot -Tsvg live.dot -o live.svg
```

With a scenario, add `--update changes.facts --export-delta changes.dot` to
export signed application changes. Green means added and red means removed.
A dashed edge requires absence. Repeated inputs are counted. A batch that
removes a missing occurrence fails atomically. Allow records are inert.
Each successful batch advances the epoch, even when membership stays fixed.

In Rust, `DifferentialEngine::new()` plus `AttackGraphEngine::load_snapshot`
publishes epoch zero. Use `commit` or `commit_inputs` and inspect `last_delta`.
`graph()` exposes `incoming`, `depending_on`, `guarded_by`, `goal_slice`
and `explain_one`. The slice includes cycles and alternatives. A finite tree
uses one rank-decreasing choice per derived fact. `diff_goal` compares the
latest two completed slices. It returns None without a prior explicit epoch.
`DifferentialEngine::facts_only()` omits all justification work and history.
The hardcoded no-argument demonstration uses the earlier direct DD interface.

---

## Reproduce the research runs

```bash
cargo fmt --check
cargo test --locked
bash scripts/replay_stream.sh
```

See the [current paper](paper/main.pdf), [benchmark protocol](BENCHMARKS.md)
and [raw pilot data](research/results). The original
`paper/DynamicAttackGraphs.pdf` predates the research branch. The Dockerfile
is a legacy convenience build with an unpinned dependency resolution and
does not reproduce the locked experiments.

The four 100-epoch streams had 55 batches with unchanged derived sets.
Two of those changed the application graph. On the synthetic 24-node
chain, fresh DD was faster on early cuts and slower on restoration.
These results describe the tested workloads and machine.

| Rust API | Maintained information | Query contract |
|---|---|---|
| `DifferentialEngine::new()` | Live DD truth and all applications | Proof, slice, adjacent changes |
| `CompactEngine::factorised` | Truth, grouped remote pairs and records, other applications | Slice, expansion, exact application changes through `factors().unwrap().changes()` |
| `CompactEngine::indexed` | Truth, direct rules and join indexes | Current applications on demand |
| `SelectiveEngine::new` | Indexed truth and subscribed reverse closures | Current subscribed slices and union changes |
| `WorklistEngine` | Fresh indexed semi-naive traversal | Membership only |

The [factorisation argument](FACTORISATION.md) specifies when the grouping
is lossless and how both signs of a change are expanded.

## Visual examples

The earlier demonstration below has simplified rules. Use the scenario CLI
above for the current six-rule program.

### Attack Graph Before and After Patch

The Graphviz example generates before/after images showing how patching breaks
attack paths:

```bash
# Run the visualization example
cargo run --release --example graphviz_export

# Convert to PNG (requires graphviz)
dot -Tpng graph_initial.dot -o docs/assets/graph_initial.png
dot -Tpng graph_final.dot -o docs/assets/graph_final.png
```

Red edges mark active attack paths. After the patch, dependent paths disappear
from the active compromise chain.

| Before Patch | After Patch |
|:---:|:---:|
| ![Initial attack graph](docs/assets/graph_initial.png) | ![Attack graph after patch](docs/assets/graph_final.png) |

**Legend:**
- 🔵 Blue: Attacker starting position
- 🟠 Orange: Compromised nodes
- 🔴 Red: Target compromised
- 🟢 Green: Target safe
- Red edges: Active attack path

### Visualizing Provenance Explanations

Generate a proof tree for a selected goal and export it as Graphviz DOT:

```bash
cargo run --release --example explain_goal

# Convert the explanation graph to PNG
dot -Tpng explanation_goal.dot -o explanation_goal.png
```

The generated `explanation_goal.dot` shows base facts as gray boxes, derived
facts as blue boxes, rule applications as orange diamonds, and the selected
target goal highlighted in red. The demo also writes `explanation_delta.dot`
for the goal slice after an update. The graph stores immediate applications
and generates a finite proof on demand.

![Provenance explanation tree](docs/assets/explanation_goal.png)

### Benchmark Plots

See [the matched replay protocol](BENCHMARKS.md). Generate current SVG
comparisons from per-epoch CSVs with `scripts/plot_trials.py`.

## Interactive Project Presentation

The repository includes a standalone static website that explains the motivation,
theory, architecture, rule translation, correctness validation, benchmarks,
provenance, implemented research extensions, limitations, and reproducibility
workflow. It does not embed the paper PDF.

```bash
open website/index.html
```

or serve the repository locally:

```bash
python3 -m http.server 8000
open http://localhost:8000/website/
```

The site uses the generated figures and benchmark CSV in `website/assets/`.
It covers architecture, Datalog-style rules, Differential Dataflow translation,
incremental update walkthroughs, correctness validation, benchmarks, provenance,
affected-region metrics, and future work.

---

## 🛠 Local Development

### Requirements

- Rust 1.70+ (install from [rustup.rs](https://rustup.rs))
- Graphviz (optional, for visualization): `brew install graphviz`

### Build and Run

```bash
# Build
cargo build --release

# Run the hardcoded incremental demo
cargo run --release

# Run a MulVAL-like .facts scenario
cargo run --release -- --scenario examples/scenarios/simple_enterprise.facts

# Run a scenario and apply incremental removals/insertions from an update file
cargo run --release -- \
  --scenario examples/scenarios/simple_enterprise.facts \
  --update path/to/update.facts

# Run benchmarks
cargo run --release --example run_benchmarks

# Run simple example
cargo run --release --example simple_demo

# Run visualization export
cargo run --release --example graphviz_export

# Run provenance explanation export
cargo run --release --example explain_goal
```

Scenario files use simple base facts:

```prolog
vulExists(web01, cve_2024_1234, http, user).
hacl(internet, web01, https).
firewallDeny(internet, web01, http).
attackerLocated(eve, internet, user).
attackGoal(eve, admin01).
```

Update files may remove existing base facts with:

```prolog
remove(vulExists(web01, cve_2024_1234, http, user)).
remove(hacl(internet, web01, https)).
remove(firewallDeny(internet, web01, http)).
```

---

## 📈 Benchmark Results

Historical measurements used different timing boundaries. No general
affected-node time bound follows. Join fan-out, recursive rounds, index
maintenance and emitted application identities can all dominate.

## Regenerating Figures and Paper

```bash
./scripts/generate_all_artifacts.sh
```

Dependencies:
- Rust stable
- Graphviz (`brew install graphviz` on macOS)
- Python 3
- LaTeX distribution with `latexmk` or `pdflatex`/`bibtex`

---

## 🏗 Architecture

```
counted inputs → net set changes → DD access → recursive execution → ownership → goals
                                       ↓           ↓                            ↓
inputs + stabilized sets → immediate applications → shared epoch barrier → indexes
```

---

## 📂 Project Structure

```
src/
  schema.rs      - Data type definitions
  rules.rs       - Attack graph inference rules
  engine.rs      - Shared engine data model and comparison helpers
  engines/       - Persistent DD, indexed worklist and recomputation controls
  grounding.rs   - Structural identities and independent scan oracle
  updates.rs     - Counted batch normalization
  justifications.rs - Explicit observer and reverse indexes
  compact.rs     - Grouped and indexed representations
  selective.rs   - Subscribed slices
  queries.rs     - Witnesses, slice differences and DOT
  traces.rs      - Seeded workloads
  metrics.rs     - Affected-region update metrics
  naive.rs       - HashSet fixpoint evaluator for correctness checks
  parser.rs      - MulVAL-like .facts parser
  provenance.rs  - Explanation trees and DOT export
  benchmarks.rs  - Workload generators and legacy controls
  main.rs        - Main demonstration
  lib.rs         - Library exports

examples/
  run_benchmarks.rs   - Matched trace benchmark runner
  graphviz_export.rs  - Visual graph generation
  explain_goal.rs     - Provenance explanation DOT export
  simple_demo.rs      - Minimal working example
  scenarios/          - Example .facts scenario files

tests/
  incremental_correctness.rs
  local_privilege_escalation.rs

paper/
  main.tex       - LaTeX research paper
  references.bib - Bibliography

docs/
  PHASE1_CONCEPTUAL_FRAMEWORK.md
  PHASE2_ARCHITECTURE.md
  presentation.tex   - Beamer presentation
  one_page_summary.tex - A4 one-page summary
```

## Historical slides and one-page summary (LaTeX)

Beamer slides and a one-page summary are included in `docs/`:

- `docs/presentation.tex` — Beamer presentation (place `graph_initial.png` and `graph_final.png` in the project root or `docs/` before compiling).
- `docs/one_page_summary.tex` — A4 one-page summary extracted from speaker notes.

To compile the documents locally:

```bash
cd docs
pdflatex presentation.tex
pdflatex presentation.tex   # run twice for references
pdflatex one_page_summary.tex
```

If Graphviz images are missing, generate them as:

```bash
dot -Tpng graph_initial.dot -o graph_initial.png
dot -Tpng graph_final.dot -o graph_final.png
```


---

## 📄 Documentation

- [BENCHMARKS.md](BENCHMARKS.md) - Replay protocol and metrics
- [docs/PHASE1_CONCEPTUAL_FRAMEWORK.md](docs/PHASE1_CONCEPTUAL_FRAMEWORK.md) - Theory background
- [docs/PHASE2_ARCHITECTURE.md](docs/PHASE2_ARCHITECTURE.md) - Implementation details
- [paper/main.tex](paper/main.tex) - LaTeX research paper

---

## 🔬 How It Works

### MulVAL-style Rule (Datalog)
```prolog
execCode(Attacker, Host, Priv) :-
    execCode(Attacker, SrcHost, _),
    effectiveAccess(SrcHost, Host, Service),
    vulExists(Host, _, Service, Priv).
```

In [the truth plan](src/rules.rs), each iteration joins source executions
to effective access, then joins on destination and service. It unions
the projected conclusions with local transitions and existing executions,
and applies set distinctness. [The observer](src/justifications.rs) retains
all body identities, including source privilege and record identifier.
When a record disappears, another derivation may still support the head.

## 📚 References

1. Ou, X., et al. "MulVAL: A Logic-based Network Security Analyzer." USENIX Security 2005.
2. McSherry, F., et al. "Differential Dataflow." CIDR 2013.
3. Murray, D., et al. "Naiad: A Timely Dataflow System." SOSP 2013.

---

## 📜 License

MIT License
