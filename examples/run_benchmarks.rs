//! One engine per invocation. Timed replay followed by untimed validation.
use clap::{Parser, ValueEnum};
use dynamic_attack_graphs::{traces::Trace, *};
use std::{collections::BTreeSet, fs, io::Write, path::PathBuf, process::Command, time::Instant};

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Mode {
    Live,
    Fresh,
    Explicit,
    Rebuild,
    Factorised,
    Indexed,
    Selective,
    Worklist,
}
impl Mode {
    fn cold(self) -> bool {
        matches!(self, Self::Fresh | Self::Rebuild | Self::Worklist)
    }
    fn provenance(self) -> bool {
        !matches!(self, Self::Fresh | Self::Live | Self::Worklist)
    }
}
#[derive(Parser)]
struct Args {
    #[arg(long, value_enum, default_value = "explicit")]
    engine: Mode,
    #[arg(long, default_value = "mixed")]
    topology: String,
    #[arg(long, default_value_t = 4)]
    size: usize,
    #[arg(long, default_value_t = 40)]
    steps: usize,
    #[arg(long, default_value_t = 7)]
    seed: u64,
    #[arg(long, default_value_t = 1)]
    repetitions: usize,
    /// Request a delivered result every k epochs. Zero disables requests.
    #[arg(long, default_value_t = 1)]
    every: usize,
    /// Deliver all applications instead of a single goal slice.
    #[arg(long)]
    full: bool,
    #[arg(long, default_value = "trials.csv")]
    csv: PathBuf,
    /// Regenerate the trace and require byte equality with a previous trace.
    #[arg(long)]
    replay: Option<PathBuf>,
}

enum Subject {
    Dd {
        engine: DifferentialEngine,
        cold: Option<BaseFacts>,
    },
    Compact(CompactEngine),
    Selective(SelectiveEngine),
    Worklist(WorklistEngine),
}

impl Subject {
    fn new(mode: Mode, t: &Trace) -> Self {
        let base = &t.base;
        let mut engine = match mode {
            Mode::Worklist => {
                let mut engine = WorklistEngine::default();
                engine.load_snapshot(base.clone());
                return Self::Worklist(engine);
            }
            Mode::Selective => {
                return Self::Selective(SelectiveEngine::new(base.clone(), [t.goal.clone()]))
            }
            Mode::Factorised => return Self::Compact(CompactEngine::factorised(base.clone())),
            Mode::Indexed => return Self::Compact(CompactEngine::indexed(base.clone())),
            Mode::Live | Mode::Fresh => DifferentialEngine::facts_only(),
            _ => DifferentialEngine::new(),
        };
        engine.load_snapshot(base.clone());
        Self::Dd {
            engine,
            cold: mode.cold().then(|| base.clone()),
        }
    }
    fn snapshot(&self) -> &DerivedFacts {
        match self {
            Self::Worklist(w) => w.snapshot(),
            _ => self.live().snapshot(),
        }
    }
    fn live(&self) -> &DifferentialEngine {
        match self {
            Self::Dd { engine, .. } => engine,
            Self::Compact(c) => c.membership(),
            Self::Selective(c) => c.membership(),
            Self::Worklist(_) => unreachable!("no live DD state"),
        }
    }
    fn step(&mut self, ops: &[FactUpdate]) {
        match self {
            Self::Compact(c) => c.commit(ops).unwrap(),
            Self::Selective(c) => c.commit(ops).unwrap(),
            Self::Worklist(w) => w.apply_updates(ops),
            Self::Dd {
                engine,
                cold: Some(b),
            } => {
                b.apply_updates(ops);
                engine.load_snapshot(b.clone());
            }
            Self::Dd { engine, cold: None } => {
                engine.commit(ops).unwrap();
            }
        }
    }
    fn full(&self) -> BTreeSet<Grounding> {
        match self {
            Self::Compact(c) => c.all(),
            Self::Worklist(_) => unreachable!("membership only"),
            Self::Selective(_) => unreachable!("slice-only mode"),
            Self::Dd { engine, .. } => engine.graph().unwrap().iter().cloned().collect(),
        }
    }
    fn query(&self, f: &Fact) -> BTreeSet<Grounding> {
        match self {
            Self::Compact(c) => c.goal_slice(f),
            Self::Selective(c) => c.goal_slice(f).unwrap(),
            Self::Worklist(_) => unreachable!("membership only"),
            Self::Dd { engine, .. } => engine.graph().unwrap().goal_slice(f),
        }
    }
}

fn rss() -> Option<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    Some(
        std::str::from_utf8(&out.stdout)
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?
            * 1024,
    )
}

struct Sample {
    update: u128,
    query: Option<u128>,
    rss: Option<u64>,
}

fn measure(args: &Args, t: &Trace) -> (u128, Vec<Sample>) {
    let start = Instant::now();
    let mut subject = Subject::new(args.engine, t);
    let setup = start.elapsed().as_nanos();
    let mut rows = Vec::with_capacity(t.batches.len());
    for (i, batch) in t.batches.iter().enumerate() {
        let start = Instant::now();
        subject.step(batch);
        let update = start.elapsed().as_nanos();
        let rss = rss();
        let query = (args.every > 0 && (i + 1) % args.every == 0).then(|| {
            let start = Instant::now();
            if !args.engine.provenance() {
                let ids = std::hint::black_box(subject.snapshot().identities());
                let ns = start.elapsed().as_nanos();
                drop(ids);
                ns
            } else {
                let delivered = std::hint::black_box(if args.full {
                    subject.full()
                } else {
                    subject.query(&t.goal)
                });
                let ns = start.elapsed().as_nanos();
                drop(delivered);
                ns
            }
        });
        rows.push(Sample { update, query, rss });
    }
    (setup, rows)
}

// Independent backward closure by repeated full scans.
fn goal_oracle(j: &BTreeSet<Grounding>, goal: &Fact) -> BTreeSet<Grounding> {
    let mut needed = BTreeSet::from([goal.clone()]);
    loop {
        let n = needed.len();
        for app in j {
            if needed.contains(&app.head()) {
                needed.extend(app.premises());
            }
        }
        if n == needed.len() {
            break;
        }
    }
    j.iter()
        .filter(|a| needed.contains(&a.head()))
        .cloned()
        .collect()
}

fn validate(args: &Args, t: &Trace) -> Vec<String> {
    let mut subject = Subject::new(args.engine, t);
    let mut b = t.base.clone();
    let mut inputs = BaseStore::from_snapshot(&b);
    let (mut prev, mut old) = snapshot_oracle(&b);
    let mut metrics = Vec::new();
    for batch in &t.batches {
        subject.step(batch);
        b.apply_updates(batch);
        let net = inputs
            .apply(
                &batch
                    .iter()
                    .cloned()
                    .map(InputUpdate::from)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        let (m, j) = snapshot_oracle(&b);
        assert_eq!(subject.snapshot(), &m);
        let before = prev.identities();
        let after = m.identities();
        let dj = GraphDelta::between(&old, &j);
        if args.engine.provenance() {
            if args.engine != Mode::Selective {
                assert_eq!(subject.full(), j);
            }
            assert_eq!(subject.query(&t.goal), goal_oracle(&j, &t.goal));
        }
        let plus: BTreeSet<_> = after.difference(&before).cloned().collect();
        let minus: BTreeSet<_> = before.difference(&after).cloned().collect();
        if !args.engine.cold() {
            let change = subject.live().last_delta();
            assert_eq!(change.added, plus);
            assert_eq!(change.removed, minus);
            if let Subject::Compact(c) = &subject {
                if let Some(f) = c.factors() {
                    assert_eq!(f.changes(), dj);
                }
            } else if let Subject::Selective(c) = &subject {
                assert_eq!(
                    c.changes(),
                    &GraphDelta::between(&goal_oracle(&old, &t.goal), &goal_oracle(&j, &t.goal))
                );
            } else if args.engine.provenance() {
                assert_eq!(change.justifications, dj);
            }
        }
        let d = diff_derived_facts(&prev, &m);
        let access = d.changed_derived_facts
            - d.changed_exec_code_facts
            - d.changed_ownership_facts
            - d.changed_goal_facts;
        metrics.push(format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            batch.len(),
            net.len(),
            after.len(),
            j.len(),
            plus.len(),
            minus.len(),
            dj.added.len(),
            dj.removed.len(),
            access,
            d.changed_exec_code_facts,
            d.changed_ownership_facts,
            d.changed_goal_facts,
            d.affected_hosts
        ));
        (prev, old) = (m, j);
    }
    metrics
}
fn main() -> std::io::Result<()> {
    let args = Args::parse();
    assert!(
        !(args.engine == Mode::Selective && args.full),
        "selective mode only serves subscribed slices"
    );
    assert!(args.steps > 0 && args.repetitions > 0);
    let t = Trace::generate(&args.topology, args.size, args.steps, args.seed);
    let trace = format!("{t:#?}");
    if let Some(path) = &args.replay {
        assert_eq!(fs::read_to_string(path)?, trace);
    }
    fs::write(args.csv.with_extension("trace"), trace)?;
    let trials: Vec<_> = (0..args.repetitions).map(|_| measure(&args, &t)).collect();
    let metrics = validate(&args, &t);
    let product = if !args.engine.provenance() {
        "membership"
    } else if args.full {
        "all"
    } else {
        "slice"
    };
    let mut out = fs::File::create(args.csv)?;
    writeln!(out,"run_id,engine,product,topology,size,seed,every,epoch,setup_ns,update_ns,query_ns,rss_bytes,events,net_events,m,j,m_added,m_removed,j_added,j_removed,changed_access,changed_exec,changed_own,changed_goal,affected_hosts")?;
    for (run, (setup, rows)) in trials.into_iter().enumerate() {
        for (i, (row, work)) in rows.into_iter().zip(&metrics).enumerate() {
            writeln!(
                out,
                "{run},{:?},{product},{},{},{},{},{},{setup},{},{},{},{work}",
                args.engine,
                args.topology,
                args.size,
                args.seed,
                args.every,
                i + 1,
                row.update,
                row.query.map(|n| n.to_string()).unwrap_or_default(),
                row.rss.map(|n| n.to_string()).unwrap_or_default()
            )?;
        }
    }
    Ok(())
}
