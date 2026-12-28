use crate::rules::build_attack_graph_internal;
use crate::schema::*;
use crate::{
    AttackGraphEngine, BaseFacts, BaseStore, DerivedFacts, Fact, FactUpdate, InputFact,
    InputUpdate, UpdateError,
};
use crate::{GraphDelta, Grounding, JustificationGraph};
use differential_dataflow::input::Input;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use timely::dataflow::operators::probe::Handle;

pub type Epoch = usize;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EpochDelta {
    pub epoch: Epoch,
    pub inputs: Vec<InputUpdate>,
    pub justifications: GraphDelta,
    pub added: BTreeSet<Fact>,
    pub removed: BTreeSet<Fact>,
}

#[derive(Debug, Hash, PartialEq, Eq)]
enum Row {
    Support(Grounding),
    Access(EffectiveNetworkAccess),
    Exec(AttackerCodeExecution),
    Own(AttackerOwnsMachine),
    Goal(AttackerGoalReached),
}

type Changes = HashMap<Row, isize>;

/// All six sessions and the worker live together. A single in-flight
/// request makes the frontier a barrier for the entire reply.
#[derive(Debug)]
struct Runtime {
    commands: Option<SyncSender<Vec<InputUpdate>>>,
    replies: Receiver<Changes>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.commands.take();
        if let Some(thread) = self.handle.take() {
            let _ = thread.join();
        }
    }
}

impl Runtime {
    fn start(explicit: bool) -> Self {
        let (send, commands) = sync_channel::<Vec<InputUpdate>>(1);
        let (reply, replies) = sync_channel(1);
        let commands = std::sync::Mutex::new(commands);
        let handle = thread::spawn(move || {
            timely::execute_directly(move |worker| {
                let commands = commands.into_inner().unwrap();
                let mut probe = Handle::new();
                let pending = Rc::new(RefCell::new(Changes::new()));
                let (mut v, mut l, mut n, mut d, mut s, mut q) =
                    worker.dataflow::<Epoch, _, _>(|scope| {
                        let (v, vs) = scope.new_collection();
                        let (l, ls) = scope.new_collection();
                        let (n, ns) = scope.new_collection();
                        let (d, ds) = scope.new_collection();
                        let (s, ss) = scope.new_collection();
                        let (q, qs) = scope.new_collection();
                        let (e, x, o, g) =
                            build_attack_graph_internal(&vs, Some(&ls), &ns, &ds, &ss, &qs);
                        macro_rules! observe {
                            ($stream:expr,$kind:path) => {{
                                let out = Rc::clone(&pending);
                                $stream
                                    .inspect(move |(row, _, diff)| {
                                        *out.borrow_mut().entry($kind(row.clone())).or_default() +=
                                            *diff;
                                    })
                                    .probe_with(&mut probe);
                            }};
                        }
                        if explicit {
                            let j = crate::justifications::applications(&e, &x, &g, &vs, &ls, &ss);
                            observe!(j, Row::Support);
                        }
                        observe!(e, Row::Access);
                        observe!(x, Row::Exec);
                        observe!(o, Row::Own);
                        observe!(g, Row::Goal);
                        (v, l, n, d, s, q)
                    });
                for (time, batch) in commands.into_iter().enumerate() {
                    for op in batch {
                        let (key, diff) = match op {
                            InputUpdate::Insert(k) => (k, 1),
                            InputUpdate::Remove(k) => (k, -1),
                        };
                        match key {
                            InputFact::VulExists(r) => v.update(r, diff),
                            InputFact::LocalVulExists(r) => l.update(r, diff),
                            InputFact::Hacl(r) => n.update(r, diff),
                            InputFact::FirewallDeny(r) => d.update(r, diff),
                            InputFact::AttackerLocated(r) => s.update(r, diff),
                            InputFact::AttackGoal(r) => q.update(r, diff),
                        }
                    }
                    let next = time + 1;
                    macro_rules! close_epoch {
                        ($($input:ident),+) => { $( $input.advance_to(next); $input.flush(); )+ };
                    }
                    close_epoch!(v, l, n, d, s, q);
                    while probe.less_than(&next) {
                        worker.step();
                    }
                    if reply.send(pending.take()).is_err() {
                        break;
                    }
                }
            })
        });
        Self {
            commands: Some(send),
            replies,
            handle: Some(handle),
        }
    }
}

#[derive(Debug, Default)]
pub struct DifferentialEngine {
    runtime: Option<Runtime>,
    base: BaseStore,
    facts: DerivedFacts,
    last: EpochDelta,
    facts_only: bool,
    graph: JustificationGraph,
}

impl DifferentialEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn facts_only() -> Self {
        Self {
            facts_only: true,
            ..Self::default()
        }
    }
    pub fn graph(&self) -> Option<&JustificationGraph> {
        (!self.facts_only).then_some(&self.graph)
    }
    pub fn snapshot(&self) -> &DerivedFacts {
        &self.facts
    }
    pub fn last_delta(&self) -> &EpochDelta {
        &self.last
    }

    /// Load is epoch zero. A commit on a new engine starts from empty input.
    pub fn commit(&mut self, batch: &[FactUpdate]) -> Result<&EpochDelta, UpdateError> {
        let input: Vec<_> = batch.iter().cloned().map(InputUpdate::from).collect();
        self.commit_inputs(&input)
    }

    pub fn commit_inputs(&mut self, input: &[InputUpdate]) -> Result<&EpochDelta, UpdateError> {
        if self.runtime.is_none() {
            self.load_snapshot(BaseFacts::default());
        }
        let net = self.base.apply(input)?;
        self.publish(net, self.last.epoch + 1);
        Ok(&self.last)
    }

    fn publish(&mut self, net: Vec<InputUpdate>, epoch: Epoch) {
        // A failed worker is fatal. Never acknowledge a partial result.
        let runtime = self.runtime.as_ref().unwrap();
        runtime
            .commands
            .as_ref()
            .unwrap()
            .send(net.clone())
            .expect("worker stopped");
        let changes = runtime
            .replies
            .recv()
            .expect("worker failed before barrier");
        let mut delta = EpochDelta {
            epoch,
            inputs: net,
            ..Default::default()
        };
        for (row, diff) in changes {
            if diff == 0 {
                continue;
            }
            assert!(matches!(diff, -1 | 1), "non-set output");
            macro_rules! integrate {
                ($set:expr,$value:expr) => {{
                    if diff > 0 {
                        delta.added.insert(Fact::from(&$value));
                        assert!($set.insert($value));
                    } else {
                        delta.removed.insert(Fact::from(&$value));
                        assert!($set.remove(&$value));
                    }
                }};
            }
            match row {
                Row::Support(app) => {
                    let target = if diff > 0 {
                        &mut delta.justifications.added
                    } else {
                        &mut delta.justifications.removed
                    };
                    target.insert(app.clone());
                    self.graph.update(app, diff > 0);
                }
                Row::Access(r) => integrate!(self.facts.effective_network_access, r),
                Row::Exec(r) => integrate!(self.facts.code_executions, r),
                Row::Own(r) => integrate!(self.facts.machines_owned, r),
                Row::Goal(r) => integrate!(self.facts.goals_reached, r),
            }
        }
        self.last = delta;
    }
}

impl AttackGraphEngine for DifferentialEngine {
    fn name(&self) -> &'static str {
        "differential-dataflow"
    }
    fn load_snapshot(&mut self, facts: BaseFacts) {
        self.runtime = Some(Runtime::start(!self.facts_only));
        self.graph = JustificationGraph::default();
        self.base = BaseStore::from_snapshot(&facts);
        self.facts = DerivedFacts::default();
        self.publish(
            self.base
                .members()
                .cloned()
                .map(InputUpdate::Insert)
                .collect(),
            0,
        );
    }
    fn try_apply_updates(&mut self, updates: &[FactUpdate]) -> Result<(), UpdateError> {
        self.commit(updates).map(|_| ())
    }
    fn current_derived_facts(&self) -> DerivedFacts {
        self.facts.clone()
    }
}

/// Cold, six-input DD baseline sharing exactly the live plan and sinks.
pub fn recompute_dd(base: BaseFacts) -> DerivedFacts {
    let mut engine = DifferentialEngine::facts_only();
    engine.load_snapshot(base);
    engine.facts
}
