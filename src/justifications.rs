//! Successful immediate applications, outside recursive feedback.
use crate::{schema::*, Fact, Grounding};
use differential_dataflow::{operators::Join, Collection};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use timely::dataflow::Scope;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphDelta {
    pub added: BTreeSet<Grounding>,
    pub removed: BTreeSet<Grounding>,
}

impl GraphDelta {
    pub fn between(before: &BTreeSet<Grounding>, after: &BTreeSet<Grounding>) -> Self {
        Self {
            added: after.difference(before).cloned().collect(),
            removed: before.difference(after).cloned().collect(),
        }
    }
}

type Index = BTreeMap<Fact, BTreeSet<Arc<Grounding>>>;

#[derive(Default, Debug)]
pub struct JustificationGraph {
    heads: Index,
    positive: Index,
    guards: Index,
}

fn lookup<'a>(index: &'a Index, key: &Fact) -> impl Iterator<Item = &'a Grounding> {
    index.get(key).into_iter().flatten().map(Arc::as_ref)
}

impl JustificationGraph {
    pub fn incoming(&self, head: &Fact) -> impl Iterator<Item = &Grounding> {
        lookup(&self.heads, head)
    }
    pub fn depending_on(&self, key: &Fact) -> impl Iterator<Item = &Grounding> {
        lookup(&self.positive, key)
    }
    pub fn guarded_by(&self, key: &Fact) -> impl Iterator<Item = &Grounding> {
        lookup(&self.guards, key)
    }
    pub fn iter(&self) -> impl Iterator<Item = &Grounding> {
        self.heads.values().flatten().map(Arc::as_ref)
    }
    pub(crate) fn update(&mut self, app: Grounding, insert: bool) {
        let app = Arc::new(app);
        let change = |index: &mut Index, key: Fact| {
            if insert {
                assert!(index.entry(key).or_default().insert(app.clone()));
            } else {
                let bucket = index.get_mut(&key).expect("missing index entry");
                assert!(bucket.remove(&app));
                if bucket.is_empty() {
                    index.remove(&key);
                }
            }
        };
        change(&mut self.heads, app.head());
        for p in app.premises() {
            change(&mut self.positive, p);
        }
        if let Some(key) = app.absent() {
            change(&mut self.guards, key);
        }
    }
}

// E, X and G are sets. Each head of Access and Goal determines its
// entire body. For Remote and Local we must join *before* projecting.
pub(crate) fn applications<G: Scope>(
    e: &Collection<G, EffectiveNetworkAccess>,
    x: &Collection<G, AttackerCodeExecution>,
    g: &Collection<G, AttackerGoalReached>,
    v: &Collection<G, VulnerabilityRecord>,
    l: &Collection<G, LocalVulnerabilityRecord>,
    s: &Collection<G, AttackerStartingPosition>,
) -> Collection<G, Grounding>
where
    G::Timestamp: differential_dataflow::lattice::Lattice + Ord,
{
    let access = e.map(|r| {
        Grounding::Access(NetworkAccessRule {
            source_host: r.source_host,
            destination_host: r.destination_host,
            service_name: r.service_name,
        })
    });
    let seed = s.map(Grounding::Seed);
    let goal = g.map(|r| {
        Grounding::Goal(AttackerTargetGoal {
            attacker_id: r.attacker_id,
            target_host_name: r.reached_target,
        })
    });
    let own = x
        .filter(|r| r.obtained_privilege == PrivilegeLevel::Root)
        .map(Grounding::Own);
    let by_host = x.map(|r| (r.compromised_host.clone(), r));
    let local = by_host
        .filter(|(_, r)| r.obtained_privilege != PrivilegeLevel::Root)
        .join(&l.map(|r| (r.host_name.clone(), r)))
        .map(|(_, (x, l))| Grounding::Local(x, l));
    let pairs = by_host
        .join(&e.map(|r| (r.source_host.clone(), r)))
        .map(|(_, (x, e))| ((e.destination_host.clone(), e.service_name.clone()), (x, e)));
    let remote = pairs
        .join(&v.map(|r| ((r.host_name.clone(), r.affected_service.clone()), r)))
        .map(|(_, ((x, e), v))| Grounding::Remote(x, e, v));
    // Disjoint variants. The epoch sink consolidates transient +/- pairs.
    access
        .concat(&seed)
        .concat(&goal)
        .concat(&own)
        .concat(&local)
        .concat(&remote)
}
