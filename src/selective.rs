//! Demand-driven cache. Indexes remain complete, cached joins are restricted
//! to the union of subscribed reverse closures, including false roots.
use crate::*;
use std::collections::{BTreeMap, BTreeSet};

type Cache = BTreeMap<Fact, BTreeSet<Grounding>>;

#[derive(Default)]
struct Dirty {
    direct: BTreeSet<Fact>,
    hosts: BTreeSet<String>,
    executions: bool,
}
impl Dirty {
    fn from_epoch(delta: &EpochDelta) -> Self {
        let mut d = Self::default();
        for f in delta.added.iter().chain(&delta.removed) {
            match f {
                Fact::ExecCode { .. } => d.executions = true,
                Fact::EffectiveAccess { destination, .. } => {
                    d.hosts.insert(destination.clone());
                }
                _ => {}
            }
            d.direct.insert(f.clone());
        }
        for op in &delta.inputs {
            let (InputUpdate::Insert(key) | InputUpdate::Remove(key)) = op;
            match key {
                InputFact::VulExists(v) => {
                    d.hosts.insert(v.host_name.clone());
                }
                InputFact::LocalVulExists(v) => {
                    d.hosts.insert(v.host_name.clone());
                }
                InputFact::AttackerLocated(s) => {
                    d.hosts.insert(s.starting_host.clone());
                }
                _ => {}
            }
        }
        d
    }
    fn contains(&self, f: &Fact) -> bool {
        self.direct.contains(f)
            || matches!(f,Fact::ExecCode{host,..} if self.executions || self.hosts.contains(host))
    }
}

pub struct SelectiveEngine {
    indexed: CompactEngine,
    roots: BTreeSet<Fact>,
    cache: Cache,
    last: GraphDelta,
}
impl SelectiveEngine {
    pub fn new(base: BaseFacts, roots: impl IntoIterator<Item = Fact>) -> Self {
        let mut s = Self {
            indexed: CompactEngine::indexed(base),
            roots: roots.into_iter().collect(),
            cache: Cache::new(),
            last: GraphDelta::default(),
        };
        s.refresh(Dirty::default());
        s
    }
    /// Replaces the subscription set at the current epoch. The change buffer
    /// describes the last operation, including subscription-only changes.
    pub fn set_goals(&mut self, roots: impl IntoIterator<Item = Fact>) {
        self.roots = roots.into_iter().collect();
        self.refresh(Dirty::default());
    }
    pub fn commit(&mut self, ops: &[FactUpdate]) -> Result<(), UpdateError> {
        self.indexed.commit(ops)?;
        self.refresh(Dirty::from_epoch(self.membership().last_delta()));
        Ok(())
    }
    fn refresh(&mut self, dirty: Dirty) {
        let mut old = std::mem::take(&mut self.cache);
        let mut change = GraphDelta::default();
        let mut work: Vec<_> = self.roots.iter().cloned().collect();
        while let Some(h) = work.pop() {
            if self.cache.contains_key(&h) {
                continue;
            }
            let prior = old.remove(&h);
            let current = match prior {
                Some(entries) if !dirty.contains(&h) => entries,
                other => {
                    let next: BTreeSet<_> = self.indexed.incoming(&h).into_iter().collect();
                    let delta = GraphDelta::between(&other.unwrap_or_default(), &next);
                    change.added.extend(delta.added);
                    change.removed.extend(delta.removed);
                    next
                }
            };
            for app in &current {
                work.extend(app.premises().into_iter().filter(crate::queries::derived));
            }
            self.cache.insert(h, current);
        }
        // Unvisited old components are unreachable, even if internally cyclic.
        change.removed.extend(old.into_values().flatten());
        self.last = change;
    }
    pub fn membership(&self) -> &DifferentialEngine {
        self.indexed.membership()
    }
    pub fn changes(&self) -> &GraphDelta {
        &self.last
    }
    pub fn cached(&self) -> impl Iterator<Item = &Grounding> {
        self.cache.values().flatten()
    }
    /// None means unsubscribed. A subscribed false goal returns Some(empty).
    pub fn goal_slice(&self, root: &Fact) -> Option<BTreeSet<Grounding>> {
        self.roots
            .contains(root)
            .then(|| crate::queries::slice(root, |h| self.cache[h].iter().cloned().collect()))
    }
}
