//! Alternative indexes fed only by signed DD membership and normalized inputs.
//! See FACTORISATION.md for the independence condition and difference formula.
use crate::*;
use std::collections::{BTreeMap, BTreeSet};

type X = AttackerCodeExecution;
type E = EffectiveNetworkAccess;
type V = VulnerabilityRecord;
type L = LocalVulnerabilityRecord;
type Pair = (X, E);
type Index<K, T> = BTreeMap<K, BTreeSet<T>>;

fn edit<K: Ord, T: Ord>(index: &mut Index<K, T>, key: K, row: T, add: bool) {
    if add {
        assert!(index.entry(key).or_default().insert(row));
    } else {
        let bucket = index.get_mut(&key).unwrap();
        assert!(bucket.remove(&row));
        if bucket.is_empty() {
            index.remove(&key);
        }
    }
}

#[derive(Default)]
struct Group {
    pairs: Index<String, Pair>,
    records: Index<PrivilegeLevel, V>,
}
impl Group {
    fn pairs(&self) -> impl Iterator<Item = &Pair> {
        self.pairs.values().flatten()
    }
    fn records(&self) -> impl Iterator<Item = &V> {
        self.records.values().flatten()
    }
    fn empty(&self) -> bool {
        self.pairs.is_empty() && self.records.is_empty()
    }
}

type Groups = BTreeMap<String, BTreeMap<String, Group>>;
fn group_mut<'a>(groups: &'a mut Groups, h: &str, s: &str) -> &'a mut Group {
    groups
        .entry(h.to_owned())
        .or_default()
        .entry(s.to_owned())
        .or_default()
}
fn group<'a>(groups: &'a Groups, h: &str, s: &str) -> Option<&'a Group> {
    groups.get(h)?.get(s)
}

#[derive(Default)]
struct Signed {
    added: Groups,
    removed: Groups,
}
impl Signed {
    fn side(&mut self, add: bool) -> &mut Groups {
        if add {
            &mut self.added
        } else {
            &mut self.removed
        }
    }
    fn keys(&self) -> BTreeSet<(&str, &str)> {
        self.added
            .iter()
            .chain(&self.removed)
            .flat_map(|(h, g)| g.keys().map(move |s| (h.as_str(), s.as_str())))
            .collect()
    }
}

fn remote((x, e): &Pair, v: &V) -> Grounding {
    Grounding::Remote(x.clone(), e.clone(), v.clone())
}

/// No expanded remote rows, even in the retained one-epoch change buffer.
#[derive(Default)]
pub struct FactorStore {
    groups: Groups,
    changed: Signed,
    other: GraphDelta,
}
impl FactorStore {
    fn pair(&mut self, x: &X, e: &E, add: bool) {
        let key = &e.destination_host;
        let s = &e.service_name;
        edit(
            &mut group_mut(&mut self.groups, key, s).pairs,
            x.attacker_id.clone(),
            (x.clone(), e.clone()),
            add,
        );
        edit(
            &mut group_mut(self.changed.side(add), key, s).pairs,
            x.attacker_id.clone(),
            (x.clone(), e.clone()),
            true,
        );
    }
    fn record(&mut self, v: &V, add: bool) {
        let h = &v.host_name;
        let s = &v.affected_service;
        edit(
            &mut group_mut(&mut self.groups, h, s).records,
            v.privilege_gained_on_exploit.clone(),
            v.clone(),
            add,
        );
        edit(
            &mut group_mut(self.changed.side(add), h, s).records,
            v.privilege_gained_on_exploit.clone(),
            v.clone(),
            true,
        );
    }
    fn prune(&mut self) {
        for (h, s) in self.changed.keys() {
            if let Some(services) = self.groups.get_mut(h) {
                if services.get(s).is_some_and(Group::empty) {
                    services.remove(s);
                }
                if services.is_empty() {
                    self.groups.remove(h);
                }
            }
        }
    }
    pub fn remote_slots(&self) -> usize {
        self.groups
            .values()
            .flat_map(|g| g.values())
            .map(|g| g.pairs().count() + g.records().count())
            .sum()
    }
    pub fn remote_rows(&self) -> impl Iterator<Item = Grounding> + '_ {
        self.groups.values().flat_map(|g| g.values()).flat_map(|g| {
            g.pairs()
                .flat_map(move |p| g.records().map(move |v| remote(p, v)))
        })
    }

    /// Disjoint rectangles: changed pairs × same-side records,
    /// then stable pairs × changed records. Only touched keys are scanned.
    pub fn changes(&self) -> GraphDelta {
        let mut delta = self.other.clone();
        let empty = Group::default();
        for (h, s) in self.changed.keys() {
            let now = group(&self.groups, h, s).unwrap_or(&empty);
            let plus = group(&self.changed.added, h, s).unwrap_or(&empty);
            let minus = group(&self.changed.removed, h, s).unwrap_or(&empty);
            let stable_p = || {
                now.pairs().filter(|p| {
                    !plus
                        .pairs
                        .get(&p.0.attacker_id)
                        .is_some_and(|ps| ps.contains(*p))
                })
            };
            let stable_v = || {
                now.records().filter(|v| {
                    !plus
                        .records
                        .get(&v.privilege_gained_on_exploit)
                        .is_some_and(|vs| vs.contains(*v))
                })
            };
            for p in plus.pairs() {
                delta.added.extend(now.records().map(|v| remote(p, v)));
            }
            for p in minus.pairs() {
                delta
                    .removed
                    .extend(stable_v().chain(minus.records()).map(|v| remote(p, v)));
            }
            for p in stable_p() {
                delta.added.extend(plus.records().map(|v| remote(p, v)));
                delta.removed.extend(minus.records().map(|v| remote(p, v)));
            }
        }
        delta
    }
}

#[derive(Default)]
struct Indexes {
    direct: Index<Fact, Grounding>,
    executions: Index<String, X>,
    routes: Index<String, E>,
    local: Index<String, L>,
    vulnerabilities: Index<String, V>,
    factors: Option<FactorStore>,
}

fn direct(
    store: &mut Index<Fact, Grounding>,
    factors: &mut Option<FactorStore>,
    app: Grounding,
    add: bool,
) {
    if let Some(f) = factors {
        let side = if add {
            &mut f.other.added
        } else {
            &mut f.other.removed
        };
        side.insert(app.clone());
    }
    edit(store, app.head(), app, add);
}

impl Indexes {
    fn base(&mut self, key: &InputFact, add: bool) {
        match key {
            InputFact::AttackerLocated(r) => direct(
                &mut self.direct,
                &mut self.factors,
                Grounding::Seed(r.clone()),
                add,
            ),
            InputFact::VulExists(v) => {
                if let Some(f) = &mut self.factors {
                    f.record(v, add);
                } else {
                    edit(
                        &mut self.vulnerabilities,
                        v.host_name.clone(),
                        v.clone(),
                        add,
                    );
                }
            }
            InputFact::LocalVulExists(v) => {
                if self.factors.is_some() {
                    for x in self
                        .executions
                        .get(&v.host_name)
                        .into_iter()
                        .flatten()
                        .filter(|x| x.obtained_privilege != PrivilegeLevel::Root)
                    {
                        direct(
                            &mut self.direct,
                            &mut self.factors,
                            Grounding::Local(x.clone(), v.clone()),
                            add,
                        );
                    }
                }
                edit(&mut self.local, v.host_name.clone(), v.clone(), add);
            }
            _ => {} // The remaining inputs are projected losslessly from E and G.
        }
    }
    fn derived(&mut self, key: &Fact, add: bool) {
        let app = match key {
            Fact::EffectiveAccess {
                source,
                destination,
                service,
            } => {
                let e = E {
                    source_host: source.clone(),
                    destination_host: destination.clone(),
                    service_name: service.clone(),
                };
                let route_key = if let Some(f) = &mut self.factors {
                    for x in self.executions.get(source).into_iter().flatten() {
                        f.pair(x, &e, add);
                    }
                    source
                } else {
                    destination
                };
                edit(&mut self.routes, route_key.clone(), e, add);
                Grounding::Access(NetworkAccessRule::new(source, destination, service))
            }
            Fact::ExecCode {
                attacker_id,
                host,
                privilege,
            } => {
                let x = X {
                    attacker_id: attacker_id.clone(),
                    compromised_host: host.clone(),
                    obtained_privilege: privilege.clone(),
                };
                if let Some(f) = &mut self.factors {
                    for e in self.routes.get(host).into_iter().flatten() {
                        f.pair(&x, e, add);
                    }
                    if *privilege != PrivilegeLevel::Root {
                        for v in self.local.get(host).into_iter().flatten() {
                            direct(
                                &mut self.direct,
                                &mut self.factors,
                                Grounding::Local(x.clone(), v.clone()),
                                add,
                            );
                        }
                    }
                }
                edit(&mut self.executions, host.clone(), x, add);
                return;
            }
            Fact::OwnsMachine { attacker_id, host } => Grounding::Own(X {
                attacker_id: attacker_id.clone(),
                compromised_host: host.clone(),
                obtained_privilege: PrivilegeLevel::Root,
            }),
            Fact::GoalReached {
                attacker_id,
                target,
            } => Grounding::Goal(AttackerTargetGoal::new(attacker_id, target)),
            _ => unreachable!(),
        };
        direct(&mut self.direct, &mut self.factors, app, add);
    }
    fn apply(&mut self, delta: &EpochDelta) {
        if let Some(f) = &mut self.factors {
            f.changed = Signed::default();
            f.other = GraphDelta::default();
        }
        // Remove all disappearing tuples before inserting any new tuple.
        // On each side only the first deletion or last insertion sees a pair.
        for add in [false, true] {
            for op in &delta.inputs {
                match op {
                    InputUpdate::Insert(k) if add => self.base(k, true),
                    InputUpdate::Remove(k) if !add => self.base(k, false),
                    _ => {}
                }
            }
            for key in if add { &delta.added } else { &delta.removed } {
                self.derived(key, add);
            }
        }
        if let Some(f) = &mut self.factors {
            f.prune();
        }
    }

    fn incoming(&self, key: &Fact) -> Vec<Grounding> {
        let mut out: Vec<_> = self
            .direct
            .get(key)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        let Fact::ExecCode {
            attacker_id,
            host,
            privilege,
        } = key
        else {
            return out;
        };
        if let Some(f) = &self.factors {
            for g in f.groups.get(host).into_iter().flat_map(|m| m.values()) {
                for p in g.pairs.get(attacker_id).into_iter().flatten() {
                    out.extend(
                        g.records
                            .get(privilege)
                            .into_iter()
                            .flatten()
                            .map(|v| remote(p, v)),
                    );
                }
            }
        } else {
            for x in self.executions.get(host).into_iter().flatten().filter(|x| {
                &x.attacker_id == attacker_id && x.obtained_privilege != PrivilegeLevel::Root
            }) {
                for v in self
                    .local
                    .get(host)
                    .into_iter()
                    .flatten()
                    .filter(|v| &v.privilege_gained_on_exploit == privilege)
                {
                    out.push(Grounding::Local(x.clone(), v.clone()));
                }
            }
            for e in self.routes.get(host).into_iter().flatten() {
                for x in self
                    .executions
                    .get(&e.source_host)
                    .into_iter()
                    .flatten()
                    .filter(|x| &x.attacker_id == attacker_id)
                {
                    for v in self
                        .vulnerabilities
                        .get(host)
                        .into_iter()
                        .flatten()
                        .filter(|v| {
                            v.affected_service == e.service_name
                                && &v.privilege_gained_on_exploit == privilege
                        })
                    {
                        out.push(Grounding::Remote(x.clone(), e.clone(), v.clone()));
                    }
                }
            }
        }
        out
    }
}

/// A membership-only worker plus either factorized or indexed lazy joins.
pub struct CompactEngine {
    engine: DifferentialEngine,
    index: Indexes,
}
impl CompactEngine {
    pub fn factorised(base: BaseFacts) -> Self {
        Self::new(base, Some(FactorStore::default()))
    }
    pub fn indexed(base: BaseFacts) -> Self {
        Self::new(base, None)
    }
    fn new(base: BaseFacts, factors: Option<FactorStore>) -> Self {
        let mut engine = DifferentialEngine::facts_only();
        engine.load_snapshot(base);
        let mut index = Indexes {
            factors,
            ..Default::default()
        };
        index.apply(engine.last_delta());
        Self { engine, index }
    }
    pub fn commit(&mut self, ops: &[FactUpdate]) -> Result<(), UpdateError> {
        self.index.apply(self.engine.commit(ops)?);
        Ok(())
    }
    pub fn membership(&self) -> &DifferentialEngine {
        &self.engine
    }
    pub fn factors(&self) -> Option<&FactorStore> {
        self.index.factors.as_ref()
    }
    pub fn incoming(&self, key: &Fact) -> Vec<Grounding> {
        self.index.incoming(key)
    }
    pub fn goal_slice(&self, key: &Fact) -> BTreeSet<Grounding> {
        crate::queries::slice(key, |k| self.incoming(k))
    }
    pub fn all(&self) -> BTreeSet<Grounding> {
        if let Some(f) = self.factors() {
            self.index
                .direct
                .values()
                .flatten()
                .cloned()
                .chain(f.remote_rows())
                .collect()
        } else {
            self.engine
                .snapshot()
                .identities()
                .iter()
                .flat_map(|k| self.incoming(k))
                .collect()
        }
    }
}
