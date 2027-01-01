//! Indexed semi-naive snapshot control specialized to one recursive
//! execution premise per recursive rule. All indexes are rebuilt per call.
use crate::*;
use std::collections::{HashMap, HashSet, VecDeque};

pub fn evaluate_worklist(b: &BaseFacts) -> DerivedFacts {
    let mut m = DerivedFacts::default();
    let denied: HashSet<_> = b
        .firewall_rules
        .iter()
        .filter(|r| r.rule_action == FirewallRuleAction::Deny)
        .map(|r| (&r.source_zone, &r.destination_host, &r.service_name))
        .collect();
    let mut routes = HashMap::<_, Vec<_>>::new();
    for r in &b.network_access {
        if !denied.contains(&(&r.source_host, &r.destination_host, &r.service_name))
            && m.effective_network_access.insert(EffectiveNetworkAccess {
                source_host: r.source_host.clone(),
                destination_host: r.destination_host.clone(),
                service_name: r.service_name.clone(),
            })
        {
            routes
                .entry(&r.source_host)
                .or_default()
                .push((&r.destination_host, &r.service_name));
        }
    }
    // Project away record IDs only because this control produces truth.
    let mut remote = HashMap::<_, HashSet<_>>::new();
    for v in &b.vulnerabilities {
        remote
            .entry((&v.host_name, &v.affected_service))
            .or_default()
            .insert(&v.privilege_gained_on_exploit);
    }
    let mut local = HashMap::<_, HashSet<_>>::new();
    for v in &b.local_vulnerabilities {
        local
            .entry(&v.host_name)
            .or_default()
            .insert(&v.privilege_gained_on_exploit);
    }
    let mut work = VecDeque::new();
    let mut enqueue = |q: &mut VecDeque<_>, actor: &String, h: &String, p: &PrivilegeLevel| {
        let x = AttackerCodeExecution {
            attacker_id: actor.clone(),
            compromised_host: h.clone(),
            obtained_privilege: p.clone(),
        };
        if m.code_executions.insert(x.clone()) {
            q.push_back(x);
        }
    };
    for s in &b.attacker_positions {
        enqueue(
            &mut work,
            &s.attacker_id,
            &s.starting_host,
            &s.initial_privilege,
        );
    }
    while let Some(x) = work.pop_front() {
        let h = &x.compromised_host;
        if x.obtained_privilege == PrivilegeLevel::Root {
            m.machines_owned.insert(AttackerOwnsMachine {
                attacker_id: x.attacker_id.clone(),
                owned_host: h.clone(),
            });
        } else {
            for p in local.get(h).into_iter().flatten() {
                enqueue(&mut work, &x.attacker_id, h, p);
            }
        }
        for key in routes.get(h).into_iter().flatten() {
            for p in remote.get(key).into_iter().flatten() {
                enqueue(&mut work, &x.attacker_id, key.0, p);
            }
        }
    }
    for g in &b.attacker_goals {
        if m.machines_owned.contains(&AttackerOwnsMachine {
            attacker_id: g.attacker_id.clone(),
            owned_host: g.target_host_name.clone(),
        }) {
            m.goals_reached.insert(AttackerGoalReached {
                attacker_id: g.attacker_id.clone(),
                reached_target: g.target_host_name.clone(),
            });
        }
    }
    m
}

#[derive(Default)]
pub struct WorklistEngine {
    base: BaseFacts,
    result: DerivedFacts,
}
impl WorklistEngine {
    pub fn snapshot(&self) -> &DerivedFacts {
        &self.result
    }
}
impl AttackGraphEngine for WorklistEngine {
    fn name(&self) -> &'static str {
        "indexed-worklist"
    }
    fn load_snapshot(&mut self, base: BaseFacts) {
        self.result = evaluate_worklist(&base);
        self.base = base;
    }
    fn try_apply_updates(&mut self, ops: &[FactUpdate]) -> Result<(), UpdateError> {
        self.base.try_apply_updates(ops)?;
        self.result = evaluate_worklist(&self.base);
        Ok(())
    }
    fn current_derived_facts(&self) -> DerivedFacts {
        self.result.clone()
    }
}
