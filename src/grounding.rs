//! Structural keys for this fixed rule program. Every head variable occurs
//! in a positive body tuple. Epoch, multiplicity and iteration are not keys.
use crate::schema::*;
use crate::{evaluate_base_facts, BaseFacts, DerivedFacts, Fact};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum RuleId {
    Access,
    Seed,
    Remote,
    Local,
    Own,
    Goal,
}

/// The variant fixes the order and types of all body variables. The route
/// determines the negative deny key, and the goal determines its ownership key.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Grounding {
    Access(NetworkAccessRule),
    Seed(AttackerStartingPosition),
    Remote(
        AttackerCodeExecution,
        EffectiveNetworkAccess,
        VulnerabilityRecord,
    ),
    Local(AttackerCodeExecution, LocalVulnerabilityRecord),
    Own(AttackerCodeExecution),
    Goal(AttackerTargetGoal),
}

impl Grounding {
    pub fn rule(&self) -> RuleId {
        match self {
            Self::Access(_) => RuleId::Access,
            Self::Seed(_) => RuleId::Seed,
            Self::Remote(..) => RuleId::Remote,
            Self::Local(..) => RuleId::Local,
            Self::Own(_) => RuleId::Own,
            Self::Goal(_) => RuleId::Goal,
        }
    }

    pub fn head(&self) -> Fact {
        match self {
            Self::Access(n) => Fact::EffectiveAccess {
                source: n.source_host.clone(),
                destination: n.destination_host.clone(),
                service: n.service_name.clone(),
            },
            Self::Seed(s) => Fact::ExecCode {
                attacker_id: s.attacker_id.clone(),
                host: s.starting_host.clone(),
                privilege: s.initial_privilege.clone(),
            },
            Self::Remote(x, _, v) => Fact::ExecCode {
                attacker_id: x.attacker_id.clone(),
                host: v.host_name.clone(),
                privilege: v.privilege_gained_on_exploit.clone(),
            },
            Self::Local(x, v) => Fact::ExecCode {
                attacker_id: x.attacker_id.clone(),
                host: v.host_name.clone(),
                privilege: v.privilege_gained_on_exploit.clone(),
            },
            Self::Own(x) => Fact::OwnsMachine {
                attacker_id: x.attacker_id.clone(),
                host: x.compromised_host.clone(),
            },
            Self::Goal(g) => Fact::GoalReached {
                attacker_id: g.attacker_id.clone(),
                target: g.target_host_name.clone(),
            },
        }
    }

    pub fn premises(&self) -> Vec<Fact> {
        match self {
            Self::Access(n) => vec![n.into()],
            Self::Seed(s) => vec![s.into()],
            Self::Remote(x, e, v) => vec![x.into(), e.into(), v.into()],
            Self::Local(x, v) => vec![x.into(), v.into()],
            Self::Own(x) => vec![x.into()],
            Self::Goal(g) => vec![
                g.into(),
                Fact::OwnsMachine {
                    attacker_id: g.attacker_id.clone(),
                    host: g.target_host_name.clone(),
                },
            ],
        }
    }

    pub fn absent(&self) -> Option<Fact> {
        match self {
            Self::Access(n) => Some(Fact::FirewallDeny {
                source: n.source_host.clone(),
                destination: n.destination_host.clone(),
                service: n.service_name.clone(),
            }),
            _ => None,
        }
    }
}

impl DerivedFacts {
    pub fn identities(&self) -> BTreeSet<Fact> {
        self.effective_network_access
            .iter()
            .map(Fact::from)
            .chain(self.code_executions.iter().map(Fact::from))
            .chain(self.machines_owned.iter().map(Fact::from))
            .chain(self.goals_reached.iter().map(Fact::from))
            .collect()
    }
}

/// Small reference implementation. Close first, then enumerate all matches
/// (including cyclic ones) with nested loops independent of the DD plan.
pub fn snapshot_oracle(b: &BaseFacts) -> (DerivedFacts, BTreeSet<Grounding>) {
    let m = evaluate_base_facts(b);
    let mut j = BTreeSet::new();
    for n in &b.network_access {
        if !b.firewall_rules.iter().any(|d| {
            d.rule_action == FirewallRuleAction::Deny
                && d.source_zone == n.source_host
                && d.destination_host == n.destination_host
                && d.service_name == n.service_name
        }) {
            j.insert(Grounding::Access(n.clone()));
        }
    }
    j.extend(b.attacker_positions.iter().cloned().map(Grounding::Seed));
    for x in &m.code_executions {
        if x.obtained_privilege == PrivilegeLevel::Root {
            j.insert(Grounding::Own(x.clone()));
        } else {
            for l in &b.local_vulnerabilities {
                if l.host_name == x.compromised_host {
                    j.insert(Grounding::Local(x.clone(), l.clone()));
                }
            }
        }
        for e in &m.effective_network_access {
            if e.source_host != x.compromised_host {
                continue;
            }
            for v in &b.vulnerabilities {
                if e.destination_host == v.host_name && e.service_name == v.affected_service {
                    j.insert(Grounding::Remote(x.clone(), e.clone(), v.clone()));
                }
            }
        }
    }
    for g in &b.attacker_goals {
        if m.machines_owned
            .iter()
            .any(|o| o.attacker_id == g.attacker_id && o.owned_host == g.target_host_name)
        {
            j.insert(Grounding::Goal(g.clone()));
        }
    }
    (m, j)
}
