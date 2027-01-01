//! Deterministic generated traces. Keep generation independent of engine state.
use crate::*;
use rand::{rngs::StdRng, Rng, SeedableRng};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub base: BaseFacts,
    pub batches: Vec<Vec<FactUpdate>>,
    pub goal: Fact,
}

/// Paired-cut families. The separate stream workload is not reversible in pairs.
pub const TOPOLOGIES: &[&str] = &[
    "star",
    "chain",
    "random",
    "mesh",
    "enterprise",
    "mixed",
    "product",
];

impl Trace {
    pub fn generate(name: &str, n: usize, steps: usize, seed: u64) -> Self {
        assert!(n >= 2);
        let mut rng = StdRng::seed_from_u64(seed);
        let (network_access, vulnerabilities, attacker_positions, attacker_goals) = match name {
            "star" => generate_star_network(n),
            "chain" | "random" => generate_chain_network(n),
            "mesh" | "mixed" | "stream" => generate_mesh_network(n, n),
            "enterprise" => {
                let e = generate_layered_enterprise_network(EnterpriseScenarioConfig {
                    number_of_web_servers: n,
                    ..Default::default()
                });
                (
                    e.network_access,
                    e.vulnerabilities,
                    e.attacker_positions,
                    e.attacker_goals,
                )
            }
            "product" => (
                (0..n)
                    .map(|i| NetworkAccessRule::new(&format!("p{i}"), "t", "s"))
                    .collect(),
                (0..n)
                    .map(|i| {
                        VulnerabilityRecord::new("t", &format!("v{i}"), "s", PrivilegeLevel::Root)
                    })
                    .collect(),
                (0..n)
                    .map(|i| {
                        AttackerStartingPosition::new("e", &format!("p{i}"), PrivilegeLevel::User)
                    })
                    .collect(),
                vec![AttackerTargetGoal::new("e", "t")],
            ),
            _ => panic!("unknown topology {name}"),
        };
        let goal = Grounding::Goal(attacker_goals[0].clone()).head();
        let base = BaseFacts {
            network_access,
            vulnerabilities,
            attacker_positions,
            attacker_goals,
            ..Default::default()
        };
        if name == "stream" {
            let batches = stream(&base, steps, &mut rng);
            return Self {
                base,
                batches,
                goal,
            };
        }
        use FactUpdate::*;
        let mut batches = Vec::new();
        // Reversible pairs make cuts comparable with their restorations.
        while batches.len() < steps {
            let i = match name {
                "chain" => 1,
                "random" => rng.gen_range(1..n),
                "star" => n,
                _ => rng.gen_range(0..base.vulnerabilities.len()),
            };
            let v = base.vulnerabilities[i].clone();
            let mut del = vec![RemoveVulnerability(v.clone())];
            let mut add = vec![InsertVulnerability(v)];
            if name == "mixed" {
                let edge = base.network_access[rng.gen_range(0..base.network_access.len())].clone();
                let deny = FirewallRuleRecord::create_deny_rule(
                    &edge.source_host,
                    &edge.destination_host,
                    &edge.service_name,
                );
                let local =
                    LocalVulnerabilityRecord::new(&edge.source_host, "alt", PrivilegeLevel::User);
                let start =
                    AttackerStartingPosition::new("alt", &edge.source_host, PrivilegeLevel::User);
                let goal = AttackerTargetGoal::new("alt", &edge.destination_host);
                del.extend([
                    InsertFirewallDeny(deny.clone()),
                    InsertLocalVulnerability(local.clone()),
                    InsertAttackerPosition(start.clone()),
                    InsertGoal(goal.clone()),
                    RemoveNetworkAccess(edge.clone()),
                ]);
                add.extend([
                    RemoveFirewallDeny(deny),
                    RemoveLocalVulnerability(local),
                    RemoveAttackerPosition(start),
                    RemoveGoal(goal),
                    InsertNetworkAccess(edge),
                ]);
            }
            batches.extend([del, add]);
        }
        batches.truncate(steps);
        Self {
            base,
            batches,
            goal,
        }
    }
}

// Accumulate changes across epochs. Swap each slot after using it, so
// even a repeated choice in one batch is a legal inverse operation.
fn stream(base: &BaseFacts, steps: usize, rng: &mut StdRng) -> Vec<Vec<FactUpdate>> {
    use FactUpdate::*;
    let mut pool = Vec::new();
    for e in &base.network_access {
        let d = FirewallRuleRecord::create_deny_rule(
            &e.source_host,
            &e.destination_host,
            &e.service_name,
        );
        pool.push((
            RemoveNetworkAccess(e.clone()),
            InsertNetworkAccess(e.clone()),
        ));
        pool.push((InsertFirewallDeny(d.clone()), RemoveFirewallDeny(d)));
    }
    for v in &base.vulnerabilities {
        let s = AttackerStartingPosition::new("attacker", &v.host_name, PrivilegeLevel::User);
        let l = LocalVulnerabilityRecord::new(&v.host_name, "local", PrivilegeLevel::Root);
        let g = AttackerTargetGoal::new("attacker", &v.host_name);
        pool.push((
            RemoveVulnerability(v.clone()),
            InsertVulnerability(v.clone()),
        ));
        pool.push((InsertAttackerPosition(s.clone()), RemoveAttackerPosition(s)));
        pool.push((
            InsertLocalVulnerability(l.clone()),
            RemoveLocalVulnerability(l),
        ));
        if !base.attacker_goals.contains(&g) {
            pool.push((InsertGoal(g.clone()), RemoveGoal(g)));
        }
    }
    (0..steps)
        .map(|_| {
            let width = rng.gen_range(1..=8);
            (0..width)
                .map(|_| {
                    let index = rng.gen_range(0..pool.len());
                    let (next, inverse) = &mut pool[index];
                    let op = next.clone();
                    std::mem::swap(next, inverse);
                    op
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seeded_batches_replay_and_reverse() {
        for name in TOPOLOGIES {
            let t = Trace::generate(name, 3, 200, 7);
            assert_eq!(t, Trace::generate(name, 3, 200, 7));
            let original = BaseStore::from_snapshot(&t.base);
            let mut b = t.base;
            for step in &t.batches {
                b.try_apply_updates(step).unwrap();
            }
            assert!(original
                .members()
                .eq(BaseStore::from_snapshot(&b).members()));
        }
    }
}
