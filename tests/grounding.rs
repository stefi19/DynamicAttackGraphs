mod common;
use dynamic_attack_graphs::*;
use std::collections::BTreeSet;

#[test]
fn golden_identities() {
    let (mut base, updates) = common::golden();
    let access = Grounding::Access(base.network_access[0].clone());
    let seed = Grounding::Seed(base.attacker_positions[0].clone());
    let goal = Grounding::Goal(base.attacker_goals[0].clone());
    let x = |h: &str| AttackerCodeExecution {
        attacker_id: "e".into(),
        compromised_host: h.into(),
        obtained_privilege: if h == "a" {
            PrivilegeLevel::Root
        } else {
            PrivilegeLevel::User
        },
    };
    let own = Grounding::Own(x("a"));
    let cycle = Grounding::Access(NetworkAccessRule::new("a", "a", "s"));
    let remote = |h: &str, id: &str| {
        Grounding::Remote(
            x(h),
            EffectiveNetworkAccess {
                source_host: h.into(),
                destination_host: "a".into(),
                service_name: "s".into(),
            },
            VulnerabilityRecord::new("a", id, "s", PrivilegeLevel::Root),
        )
    };
    let (r1, r2, r3, back) = (
        remote("z", "v1"),
        remote("z", "v2"),
        remote("z", "v3"),
        remote("a", "v3"),
    );
    for (t, expected) in [
        vec![&access, &seed, &goal, &own, &r1, &r2],
        vec![&access, &seed, &goal, &own, &r2],
        vec![&access, &seed, &goal, &own, &r3],
        vec![&access, &seed, &goal, &own, &r3, &cycle, &back],
        vec![&seed, &cycle],
        vec![&access, &seed, &goal, &own, &r3, &cycle, &back],
        vec![&access, &cycle],
    ]
    .into_iter()
    .enumerate()
    {
        let (m, j) = snapshot_oracle(&base);
        assert_eq!(
            j,
            expected.into_iter().cloned().collect::<BTreeSet<_>>(),
            "epoch {t}"
        );
        assert_eq!(m.identities(), j.iter().map(Grounding::head).collect());
        if let Some(batch) = updates.get(t) {
            base.apply_updates(batch);
        }
    }
}

#[test]
fn cyclic_first_candidate_and_allow_do_not_hide_a_proof() {
    let (mut b, _) = common::golden();
    b.network_access.push(NetworkAccessRule::new("a", "a", "s"));
    let mut allow = FirewallRuleRecord::create_deny_rule("z", "a", "s");
    allow.rule_action = FirewallRuleAction::Allow;
    b.firewall_rules.push(allow);
    // At a, a user candidate can also point back to the root being explained.
    b.vulnerabilities.push(VulnerabilityRecord::new(
        "a",
        "loop",
        "s",
        PrivilegeLevel::User,
    ));
    b.local_vulnerabilities.push(LocalVulnerabilityRecord::new(
        "a",
        "local",
        PrivilegeLevel::Root,
    ));
    let (m, j) = snapshot_oracle(&b);
    assert_eq!(evaluate_worklist(&b), m);
    assert_eq!(j.iter().filter(|edge| edge.absent().is_some()).count(), 2);
    let g = Fact::from(m.goals_reached.iter().next().unwrap());
    let e = Explainer::new(
        ProvenanceBaseFacts {
            vulnerabilities: b.vulnerabilities,
            local_vulnerabilities: b.local_vulnerabilities,
            attacker_positions: b.attacker_positions,
            attacker_goals: b.attacker_goals,
            network_access: b.network_access,
            firewall_rules: b.firewall_rules,
        },
        ProvenanceDerivedFacts {
            code_executions: m.code_executions.into_iter().collect(),
            effective_network_access: m.effective_network_access.into_iter().collect(),
            machines_owned: m.machines_owned.into_iter().collect(),
            goals_reached: m.goals_reached.into_iter().collect(),
        },
    );
    assert!(e
        .explain(&g)
        .unwrap()
        .to_string()
        .contains("attackerLocated(e, z, user)"));
}

#[test]
fn all_two_host_graphs_and_starts_have_exactly_the_grounded_heads() {
    for bits in 0..256 {
        let mut b = BaseFacts::default();
        for (i, u) in ["a", "b"].iter().enumerate() {
            if bits & (1 << i) != 0 {
                b.attacker_positions.push(AttackerStartingPosition::new(
                    "e",
                    u,
                    PrivilegeLevel::User,
                ));
            }
            if bits & (4 << i) != 0 {
                b.vulnerabilities
                    .push(VulnerabilityRecord::new(u, "v", "s", PrivilegeLevel::Root));
            }
            for (k, v) in ["a", "b"].iter().enumerate() {
                if bits & (16 << (2 * i + k)) != 0 {
                    b.network_access.push(NetworkAccessRule::new(u, v, "s"));
                }
            }
        }
        let (m, j) = snapshot_oracle(&b);
        assert_eq!(evaluate_worklist(&b), m);
        assert_eq!(m.identities(), j.iter().map(Grounding::head).collect());
        let mut reached = BTreeSet::new();
        loop {
            let n = reached.len();
            for app in &j {
                if app.premises().iter().all(|p| {
                    !matches!(p, Fact::EffectiveAccess { .. } | Fact::ExecCode { .. })
                        || reached.contains(p)
                }) {
                    reached.insert(app.head());
                }
            }
            if reached.len() == n {
                break;
            }
        }
        assert_eq!(reached, m.identities());
    }
}
