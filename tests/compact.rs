mod common;
use dynamic_attack_graphs::*;
use std::collections::BTreeSet;

fn check(mut b: BaseFacts, trace: Vec<Vec<FactUpdate>>) {
    let mut explicit = DifferentialEngine::new();
    explicit.load_snapshot(b.clone());
    let mut factors = CompactEngine::factorised(b.clone());
    let mut lazy = CompactEngine::indexed(b.clone());
    let mut before = BTreeSet::new();
    let goal = Grounding::Goal(b.attacker_goals[0].clone()).head();
    for step in std::iter::once(None).chain(trace.iter().map(Some)) {
        if let Some(ops) = step {
            b.apply_updates(ops);
            explicit.commit(ops).unwrap();
            factors.commit(ops).unwrap();
            lazy.commit(ops).unwrap();
        }
        let (m, j) = snapshot_oracle(&b);
        let change = factors.factors().unwrap().changes();
        assert_eq!(change, GraphDelta::between(&before, &j));
        assert_eq!(change, explicit.last_delta().justifications);
        for c in [&factors, &lazy] {
            assert_eq!(c.membership().snapshot(), &m);
            assert_eq!(c.all(), j);
            assert_eq!(
                c.goal_slice(&goal),
                explicit.graph().unwrap().goal_slice(&goal)
            );
            for h in m.identities() {
                assert_eq!(
                    c.incoming(&h).into_iter().collect::<BTreeSet<_>>(),
                    explicit.graph().unwrap().incoming(&h).cloned().collect()
                );
            }
        }
        before = j;
    }
}

#[test]
fn exact_compact_replay() {
    let (b, t) = common::golden();
    check(b, t);
    let t = traces::Trace::generate("mixed", 3, 24, 7);
    check(t.base, t.batches);
}

#[test]
fn both_sides_change_with_actors_privileges_and_empty_groups() {
    use FactUpdate::*;
    let t = traces::Trace::generate("product", 3, 0, 9);
    let b = t.base;
    let x = b.attacker_positions[0].clone();
    let y = AttackerStartingPosition::new("other", "p0", PrivilegeLevel::Root);
    let v = b.vulnerabilities[0].clone();
    let w = VulnerabilityRecord::new("t", "new", "s", PrivilegeLevel::User);
    let c = CompactEngine::factorised(b.clone());
    let f = c.factors().unwrap();
    assert_eq!(f.remote_slots(), 6);
    assert_eq!(f.remote_rows().count(), 9);
    // A hypothetical per-source eligibility predicate breaks the rectangle.
    let correlated=f.remote_rows().filter(|j|matches!(j,Grounding::Remote(x,_,v) if x.compromised_host[1..]==v.vulnerability_id[1..])).count();
    assert_eq!(correlated, 3);
    assert_ne!(correlated, f.remote_rows().count());
    let empty = b
        .network_access
        .iter()
        .cloned()
        .map(RemoveNetworkAccess)
        .collect();
    check(
        b,
        vec![
            vec![
                RemoveAttackerPosition(x),
                InsertAttackerPosition(y),
                RemoveVulnerability(v),
                InsertVulnerability(w),
            ],
            vec![InsertAttackerPosition(AttackerStartingPosition::new(
                "e",
                "p1",
                PrivilegeLevel::None,
            ))],
            empty,
        ],
    );
}

#[test]
fn accumulated_batches_do_not_require_immediate_restoration() {
    let t = traces::Trace::generate("stream", 3, 100, 19);
    assert_eq!(t, traces::Trace::generate("stream", 3, 100, 19));
    assert_ne!(t, traces::Trace::generate("stream", 3, 100, 20));
    let mut selected = SelectiveEngine::new(t.base.clone(), [t.goal.clone()]);
    let mut full = DifferentialEngine::new();
    full.load_snapshot(t.base.clone());
    for ops in &t.batches {
        selected.commit(ops).unwrap();
        full.commit(ops).unwrap();
        assert_eq!(
            selected.goal_slice(&t.goal).unwrap(),
            full.graph().unwrap().goal_slice(&t.goal)
        );
        assert_eq!(selected.changes(), &full.diff_goal(&t.goal).unwrap());
    }
    check(t.base, t.batches);
}
