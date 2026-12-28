mod common;
use dynamic_attack_graphs::*;
use std::collections::BTreeSet;

#[test]
fn subscriptions_follow_false_goals_new_alternatives_and_eviction() {
    use FactUpdate::*;
    let (mut b, mut steps) = common::golden();
    let target = b.attacker_goals.pop().unwrap();
    let root = Grounding::Goal(target.clone()).head();
    steps.insert(0, vec![InsertGoal(target.clone())]);
    let extra = NetworkAccessRule::new("other", "a", "s");
    b.network_access.push(extra);
    let start = AttackerStartingPosition::new("e", "other", PrivilegeLevel::User);
    steps.push(vec![InsertAttackerPosition(start)]);
    steps.push(vec![
        RemoveVulnerability(VulnerabilityRecord::new(
            "a",
            "v3",
            "s",
            PrivilegeLevel::Root,
        )),
        InsertVulnerability(VulnerabilityRecord::new(
            "a",
            "v4",
            "s",
            PrivilegeLevel::Root,
        )),
    ]);
    let mut full = DifferentialEngine::new();
    full.load_snapshot(b.clone());
    let mut selected = SelectiveEngine::new(b, [root.clone()]);
    assert_eq!(selected.goal_slice(&root), Some(BTreeSet::new()));
    let mut prior = BTreeSet::new();
    for ops in steps {
        full.commit(&ops).unwrap();
        selected.commit(&ops).unwrap();
        let slice = full.graph().unwrap().goal_slice(&root);
        assert_eq!(selected.changes(), &GraphDelta::between(&prior, &slice));
        assert_eq!(selected.goal_slice(&root).unwrap(), slice);
        assert_eq!(selected.cached().cloned().collect::<BTreeSet<_>>(), slice);
        prior = slice;
    }
    assert!(prior
        .iter()
        .any(|a| matches!(a,Grounding::Remote(x,_,_) if x.compromised_host=="other")));
    let shared = Fact::OwnsMachine {
        attacker_id: "e".into(),
        host: "a".into(),
    };
    selected.set_goals([root.clone(), shared.clone()]);
    assert_eq!(selected.changes(), &GraphDelta::default());
    selected.set_goals([shared.clone()]);
    assert!(selected.goal_slice(&root).is_none());
    assert_eq!(
        selected.changes().removed,
        BTreeSet::from([Grounding::Goal(target)])
    );
    assert_eq!(
        selected.goal_slice(&shared).unwrap(),
        full.graph().unwrap().goal_slice(&shared)
    );
    selected.set_goals([]);
    assert_eq!(selected.cached().count(), 0);
}

#[test]
fn disjoint_goals_share_no_unrelated_cached_branches() {
    let t = traces::Trace::generate("star", 20, 0, 9);
    let selected = SelectiveEngine::new(t.base, [t.goal]);
    assert_eq!(selected.cached().count(), 5);
}
