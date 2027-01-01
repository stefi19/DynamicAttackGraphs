mod common;
use dynamic_attack_graphs::*;
use std::collections::BTreeSet;

#[test]
fn live_epochs_are_atomic_and_match_exact_differences() {
    use FactUpdate::*;
    let (mut base, golden) = common::golden();
    let mut live = DifferentialEngine::new();
    live.load_snapshot(base.clone());
    let seed = base.attacker_positions[0].clone();
    let goal = base.attacker_goals[0].clone();
    let local = LocalVulnerabilityRecord::new("z", "l", PrivilegeLevel::Root);
    let route = base.network_access[0].clone();
    let mut previous = BTreeSet::new();
    let mut last = BTreeSet::new();
    let repeat = [
        vec![
            InsertAttackerPosition(seed.clone()),
            InsertLocalVulnerability(local.clone()),
        ],
        vec![RemoveGoal(goal.clone()), RemoveNetworkAccess(route.clone())],
        vec![],
        vec![
            InsertNetworkAccess(route),
            InsertGoal(goal.clone()),
            InsertGoal(goal.clone()),
        ],
        vec![
            RemoveGoal(goal),
            RemoveLocalVulnerability(local),
            RemoveAttackerPosition(seed.clone()),
        ],
    ];
    for (epoch, batch) in std::iter::once(&Vec::new())
        .chain(golden.iter())
        .chain(repeat.iter().cycle().take(1000))
        .enumerate()
    {
        if epoch > 0 {
            live.commit(batch).unwrap();
            base.try_apply_updates(batch).unwrap();
        }
        let (m, j) = snapshot_oracle(&base);
        assert_eq!(live.snapshot(), &m);
        let ids = m.identities();
        let delta = live.last_delta();
        assert_eq!(delta.epoch, epoch);
        let graph = live.graph().unwrap();
        assert_eq!(graph.iter().cloned().collect::<BTreeSet<_>>(), j);
        assert_eq!(delta.justifications, GraphDelta::between(&previous, &j));
        for app in &j {
            assert!(graph.incoming(&app.head()).any(|x| x == app));
            for p in app.premises() {
                assert!(graph.depending_on(&p).any(|x| x == app));
            }
            if let Some(key) = app.absent() {
                assert!(graph.guarded_by(&key).any(|x| x == app));
            }
        }
        for app in previous.difference(&j) {
            for p in app.premises() {
                assert!(graph.depending_on(&p).all(|x| x != app));
            }
            if let Some(key) = app.absent() {
                assert!(graph.guarded_by(&key).all(|x| x != app));
            }
        }
        if epoch == 1 || epoch == 2 {
            assert!(delta.added.is_empty() && delta.removed.is_empty());
            assert_eq!(delta.justifications.removed.len(), 1);
        }
        previous = j;
        assert_eq!(delta.added, ids.difference(&last).cloned().collect());
        assert_eq!(delta.removed, last.difference(&ids).cloned().collect());
        last = ids;
    }
    let before = live.last_delta().clone();
    assert!(live
        .commit(&[
            RemoveGoal(base.attacker_goals[0].clone()),
            RemoveAttackerPosition(seed)
        ])
        .is_err());
    assert_eq!(&before, live.last_delta());
    assert_eq!(*live.snapshot(), recompute_dd(base.clone()));
    live.load_snapshot(base);
    assert_eq!(live.last_delta().epoch, 0);
    assert_eq!(live.last_delta().added, last);
}

#[test]
fn fresh_worklist_support_loss_and_atomic_rejection() {
    let (mut base, trace) = common::golden();
    let mut traversal = WorklistEngine::default();
    traversal.load_snapshot(base.clone());
    for step in trace {
        traversal.try_apply_updates(&step).unwrap();
        base.try_apply_updates(&step).unwrap();
        assert_eq!(traversal.snapshot(), &snapshot_oracle(&base).0);
    }
    let before = traversal.snapshot().clone();
    assert!(traversal
        .try_apply_updates(&[
            FactUpdate::RemoveGoal(base.attacker_goals[0].clone()),
            FactUpdate::RemoveGoal(base.attacker_goals[0].clone())
        ])
        .is_err());
    assert_eq!(traversal.snapshot(), &before);
    traversal
        .try_apply_updates(&[FactUpdate::RemoveGoal(base.attacker_goals[0].clone())])
        .unwrap();
}
