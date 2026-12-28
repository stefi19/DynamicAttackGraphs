mod common;
use dynamic_attack_graphs::*;
use std::collections::BTreeSet;

fn verify(tree: &ExplanationTree, j: &BTreeSet<Grounding>, path: &mut BTreeSet<Fact>) {
    assert!(path.insert(tree.fact.clone()));
    let premises: Vec<_> = tree.children.iter().map(|t| t.fact.clone()).collect();
    if let Some(step) = &tree.derivation {
        assert_eq!(step.premises, premises);
        assert!(j
            .iter()
            .any(|a| a.head() == tree.fact && a.premises() == premises));
        for child in &tree.children {
            verify(child, j, path);
        }
    } else {
        assert!(premises.is_empty());
        assert!(!j.iter().any(|a| a.head() == tree.fact));
    }
    path.remove(&tree.fact);
}

#[test]
fn finite_proofs_and_slice_changes_include_unchanged_ancestors() {
    let (mut b, trace) = common::golden();
    let mut live = DifferentialEngine::new();
    live.load_snapshot(b.clone());
    let root = Grounding::Goal(b.attacker_goals[0].clone()).head();
    assert!(live.diff_goal(&root).is_none());
    let mut prev = BTreeSet::new();
    for epoch in 0..=trace.len() {
        if epoch > 0 {
            b.apply_updates(&trace[epoch - 1]);
            live.commit(&trace[epoch - 1]).unwrap();
        }
        let (m, j) = snapshot_oracle(&b);
        let graph = live.graph().unwrap();
        for f in m.identities() {
            verify(&graph.explain_one(&f).unwrap(), &j, &mut BTreeSet::new());
        }
        let actual = graph.goal_slice(&root);
        // Here all applications participate whenever the only goal holds.
        let expected = if m.goals_reached.is_empty() {
            BTreeSet::new()
        } else {
            j
        };
        assert_eq!(actual, expected);
        assert_eq!(graph.explain_one(&root).is_some(), !expected.is_empty());
        if epoch > 0 {
            let change = live.diff_goal(&root).unwrap();
            assert_eq!(change, GraphDelta::between(&prev, &expected));
            if epoch == 4 {
                assert!(change.removed.len() > live.last_delta().justifications.removed.len());
                assert!(change.to_dot().contains("firebrick"));
            }
        }
        prev = expected;
    }
}

#[test]
fn scenario_cli_exports_live_graph() {
    let path = std::env::temp_dir().join(format!("live-{}.dot", std::process::id()));
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_attack-graph"))
        .args([
            "--scenario",
            "examples/scenarios/simple_enterprise.facts",
            "--explain",
            "goalReached(eve,admin01)",
            "--export-dot",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("attackerLocated"));
    let dot = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(dot.contains("absent") && dot.contains("Remote"));
}
