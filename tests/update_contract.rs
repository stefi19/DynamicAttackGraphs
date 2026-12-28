use dynamic_attack_graphs::*;

#[test]
fn duplicates_and_cancellation_are_set_transitions_only() {
    let deny = FirewallRuleRecord::create_deny_rule("a", "b", "s");
    let start = AttackerStartingPosition::new("e", "a", PrivilegeLevel::User);
    let mut facts = BaseFacts {
        firewall_rules: vec![deny.clone(); 2],
        attacker_positions: vec![start.clone(); 2],
        ..Default::default()
    };
    let mut store = BaseStore::from_snapshot(&facts);
    let updates = [
        FactUpdate::RemoveFirewallDeny(deny.clone()),
        FactUpdate::RemoveAttackerPosition(start),
    ];
    let batch: Vec<_> = updates.iter().cloned().map(Into::into).collect();
    facts.try_apply_updates(&updates).unwrap();
    assert!(store.apply(&batch).unwrap().is_empty());
    assert_eq!(store.members().count(), 2);
    let before = facts.clone();
    assert!(facts
        .try_apply_updates(&[updates[1].clone(), updates[0].clone(), updates[0].clone()])
        .is_err());
    assert_eq!(facts, before);
    let mut allow = deny;
    allow.rule_action = FirewallRuleAction::Allow;
    assert!(facts
        .try_apply_updates(&[FactUpdate::InsertFirewallDeny(allow)])
        .is_err());
    assert_eq!(facts, before);
    assert_eq!(store.apply(&batch).unwrap().len(), 2);
    assert!(store.apply(&batch).is_err());
}

#[test]
fn cli_rejects_missing_deny_before_publishing() {
    let p = std::env::temp_dir().join(format!("missing-deny-{}.facts", std::process::id()));
    std::fs::write(&p, "remove(firewallDeny(internet,web01,https)).").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_attack-graph"))
        .args([
            "--scenario",
            "examples/scenarios/simple_enterprise.facts",
            "--update",
        ])
        .arg(&p)
        .output()
        .unwrap();
    std::fs::remove_file(p).unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing occurrence"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("goalReached"));
}
