use dynamic_attack_graphs::*;

pub fn golden() -> (BaseFacts, Vec<Vec<FactUpdate>>) {
    let v = |id| VulnerabilityRecord::new("a", id, "s", PrivilegeLevel::Root);
    let start = AttackerStartingPosition::new("e", "z", PrivilegeLevel::User);
    let deny = FirewallRuleRecord::create_deny_rule("z", "a", "s");
    let b = BaseFacts {
        vulnerabilities: vec![v("v1"), v("v2")],
        network_access: vec![NetworkAccessRule::new("z", "a", "s")],
        attacker_positions: vec![start.clone()],
        attacker_goals: vec![AttackerTargetGoal::new("e", "a")],
        ..Default::default()
    };
    use FactUpdate::*;
    (
        b,
        vec![
            vec![RemoveVulnerability(v("v1"))],
            vec![RemoveVulnerability(v("v2")), InsertVulnerability(v("v3"))],
            vec![InsertNetworkAccess(NetworkAccessRule::new("a", "a", "s"))],
            vec![InsertFirewallDeny(deny.clone())],
            vec![RemoveFirewallDeny(deny)],
            vec![RemoveAttackerPosition(start)],
        ],
    )
}
