// Provenance explanation demo.
//
// Run with:
//   cargo run --release --example explain_goal
// Then render with:
//   dot -Tpng explanation_goal.dot -o explanation_goal.png

use std::path::Path;

use dynamic_attack_graphs::{
    export_explanation_to_dot, AttackGraphEngine, AttackerStartingPosition, AttackerTargetGoal,
    BaseFacts, DifferentialEngine, Fact, FactUpdate, NetworkAccessRule, PrivilegeLevel,
    VulnerabilityRecord,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=================================================");
    println!("  Goal Explanation Export with Graphviz DOT");
    println!("=================================================\n");

    let vulnerabilities = vec![
        VulnerabilityRecord::new("db01", "CVE-2024-DB", "postgres", PrivilegeLevel::Root),
        VulnerabilityRecord::new("admin01", "CVE-2024-8888", "smb", PrivilegeLevel::Root),
    ];
    let network_access = vec![
        NetworkAccessRule::new("internet", "db01", "postgres"),
        NetworkAccessRule::new("db01", "admin01", "smb"),
    ];
    let firewall_rules = Vec::new();
    let attacker_positions = vec![AttackerStartingPosition::new(
        "eve",
        "internet",
        PrivilegeLevel::User,
    )];
    let attacker_goals = vec![AttackerTargetGoal::new("eve", "admin01")];

    let mut engine = DifferentialEngine::new();
    let patch = FactUpdate::RemoveVulnerability(vulnerabilities[0].clone());
    engine.load_snapshot(BaseFacts {
        vulnerabilities,
        network_access,
        firewall_rules,
        attacker_positions,
        attacker_goals,
        ..Default::default()
    });
    let target = Fact::GoalReached {
        attacker_id: "eve".to_string(),
        target: "admin01".to_string(),
    };
    let explanation = engine
        .graph()
        .unwrap()
        .explain_one(&target)
        .expect("demo scenario should reach admin01");

    println!("{}", explanation);

    let output_path = Path::new("explanation_goal.dot");
    export_explanation_to_dot(&explanation, output_path)?;
    println!("Exported {}", output_path.display());
    println!("Render with: dot -Tpng explanation_goal.dot -o explanation_goal.png");

    engine.commit(&[patch])?;
    let diff = engine.diff_goal(&target).unwrap();
    println!("Goal slice lost {} applications", diff.removed.len());
    std::fs::write("explanation_delta.dot", diff.to_dot())?;
    Ok(())
}
