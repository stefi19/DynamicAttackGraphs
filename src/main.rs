// Main entry point for the attack graph demonstration
// Shows how the attack graph updates incrementally when facts change

use std::path::PathBuf;
use std::process;
use std::time::Instant;

use clap::Parser;
use differential_dataflow::input::{Input, InputSession};
use dynamic_attack_graphs::{
    build_attack_graph, build_attack_graph_with_local_vulnerabilities, parse_facts_file,
    parse_update_file, AttackerStartingPosition, AttackerTargetGoal, FirewallRuleRecord, InputFact,
    InputScenario, InputUpdate, LocalVulnerabilityRecord, NetworkAccessRule, PrivilegeLevel,
    VulnerabilityRecord,
};
use timely::dataflow::operators::probe::Handle;

#[derive(Debug, Parser)]
#[command(
    name = "attack-graph",
    about = "Dynamic attack graph computation with Differential Dataflow"
)]
struct Cli {
    /// Load base facts from a MulVAL-like .facts scenario file.
    #[arg(long)]
    scenario: Option<PathBuf>,

    /// Apply update facts after the scenario has been loaded.
    #[arg(long)]
    update: Option<PathBuf>,

    /// Explain a derived fact. Reserved for future work.
    #[arg(long)]
    explain: Option<String>,

    /// Export the computed graph as Graphviz DOT. Reserved for future work.
    #[arg(long)]
    export_dot: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();

    if cli.scenario.is_some() {
        if let Err(error) = run_fact_file_scenario(&cli) {
            eprintln!("error: {error}");
            process::exit(1);
        }
        return;
    }

    run_hardcoded_demo();
}

fn run_fact_file_scenario(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let scenario_path = cli
        .scenario
        .as_ref()
        .expect("scenario path should exist when scenario mode is selected");
    let scenario = parse_facts_file(scenario_path)?;
    let updates = match &cli.update {
        Some(path) => parse_update_file(path)?,
        None => Vec::new(),
    };

    let mut store = dynamic_attack_graphs::BaseStore::from_snapshot(&scenario.into());
    let mut scenario = InputScenario::default();
    for key in store.members() {
        scenario.push_fact(key.clone());
    }
    let updates = store.apply(&updates)?;
    if let Some(fact) = &cli.explain {
        println!("--explain is not implemented yet; requested fact: {fact}");
    }
    if let Some(path) = &cli.export_dot {
        println!(
            "--export-dot is not implemented yet; requested path: {}",
            path.display()
        );
    }
    println!("========================================================================");
    println!("     Dynamic Attack Graphs using Differential Dataflow");
    println!("                    Scenario File Mode");
    println!("========================================================================");
    println!("Scenario: {}", scenario_path.display());
    println!(
        "Loaded {} remote vulnerabilities, {} local vulnerabilities, {} network edges, {} firewall rules, {} attacker positions, {} goals",
        scenario.vulnerabilities.len(),
        scenario.local_vulnerabilities.len(),
        scenario.network_access.len(),
        scenario.firewall_rules.len(),
        scenario.attacker_positions.len(),
        scenario.attacker_goals.len()
    );
    if let Some(path) = &cli.update {
        println!("Update: {} ({} changes)", path.display(), updates.len());
    }
    println!("------------------------------------------------------------------------");
    println!("DERIVED FACTS");
    println!("------------------------------------------------------------------------");

    timely::execute_directly(move |worker| {
        let mut computation_probe = Handle::new();

        let (
            mut vulnerability_input,
            mut local_vulnerability_input,
            mut network_access_input,
            mut firewall_rules_input,
            mut attacker_position_input,
            mut attacker_goal_input,
        ) = worker.dataflow::<usize, _, _>(|scope| {
            let (vuln_handle, vulnerability_collection) =
                scope.new_collection::<VulnerabilityRecord, isize>();
            let (local_vuln_handle, local_vulnerability_collection) =
                scope.new_collection::<LocalVulnerabilityRecord, isize>();
            let (network_handle, network_access_collection) =
                scope.new_collection::<NetworkAccessRule, isize>();
            let (firewall_handle, firewall_rules_collection) =
                scope.new_collection::<FirewallRuleRecord, isize>();
            let (position_handle, attacker_positions_collection) =
                scope.new_collection::<AttackerStartingPosition, isize>();
            let (goal_handle, attacker_goals_collection) =
                scope.new_collection::<AttackerTargetGoal, isize>();

            let (code_execution_results, machine_ownership_results, goal_reached_results) =
                build_attack_graph_with_local_vulnerabilities(
                    &vulnerability_collection,
                    &local_vulnerability_collection,
                    &network_access_collection,
                    &firewall_rules_collection,
                    &attacker_positions_collection,
                    &attacker_goals_collection,
                );

            code_execution_results
                .inspect(|(data, timestamp, difference)| {
                    let change_type = if *difference > 0 { "+" } else { "-" };
                    println!("  [t={}] {} {}", timestamp, change_type, data);
                })
                .probe_with(&mut computation_probe);

            machine_ownership_results
                .inspect(|(data, timestamp, difference)| {
                    let change_type = if *difference > 0 { "+" } else { "-" };
                    println!("  [t={}] {} {}", timestamp, change_type, data);
                })
                .probe_with(&mut computation_probe);

            goal_reached_results
                .inspect(|(data, timestamp, difference)| {
                    let change_type = if *difference > 0 { "+" } else { "-" };
                    println!(
                        "  [t={}] {} {} (TARGET COMPROMISED)",
                        timestamp, change_type, data
                    );
                })
                .probe_with(&mut computation_probe);

            (
                vuln_handle,
                local_vuln_handle,
                network_handle,
                firewall_handle,
                position_handle,
                goal_handle,
            )
        });

        let computation_start_time = Instant::now();
        insert_scenario_facts(
            &scenario,
            &mut vulnerability_input,
            &mut local_vulnerability_input,
            &mut network_access_input,
            &mut firewall_rules_input,
            &mut attacker_position_input,
            &mut attacker_goal_input,
        );
        advance_all_inputs(
            1,
            &mut vulnerability_input,
            &mut local_vulnerability_input,
            &mut network_access_input,
            &mut firewall_rules_input,
            &mut attacker_position_input,
            &mut attacker_goal_input,
        );

        while computation_probe.less_than(&1) {
            worker.step();
        }

        println!("------------------------------------------------------------------------");
        println!(
            "Initial scenario computation completed in {:?}",
            computation_start_time.elapsed()
        );

        if !updates.is_empty() {
            println!("------------------------------------------------------------------------");
            println!("APPLYING UPDATE FACTS");
            println!("------------------------------------------------------------------------");

            let update_start_time = Instant::now();
            apply_updates(
                &updates,
                &mut vulnerability_input,
                &mut local_vulnerability_input,
                &mut network_access_input,
                &mut firewall_rules_input,
                &mut attacker_position_input,
                &mut attacker_goal_input,
            );
            advance_all_inputs(
                2,
                &mut vulnerability_input,
                &mut local_vulnerability_input,
                &mut network_access_input,
                &mut firewall_rules_input,
                &mut attacker_position_input,
                &mut attacker_goal_input,
            );

            while computation_probe.less_than(&2) {
                worker.step();
            }

            println!("------------------------------------------------------------------------");
            println!(
                "Incremental update completed in {:?}",
                update_start_time.elapsed()
            );
        }
    });

    Ok(())
}

fn insert_scenario_facts(
    scenario: &InputScenario,
    vulnerability_input: &mut InputSession<usize, VulnerabilityRecord, isize>,
    local_vulnerability_input: &mut InputSession<usize, LocalVulnerabilityRecord, isize>,
    network_access_input: &mut InputSession<usize, NetworkAccessRule, isize>,
    firewall_rules_input: &mut InputSession<usize, FirewallRuleRecord, isize>,
    attacker_position_input: &mut InputSession<usize, AttackerStartingPosition, isize>,
    attacker_goal_input: &mut InputSession<usize, AttackerTargetGoal, isize>,
) {
    for vulnerability in &scenario.vulnerabilities {
        vulnerability_input.insert(vulnerability.clone());
    }
    for vulnerability in &scenario.local_vulnerabilities {
        local_vulnerability_input.insert(vulnerability.clone());
    }
    for access in &scenario.network_access {
        network_access_input.insert(access.clone());
    }
    for rule in &scenario.firewall_rules {
        firewall_rules_input.insert(rule.clone());
    }
    for position in &scenario.attacker_positions {
        attacker_position_input.insert(position.clone());
    }
    for goal in &scenario.attacker_goals {
        attacker_goal_input.insert(goal.clone());
    }
}

fn apply_updates(
    updates: &[InputUpdate],
    vulnerability_input: &mut InputSession<usize, VulnerabilityRecord, isize>,
    local_vulnerability_input: &mut InputSession<usize, LocalVulnerabilityRecord, isize>,
    network_access_input: &mut InputSession<usize, NetworkAccessRule, isize>,
    firewall_rules_input: &mut InputSession<usize, FirewallRuleRecord, isize>,
    attacker_position_input: &mut InputSession<usize, AttackerStartingPosition, isize>,
    attacker_goal_input: &mut InputSession<usize, AttackerTargetGoal, isize>,
) {
    for update in updates {
        match update {
            InputUpdate::Insert(fact) => apply_fact_insert(
                fact,
                vulnerability_input,
                local_vulnerability_input,
                network_access_input,
                firewall_rules_input,
                attacker_position_input,
                attacker_goal_input,
            ),
            InputUpdate::Remove(fact) => apply_fact_remove(
                fact,
                vulnerability_input,
                local_vulnerability_input,
                network_access_input,
                firewall_rules_input,
                attacker_position_input,
                attacker_goal_input,
            ),
        }
    }
}

fn apply_fact_insert(
    fact: &InputFact,
    vulnerability_input: &mut InputSession<usize, VulnerabilityRecord, isize>,
    local_vulnerability_input: &mut InputSession<usize, LocalVulnerabilityRecord, isize>,
    network_access_input: &mut InputSession<usize, NetworkAccessRule, isize>,
    firewall_rules_input: &mut InputSession<usize, FirewallRuleRecord, isize>,
    attacker_position_input: &mut InputSession<usize, AttackerStartingPosition, isize>,
    attacker_goal_input: &mut InputSession<usize, AttackerTargetGoal, isize>,
) {
    match fact {
        InputFact::VulExists(vulnerability) => vulnerability_input.insert(vulnerability.clone()),
        InputFact::LocalVulExists(vulnerability) => {
            local_vulnerability_input.insert(vulnerability.clone())
        }
        InputFact::Hacl(access) => network_access_input.insert(access.clone()),
        InputFact::FirewallDeny(rule) => firewall_rules_input.insert(rule.clone()),
        InputFact::AttackerLocated(position) => attacker_position_input.insert(position.clone()),
        InputFact::AttackGoal(goal) => attacker_goal_input.insert(goal.clone()),
    }
}

fn apply_fact_remove(
    fact: &InputFact,
    vulnerability_input: &mut InputSession<usize, VulnerabilityRecord, isize>,
    local_vulnerability_input: &mut InputSession<usize, LocalVulnerabilityRecord, isize>,
    network_access_input: &mut InputSession<usize, NetworkAccessRule, isize>,
    firewall_rules_input: &mut InputSession<usize, FirewallRuleRecord, isize>,
    attacker_position_input: &mut InputSession<usize, AttackerStartingPosition, isize>,
    attacker_goal_input: &mut InputSession<usize, AttackerTargetGoal, isize>,
) {
    match fact {
        InputFact::VulExists(vulnerability) => vulnerability_input.remove(vulnerability.clone()),
        InputFact::LocalVulExists(vulnerability) => {
            local_vulnerability_input.remove(vulnerability.clone())
        }
        InputFact::Hacl(access) => network_access_input.remove(access.clone()),
        InputFact::FirewallDeny(rule) => firewall_rules_input.remove(rule.clone()),
        InputFact::AttackerLocated(position) => attacker_position_input.remove(position.clone()),
        InputFact::AttackGoal(goal) => attacker_goal_input.remove(goal.clone()),
    }
}

fn advance_all_inputs(
    time: usize,
    vulnerability_input: &mut InputSession<usize, VulnerabilityRecord, isize>,
    local_vulnerability_input: &mut InputSession<usize, LocalVulnerabilityRecord, isize>,
    network_access_input: &mut InputSession<usize, NetworkAccessRule, isize>,
    firewall_rules_input: &mut InputSession<usize, FirewallRuleRecord, isize>,
    attacker_position_input: &mut InputSession<usize, AttackerStartingPosition, isize>,
    attacker_goal_input: &mut InputSession<usize, AttackerTargetGoal, isize>,
) {
    vulnerability_input.advance_to(time);
    local_vulnerability_input.advance_to(time);
    network_access_input.advance_to(time);
    firewall_rules_input.advance_to(time);
    attacker_position_input.advance_to(time);
    attacker_goal_input.advance_to(time);

    vulnerability_input.flush();
    local_vulnerability_input.flush();
    network_access_input.flush();
    firewall_rules_input.flush();
    attacker_position_input.flush();
    attacker_goal_input.flush();
}

fn run_hardcoded_demo() {
    println!("========================================================================");
    println!("     Dynamic Attack Graphs using Differential Dataflow");
    println!("                    Proof of Concept");
    println!("========================================================================");
    println!();

    // Run the timely dataflow computation
    timely::execute_from_args(std::env::args(), |worker| {
        let worker_index = worker.index();

        // Only the first worker prints output
        let is_main_worker = worker_index == 0;

        // Probe to track when computation is complete
        let mut computation_probe = Handle::new();

        // Create input handles for each type of fact
        let (
            mut vulnerability_input,
            mut network_access_input,
            mut firewall_rules_input,
            mut attacker_position_input,
            mut attacker_goal_input,
        ) = worker.dataflow::<usize, _, _>(|scope| {
            // Create input collections for each fact type
            let (vuln_handle, vulnerability_collection) =
                scope.new_collection::<VulnerabilityRecord, isize>();
            let (network_handle, network_access_collection) =
                scope.new_collection::<NetworkAccessRule, isize>();
            let (firewall_handle, firewall_rules_collection) =
                scope.new_collection::<FirewallRuleRecord, isize>();
            let (position_handle, attacker_positions_collection) =
                scope.new_collection::<AttackerStartingPosition, isize>();
            let (goal_handle, attacker_goals_collection) =
                scope.new_collection::<AttackerTargetGoal, isize>();

            // Build the attack graph using our rules
            let (code_execution_results, machine_ownership_results, goal_reached_results) =
                build_attack_graph(
                    &vulnerability_collection,
                    &network_access_collection,
                    &firewall_rules_collection,
                    &attacker_positions_collection,
                    &attacker_goals_collection,
                );

            // Print changes to code execution facts
            code_execution_results
                .inspect(move |change| {
                    if is_main_worker {
                        let (data, timestamp, difference) = change;
                        let change_type = if *difference > 0 { "+" } else { "-" };
                        println!("  [t={}] {} {}", timestamp, change_type, data);
                    }
                })
                .probe_with(&mut computation_probe);

            // Print changes to machine ownership facts
            machine_ownership_results
                .inspect(move |change| {
                    if is_main_worker {
                        let (data, timestamp, difference) = change;
                        let change_type = if *difference > 0 { "+" } else { "-" };
                        println!("  [t={}] {} {}", timestamp, change_type, data);
                    }
                })
                .probe_with(&mut computation_probe);

            // Print changes to goal reached facts
            goal_reached_results
                .inspect(move |change| {
                    if is_main_worker {
                        let (data, timestamp, difference) = change;
                        let change_type = if *difference > 0 { "+" } else { "-" };
                        println!(
                            "  [t={}] {} {} (TARGET COMPROMISED)",
                            timestamp, change_type, data
                        );
                    }
                })
                .probe_with(&mut computation_probe);

            (
                vuln_handle,
                network_handle,
                firewall_handle,
                position_handle,
                goal_handle,
            )
        });

        // ----------------------------------------------------------------
        // PHASE 1: Load initial network state (timestamp 0)
        // ----------------------------------------------------------------
        if is_main_worker {
            println!("------------------------------------------------------------------------");
            println!("PHASE 1: Loading initial network state (time=0)");
            println!("------------------------------------------------------------------------");
            println!();
            println!("Network topology:");
            println!("  [Internet] -> [DMZ/web01] -> [Internal/db01] -> [Target/admin01]");
            println!();
        }

        // Define network connections
        let network_topology = vec![
            // From internet to DMZ
            NetworkAccessRule::new("internet", "web01", "http"),
            NetworkAccessRule::new("internet", "web01", "https"),
            // From DMZ to internal network
            NetworkAccessRule::new("web01", "db01", "mysql"),
            NetworkAccessRule::new("web01", "db01", "ssh"),
            // From internal to admin server
            NetworkAccessRule::new("db01", "admin01", "ssh"),
            NetworkAccessRule::new("db01", "admin01", "smb"),
        ];

        // Define vulnerabilities on each host
        let known_vulnerabilities = vec![
            // Web server vulnerabilities
            VulnerabilityRecord::new("web01", "CVE-2024-1234", "http", PrivilegeLevel::User),
            VulnerabilityRecord::new("web01", "CVE-2024-1234", "https", PrivilegeLevel::User),
            // Database server vulnerabilities
            VulnerabilityRecord::new("db01", "CVE-2024-5678", "mysql", PrivilegeLevel::Root),
            VulnerabilityRecord::new("db01", "CVE-2024-9999", "ssh", PrivilegeLevel::User),
            // Admin server vulnerabilities
            VulnerabilityRecord::new("admin01", "CVE-2024-8888", "smb", PrivilegeLevel::Root),
        ];

        // Attacker starts on the internet
        let attacker_starting_positions = vec![AttackerStartingPosition::new(
            "eve",
            "internet",
            PrivilegeLevel::User,
        )];

        // Attacker wants to compromise admin01
        let attacker_objectives = vec![AttackerTargetGoal::new("eve", "admin01")];

        // Insert all initial facts
        let computation_start_time = Instant::now();

        for network_connection in network_topology {
            network_access_input.insert(network_connection);
        }
        for vulnerability in known_vulnerabilities {
            vulnerability_input.insert(vulnerability);
        }
        for attacker_position in attacker_starting_positions {
            attacker_position_input.insert(attacker_position);
        }
        for objective in attacker_objectives {
            attacker_goal_input.insert(objective);
        }

        // Advance all inputs to timestamp 1 and flush
        vulnerability_input.advance_to(1);
        network_access_input.advance_to(1);
        firewall_rules_input.advance_to(1);
        attacker_position_input.advance_to(1);
        attacker_goal_input.advance_to(1);
        vulnerability_input.flush();
        network_access_input.flush();
        firewall_rules_input.flush();
        attacker_position_input.flush();
        attacker_goal_input.flush();

        // Wait for computation to finish
        while computation_probe.less_than(&1) {
            worker.step();
        }

        if is_main_worker {
            println!();
            println!(
                "  Initial computation completed in {:?}",
                computation_start_time.elapsed()
            );
            println!();
        }

        // ----------------------------------------------------------------
        // PHASE 2: Add a firewall rule (timestamp 1)
        // ----------------------------------------------------------------
        if is_main_worker {
            println!("------------------------------------------------------------------------");
            println!("PHASE 2: Adding firewall rule to block HTTP (time=1)");
            println!("         Rule: DENY internet -> web01 on http");
            println!("------------------------------------------------------------------------");
            println!();
        }

        let update_start_time = Instant::now();

        // Add firewall rule that blocks HTTP access
        firewall_rules_input.insert(FirewallRuleRecord::create_deny_rule(
            "internet", "web01", "http",
        ));

        // Advance to next timestamp
        vulnerability_input.advance_to(2);
        network_access_input.advance_to(2);
        firewall_rules_input.advance_to(2);
        attacker_position_input.advance_to(2);
        attacker_goal_input.advance_to(2);
        vulnerability_input.flush();
        network_access_input.flush();
        firewall_rules_input.flush();
        attacker_position_input.flush();
        attacker_goal_input.flush();

        while computation_probe.less_than(&2) {
            worker.step();
        }

        if is_main_worker {
            println!();
            println!(
                "  Incremental update completed in {:?}",
                update_start_time.elapsed()
            );
            println!("  Note: HTTP path removed, but HTTPS path still exists");
            println!();
        }

        // ----------------------------------------------------------------
        // PHASE 3: Patch the vulnerability (timestamp 2)
        // ----------------------------------------------------------------
        if is_main_worker {
            println!("------------------------------------------------------------------------");
            println!("PHASE 3: Patching CVE-2024-1234 on web01 (time=2)");
            println!("         This removes the initial entry point");
            println!("------------------------------------------------------------------------");
            println!();
        }

        let update_start_time = Instant::now();

        // Remove both HTTP and HTTPS vulnerabilities
        vulnerability_input.remove(VulnerabilityRecord::new(
            "web01",
            "CVE-2024-1234",
            "http",
            PrivilegeLevel::User,
        ));
        vulnerability_input.remove(VulnerabilityRecord::new(
            "web01",
            "CVE-2024-1234",
            "https",
            PrivilegeLevel::User,
        ));

        // Advance to next timestamp
        vulnerability_input.advance_to(3);
        network_access_input.advance_to(3);
        firewall_rules_input.advance_to(3);
        attacker_position_input.advance_to(3);
        attacker_goal_input.advance_to(3);
        vulnerability_input.flush();
        network_access_input.flush();
        firewall_rules_input.flush();
        attacker_position_input.flush();
        attacker_goal_input.flush();

        while computation_probe.less_than(&3) {
            worker.step();
        }

        if is_main_worker {
            println!();
            println!(
                "  Incremental update completed in {:?}",
                update_start_time.elapsed()
            );
            println!("  Target is now protected - all attack paths removed");
            println!();
        }

        // ----------------------------------------------------------------
        // PHASE 4: New vulnerability discovered (timestamp 3)
        // ----------------------------------------------------------------
        if is_main_worker {
            println!("------------------------------------------------------------------------");
            println!("PHASE 4: New CVE discovered - CVE-2024-0DAY on web01 (time=3)");
            println!("         HTTPS service is vulnerable again");
            println!("------------------------------------------------------------------------");
            println!();
        }

        let update_start_time = Instant::now();

        // Add new vulnerability
        vulnerability_input.insert(VulnerabilityRecord::new(
            "web01",
            "CVE-2024-0DAY",
            "https",
            PrivilegeLevel::User,
        ));

        // Advance to next timestamp
        vulnerability_input.advance_to(4);
        network_access_input.advance_to(4);
        firewall_rules_input.advance_to(4);
        attacker_position_input.advance_to(4);
        attacker_goal_input.advance_to(4);
        vulnerability_input.flush();
        network_access_input.flush();
        firewall_rules_input.flush();
        attacker_position_input.flush();
        attacker_goal_input.flush();

        while computation_probe.less_than(&4) {
            worker.step();
        }

        if is_main_worker {
            println!();
            println!(
                "  Incremental update completed in {:?}",
                update_start_time.elapsed()
            );
            println!("  Warning: Attack paths restored via new vulnerability");
            println!();
        }

        // ----------------------------------------------------------------
        // Summary
        // ----------------------------------------------------------------
        if is_main_worker {
            println!("------------------------------------------------------------------------");
            println!("SUMMARY");
            println!("------------------------------------------------------------------------");
            println!();
            println!("This demonstration showed:");
            println!("  1. Initial attack graph computation from base facts");
            println!("  2. Incremental update when firewall rule added");
            println!("  3. Incremental update when vulnerability patched");
            println!("  4. Incremental update when new vulnerability discovered");
            println!();
            println!("Key observations:");
            println!("  - Updates only affected relevant derived facts");
            println!("  - No full recomputation was performed");
            println!("  - Changes propagated correctly through the graph");
            println!();
            println!("This demonstrates the power of differential dataflow for attack graphs.");
        }
    })
    .expect("Computation failed");
}
