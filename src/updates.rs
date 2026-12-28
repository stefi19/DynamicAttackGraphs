//! Ordered occurrence updates. Only net membership transitions reach DD.
use crate::{BaseFacts, FactUpdate, FirewallRuleAction, InputFact, InputScenario, InputUpdate};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateError {
    pub index: usize,
    pub reason: &'static str,
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "update {}: {}", self.index + 1, self.reason)
    }
}
impl std::error::Error for UpdateError {}

impl From<FactUpdate> for InputUpdate {
    fn from(update: FactUpdate) -> Self {
        use FactUpdate::*;
        use InputFact::*;
        match update {
            InsertVulnerability(x) => Self::Insert(VulExists(x)),
            RemoveVulnerability(x) => Self::Remove(VulExists(x)),
            InsertLocalVulnerability(x) => Self::Insert(LocalVulExists(x)),
            RemoveLocalVulnerability(x) => Self::Remove(LocalVulExists(x)),
            InsertNetworkAccess(x) => Self::Insert(Hacl(x)),
            RemoveNetworkAccess(x) => Self::Remove(Hacl(x)),
            InsertFirewallDeny(x) => Self::Insert(FirewallDeny(x)),
            RemoveFirewallDeny(x) => Self::Remove(FirewallDeny(x)),
            InsertAttackerPosition(x) => Self::Insert(AttackerLocated(x)),
            RemoveAttackerPosition(x) => Self::Remove(AttackerLocated(x)),
            InsertGoal(x) => Self::Insert(AttackGoal(x)),
            RemoveGoal(x) => Self::Remove(AttackGoal(x)),
        }
    }
}

impl From<InputScenario> for BaseFacts {
    fn from(s: InputScenario) -> Self {
        Self {
            vulnerabilities: s.vulnerabilities,
            local_vulnerabilities: s.local_vulnerabilities,
            network_access: s.network_access,
            firewall_rules: s.firewall_rules,
            attacker_positions: s.attacker_positions,
            attacker_goals: s.attacker_goals,
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct BaseStore {
    counts: BTreeMap<InputFact, usize>,
}

impl BaseStore {
    pub fn from_snapshot(b: &BaseFacts) -> Self {
        use InputFact::*;
        let mut store = Self::default();
        for key in b
            .vulnerabilities
            .iter()
            .cloned()
            .map(VulExists)
            .chain(b.local_vulnerabilities.iter().cloned().map(LocalVulExists))
            .chain(b.network_access.iter().cloned().map(Hacl))
            .chain(
                b.firewall_rules
                    .iter()
                    .filter(|r| r.rule_action == FirewallRuleAction::Deny)
                    .cloned()
                    .map(FirewallDeny),
            )
            .chain(b.attacker_positions.iter().cloned().map(AttackerLocated))
            .chain(b.attacker_goals.iter().cloned().map(AttackGoal))
        {
            *store.counts.entry(key).or_default() += 1;
        }
        store
    }

    pub fn members(&self) -> impl Iterator<Item = &InputFact> {
        self.counts.keys()
    }

    /// The overlay only contains touched keys. Validation errors leave self intact.
    pub fn apply(&mut self, batch: &[InputUpdate]) -> Result<Vec<InputUpdate>, UpdateError> {
        let mut staged = BTreeMap::new();
        for (index, change) in batch.iter().enumerate() {
            let (key, insert) = match change {
                InputUpdate::Insert(k) => (k, true),
                InputUpdate::Remove(k) => (k, false),
            };
            if matches!(key, InputFact::FirewallDeny(r) if r.rule_action != FirewallRuleAction::Deny)
            {
                return Err(UpdateError {
                    index,
                    reason: "expected a deny action",
                });
            }
            let count = staged
                .entry(key)
                .or_insert_with(|| self.counts.get(key).copied().unwrap_or(0));
            *count = if insert {
                count.checked_add(1).ok_or(UpdateError {
                    index,
                    reason: "occurrence overflow",
                })?
            } else {
                count.checked_sub(1).ok_or(UpdateError {
                    index,
                    reason: "missing occurrence",
                })?
            };
        }
        let mut delta = Vec::new();
        for (key, count) in staged {
            if count == 0 {
                if self.counts.remove(key).is_some() {
                    delta.push(InputUpdate::Remove(key.clone()));
                }
            } else if self.counts.insert(key.clone(), count).is_none() {
                delta.push(InputUpdate::Insert(key.clone()));
            }
        }
        Ok(delta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AttackerTargetGoal;
    #[test]
    fn rejects_underflow_without_leaking_a_prefix() {
        let k = InputFact::AttackGoal(AttackerTargetGoal::new("e", "h"));
        let add = InputUpdate::Insert(k.clone());
        let del = InputUpdate::Remove(k);
        let mut store = BaseStore::default();
        assert_eq!(
            store
                .apply(&[add.clone(), del.clone(), del.clone()])
                .unwrap_err()
                .index,
            2
        );
        assert_eq!(store.members().count(), 0);
        assert!(store.apply(&[add.clone(), del.clone()]).unwrap().is_empty());
        assert_eq!(store.apply(&[add.clone(), add.clone()]).unwrap(), vec![add]);
        assert!(store.apply(std::slice::from_ref(&del)).unwrap().is_empty());
        assert_eq!(store.apply(std::slice::from_ref(&del)).unwrap(), vec![del]);
    }
}
