//! memory—v1: Immutable, version-local match plans; no authority or decision cache.

use super::{verify_version, MemoryV1RuleError, MemoryV1RuleHit, Rule, RuleSetContent};
use crate::memory_v1_db_rows::RuleSetVersionRow;

/// Root-owned proof that a shared DarkStar plan came from a verified row.
#[derive(Debug)]
pub struct PreparedRuleSet(RuleSetContent);
impl PreparedRuleSet {
    pub(crate) fn prepare(row: &RuleSetVersionRow) -> Result<Self, MemoryV1RuleError> {
        verify_version(row)?;
        Ok(Self(RuleSetContent::parse(&row.content_bytes)?))
    }
    pub fn rule_hits<'a>(
        &'a self,
        resource: &'a str,
        action: &'a str,
    ) -> impl Iterator<Item = MemoryV1RuleHit<'a>> + 'a {
        self.0.matching(resource, action).map(MemoryV1RuleHit::from)
    }
    pub(crate) fn registry_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.resource_actions()
    }
}

impl<'a> From<&'a Rule> for MemoryV1RuleHit<'a> {
    // memory—v1: Borrow immutable fields; keep the only field mapping here.
    fn from(rule: &'a Rule) -> Self {
        Self {
            rule_id: &rule.rule_id,
            effect: rule.effect,
            validity: rule.validity.as_ref(),
            owner_scope: rule.owner_scope,
            tenant_scope: rule.tenant_scope,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::MemoryV1RuleSetContent;
    use super::*;
    fn pair(rule: &Rule) -> (&str, &str) {
        (&rule.resource, &rule.action)
    }

    // memory—v1: Compare type predicates, match order and every hit field across
    // both boundaries, including sparse, dense, and missing matches.
    #[test]
    fn ordered_hits_and_registry_pairs_match_reference_at_each_boundary() {
        for count in [0, 1, 8, 8 + 1, 128, 128 + 1, 4096] {
            let rules = (0..count)
                .map(|i| {
                    serde_json::json!({
                        "ruleId": format!("rule-{i}"),
                        "resource": (["document", "report", "record"][i % 3]),
                        "action": (["read", "write"][i % 2]),
                        "effect": (["ALLOW", "DENY"][i / 3 % 2]),
                        "validity": {"from": i, "until": i + 10},
                        "ownerScope": (["self", "all"][i / 2 % 2]),
                        "tenantScope": (["self", "self+descendants"][i / 5 % 2]),
                    })
                })
                .collect::<Vec<_>>();
            let content = MemoryV1RuleSetContent::parse(
                &serde_json::to_vec(&serde_json::json!({"rules": rules})).unwrap(),
            )
            .unwrap();
            let prepared =
                PreparedRuleSet(RuleSetContent::from_rules(content.rules.clone()).unwrap());
            for resource in ["document", "report", "record", "missing"] {
                for action in ["read", "write", "missing"] {
                    assert_eq!(
                        prepared.rule_hits(resource, action).collect::<Vec<_>>(),
                        content.rule_hits(resource, action),
                        "rules={count}"
                    );
                }
            }
            let unique = |pairs: Vec<_>| {
                let mut seen = std::collections::BTreeSet::new();
                pairs
                    .into_iter()
                    .filter(|key| seen.insert(*key))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                unique(prepared.registry_pairs().collect()),
                unique(content.rules.iter().map(pair).collect()),
                "rules={count}"
            );
        }
    }
}
