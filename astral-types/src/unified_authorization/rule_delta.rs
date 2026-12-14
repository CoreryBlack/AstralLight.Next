//! Canonical, scope-bound changes for a single atomic publication.
use super::{AuthorizationId, Rule, RuleSetContent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuleDelta {
    pub tenant: AuthorizationId,
    pub rule_set: AuthorizationId,
    pub revision: u64,
    pub before_generation: u64,
    pub generation: u64,
    pub commitment: [u8; 32],
    pub upserts: Vec<Rule>,
    pub removed: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedRuleDelta {
    pub patch: RuleDelta,
    pub signature: Vec<u8>,
}

impl RuleDelta {
    pub fn difference(before: &RuleSetContent, after: &RuleSetContent) -> (Vec<Rule>, Vec<String>) {
        let mut prior: BTreeMap<_, _> = before
            .rules()
            .iter()
            .map(|r| (r.rule_id.as_str(), r))
            .collect();
        let mut upserts: Vec<_> = after
            .rules()
            .iter()
            .filter(|r| prior.remove(r.rule_id.as_str()) != Some(*r))
            .map(|rule| rule.as_ref().clone())
            .collect();
        upserts.sort_unstable_by(|a, b| a.rule_id.cmp(&b.rule_id));
        (upserts, prior.into_keys().map(str::to_owned).collect())
    }

    pub fn valid(&self) -> bool {
        self.tenant.as_bytes() != &[0; 16]
            && self.rule_set.as_bytes() != &[0; 16]
            && (2..u64::MAX).contains(&self.revision)
            && self.before_generation > 0
            && self.generation > self.before_generation
            && self.generation < u64::MAX
            && self.commitment != [0; 32]
            && RuleSetContent::validate_rules(&self.upserts).is_ok()
            && self.removed.len() <= 4096
            && self.upserts.windows(2).all(|p| p[0].rule_id < p[1].rule_id)
            && self.removed.windows(2).all(|p| p[0] < p[1])
            && self.removed.iter().all(|id| {
                (1..=64).contains(&id.len())
                    && self
                        .upserts
                        .binary_search_by(|r| r.rule_id.cmp(id))
                        .is_err()
            })
    }

    pub fn signing_digest(
        &self,
        database: &[u8; 32],
        batch: AuthorizationId,
        batch_digest: &[u8; 32],
    ) -> Result<[u8; 32], serde_json::Error> {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/governance/rule-delta/1\0");
        hash.update(database);
        hash.update(batch.as_bytes());
        hash.update(batch_digest);
        hash.update(serde_json::to_vec(self)?);
        Ok(hash.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_only_and_noncanonical_deletions_are_distinct() {
        let empty = RuleSetContent::from_rules(vec![]).unwrap();
        let (upserts, removed) = RuleDelta::difference(&empty, &empty);
        let mut patch = RuleDelta {
            tenant: AuthorizationId::from_bytes([1; 16]),
            rule_set: AuthorizationId::from_bytes([2; 16]),
            revision: 2,
            before_generation: 1,
            generation: 3,
            commitment: [1; 32],
            upserts,
            removed,
        };
        assert!(patch.valid());
        patch.removed = vec!["b".into(), "a".into()];
        assert!(!patch.valid());
        patch.removed = vec!["a".into(), "a".into()];
        assert!(!patch.valid());
        patch.removed.clear();
        patch.generation = patch.before_generation;
        assert!(!patch.valid());
    }
}
