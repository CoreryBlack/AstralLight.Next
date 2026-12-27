//! memory—v1: Closed rule content and deterministic version integrity.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

mod prepared;

pub use prepared::PreparedRuleSet;

use crate::memory_v1_db_rows::{
    BindingConfirmationRow, RuleSetChangeConfirmationRow, RuleSetVersionRow,
};

pub use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, OwnerScope, Rule, RuleEffect, TenantScope, ValidityWindow,
};
use astral_types::unified_authorization::{RuleSetContent, RuleSetContentError};

pub fn window_active(from: Option<i64>, until: Option<i64>, at: i64) -> bool {
    ValidityWindow { from, until }.contains(at)
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemoryV1RuleSetContent {
    pub rules: Vec<Rule>,
}

/// memory—v1 §4.4: one type-level hit before window and scope predicates run.
///
/// The formal engine applies the two-level window (entry ∩ binding) and the
/// two-layer scope (entry ∩ binding) with request context; this type only
/// carries what the content declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryV1RuleHit<'a> {
    pub rule_id: &'a str,
    pub effect: RuleEffect,
    pub validity: Option<&'a ValidityWindow>,
    pub owner_scope: OwnerScope,
    pub tenant_scope: TenantScope,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MemoryV1RuleError {
    #[error("rule-set version fields must be non-empty")]
    EmptyField,
    #[error("rule-set version hash input does not match canonical fields")]
    HashInputMismatch,
    #[error("rule-set version hash does not match canonical fields")]
    HashMismatch,
    #[error("rule-set content is invalid: {0}")]
    InvalidContent(String),
    #[error("rule-set contains too many rules")]
    TooManyRules,
    #[error("rule-set rule field is invalid")]
    InvalidRule,
    #[error("rule-set rule identifiers are not unique within the version")]
    DuplicateRuleId,
    #[error("rule-set validity window is invalid")]
    InvalidValidity,
}

impl From<RuleSetContentError> for MemoryV1RuleError {
    fn from(error: RuleSetContentError) -> Self {
        match error {
            RuleSetContentError::InvalidContent(reason) => {
                MemoryV1RuleError::InvalidContent(reason)
            }
            RuleSetContentError::TooManyRules => MemoryV1RuleError::TooManyRules,
            RuleSetContentError::InvalidRule => MemoryV1RuleError::InvalidRule,
            RuleSetContentError::DuplicateRuleId => MemoryV1RuleError::DuplicateRuleId,
            RuleSetContentError::InvalidValidity => MemoryV1RuleError::InvalidValidity,
            other => MemoryV1RuleError::InvalidContent(other.to_string()),
        }
    }
}

impl MemoryV1RuleSetContent {
    /// Parse and validate the closed memory—v1 rule grammar.
    ///
    /// §4.4: validates rule identifier uniqueness and window ordering; absent
    /// scopes default to the strictest form and absent windows stay open.
    pub fn parse(bytes: &[u8]) -> Result<Self, MemoryV1RuleError> {
        let rules = RuleSetContent::parse_entries(bytes)?;
        Ok(Self { rules })
    }

    /// memory—v1 §4.8: every type-level hit, without window or scope applied.
    pub fn rule_hits(&self, resource: &str, action: &str) -> Vec<MemoryV1RuleHit<'_>> {
        self.rules
            .iter()
            .filter(|rule| rule.resource == resource && rule.action == action)
            .map(|rule| MemoryV1RuleHit {
                rule_id: rule.rule_id.as_str(),
                effect: rule.effect,
                validity: rule.validity.as_ref(),
                owner_scope: rule.owner_scope,
                tenant_scope: rule.tenant_scope,
            })
            .collect()
    }
}

/// Validate the version's canonical hash and parse its rule content.
pub fn parse_version(
    version: &RuleSetVersionRow,
) -> Result<MemoryV1RuleSetContent, MemoryV1RuleError> {
    verify_version(version)?;
    MemoryV1RuleSetContent::parse(&version.content_bytes)
}

fn verify_version(version: &RuleSetVersionRow) -> Result<(), MemoryV1RuleError> {
    if version.version_bytes.is_empty()
        || version.content_bytes.is_empty()
        || version.timestamp_bytes.is_empty()
    {
        return Err(MemoryV1RuleError::EmptyField);
    }
    let canonical = canonical_rule_set_version_bytes(
        &version.version_bytes,
        &version.content_bytes,
        &version.timestamp_bytes,
    );
    if version.hash_input_bytes != canonical {
        return Err(MemoryV1RuleError::HashInputMismatch);
    }
    let digest: [u8; 32] = Sha256::digest(&canonical).into();
    if version.hash_bytes.as_slice() != digest {
        return Err(MemoryV1RuleError::HashMismatch);
    }
    Ok(())
}

// memory—v1 §4.11/N-16 (B-3.8): structural validation of a binding's
// confirmation row is independent of the selected rule-set version. This
// check does not prove confirmer authority or scope coverage; the evaluator must
// require those separately. Version freshness is carried by the rule-set change
// confirmation.
pub fn binding_confirmation_valid(
    confirmation: &BindingConfirmationRow,
    binding_id: [u8; 16],
    rule_set_id: [u8; 16],
) -> bool {
    confirmation.binding_id == binding_id
        && confirmation.rule_set_id == rule_set_id
        && confirmation.confirmer_user_id != [0; 16]
        && !confirmation.scope_bytes.is_empty()
        && !confirmation.operation_id.is_empty()
        && !confirmation.confirmed_at_bytes.is_empty()
}

pub use astral_types::unified_authorization::BindingConfirmationState;

/// memory—v1 §4.11/§4.12: Classify an unordered set without allowing a valid
/// confirmation to conceal an invalid active row or another active confirmation.
/// Revoked historical rows do not grant authority; an incomplete tombstone is
/// always invalid.
pub fn classify_binding_confirmations<'a>(
    confirmations: impl IntoIterator<Item = &'a BindingConfirmationRow>,
    binding_id: [u8; 16],
    rule_set_id: [u8; 16],
) -> BindingConfirmationState {
    let mut valid = false;
    let mut active = false;
    for confirmation in confirmations {
        if confirmation.revoked_at.is_some() != confirmation.revoked_by.is_some() {
            return BindingConfirmationState::Invalid;
        }
        let structurally_valid = binding_confirmation_valid(confirmation, binding_id, rule_set_id);
        if confirmation.revoked_at.is_none() {
            if !structurally_valid || active {
                return BindingConfirmationState::Invalid;
            }
            active = true;
        }
        valid |= structurally_valid;
    }
    if active {
        BindingConfirmationState::Active
    } else if valid {
        BindingConfirmationState::Withdrawn
    } else {
        BindingConfirmationState::Invalid
    }
}

pub use astral_types::unified_authorization::RuleSetChangeConfirmationState as ChangeConfirmationState;

/// memory—v1 §4.11/§4.12/§4.13: Classify change confirmations against the
/// explicit current-version pointer.
///
/// Multiple valid active confirmations for one version are permitted as
/// traceability records. The classifier is deliberately not an `any(valid)`
/// reduction: a malformed active row for the same current version makes the
/// whole current-version evidence invalid, even when another row is valid.
/// Complete revoked rows are historical tombstones and never grant freshness;
/// rows for an older version are ignored for current-version qualification.
/// A half tombstone is structural corruption regardless of version.
pub fn classify_change_confirmations<'a>(
    confirmations: impl IntoIterator<Item = &'a RuleSetChangeConfirmationRow>,
    rule_set_id: [u8; 16],
    version: &[u8],
) -> ChangeConfirmationState {
    if version.is_empty() {
        return ChangeConfirmationState::Invalid;
    }
    let mut current_seen = false;
    let mut current_active = false;

    for confirmation in confirmations {
        if confirmation.revoked_at.is_some() != confirmation.revoked_by.is_some() {
            return ChangeConfirmationState::Invalid;
        }
        if confirmation.rule_set_id != rule_set_id {
            return ChangeConfirmationState::Invalid;
        }
        if confirmation.version_bytes != version {
            continue;
        }
        current_seen = true;
        if confirmation.revoked_at.is_some() {
            continue;
        }
        if !change_confirmation_valid(confirmation, rule_set_id, version) {
            return ChangeConfirmationState::Invalid;
        }
        current_active = true;
    }

    if current_active {
        ChangeConfirmationState::Active
    } else if current_seen {
        ChangeConfirmationState::Withdrawn
    } else {
        ChangeConfirmationState::Missing
    }
}

// memory—v1 §4.11/§4.5 (N-16/B-3.8): the CURRENT version is servable only with
// a non-revoked change confirmation for exactly that version (版本新鲜度不变式:
// 首版与每次发布同事务确认).
pub fn change_confirmation_valid(
    confirmation: &RuleSetChangeConfirmationRow,
    rule_set_id: [u8; 16],
    version: &[u8],
) -> bool {
    confirmation.rule_set_id == rule_set_id
        && confirmation.version_bytes == version
        && confirmation.confirmer_user_id != [0; 16]
        && !confirmation.affected_scope_bytes.is_empty()
        && !confirmation.operation_id.is_empty()
        && !confirmation.confirmed_at_bytes.is_empty()
}

/// memory—v1 §4.4: the version digest over the canonical encoding — the exact
/// computation a conforming writer performs when registering a version.
pub fn version_digest(canonical_input: &[u8]) -> Vec<u8> {
    Sha256::digest(canonical_input).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(content: &[u8]) -> RuleSetVersionRow {
        let version = vec![1];
        let timestamp = vec![2];
        let input = canonical_rule_set_version_bytes(&version, content, &timestamp);
        RuleSetVersionRow {
            rule_set_id: [3; 16],
            version_bytes: version,
            content_bytes: content.to_vec(),
            timestamp_bytes: timestamp,
            hash_input_bytes: input.clone(),
            hash_bytes: Sha256::digest(input).to_vec(),
        }
    }

    #[test]
    fn binding_confirmation_requires_exact_binding_and_rule_set() {
        let confirmation = BindingConfirmationRow {
            confirmation_id: [1; 16],
            binding_id: [2; 16],
            rule_set_id: [3; 16],
            version_bytes: b"v1".to_vec(),
            confirmer_user_id: [4; 16],
            scope_bytes: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at_bytes: b"time".to_vec(),
            revoked_at: None,
            revoked_by: None,
        };
        assert!(!binding_confirmation_valid(&confirmation, [5; 16], [3; 16]));
        assert!(!binding_confirmation_valid(&confirmation, [2; 16], [5; 16]));
        assert!(binding_confirmation_valid(&confirmation, [2; 16], [3; 16]));
    }

    #[test]
    // memory—v1 §4.11/§4.12: Set classification is unordered and cannot
    // confuse corrupt active rows, missing evidence, and historical withdrawals.
    fn binding_confirmation_set_classification() {
        let valid = BindingConfirmationRow {
            confirmation_id: [1; 16],
            binding_id: [2; 16],
            rule_set_id: [3; 16],
            version_bytes: b"v1".to_vec(),
            confirmer_user_id: [4; 16],
            scope_bytes: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at_bytes: b"time".to_vec(),
            revoked_at: None,
            revoked_by: None,
        };
        let mut second_active = valid.clone();
        second_active.confirmation_id = [5; 16];
        let mut revoked = valid.clone();
        revoked.revoked_at = Some(100);
        revoked.revoked_by = Some([4; 16]);
        let mut invalid = valid.clone();
        invalid.scope_bytes.clear();
        let mut invalid_revoked = revoked.clone();
        invalid_revoked.scope_bytes.clear();
        let mut incomplete_tombstone = valid.clone();
        incomplete_tombstone.revoked_at = Some(100);

        for (rows, expected) in [
            (vec![], BindingConfirmationState::Invalid),
            (vec![&invalid], BindingConfirmationState::Invalid),
            (vec![&invalid_revoked], BindingConfirmationState::Invalid),
            (vec![&valid], BindingConfirmationState::Active),
            (vec![&revoked], BindingConfirmationState::Withdrawn),
            (
                vec![&revoked, &invalid_revoked],
                BindingConfirmationState::Withdrawn,
            ),
            (vec![&revoked, &valid], BindingConfirmationState::Active),
            (
                vec![&valid, &second_active],
                BindingConfirmationState::Invalid,
            ),
            (
                vec![&revoked, &valid, &second_active],
                BindingConfirmationState::Invalid,
            ),
            (vec![&valid, &invalid], BindingConfirmationState::Invalid),
            (vec![&revoked, &invalid], BindingConfirmationState::Invalid),
            (
                vec![&valid, &incomplete_tombstone],
                BindingConfirmationState::Invalid,
            ),
        ] {
            assert_eq!(
                classify_binding_confirmations(rows.iter().copied(), [2; 16], [3; 16]),
                expected
            );
            assert_eq!(
                classify_binding_confirmations(rows.iter().rev().copied(), [2; 16], [3; 16]),
                expected
            );
        }
    }

    #[test]
    // memory—v1 §4.11–§4.13: current-version change evidence must classify
    // the whole set; a valid row cannot conceal corrupt active evidence.
    fn change_confirmation_set_classification_distinguishes_current_and_history() {
        let valid = RuleSetChangeConfirmationRow {
            confirmation_id: [1; 16],
            rule_set_id: [3; 16],
            version_bytes: b"v2".to_vec(),
            confirmer_user_id: [4; 16],
            affected_scope_bytes: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at_bytes: b"time".to_vec(),
            revoked_at: None,
            revoked_by: None,
        };
        let mut second_valid = valid.clone();
        second_valid.confirmation_id = [2; 16];
        let mut historical = valid.clone();
        historical.confirmation_id = [3; 16];
        historical.version_bytes = b"v1".to_vec();
        let mut revoked = valid.clone();
        revoked.confirmation_id = [4; 16];
        revoked.revoked_at = Some(100);
        revoked.revoked_by = Some([5; 16]);
        let mut malformed = valid.clone();
        malformed.confirmation_id = [5; 16];
        malformed.affected_scope_bytes.clear();
        let mut half_tombstone = valid.clone();
        half_tombstone.confirmation_id = [6; 16];
        half_tombstone.revoked_at = Some(100);

        let classify = |rows: &[RuleSetChangeConfirmationRow]| {
            classify_change_confirmations(rows.iter(), [3; 16], b"v2")
        };
        assert_eq!(classify(&[]), ChangeConfirmationState::Missing);
        assert_eq!(
            classify(&[historical.clone()]),
            ChangeConfirmationState::Missing
        );
        assert_eq!(
            classify(&[revoked.clone()]),
            ChangeConfirmationState::Withdrawn
        );
        assert_eq!(
            classify(std::slice::from_ref(&valid)),
            ChangeConfirmationState::Active
        );
        assert_eq!(
            classify(&[valid.clone(), second_valid.clone()]),
            ChangeConfirmationState::Active
        );
        assert_eq!(
            classify(&[valid.clone(), malformed.clone()]),
            ChangeConfirmationState::Invalid
        );
        assert_eq!(
            classify(&[revoked.clone(), valid.clone()]),
            ChangeConfirmationState::Active
        );
        assert_eq!(
            classify(&[valid.clone(), half_tombstone.clone()]),
            ChangeConfirmationState::Invalid
        );

        let mut wrong_set = historical.clone();
        wrong_set.rule_set_id = [9; 16];
        assert_eq!(classify(&[wrong_set]), ChangeConfirmationState::Invalid);

        assert_eq!(
            classify_change_confirmations([&valid], [3; 16], b""),
            ChangeConfirmationState::Invalid
        );

        // Classification is independent of candidate row order.
        let reversed = [second_valid.clone(), malformed.clone()];
        assert_eq!(classify(&reversed), ChangeConfirmationState::Invalid);
        assert_eq!(
            classify_change_confirmations(reversed.iter().rev(), [3; 16], b"v2"),
            ChangeConfirmationState::Invalid
        );
    }

    #[test]
    fn validates_hash_and_exposes_matching_effect() {
        let allow = br#"{"rules":[{"ruleId":"R1","resource":"platform_tenant","action":"create","effect":"ALLOW"}]}"#;
        let parsed = MemoryV1RuleSetContent::parse(allow).unwrap();
        assert_eq!(
            parsed.rule_hits("platform_tenant", "create")[0].effect,
            RuleEffect::Allow
        );
        assert!(parse_version(&version(allow)).is_ok());
    }

    // memory—v1 §4.4: absent validity is open; absent scope is strictest.
    #[test]
    fn absent_validity_and_scope_default_strict() {
        let content = MemoryV1RuleSetContent::parse(
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW"}]}"#,
        )
        .unwrap();
        let hits = content.rule_hits("r", "read");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "R1");
        assert_eq!(hits[0].validity, None);
        assert_eq!(hits[0].owner_scope, OwnerScope::SelfUser);
        assert_eq!(hits[0].tenant_scope, TenantScope::SelfTenant);
        assert!(hits[0].validity.is_none_or(|v| v.contains(0)));
        assert!(hits[0].validity.is_none_or(|v| v.contains(i64::MAX)));
    }

    // memory—v1 §4.4: window boundaries are from-inclusive and until-exclusive.
    #[test]
    fn window_boundaries_are_from_inclusive_until_exclusive() {
        let content = MemoryV1RuleSetContent::parse(
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW","validity":{"from":10,"until":20}}]}"#,
        )
        .unwrap();
        let hits = content.rule_hits("r", "read");
        let validity = hits[0].validity.unwrap();
        assert!(!validity.contains(9));
        assert!(validity.contains(10));
        assert!(validity.contains(19));
        assert!(!validity.contains(20));
    }

    // memory—v1 §4.4: an inverted window fails content parsing.
    #[test]
    fn inverted_window_fails_parsing() {
        let content =
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW","validity":{"from":20,"until":10}}]}"#;
        assert_eq!(
            MemoryV1RuleSetContent::parse(content),
            Err(MemoryV1RuleError::InvalidValidity)
        );
    }

    // memory—v1 §4.4: rule identifiers are required and unique within a version.
    #[test]
    fn rule_ids_are_required_and_unique() {
        let missing = br#"{"rules":[{"resource":"r","action":"read","effect":"ALLOW"}]}"#;
        assert!(matches!(
            MemoryV1RuleSetContent::parse(missing),
            Err(MemoryV1RuleError::InvalidContent(_))
        ));
        let duplicate =
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW"},{"ruleId":"R1","resource":"r","action":"write","effect":"DENY"}]}"#;
        assert_eq!(
            MemoryV1RuleSetContent::parse(duplicate),
            Err(MemoryV1RuleError::DuplicateRuleId)
        );
        let too_long = format!(
            r#"{{"rules":[{{"ruleId":"{}","resource":"r","action":"read","effect":"ALLOW"}}]}}"#,
            "R".repeat(astral_types::unified_authorization::MAX_RULE_ID_BYTES + 1)
        );
        assert_eq!(
            MemoryV1RuleSetContent::parse(too_long.as_bytes()),
            Err(MemoryV1RuleError::InvalidRule)
        );
    }

    // memory—v1 §4.10: declared scopes survive parsing and reach the hits.
    #[test]
    fn declared_scopes_reach_hits() {
        let content = MemoryV1RuleSetContent::parse(
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#,
        )
        .unwrap();
        let hits = content.rule_hits("r", "read");
        assert_eq!(hits[0].owner_scope, OwnerScope::AllUsers);
        assert_eq!(hits[0].tenant_scope, TenantScope::SelfAndDescendants);
    }

    // memory—v1 §4.10: unknown scope values are rejected, never widened.
    #[test]
    fn unknown_scope_values_fail_parsing() {
        let content =
            br#"{"rules":[{"ruleId":"R1","resource":"r","action":"read","effect":"ALLOW","ownerScope":"everyone"}]}"#;
        assert!(MemoryV1RuleSetContent::parse(content).is_err());
    }

    // memory—v1 §4.4: hits stay exhaustive and order-faithful for the engine.
    #[test]
    fn hits_list_every_type_level_match() {
        let content = MemoryV1RuleSetContent::parse(
            br#"{"rules":[
                {"ruleId":"A","resource":"r","action":"read","effect":"ALLOW"},
                {"ruleId":"B","resource":"r","action":"read","effect":"DENY"},
                {"ruleId":"C","resource":"r","action":"write","effect":"ALLOW"}
            ]}"#,
        )
        .unwrap();
        let hits = content.rule_hits("r", "read");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].rule_id, "A");
        assert_eq!(hits[1].rule_id, "B");
    }
}
