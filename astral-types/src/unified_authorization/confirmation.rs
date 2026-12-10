//! Structural classification of confirmation records, never authority proof.

use std::collections::BTreeSet;

use super::{AuthorizationId, BindingConfirmationRecord, Removal, RuleSetChangeConfirmationRecord};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingConfirmationState {
    Active,
    Withdrawn,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSetChangeConfirmationState {
    Active,
    Withdrawn,
    Missing,
    Invalid,
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn valid_field(bytes: &[u8], max: usize) -> bool {
    !bytes.is_empty() && bytes.len() <= max
}

/// Canonical positive Unix seconds encoded as ASCII decimal without leading
/// zeroes. The encoding and value alone do not establish a trusted clock.
pub fn parse_confirmation_time(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 19 || !(b'1'..=b'9').contains(&bytes[0]) {
        return None;
    }
    bytes.iter().try_fold(0i64, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(i64::from(*byte - b'0'))
    })
}

/// Check an observation's timeline, including revoked history. A valid
/// timeline is not proof of the confirmer's identity, approval or authority.
pub fn confirmation_timeline_valid_at(
    confirmed_at: &[u8],
    revocation: Option<Removal>,
    observed_at: i64,
) -> bool {
    let Some(confirmed) = parse_confirmation_time(confirmed_at) else {
        return false;
    };
    observed_at >= confirmed
        && revocation.is_none_or(|removal| {
            removal.is_effective_at(observed_at) && removal.removed_at >= confirmed
        })
}

fn valid_confirmation_history(confirmed_at: &[u8], revocation: Option<Removal>) -> bool {
    parse_confirmation_time(confirmed_at).is_some_and(|confirmed| {
        revocation.is_none_or(|removal| removal.is_valid() && removal.removed_at >= confirmed)
    })
}

/// Classify supplied confirmation rows for a single binding.
///
/// A valid binding confirmation's observed version is historical: a later
/// ruleset version does not require every user to reconfirm. The reader must
/// separately establish completeness, confirmer authority and scope coverage.
pub fn classify_binding_confirmations(
    confirmations: &[BindingConfirmationRecord],
    binding_id: AuthorizationId,
    rule_set_id: AuthorizationId,
    beneficiary_user_id: AuthorizationId,
) -> BindingConfirmationState {
    if !nonzero(binding_id) || !nonzero(rule_set_id) || !nonzero(beneficiary_user_id) {
        return BindingConfirmationState::Invalid;
    }
    let mut ids = BTreeSet::new();
    let mut valid_history = false;
    let mut active = false;

    for confirmation in confirmations {
        if !nonzero(confirmation.confirmation_id)
            || !ids.insert(confirmation.confirmation_id)
            || confirmation.binding_id != binding_id
            || confirmation.rule_set_id != rule_set_id
            || !valid_confirmation_history(&confirmation.confirmed_at, confirmation.revocation)
        {
            return BindingConfirmationState::Invalid;
        }
        let structurally_valid = nonzero(confirmation.confirmer_user_id)
            && confirmation.confirmer_user_id != beneficiary_user_id
            && valid_field(&confirmation.observed_version, 255)
            && valid_field(&confirmation.scope, 64 * 1024)
            && valid_field(&confirmation.operation_id, 255)
            && valid_field(&confirmation.confirmed_at, 255);
        if !structurally_valid {
            return BindingConfirmationState::Invalid;
        }
        if confirmation.revocation.is_none() {
            if active {
                return BindingConfirmationState::Invalid;
            }
            active = true;
        }
        valid_history = true;
    }
    if active {
        BindingConfirmationState::Active
    } else if valid_history {
        BindingConfirmationState::Withdrawn
    } else {
        BindingConfirmationState::Invalid
    }
}

/// Classify change confirmations for the explicit current rule-set version.
///
/// Historical versions cannot confirm the current version. Multiple valid
/// active confirmations are allowed, but one invalid active current-version
/// row invalidates the observation. Authority and scope are still external.
pub fn classify_rule_set_change_confirmations(
    confirmations: &[RuleSetChangeConfirmationRecord],
    rule_set_id: AuthorizationId,
    current_version: &[u8],
) -> RuleSetChangeConfirmationState {
    if !nonzero(rule_set_id) || current_version.is_empty() {
        return RuleSetChangeConfirmationState::Invalid;
    }
    let mut ids = BTreeSet::new();
    let mut current_seen = false;
    let mut current_active = false;

    for confirmation in confirmations {
        if !nonzero(confirmation.confirmation_id)
            || !ids.insert(confirmation.confirmation_id)
            || confirmation.rule_set_id != rule_set_id
            || !valid_confirmation_history(&confirmation.confirmed_at, confirmation.revocation)
            || !valid_field(&confirmation.version, 255)
            || !nonzero(confirmation.confirmer_user_id)
            || !valid_field(&confirmation.affected_scope, 64 * 1024)
            || !valid_field(&confirmation.operation_id, 255)
            || !valid_field(&confirmation.confirmed_at, 255)
        {
            return RuleSetChangeConfirmationState::Invalid;
        }
        if confirmation.version != current_version {
            continue;
        }
        current_seen = true;
        if confirmation.revocation.is_some() {
            continue;
        }
        current_active = true;
    }

    if current_active {
        RuleSetChangeConfirmationState::Active
    } else if current_seen {
        RuleSetChangeConfirmationState::Withdrawn
    } else {
        RuleSetChangeConfirmationState::Missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_authorization::Removal;

    fn id(byte: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([byte; 16])
    }

    fn binding() -> BindingConfirmationRecord {
        BindingConfirmationRecord {
            confirmation_id: id(1),
            binding_id: id(2),
            rule_set_id: id(3),
            observed_version: b"old".to_vec(),
            confirmer_user_id: id(4),
            scope: b"scope".to_vec(),
            operation_id: b"op".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }
    }

    fn change() -> RuleSetChangeConfirmationRecord {
        RuleSetChangeConfirmationRecord {
            confirmation_id: id(5),
            rule_set_id: id(3),
            version: b"current".to_vec(),
            confirmer_user_id: id(4),
            affected_scope: b"scope".to_vec(),
            operation_id: b"op".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }
    }

    #[test]
    fn zero_confirmation_ids_are_invalid_even_when_other_fields_match() {
        let mut binding_confirmation = binding();
        binding_confirmation.confirmation_id = id(0);
        assert_eq!(
            classify_binding_confirmations(&[binding_confirmation], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
        let mut change_confirmation = change();
        change_confirmation.confirmation_id = id(0);
        assert_eq!(
            classify_rule_set_change_confirmations(&[change_confirmation], id(3), b"current"),
            RuleSetChangeConfirmationState::Invalid
        );
    }

    #[test]
    fn binding_confirmation_is_not_pinned_to_the_current_version() {
        assert_eq!(
            classify_binding_confirmations(&[binding()], id(2), id(3), id(9)),
            BindingConfirmationState::Active
        );
        assert_eq!(
            classify_rule_set_change_confirmations(&[change()], id(3), b"current"),
            RuleSetChangeConfirmationState::Active
        );
        assert_eq!(
            classify_rule_set_change_confirmations(&[change()], id(3), b"next"),
            RuleSetChangeConfirmationState::Missing
        );
    }

    #[test]
    fn self_confirmation_duplicates_and_invalid_active_rows_do_not_grant() {
        assert_eq!(
            classify_binding_confirmations(&[binding()], id(2), id(3), id(4)),
            BindingConfirmationState::Invalid
        );
        let mut second = binding();
        second.confirmation_id = id(6);
        assert_eq!(
            classify_binding_confirmations(&[binding(), second.clone()], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
        second.operation_id.clear();
        assert_eq!(
            classify_binding_confirmations(&[binding(), second], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
    }

    #[test]
    fn revoked_and_malformed_current_change_confirmations_are_distinct() {
        let mut revoked_binding = binding();
        revoked_binding.revocation = Some(Removal {
            removed_at: 10,
            removed_by: id(7),
        });
        assert_eq!(
            classify_binding_confirmations(&[revoked_binding], id(2), id(3), id(9)),
            BindingConfirmationState::Withdrawn
        );
        let mut revoked_change = change();
        revoked_change.revocation = Some(Removal {
            removed_at: 10,
            removed_by: id(7),
        });
        assert_eq!(
            classify_rule_set_change_confirmations(&[revoked_change], id(3), b"current"),
            RuleSetChangeConfirmationState::Withdrawn
        );
        let mut invalid = change();
        invalid.confirmation_id = id(6);
        invalid.affected_scope.clear();
        assert_eq!(
            classify_rule_set_change_confirmations(&[change(), invalid], id(3), b"current"),
            RuleSetChangeConfirmationState::Invalid
        );
    }

    #[test]
    fn malformed_revocations_never_count_as_withdrawn_or_valid_history() {
        let mut revoked = binding();
        revoked.revocation = Some(Removal {
            removed_at: 0,
            removed_by: id(7),
        });
        assert_eq!(
            classify_binding_confirmations(&[revoked.clone()], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
        revoked.confirmation_id = id(6);
        revoked.revocation.as_mut().unwrap().removed_at = 10;
        revoked.scope.clear();
        assert_eq!(
            classify_binding_confirmations(&[binding(), revoked], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
        let mut revoked = change();
        revoked.confirmation_id = id(6);
        revoked.revocation = Some(Removal {
            removed_at: -1,
            removed_by: id(7),
        });
        assert_eq!(
            classify_rule_set_change_confirmations(&[change(), revoked], id(3), b"current"),
            RuleSetChangeConfirmationState::Invalid
        );
    }

    #[test]
    fn confirmation_time_is_canonical_and_cannot_be_future_or_after_revocation() {
        assert_eq!(parse_confirmation_time(b"1"), Some(1));
        assert_eq!(
            parse_confirmation_time(b"9223372036854775807"),
            Some(i64::MAX)
        );
        for invalid in [
            b"".as_slice(),
            b"0",
            b"01",
            b"-1",
            b"+1",
            b" 1",
            b"1\n",
            b"9223372036854775808",
            b"time",
        ] {
            assert_eq!(parse_confirmation_time(invalid), None);
        }
        assert!(!confirmation_timeline_valid_at(b"100", None, 99));
        assert!(confirmation_timeline_valid_at(b"100", None, 100));
        let mut revoked = Removal {
            removed_at: 99,
            removed_by: id(7),
        };
        assert!(!confirmation_timeline_valid_at(b"100", Some(revoked), 200));
        revoked.removed_at = 101;
        assert!(!confirmation_timeline_valid_at(b"100", Some(revoked), 100));
        assert!(confirmation_timeline_valid_at(b"100", Some(revoked), 101));

        let mut binding = binding();
        binding.confirmed_at = b"01".to_vec();
        assert_eq!(
            classify_binding_confirmations(&[binding], id(2), id(3), id(9)),
            BindingConfirmationState::Invalid
        );
        let mut change = change();
        change.confirmed_at = b"100".to_vec();
        change.revocation = Some(Removal {
            removed_at: 99,
            removed_by: id(7),
        });
        assert_eq!(
            classify_rule_set_change_confirmations(&[change], id(3), b"current"),
            RuleSetChangeConfirmationState::Invalid
        );
    }
}
