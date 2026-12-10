//! Structural constraints for the card-to-rule-set binding model.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{AuthorizationId, OwnerScope, TenantScope, ValidityWindow};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BindingLayer {
    Base,
    Overlay,
}

/// A paired removal marker; database readers must reject partial markers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removal {
    pub removed_at: i64,
    pub removed_by: AuthorizationId,
}

impl Removal {
    /// A missing, zero or negative removal time is not a valid revocation.
    pub fn is_valid(self) -> bool {
        self.removed_at > 0 && self.removed_by.as_bytes() != &[0; 16]
    }

    /// A later timestamp cannot suppress a rule in an earlier observation.
    pub fn is_effective_at(self, observed_at: i64) -> bool {
        self.is_valid() && observed_at > 0 && self.removed_at <= observed_at
    }
}

/// One candidate row. A row alone does not prove confirmation or authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingRecord {
    pub binding_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub layer: BindingLayer,
    pub validity: Option<ValidityWindow>,
    pub owner_scope: OwnerScope,
    pub tenant_scope: TenantScope,
    pub removal: Option<Removal>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum BindingRowsError {
    #[error("binding, card, rule set or remover identifier is zero")]
    InvalidId,
    #[error("binding belongs to a different user card")]
    CardMismatch,
    #[error("binding identifier is duplicated")]
    DuplicateBindingId,
    #[error("the same card and rule set have multiple unremoved bindings")]
    DuplicateRuleSet,
    #[error("a user card has more than one unremoved overlay")]
    MultipleOverlays,
    #[error("binding validity window is invalid")]
    InvalidValidity,
    #[error("binding removal marker is invalid")]
    InvalidRemoval,
}

/// Check rows for one card without asserting that the supplied rows are complete.
///
/// Unremoved bindings occupy uniqueness slots even when their card is disabled,
/// confirmation was revoked, or a validity window has ended. A removed historical
/// binding may be replaced by a new binding with a new identifier.
pub fn validate_card_binding_rows(
    user_card_id: AuthorizationId,
    bindings: &[BindingRecord],
) -> Result<(), BindingRowsError> {
    if user_card_id.as_bytes() == &[0; 16] {
        return Err(BindingRowsError::InvalidId);
    }
    let mut binding_ids = BTreeSet::new();
    let mut active_rule_sets = BTreeSet::new();
    let mut has_overlay = false;

    for binding in bindings {
        if [
            binding.binding_id,
            binding.user_card_id,
            binding.rule_set_id,
        ]
        .iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || binding
                .removal
                .is_some_and(|removal| removal.removed_by.as_bytes() == &[0; 16])
        {
            return Err(BindingRowsError::InvalidId);
        }
        if binding.user_card_id != user_card_id {
            return Err(BindingRowsError::CardMismatch);
        }
        if !binding_ids.insert(binding.binding_id) {
            return Err(BindingRowsError::DuplicateBindingId);
        }
        if binding.validity.is_some_and(|window| !window.is_valid()) {
            return Err(BindingRowsError::InvalidValidity);
        }
        if binding.removal.is_some_and(|removal| !removal.is_valid()) {
            return Err(BindingRowsError::InvalidRemoval);
        }
        if binding.removal.is_some() {
            continue;
        }
        if !active_rule_sets.insert(binding.rule_set_id) {
            return Err(BindingRowsError::DuplicateRuleSet);
        }
        if binding.layer == BindingLayer::Overlay {
            if has_overlay {
                return Err(BindingRowsError::MultipleOverlays);
            }
            has_overlay = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([byte; 16])
    }

    fn binding(binding_id: u8, rule_set_id: u8, layer: BindingLayer) -> BindingRecord {
        BindingRecord {
            binding_id: id(binding_id),
            user_card_id: id(1),
            rule_set_id: id(rule_set_id),
            layer,
            validity: None,
            owner_scope: OwnerScope::SelfUser,
            tenant_scope: TenantScope::SelfTenant,
            removal: None,
        }
    }

    #[test]
    fn several_bases_and_one_overlay_are_valid_but_duplicates_are_not() {
        let base = binding(10, 20, BindingLayer::Base);
        let other = binding(11, 21, BindingLayer::Base);
        let overlay = binding(12, 22, BindingLayer::Overlay);
        assert_eq!(
            validate_card_binding_rows(id(1), &[base.clone(), other, overlay.clone()]),
            Ok(())
        );
        assert_eq!(
            validate_card_binding_rows(id(1), &[base, binding(13, 20, BindingLayer::Overlay)]),
            Err(BindingRowsError::DuplicateRuleSet)
        );
        assert_eq!(
            validate_card_binding_rows(id(1), &[overlay, binding(14, 23, BindingLayer::Overlay)]),
            Err(BindingRowsError::MultipleOverlays)
        );
    }

    #[test]
    fn removed_history_does_not_occupy_the_slot_but_keeps_its_identity() {
        let mut old = binding(10, 20, BindingLayer::Overlay);
        old.removal = Some(Removal {
            removed_at: 10,
            removed_by: id(9),
        });
        let new = binding(11, 20, BindingLayer::Overlay);
        assert_eq!(
            validate_card_binding_rows(id(1), &[old.clone(), new]),
            Ok(())
        );
        assert_eq!(
            validate_card_binding_rows(id(1), &[old, binding(10, 21, BindingLayer::Base)]),
            Err(BindingRowsError::DuplicateBindingId)
        );
    }

    #[test]
    fn mismatched_cards_and_invalid_windows_are_rejected() {
        let mut wrong_card = binding(10, 20, BindingLayer::Base);
        wrong_card.user_card_id = id(2);
        assert_eq!(
            validate_card_binding_rows(id(1), &[wrong_card]),
            Err(BindingRowsError::CardMismatch)
        );
        let mut invalid = binding(11, 21, BindingLayer::Base);
        invalid.validity = Some(ValidityWindow {
            from: Some(2),
            until: Some(2),
        });
        assert_eq!(
            validate_card_binding_rows(id(1), &[invalid]),
            Err(BindingRowsError::InvalidValidity)
        );
    }

    #[test]
    fn zero_binding_and_remover_ids_are_not_valid_rows() {
        let mut row = binding(0, 20, BindingLayer::Base);
        assert_eq!(
            validate_card_binding_rows(id(1), &[row.clone()]),
            Err(BindingRowsError::InvalidId)
        );
        row.binding_id = id(10);
        row.removal = Some(Removal {
            removed_at: 1,
            removed_by: id(0),
        });
        assert_eq!(
            validate_card_binding_rows(id(1), &[row]),
            Err(BindingRowsError::InvalidId)
        );
    }

    #[test]
    fn removal_without_a_positive_time_is_invalid() {
        let mut row = binding(10, 20, BindingLayer::Base);
        row.removal = Some(Removal {
            removed_at: 0,
            removed_by: id(9),
        });
        assert_eq!(
            validate_card_binding_rows(id(1), &[row]),
            Err(BindingRowsError::InvalidRemoval)
        );
    }
}
