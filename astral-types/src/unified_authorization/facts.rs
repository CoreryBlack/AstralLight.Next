//! Persisted fact shapes for the unified authorization model.
//!
//! These records do not establish that a transaction committed, a reader saw
//! every applicable fact, a confirmation was authorized, or a version is fresh.

use serde::{Deserialize, Serialize};

use super::{AuthorizationId, CandidateIdentity, Removal, ValidityWindow};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub user_id: AuthorizationId,
    pub state: LifecycleState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCardRecord {
    pub identity_card_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub state: LifecycleState,
    pub validity: Option<ValidityWindow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRecord {
    pub tenant_id: AuthorizationId,
    pub parent_tenant_id: Option<AuthorizationId>,
    pub state: LifecycleState,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserCardState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCardRecord {
    pub user_card_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub state: UserCardState,
    pub validity: Option<ValidityWindow>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleSetState {
    Active,
    Retired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetRecord {
    pub rule_set_id: AuthorizationId,
    pub owner_tenant_id: AuthorizationId,
    /// An explicit current pointer, not a maximum version or timestamp.
    pub current_version: Vec<u8>,
    pub state: RuleSetState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetVersionMetadata {
    pub rule_set_id: AuthorizationId,
    pub version: Vec<u8>,
    pub timestamp: Vec<u8>,
    pub hash: [u8; 32],
}

/// Selects the source columns only. Metadata is never an admission proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleVersionRead {
    Full,
    Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetVersionRecord {
    pub rule_set_id: AuthorizationId,
    pub version: Vec<u8>,
    pub content: Vec<u8>,
    pub timestamp: Vec<u8>,
    pub hash_input: Vec<u8>,
    pub hash: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingConfirmationRecord {
    pub confirmation_id: AuthorizationId,
    pub binding_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    /// Historical version observed at confirmation; it does not pin the binding.
    pub observed_version: Vec<u8>,
    pub confirmer_user_id: AuthorizationId,
    pub scope: Vec<u8>,
    pub operation_id: Vec<u8>,
    /// Canonical positive Unix seconds in ASCII decimal. This value must also
    /// be checked against an authoritative observation time.
    pub confirmed_at: Vec<u8>,
    pub revocation: Option<Removal>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetChangeConfirmationRecord {
    pub confirmation_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub version: Vec<u8>,
    pub confirmer_user_id: AuthorizationId,
    pub affected_scope: Vec<u8>,
    pub operation_id: Vec<u8>,
    /// Canonical positive Unix seconds in ASCII decimal; not clock proof.
    pub confirmed_at: Vec<u8>,
    pub revocation: Option<Removal>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum CardReferenceError {
    #[error("card or user identity is zero")]
    InvalidId,
    #[error("identity card, user card and request do not name the same user")]
    UserMismatch,
    #[error("identity card does not match the request")]
    IdentityCardMismatch,
    #[error("user card does not match the request")]
    UserCardMismatch,
    #[error("user-card tenant does not match the request")]
    TenantMismatch,
    #[error("user card is disabled")]
    Disabled,
    #[error("identity card is inactive")]
    IdentityInactive,
    #[error("identity card validity window is invalid")]
    IdentityInvalidValidity,
    #[error("identity card is outside its validity window")]
    IdentityOutsideValidity,
    #[error("user-card validity window is invalid")]
    InvalidValidity,
    #[error("user card is outside its validity window")]
    OutsideValidity,
}

/// Check supplied dual-card relationships, not identity/session authority.
///
/// Callers must separately prove that the records exist, are complete and fresh,
/// that the user and tenant are active, and that `observed_at` is trusted.
pub fn validate_card_references(
    requested: CandidateIdentity,
    identity: &IdentityCardRecord,
    card: &UserCardRecord,
    observed_at: i64,
) -> Result<(), CardReferenceError> {
    if [
        requested.user_id,
        requested.identity_card_id,
        requested.user_card_id,
        requested.tenant_id,
        identity.user_id,
        identity.identity_card_id,
        card.user_id,
        card.user_card_id,
        card.tenant_id,
    ]
    .iter()
    .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(CardReferenceError::InvalidId);
    }
    if identity.user_id != requested.user_id || card.user_id != requested.user_id {
        return Err(CardReferenceError::UserMismatch);
    }
    if identity.identity_card_id != requested.identity_card_id {
        return Err(CardReferenceError::IdentityCardMismatch);
    }
    if card.user_card_id != requested.user_card_id {
        return Err(CardReferenceError::UserCardMismatch);
    }
    if card.tenant_id != requested.tenant_id {
        return Err(CardReferenceError::TenantMismatch);
    }
    if identity.state != LifecycleState::Active {
        return Err(CardReferenceError::IdentityInactive);
    }
    if let Some(window) = identity.validity {
        if !window.is_valid() {
            return Err(CardReferenceError::IdentityInvalidValidity);
        }
        if !window.contains(observed_at) {
            return Err(CardReferenceError::IdentityOutsideValidity);
        }
    }
    if card.state != UserCardState::Active {
        return Err(CardReferenceError::Disabled);
    }
    if let Some(window) = card.validity {
        if !window.is_valid() {
            return Err(CardReferenceError::InvalidValidity);
        }
        if !window.contains(observed_at) {
            return Err(CardReferenceError::OutsideValidity);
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

    fn fixtures() -> (CandidateIdentity, IdentityCardRecord, UserCardRecord) {
        (
            CandidateIdentity {
                user_id: id(1),
                identity_card_id: id(2),
                user_card_id: id(3),
                tenant_id: id(4),
            },
            IdentityCardRecord {
                identity_card_id: id(2),
                user_id: id(1),
                state: LifecycleState::Active,
                validity: None,
            },
            UserCardRecord {
                user_card_id: id(3),
                user_id: id(1),
                tenant_id: id(4),
                state: UserCardState::Active,
                validity: Some(ValidityWindow {
                    from: Some(10),
                    until: Some(20),
                }),
            },
        )
    }

    #[test]
    fn all_matching_zero_identities_are_still_invalid() {
        let (mut requested, mut identity, mut card) = fixtures();
        requested.user_id = id(0);
        identity.user_id = id(0);
        card.user_id = id(0);
        assert_eq!(
            validate_card_references(requested, &identity, &card, 15),
            Err(CardReferenceError::InvalidId)
        );
    }

    #[test]
    fn card_pair_requires_the_same_user_card_and_tenant() {
        let (request, identity, mut card) = fixtures();
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Ok(())
        );
        card.user_id = id(8);
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Err(CardReferenceError::UserMismatch)
        );
        card.user_id = id(1);
        card.tenant_id = id(5);
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Err(CardReferenceError::TenantMismatch)
        );
        card.tenant_id = id(4);
        card.user_card_id = id(6);
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Err(CardReferenceError::UserCardMismatch)
        );
    }

    #[test]
    fn disabled_or_expired_card_is_not_a_valid_candidate() {
        let (request, identity, mut card) = fixtures();
        assert_eq!(
            validate_card_references(request, &identity, &card, 20),
            Err(CardReferenceError::OutsideValidity)
        );
        card.state = UserCardState::Disabled;
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Err(CardReferenceError::Disabled)
        );
        card.state = UserCardState::Revoked;
        assert_eq!(
            validate_card_references(request, &identity, &card, 10),
            Err(CardReferenceError::Disabled)
        );
    }

    #[test]
    fn identity_status_and_validity_are_enforced() {
        let (request, mut identity, card) = fixtures();
        for state in [LifecycleState::Disabled, LifecycleState::Revoked] {
            identity.state = state;
            assert_eq!(
                validate_card_references(request, &identity, &card, 15),
                Err(CardReferenceError::IdentityInactive)
            );
        }
        identity.state = LifecycleState::Active;
        identity.validity = Some(ValidityWindow {
            from: Some(12),
            until: Some(18),
        });
        assert_eq!(
            validate_card_references(request, &identity, &card, 12),
            Ok(())
        );
        assert_eq!(
            validate_card_references(request, &identity, &card, 18),
            Err(CardReferenceError::IdentityOutsideValidity)
        );
    }
}
