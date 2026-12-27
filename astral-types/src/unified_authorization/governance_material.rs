//! Strict verification of canonical governance change audit material.
//!
//! This verifies encoding and correlation, not provenance, policy admission,
//! authority of a confirmer, complete impact or a durable transaction.

use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::{
    classify_rule_set_change_confirmations, confirmation_timeline_valid_at,
    governance::{CHANGE_DOMAIN, MAX_FIELD, MAX_SCOPE},
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
    ExpectedBindingSet, ExpectedRuleSet, GovernanceAction, GovernanceDraft, GovernanceEvent,
    GovernanceEventKind, OwnerScope, PreparedGovernanceChange, RuleSetChangeConfirmationRecord,
    RuleSetChangeConfirmationState, TenantScope, ValidityWindow,
    MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("governance change material is malformed or does not match its event")]
pub struct GovernanceChangeMaterialError;

type Result<T> = std::result::Result<T, GovernanceChangeMaterialError>;

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    fn field(&mut self, max: usize) -> Result<&'a [u8]> {
        let (length, rest) = self
            .remaining
            .split_at_checked(8)
            .ok_or(GovernanceChangeMaterialError)?;
        let length = u64::from_be_bytes(
            length
                .try_into()
                .map_err(|_| GovernanceChangeMaterialError)?,
        );
        let length = usize::try_from(length).map_err(|_| GovernanceChangeMaterialError)?;
        if length > max {
            return Err(GovernanceChangeMaterialError);
        }
        let (value, rest) = rest
            .split_at_checked(length)
            .ok_or(GovernanceChangeMaterialError)?;
        self.remaining = rest;
        Ok(value)
    }

    fn nonempty(&mut self, max: usize) -> Result<Vec<u8>> {
        let value = self.field(max)?;
        if value.is_empty() {
            return Err(GovernanceChangeMaterialError);
        }
        Ok(value.to_vec())
    }

    fn id(&mut self) -> Result<AuthorizationId> {
        let bytes: [u8; 16] = self
            .field(16)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        if bytes == [0; 16] {
            return Err(GovernanceChangeMaterialError);
        }
        Ok(AuthorizationId::from_bytes(bytes))
    }

    fn head(&mut self) -> Result<ExpectedRuleSet> {
        Ok(ExpectedRuleSet {
            rule_set_id: self.id()?,
            generation: self.generation()?,
            current_version: self.nonempty(MAX_FIELD)?,
            current_hash: self
                .field(32)?
                .try_into()
                .map_err(|_| GovernanceChangeMaterialError)?,
        })
    }

    fn number(&mut self) -> Result<u64> {
        let bytes = self
            .field(8)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn signed(&mut self) -> Result<i64> {
        let bytes = self
            .field(8)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        Ok(i64::from_be_bytes(bytes))
    }

    fn generation(&mut self) -> Result<NonZeroU64> {
        let value = self.number()?;
        if value == u64::MAX {
            return Err(GovernanceChangeMaterialError);
        }
        NonZeroU64::new(value).ok_or(GovernanceChangeMaterialError)
    }

    fn flag(&mut self) -> Result<bool> {
        match self.field(1)? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(GovernanceChangeMaterialError),
        }
    }

    fn optional_time(&mut self) -> Result<Option<i64>> {
        if self.flag()? {
            Ok(Some(self.signed()?))
        } else {
            Ok(None)
        }
    }

    fn binding(&mut self) -> Result<BindingRecord> {
        let binding_id = self.id()?;
        let user_card_id = self.id()?;
        let rule_set_id = self.id()?;
        let layer = match self.field(1)? {
            [0] => BindingLayer::Base,
            [1] => BindingLayer::Overlay,
            _ => return Err(GovernanceChangeMaterialError),
        };
        let validity = if self.flag()? {
            let window = ValidityWindow {
                from: self.optional_time()?,
                until: self.optional_time()?,
            };
            if !window.is_valid() || (window.from.is_none() && window.until.is_none()) {
                return Err(GovernanceChangeMaterialError);
            }
            Some(window)
        } else {
            None
        };
        let owner_scope = match self.field(1)? {
            [0] => OwnerScope::SelfUser,
            [1] => OwnerScope::AllUsers,
            _ => return Err(GovernanceChangeMaterialError),
        };
        let tenant_scope = match self.field(1)? {
            [0] => TenantScope::SelfTenant,
            [1] => TenantScope::SelfAndDescendants,
            _ => return Err(GovernanceChangeMaterialError),
        };
        Ok(BindingRecord {
            binding_id,
            user_card_id,
            rule_set_id,
            layer,
            validity,
            owner_scope,
            tenant_scope,
            removal: None,
        })
    }

    fn done(&self) -> Result<()> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(GovernanceChangeMaterialError)
        }
    }
}

/// Verify a stored canonical change against its actor and event. For rule-set
/// replacements the material contains the new version hash, not its body; the
/// immutable version and its hash must be independently checked by its owner.
/// `recorded_at` is the untrusted batch time used for timeline consistency,
/// not proof of a trusted clock or actual approval time.
pub fn verify_governance_change_material(
    bytes: &[u8],
    expected_actor: CandidateIdentity,
    expected_event: &GovernanceEvent,
    recorded_at: i64,
) -> Result<()> {
    verify_governance_change_confirmation(bytes, expected_actor, expected_event, recorded_at)
        .map(|_| ())
}

/// Verify the canonical material and return its required confirmation identity.
/// Unbinding has no confirmation identity in this signed material. The result
/// is correlation only and does not establish admission or publication.
pub fn verify_governance_change_confirmation(
    bytes: &[u8],
    expected_actor: CandidateIdentity,
    expected_event: &GovernanceEvent,
    recorded_at: i64,
) -> Result<Option<AuthorizationId>> {
    if recorded_at <= 0
        || bytes.len() > MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES
        || !bytes.starts_with(CHANGE_DOMAIN)
        || expected_event.encode_json().is_err()
        || <[u8; 32]>::from(Sha256::digest(bytes)) != expected_event.change_digest
    {
        return Err(GovernanceChangeMaterialError);
    }
    let mut reader = Reader {
        remaining: &bytes[CHANGE_DOMAIN.len()..],
    };
    let operation_id = reader.id()?;
    let message_id = reader.id()?;
    let actor = CandidateIdentity {
        user_id: reader.id()?,
        identity_card_id: reader.id()?,
        user_card_id: reader.id()?,
        tenant_id: reader.id()?,
    };
    let target_tenant_id = reader.id()?;
    let expected_rule_set = if reader.remaining.starts_with(&[0; 8]) {
        reader.field(0)?;
        None
    } else {
        Some(reader.head()?)
    };
    let expected_binding_set = if reader.flag()? {
        Some(ExpectedBindingSet {
            user_card_id: reader.id()?,
            generation: reader.generation()?,
        })
    } else {
        None
    };
    if actor != expected_actor
        || operation_id != expected_event.operation_id
        || message_id != expected_event.message_id
        || target_tenant_id != expected_event.tenant_id
    {
        return Err(GovernanceChangeMaterialError);
    }
    let action = reader.field(32)?;
    if action == b"replace-rule-set-version" {
        let expected_rule_set = expected_rule_set.ok_or(GovernanceChangeMaterialError)?;
        let rule_set_id = reader.id()?;
        let version = reader.nonempty(MAX_FIELD)?;
        let _version_hash: [u8; 32] = reader
            .field(32)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        let confirmation = RuleSetChangeConfirmationRecord {
            confirmation_id: reader.id()?,
            rule_set_id: reader.id()?,
            version: reader.nonempty(MAX_FIELD)?,
            confirmer_user_id: reader.id()?,
            affected_scope: reader.nonempty(MAX_SCOPE)?,
            operation_id: reader.nonempty(MAX_FIELD)?,
            confirmed_at: reader.nonempty(MAX_FIELD)?,
            revocation: None,
        };
        reader.done()?;
        if expected_binding_set.is_some()
            || rule_set_id != expected_rule_set.rule_set_id
            || version == expected_rule_set.current_version
            || confirmation.confirmer_user_id != actor.user_id
            || confirmation.operation_id != operation_id.as_bytes()
            || !confirmation_timeline_valid_at(&confirmation.confirmed_at, None, recorded_at)
            || classify_rule_set_change_confirmations(
                std::slice::from_ref(&confirmation),
                rule_set_id,
                &version,
            ) != RuleSetChangeConfirmationState::Active
            || expected_event.kind != GovernanceEventKind::RuleSetVersionChanged
            || expected_event.aggregate_id != rule_set_id
            || expected_event.previous_generation != expected_rule_set.generation
            || expected_rule_set.generation.get().checked_add(1)
                != Some(expected_event.next_generation.get())
        {
            return Err(GovernanceChangeMaterialError);
        }
        return Ok(Some(confirmation.confirmation_id));
    }
    let action = if action == b"set-user-card-state" {
        let beneficiary_user_id = reader.id()?;
        let user_card_id = reader.id()?;
        let enable = reader.flag()?;
        let count = reader.number()?;
        if count > 64 {
            return Err(GovernanceChangeMaterialError);
        }
        let rule_sets = (0..count)
            .map(|_| reader.head())
            .collect::<Result<Vec<_>>>()?;
        GovernanceAction::SetUserCardState {
            beneficiary_user_id,
            user_card_id,
            enable,
            rule_sets,
        }
    } else if action == b"retire-rule-set" {
        GovernanceAction::RetireRuleSet
    } else if action == b"revoke-confirmation" {
        let beneficiary_user_id = reader.id()?;
        let binding_before = reader.binding()?;
        let confirmation_id = reader.id()?;
        let confirmation_set_digest = reader
            .field(32)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        let revoked_at = reader.signed()?;
        if revoked_at > recorded_at {
            return Err(GovernanceChangeMaterialError);
        }
        GovernanceAction::RevokeConfirmation {
            beneficiary_user_id,
            binding_before,
            confirmation_id,
            confirmation_set_digest,
            revoked_at,
        }
    } else if action == b"bind-rule-set" || action == b"confirm-binding" {
        let previous = if action == b"confirm-binding" {
            Some(
                reader
                    .field(32)?
                    .try_into()
                    .map_err(|_| GovernanceChangeMaterialError)?,
            )
        } else {
            None
        };
        let beneficiary_user_id = reader.id()?;
        let binding = reader.binding()?;
        let confirmation = BindingConfirmationRecord {
            confirmation_id: reader.id()?,
            binding_id: reader.id()?,
            rule_set_id: reader.id()?,
            observed_version: reader.nonempty(MAX_FIELD)?,
            confirmer_user_id: reader.id()?,
            scope: reader.nonempty(MAX_SCOPE)?,
            operation_id: reader.nonempty(MAX_FIELD)?,
            confirmed_at: reader.nonempty(MAX_FIELD)?,
            revocation: None,
        };
        if !confirmation_timeline_valid_at(&confirmation.confirmed_at, None, recorded_at) {
            return Err(GovernanceChangeMaterialError);
        }
        if let Some(confirmation_set_digest) = previous {
            GovernanceAction::ConfirmBinding {
                beneficiary_user_id,
                binding,
                confirmation_set_digest,
                confirmation,
            }
        } else {
            GovernanceAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                confirmation,
            }
        }
    } else if action == b"unbind-rule-set" {
        let beneficiary_user_id = reader.id()?;
        let binding_before = reader.binding()?;
        let confirmation_set_digest = reader
            .field(32)?
            .try_into()
            .map_err(|_| GovernanceChangeMaterialError)?;
        let affected_scope = reader.nonempty(MAX_SCOPE)?;
        let removed_at = reader.signed()?;
        if removed_at > recorded_at {
            return Err(GovernanceChangeMaterialError);
        }
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id,
            binding_before,
            confirmation_set_digest,
            affected_scope,
            removed_at,
        }
    } else {
        return Err(GovernanceChangeMaterialError);
    };
    reader.done()?;
    let confirmation_id = action.inserted_confirmation_id();
    let prepared = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id,
        message_id,
        actor,
        target_tenant_id,
        expected_rule_set,
        expected_binding_set,
        action,
    })
    .map_err(|_| GovernanceChangeMaterialError)?;
    if prepared.event() != expected_event || prepared.canonical_change_bytes() != bytes {
        return Err(GovernanceChangeMaterialError);
    }
    Ok(confirmation_id)
}
