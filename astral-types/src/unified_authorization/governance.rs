//! Prepared governance facts, not an authorization or a durable receipt.
//!
//! The resulting fingerprint binds the exact source mutation, its actor,
//! confirmation, operation/event identities and expected revisions. A caller
//! must still prove policy admission and scope, lock and compare the expected
//! revisions, and commit source, audit and event together. A prepared event on
//! its own does not prove that any transaction was attempted or committed.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    classify_binding_confirmations, classify_rule_set_change_confirmations,
    confirmation_timeline_valid_at, AuthorizationId, BindingConfirmationRecord,
    BindingConfirmationState, BindingLayer, BindingRecord, CandidateIdentity,
    IntegrityCheckedRuleSetVersion, OwnerScope, RuleSetChangeConfirmationRecord,
    RuleSetChangeConfirmationState, TenantScope, ValidityWindow,
};

pub(super) const CHANGE_DOMAIN: &[u8] = b"astrallight/unified-governance-change/1\0";
pub(super) const MAX_FIELD: usize = 255;
pub(super) const MAX_SCOPE: usize = 64 * 1024;
const MAX_CONFIRMATIONS: usize = 64;
/// Bound the stored canonical change material independently of SQL transport.
pub const MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES: usize = 128 * 1024;

/// Locked source state that the future writer must compare before a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedRuleSet {
    pub rule_set_id: AuthorizationId,
    pub generation: NonZeroU64,
    pub current_version: Vec<u8>,
    pub current_hash: [u8; 32],
}

/// Changes to a card's binding/confirmation set must advance this generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedBindingSet {
    pub user_card_id: AuthorizationId,
    pub generation: NonZeroU64,
}

/// Concrete source mutations. Additional operations must have
/// their own complete before-image, confirmation and revision requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GovernanceAction {
    ConfirmBinding {
        beneficiary_user_id: AuthorizationId,
        binding: BindingRecord,
        confirmation_set_digest: [u8; 32],
        confirmation: BindingConfirmationRecord,
    },
    RevokeConfirmation {
        beneficiary_user_id: AuthorizationId,
        binding_before: BindingRecord,
        confirmation_set_digest: [u8; 32],
        confirmation_id: AuthorizationId,
        revoked_at: i64,
    },
    RetireRuleSet,
    SetUserCardState {
        beneficiary_user_id: AuthorizationId,
        user_card_id: AuthorizationId,
        enable: bool,
        rule_sets: Vec<ExpectedRuleSet>,
    },
    BindRuleSet {
        beneficiary_user_id: AuthorizationId,
        binding: BindingRecord,
        confirmation: BindingConfirmationRecord,
    },
    UnbindRuleSet {
        beneficiary_user_id: AuthorizationId,
        binding_before: BindingRecord,
        confirmation_set_digest: [u8; 32],
        affected_scope: Vec<u8>,
        removed_at: i64,
    },
    ReplaceRuleSetVersion {
        rule_set_id: AuthorizationId,
        version: IntegrityCheckedRuleSetVersion,
        confirmation: RuleSetChangeConfirmationRecord,
    },
}

/// Draft values are not necessarily authentic or complete source observations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceDraft {
    pub operation_id: AuthorizationId,
    pub message_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub target_tenant_id: AuthorizationId,
    pub expected_rule_set: Option<ExpectedRuleSet>,
    pub expected_binding_set: Option<ExpectedBindingSet>,
    pub action: GovernanceAction,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceDraftError {
    #[error("an identifier is zero")]
    InvalidId,
    #[error("source revision is exhausted")]
    ExhaustedGeneration,
    #[error("a version, confirmation time or scope is empty or exceeds its limit")]
    InvalidField,
    #[error("the action does not match its expected source revisions")]
    RevisionMismatch,
    #[error("the confirmation is invalid or does not bind this operation")]
    InvalidConfirmation,
    #[error("a new binding or version is malformed")]
    InvalidAction,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceEventKind {
    CardBindingChanged,
    RuleSetVersionChanged,
}

/// An event payload to persist transactionally with the source and audit.
/// It is a notification/reconciliation key, never a permission or commit proof.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceEvent {
    pub schema_version: u16,
    pub operation_id: AuthorizationId,
    pub message_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub kind: GovernanceEventKind,
    pub aggregate_id: AuthorizationId,
    pub previous_generation: NonZeroU64,
    pub next_generation: NonZeroU64,
    pub change_digest: [u8; 32],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GovernanceEventWire {
    schema_version: u16,
    operation_id: AuthorizationId,
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
    kind: GovernanceEventKind,
    aggregate_id: AuthorizationId,
    previous_generation: NonZeroU64,
    next_generation: NonZeroU64,
    change_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceEventError {
    #[error("governance event is too large")]
    TooLarge,
    #[error("governance event has an invalid wire representation")]
    InvalidWire,
    #[error("governance event has an invalid identity or generation transition")]
    InvalidFacts,
}

impl GovernanceEvent {
    fn validate(&self) -> Result<(), GovernanceEventError> {
        if self.schema_version != 1
            || [
                self.operation_id,
                self.message_id,
                self.tenant_id,
                self.aggregate_id,
            ]
            .into_iter()
            .any(|id| !nonzero(id))
            || next_generation(self.previous_generation).ok() != Some(self.next_generation)
        {
            return Err(GovernanceEventError::InvalidFacts);
        }
        Ok(())
    }

    /// Encode a bounded, version-specific notification. This is not a receipt.
    pub fn encode_json(&self) -> Result<Vec<u8>, GovernanceEventError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| GovernanceEventError::InvalidWire)
    }

    /// Reject unknown fields and invalid transitions before using a notification.
    /// Consumers must still reread the durable operation and publication state.
    pub fn decode_json(bytes: &[u8]) -> Result<Self, GovernanceEventError> {
        if bytes.len() > 4096 {
            return Err(GovernanceEventError::TooLarge);
        }
        let wire: GovernanceEventWire =
            serde_json::from_slice(bytes).map_err(|_| GovernanceEventError::InvalidWire)?;
        let event = Self {
            schema_version: wire.schema_version,
            operation_id: wire.operation_id,
            message_id: wire.message_id,
            tenant_id: wire.tenant_id,
            kind: wire.kind,
            aggregate_id: wire.aggregate_id,
            previous_generation: wire.previous_generation,
            next_generation: wire.next_generation,
            change_digest: wire.change_digest,
        };
        event.validate()?;
        Ok(event)
    }
}

/// Structurally checked transaction input. This is not a policy admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedGovernanceChange {
    draft: GovernanceDraft,
    event: GovernanceEvent,
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn field_valid(bytes: &[u8], limit: usize) -> bool {
    !bytes.is_empty() && bytes.len() <= limit
}

fn next_generation(generation: NonZeroU64) -> Result<NonZeroU64, GovernanceDraftError> {
    let next = generation
        .get()
        .checked_add(1)
        .filter(|next| *next < u64::MAX)
        .ok_or(GovernanceDraftError::ExhaustedGeneration)?;
    NonZeroU64::new(next).ok_or(GovernanceDraftError::ExhaustedGeneration)
}

impl GovernanceAction {
    /// The new confirmation inserted by this change. A revocation references an
    /// existing row through its canonical change material and inserts no new row.
    pub fn inserted_confirmation_id(&self) -> Option<AuthorizationId> {
        match self {
            Self::BindRuleSet { confirmation, .. } | Self::ConfirmBinding { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            Self::ReplaceRuleSetVersion { confirmation, .. } => Some(confirmation.confirmation_id),
            Self::SetUserCardState { .. }
            | Self::RetireRuleSet
            | Self::RevokeConfirmation { .. }
            | Self::UnbindRuleSet { .. } => None,
        }
    }
}

impl GovernanceDraft {
    pub fn rule_sets(&self) -> &[ExpectedRuleSet] {
        match &self.action {
            GovernanceAction::SetUserCardState { rule_sets, .. } => rule_sets,
            _ => self.expected_rule_set.as_slice(),
        }
    }
}

impl PreparedGovernanceChange {
    pub fn prepare(mut draft: GovernanceDraft) -> Result<Self, GovernanceDraftError> {
        match &mut draft.action {
            GovernanceAction::ConfirmBinding { binding, .. }
            | GovernanceAction::BindRuleSet { binding, .. } => {
                binding.validity = ValidityWindow::normalize_optional(binding.validity);
            }
            GovernanceAction::RevokeConfirmation { binding_before, .. }
            | GovernanceAction::UnbindRuleSet { binding_before, .. } => {
                binding_before.validity =
                    ValidityWindow::normalize_optional(binding_before.validity);
            }
            GovernanceAction::SetUserCardState { .. }
            | GovernanceAction::RetireRuleSet
            | GovernanceAction::ReplaceRuleSetVersion { .. } => {}
        }
        if [
            draft.operation_id,
            draft.message_id,
            draft.actor.user_id,
            draft.actor.identity_card_id,
            draft.actor.user_card_id,
            draft.actor.tenant_id,
            draft.target_tenant_id,
        ]
        .into_iter()
        .any(|id| !nonzero(id))
        {
            return Err(GovernanceDraftError::InvalidId);
        }
        if matches!(&draft.action,GovernanceAction::ConfirmBinding{confirmation_set_digest,..} if *confirmation_set_digest==[0;32])
        {
            return Err(GovernanceDraftError::InvalidConfirmation);
        }
        let card_change = matches!(draft.action, GovernanceAction::SetUserCardState { .. });
        if draft.expected_rule_set.is_some() == card_change
            || draft.rule_sets().len() > 64
            || draft
                .rule_sets()
                .windows(2)
                .any(|w| w[0].rule_set_id >= w[1].rule_set_id)
        {
            return Err(GovernanceDraftError::RevisionMismatch);
        }
        for set in draft.rule_sets() {
            if !nonzero(set.rule_set_id) {
                return Err(GovernanceDraftError::InvalidId);
            }
            if !field_valid(&set.current_version, MAX_FIELD) {
                return Err(GovernanceDraftError::InvalidField);
            }
            if set.generation.get() == u64::MAX {
                return Err(GovernanceDraftError::ExhaustedGeneration);
            }
        }
        let head = || {
            draft
                .expected_rule_set
                .as_ref()
                .ok_or(GovernanceDraftError::RevisionMismatch)
        };
        let (kind, aggregate_id, previous_generation, next_generation) = match &draft.action {
            GovernanceAction::SetUserCardState {
                beneficiary_user_id,
                user_card_id,
                ..
            } => {
                let expected = draft
                    .expected_binding_set
                    .ok_or(GovernanceDraftError::RevisionMismatch)?;
                if !nonzero(*beneficiary_user_id)
                    || !nonzero(*user_card_id)
                    || expected.user_card_id != *user_card_id
                {
                    return Err(GovernanceDraftError::InvalidAction);
                }
                (
                    GovernanceEventKind::CardBindingChanged,
                    *user_card_id,
                    expected.generation,
                    next_generation(expected.generation)?,
                )
            }
            GovernanceAction::RetireRuleSet => {
                if draft.expected_binding_set.is_some() {
                    return Err(GovernanceDraftError::RevisionMismatch);
                }
                (
                    GovernanceEventKind::RuleSetVersionChanged,
                    head()?.rule_set_id,
                    head()?.generation,
                    next_generation(head()?.generation)?,
                )
            }
            GovernanceAction::ConfirmBinding {
                beneficiary_user_id,
                binding,
                confirmation,
                ..
            }
            | GovernanceAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                confirmation,
            } => {
                let Some(expected) = draft.expected_binding_set else {
                    return Err(GovernanceDraftError::RevisionMismatch);
                };
                if !nonzero(*beneficiary_user_id)
                    || !nonzero(binding.binding_id)
                    || !nonzero(binding.user_card_id)
                    || !nonzero(binding.rule_set_id)
                    || !nonzero(confirmation.confirmation_id)
                {
                    return Err(GovernanceDraftError::InvalidId);
                }
                if binding.rule_set_id != head()?.rule_set_id
                    || binding.user_card_id != expected.user_card_id
                    || confirmation.observed_version != head()?.current_version
                {
                    return Err(GovernanceDraftError::RevisionMismatch);
                }
                if binding.removal.is_some()
                    || binding.validity.is_some_and(|window| !window.is_valid())
                {
                    return Err(GovernanceDraftError::InvalidAction);
                }
                if confirmation.confirmer_user_id != draft.actor.user_id
                    || confirmation.operation_id != draft.operation_id.as_bytes()
                    || !field_valid(&confirmation.scope, MAX_SCOPE)
                    || !field_valid(&confirmation.confirmed_at, MAX_FIELD)
                    || confirmation.revocation.is_some()
                    || classify_binding_confirmations(
                        std::slice::from_ref(confirmation),
                        binding.binding_id,
                        binding.rule_set_id,
                        *beneficiary_user_id,
                    ) != BindingConfirmationState::Active
                {
                    return Err(GovernanceDraftError::InvalidConfirmation);
                }
                (
                    GovernanceEventKind::CardBindingChanged,
                    expected.user_card_id,
                    expected.generation,
                    next_generation(expected.generation)?,
                )
            }
            GovernanceAction::ReplaceRuleSetVersion {
                rule_set_id,
                version,
                confirmation,
            } => {
                if !nonzero(*rule_set_id) || !nonzero(confirmation.confirmation_id) {
                    return Err(GovernanceDraftError::InvalidId);
                }
                if *rule_set_id != head()?.rule_set_id || draft.expected_binding_set.is_some() {
                    return Err(GovernanceDraftError::RevisionMismatch);
                }
                // Reuse of an older non-current version is checked by the
                // transactional version history/allocator, not this comparison.
                if version.version() == head()?.current_version {
                    return Err(GovernanceDraftError::InvalidAction);
                }
                if confirmation.confirmer_user_id != draft.actor.user_id
                    || confirmation.operation_id != draft.operation_id.as_bytes()
                    || !field_valid(&confirmation.affected_scope, MAX_SCOPE)
                    || !field_valid(&confirmation.confirmed_at, MAX_FIELD)
                    || confirmation.revocation.is_some()
                    || classify_rule_set_change_confirmations(
                        std::slice::from_ref(confirmation),
                        *rule_set_id,
                        version.version(),
                    ) != RuleSetChangeConfirmationState::Active
                {
                    return Err(GovernanceDraftError::InvalidConfirmation);
                }
                (
                    GovernanceEventKind::RuleSetVersionChanged,
                    *rule_set_id,
                    head()?.generation,
                    next_generation(head()?.generation)?,
                )
            }
            GovernanceAction::RevokeConfirmation {
                beneficiary_user_id,
                binding_before,
                confirmation_id,
                confirmation_set_digest,
                revoked_at,
            } => {
                let expected = draft
                    .expected_binding_set
                    .ok_or(GovernanceDraftError::RevisionMismatch)?;
                if !nonzero(*beneficiary_user_id)
                    || !nonzero(*confirmation_id)
                    || !nonzero(binding_before.binding_id)
                    || !nonzero(expected.user_card_id)
                    || binding_before.user_card_id != expected.user_card_id
                    || binding_before.rule_set_id != head()?.rule_set_id
                    || binding_before.removal.is_some()
                    || binding_before.validity.is_some_and(|w| !w.is_valid())
                    || *confirmation_set_digest == [0; 32]
                    || *revoked_at <= 0
                {
                    return Err(GovernanceDraftError::InvalidAction);
                }
                (
                    GovernanceEventKind::CardBindingChanged,
                    expected.user_card_id,
                    expected.generation,
                    next_generation(expected.generation)?,
                )
            }
            GovernanceAction::UnbindRuleSet {
                beneficiary_user_id,
                binding_before,
                affected_scope,
                removed_at,
                ..
            } => {
                let Some(expected) = draft.expected_binding_set else {
                    return Err(GovernanceDraftError::RevisionMismatch);
                };
                if !nonzero(*beneficiary_user_id)
                    || !nonzero(binding_before.binding_id)
                    || !nonzero(binding_before.user_card_id)
                    || !nonzero(binding_before.rule_set_id)
                {
                    return Err(GovernanceDraftError::InvalidId);
                }
                if binding_before.rule_set_id != head()?.rule_set_id
                    || binding_before.user_card_id != expected.user_card_id
                {
                    return Err(GovernanceDraftError::RevisionMismatch);
                }
                if binding_before.removal.is_some()
                    || binding_before
                        .validity
                        .is_some_and(|window| !window.is_valid())
                    || *removed_at <= 0
                    || !field_valid(affected_scope, MAX_SCOPE)
                {
                    return Err(GovernanceDraftError::InvalidAction);
                }
                (
                    GovernanceEventKind::CardBindingChanged,
                    expected.user_card_id,
                    expected.generation,
                    next_generation(expected.generation)?,
                )
            }
        };
        let mut change_bytes = Vec::new();
        encode_draft(&mut change_bytes, &draft);
        if change_bytes.len() > MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES {
            return Err(GovernanceDraftError::InvalidField);
        }
        let change_digest = Sha256::digest(&change_bytes).into();
        let event = GovernanceEvent {
            schema_version: 1,
            operation_id: draft.operation_id,
            message_id: draft.message_id,
            tenant_id: draft.target_tenant_id,
            kind,
            aggregate_id,
            previous_generation,
            next_generation,
            change_digest,
        };
        Ok(Self { draft, event })
    }

    pub fn draft(&self) -> &GovernanceDraft {
        &self.draft
    }

    pub fn event(&self) -> &GovernanceEvent {
        &self.event
    }

    /// Canonical bytes committed by `event.change_digest`. These include the
    /// mutation's scope and confirmation fields and may be sensitive. They
    /// identify the requested change; they do not prove its authorization.
    pub fn canonical_change_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_draft(&mut bytes, &self.draft);
        bytes
    }
}

trait ByteSink {
    fn append(&mut self, value: &[u8]);
}

impl ByteSink for Sha256 {
    fn append(&mut self, value: &[u8]) {
        self.update(value);
    }
}

impl ByteSink for Vec<u8> {
    fn append(&mut self, value: &[u8]) {
        self.extend_from_slice(value);
    }
}

impl<T: ByteSink> ByteSink for &mut T {
    fn append(&mut self, value: &[u8]) {
        (**self).append(value);
    }
}

fn part(hash: &mut impl ByteSink, value: &[u8]) {
    hash.append(&(value.len() as u64).to_be_bytes());
    hash.append(value);
}

fn id_part(hash: &mut impl ByteSink, id: AuthorizationId) {
    part(hash, id.as_bytes());
}

/// Digest the entire observed confirmation set for an unbinding request.
/// This binds the before-image but cannot prove that the supplied set is
/// complete, current, authorized, or read from the durable source.
pub fn binding_confirmation_set_digest(
    binding_id: AuthorizationId,
    rule_set_id: AuthorizationId,
    confirmations: &[BindingConfirmationRecord],
) -> Result<[u8; 32], GovernanceDraftError> {
    if !nonzero(binding_id) || !nonzero(rule_set_id) {
        return Err(GovernanceDraftError::InvalidId);
    }
    if confirmations.len() > MAX_CONFIRMATIONS {
        return Err(GovernanceDraftError::InvalidField);
    }
    let mut ordered: Vec<_> = confirmations.iter().collect();
    ordered.sort_unstable_by_key(|confirmation| confirmation.confirmation_id);
    let mut previous = None;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-binding-confirmations/1\0");
    id_part(&mut hash, binding_id);
    id_part(&mut hash, rule_set_id);
    part(&mut hash, &(ordered.len() as u64).to_be_bytes());
    for confirmation in ordered {
        if !nonzero(confirmation.confirmation_id)
            || !nonzero(confirmation.confirmer_user_id)
            || !confirmation_timeline_valid_at(
                &confirmation.confirmed_at,
                confirmation.revocation,
                i64::MAX,
            )
            || previous == Some(confirmation.confirmation_id)
            || confirmation.binding_id != binding_id
            || confirmation.rule_set_id != rule_set_id
        {
            return Err(GovernanceDraftError::InvalidConfirmation);
        }
        if !field_valid(&confirmation.observed_version, MAX_FIELD)
            || !field_valid(&confirmation.scope, MAX_SCOPE)
            || !field_valid(&confirmation.operation_id, MAX_FIELD)
            || !field_valid(&confirmation.confirmed_at, MAX_FIELD)
        {
            return Err(GovernanceDraftError::InvalidField);
        }
        previous = Some(confirmation.confirmation_id);
        id_part(&mut hash, confirmation.confirmation_id);
        id_part(&mut hash, confirmation.confirmer_user_id);
        part(&mut hash, &confirmation.observed_version);
        part(&mut hash, &confirmation.scope);
        part(&mut hash, &confirmation.operation_id);
        part(&mut hash, &confirmation.confirmed_at);
        match confirmation.revocation {
            None => part(&mut hash, &[0]),
            Some(revocation) => {
                part(&mut hash, &[1]);
                part(&mut hash, &revocation.removed_at.to_be_bytes());
                id_part(&mut hash, revocation.removed_by);
            }
        }
    }
    Ok(hash.finalize().into())
}

fn window_part(hash: &mut impl ByteSink, window: Option<ValidityWindow>) {
    match window {
        None => part(hash, &[0]),
        Some(window) => {
            part(hash, &[1]);
            for boundary in [window.from, window.until] {
                match boundary {
                    None => part(hash, &[0]),
                    Some(value) => {
                        part(hash, &[1]);
                        part(hash, &value.to_be_bytes());
                    }
                }
            }
        }
    }
}

fn binding_part(hash: &mut impl ByteSink, binding: &BindingRecord) {
    for id in [
        binding.binding_id,
        binding.user_card_id,
        binding.rule_set_id,
    ] {
        id_part(hash, id);
    }
    part(
        hash,
        &[match binding.layer {
            BindingLayer::Base => 0,
            BindingLayer::Overlay => 1,
        }],
    );
    window_part(hash, binding.validity);
    part(
        hash,
        &[match binding.owner_scope {
            OwnerScope::SelfUser => 0,
            OwnerScope::AllUsers => 1,
        }],
    );
    part(
        hash,
        &[match binding.tenant_scope {
            TenantScope::SelfTenant => 0,
            TenantScope::SelfAndDescendants => 1,
        }],
    );
}

fn encode_head(hash: &mut impl ByteSink, head: &ExpectedRuleSet) {
    id_part(hash, head.rule_set_id);
    part(hash, &head.generation.get().to_be_bytes());
    part(hash, &head.current_version);
    part(hash, &head.current_hash);
}

fn encode_draft(mut hash: impl ByteSink, draft: &GovernanceDraft) {
    hash.append(CHANGE_DOMAIN);
    for id in [
        draft.operation_id,
        draft.message_id,
        draft.actor.user_id,
        draft.actor.identity_card_id,
        draft.actor.user_card_id,
        draft.actor.tenant_id,
        draft.target_tenant_id,
    ] {
        id_part(&mut hash, id);
    }
    if let Some(head) = &draft.expected_rule_set {
        encode_head(&mut hash, head);
    } else {
        part(&mut hash, &[]);
    }
    match draft.expected_binding_set {
        None => part(&mut hash, &[0]),
        Some(expected) => {
            part(&mut hash, &[1]);
            id_part(&mut hash, expected.user_card_id);
            part(&mut hash, &expected.generation.get().to_be_bytes());
        }
    }
    match &draft.action {
        GovernanceAction::SetUserCardState {
            beneficiary_user_id,
            user_card_id,
            enable,
            rule_sets,
        } => {
            part(&mut hash, b"set-user-card-state");
            id_part(&mut hash, *beneficiary_user_id);
            id_part(&mut hash, *user_card_id);
            part(&mut hash, &[u8::from(*enable)]);
            part(&mut hash, &(rule_sets.len() as u64).to_be_bytes());
            for head in rule_sets {
                encode_head(&mut hash, head);
            }
        }
        GovernanceAction::RetireRuleSet => part(&mut hash, b"retire-rule-set"),
        GovernanceAction::RevokeConfirmation {
            beneficiary_user_id,
            binding_before,
            confirmation_id,
            confirmation_set_digest,
            revoked_at,
        } => {
            part(&mut hash, b"revoke-confirmation");
            id_part(&mut hash, *beneficiary_user_id);
            binding_part(&mut hash, binding_before);
            id_part(&mut hash, *confirmation_id);
            part(&mut hash, confirmation_set_digest);
            part(&mut hash, &revoked_at.to_be_bytes());
        }
        GovernanceAction::ConfirmBinding {
            beneficiary_user_id,
            binding,
            confirmation,
            ..
        }
        | GovernanceAction::BindRuleSet {
            beneficiary_user_id,
            binding,
            confirmation,
        } => {
            if let GovernanceAction::ConfirmBinding {
                confirmation_set_digest,
                ..
            } = &draft.action
            {
                part(&mut hash, b"confirm-binding");
                part(&mut hash, confirmation_set_digest);
            } else {
                part(&mut hash, b"bind-rule-set");
            }
            id_part(&mut hash, *beneficiary_user_id);
            binding_part(&mut hash, binding);
            id_part(&mut hash, confirmation.confirmation_id);
            id_part(&mut hash, confirmation.binding_id);
            id_part(&mut hash, confirmation.rule_set_id);
            part(&mut hash, &confirmation.observed_version);
            id_part(&mut hash, confirmation.confirmer_user_id);
            part(&mut hash, &confirmation.scope);
            part(&mut hash, &confirmation.operation_id);
            part(&mut hash, &confirmation.confirmed_at);
        }
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id,
            binding_before,
            confirmation_set_digest,
            affected_scope,
            removed_at,
        } => {
            part(&mut hash, b"unbind-rule-set");
            id_part(&mut hash, *beneficiary_user_id);
            binding_part(&mut hash, binding_before);
            part(&mut hash, confirmation_set_digest);
            part(&mut hash, affected_scope);
            part(&mut hash, &removed_at.to_be_bytes());
        }
        GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id,
            version,
            confirmation,
        } => {
            part(&mut hash, b"replace-rule-set-version");
            id_part(&mut hash, *rule_set_id);
            part(&mut hash, version.version());
            // The verified digest commits to content and timestamp.
            part(&mut hash, version.hash());
            id_part(&mut hash, confirmation.confirmation_id);
            id_part(&mut hash, confirmation.rule_set_id);
            part(&mut hash, &confirmation.version);
            id_part(&mut hash, confirmation.confirmer_user_id);
            part(&mut hash, &confirmation.affected_scope);
            part(&mut hash, &confirmation.operation_id);
            part(&mut hash, &confirmation.confirmed_at);
        }
    }
}

#[cfg(test)]
mod tests;
