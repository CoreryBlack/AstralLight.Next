//! Deterministic all-or-nothing governance batch preparation.
//!
//! This value is not admission or a database receipt. Each change, the batch
//! commitment, all audit associations and all outbox messages must be checked
//! and committed together by an authorized transaction. A partial result or an
//! unknown commit cannot be replayed without exact durable reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::{
    AuthorizationId, CandidateIdentity, GovernanceEvent, GovernanceEventKind,
    PreparedGovernanceChange,
};

pub const MAX_GOVERNANCE_BATCH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceBatch {
    batch_id: AuthorizationId,
    actor: CandidateIdentity,
    target_tenant_id: AuthorizationId,
    changes: Vec<PreparedGovernanceChange>,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceBatchError {
    #[error("batch, actor or target identity is zero")]
    InvalidId,
    #[error("batch must contain between one and 64 changes")]
    InvalidSize,
    #[error("batch changes have different actors or target tenants")]
    MixedAuthority,
    #[error("operation or message identity is reused within the batch")]
    DuplicateIdentity,
    #[error("changes to one aggregate do not form a contiguous generation chain")]
    NonContiguousGeneration,
    #[error("a stored event has an invalid wire version, identity or generation")]
    InvalidEvent,
}

fn kind_byte(kind: GovernanceEventKind) -> u8 {
    match kind {
        GovernanceEventKind::CardBindingChanged => 1,
        GovernanceEventKind::RuleSetVersionChanged => 2,
    }
}

/// Recompute a bounded batch commitment from its ordered durable event rows.
///
/// This checks structure and exact identity, not origin, admission, audit or
/// commit. The caller must read all rows from one consistent database view,
/// check the declared count and ordinal sequence, match every row's actor to
/// `actor`, and verify the stored digest and admission/audit associations.
pub fn governance_batch_digest(
    batch_id: AuthorizationId,
    actor: CandidateIdentity,
    target_tenant_id: AuthorizationId,
    events: &[GovernanceEvent],
) -> Result<[u8; 32], GovernanceBatchError> {
    if [
        batch_id,
        actor.user_id,
        actor.identity_card_id,
        actor.user_card_id,
        actor.tenant_id,
        target_tenant_id,
    ]
    .into_iter()
    .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(GovernanceBatchError::InvalidId);
    }
    if events.is_empty() || events.len() > MAX_GOVERNANCE_BATCH {
        return Err(GovernanceBatchError::InvalidSize);
    }
    let mut operation_ids = BTreeSet::new();
    let mut message_ids = BTreeSet::new();
    let mut heads = BTreeMap::new();
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-batch/1\0");
    hash.update(batch_id.as_bytes());
    for id in [
        actor.user_id,
        actor.identity_card_id,
        actor.user_card_id,
        actor.tenant_id,
        target_tenant_id,
    ] {
        hash.update(id.as_bytes());
    }
    hash.update((events.len() as u64).to_be_bytes());
    for event in events {
        event
            .encode_json()
            .map_err(|_| GovernanceBatchError::InvalidEvent)?;
        if event.tenant_id != target_tenant_id {
            return Err(GovernanceBatchError::MixedAuthority);
        }
        if !operation_ids.insert(event.operation_id) || !message_ids.insert(event.message_id) {
            return Err(GovernanceBatchError::DuplicateIdentity);
        }
        let scope = (kind_byte(event.kind), event.aggregate_id);
        if heads
            .get(&scope)
            .is_some_and(|previous| *previous != event.previous_generation)
        {
            return Err(GovernanceBatchError::NonContiguousGeneration);
        }
        heads.insert(scope, event.next_generation);
        hash.update([kind_byte(event.kind)]);
        hash.update(event.aggregate_id.as_bytes());
        hash.update(event.operation_id.as_bytes());
        hash.update(event.message_id.as_bytes());
        hash.update(event.previous_generation.get().to_be_bytes());
        hash.update(event.next_generation.get().to_be_bytes());
        hash.update(event.change_digest);
    }
    Ok(hash.finalize().into())
}

impl GovernanceBatch {
    /// Prepare one ordered, bounded atomic unit. Changes for the same aggregate
    /// must advance its generation in input order; unrelated scopes can interleave.
    pub fn prepare(
        batch_id: AuthorizationId,
        changes: Vec<PreparedGovernanceChange>,
    ) -> Result<Self, GovernanceBatchError> {
        if changes.is_empty() || changes.len() > MAX_GOVERNANCE_BATCH {
            return Err(GovernanceBatchError::InvalidSize);
        }
        let actor = changes[0].draft().actor;
        let target_tenant_id = changes[0].draft().target_tenant_id;
        if changes.iter().any(|change| {
            change.draft().actor != actor || change.draft().target_tenant_id != target_tenant_id
        }) {
            return Err(GovernanceBatchError::MixedAuthority);
        }
        let mut transitions = BTreeSet::new();
        let mut confirmations = BTreeSet::new();
        let mut confirmation_ids = BTreeSet::new();
        for change in &changes {
            if let Some(id) = change.draft().action.inserted_confirmation_id() {
                if !confirmation_ids.insert(id) {
                    return Err(GovernanceBatchError::DuplicateIdentity);
                }
            }
            match &change.draft().action {
                super::GovernanceAction::SetUserCardState { user_card_id, .. }
                    if !transitions.insert(*user_card_id) =>
                {
                    return Err(GovernanceBatchError::DuplicateIdentity)
                }
                super::GovernanceAction::ConfirmBinding { binding, .. }
                | super::GovernanceAction::BindRuleSet { binding, .. }
                    if !confirmations.insert(binding.binding_id) =>
                {
                    return Err(GovernanceBatchError::DuplicateIdentity)
                }
                _ => {}
            }
        }
        let events: Vec<_> = changes
            .iter()
            .map(|change| change.event().clone())
            .collect();
        let digest = governance_batch_digest(batch_id, actor, target_tenant_id, &events)?;
        Ok(Self {
            batch_id,
            actor,
            target_tenant_id,
            changes,
            digest,
        })
    }

    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub fn target_tenant_id(&self) -> AuthorizationId {
        self.target_tenant_id
    }
    pub fn changes(&self) -> &[PreparedGovernanceChange] {
        &self.changes
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

#[cfg(test)]
mod tests;
