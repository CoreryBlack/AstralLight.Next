//! Candidate commitments for publishing source versions in their source transaction.
//!
//! This is structural planning only: input observations are not trusted and
//! the plan is neither policy admission, committed state, nor node readiness.
//! A transaction owner must independently capture and lock every source scope,
//! verify the previous durable head, apply the admitted batch, capture the new
//! source, and atomically write these commitments with source, audit and outbox.

use std::{collections::BTreeMap, num::NonZeroU64};

use sha2::{Digest, Sha256};

use super::{
    governance_batch_digest, AuthorizationId, CandidateIdentity, GovernanceBatch, GovernanceEvent,
    GovernanceEventKind, PublicationScope, PublicationScopeKind,
};

type ScopeKey = (AuthorizationId, u8, AuthorizationId);

/// Canonically bind the global witness transition to this exact governance
/// batch. This is a digest, not proof of admission or complete writer coverage.
pub fn witness_governance_mutation_digest(batch: &GovernanceBatch) -> [u8; 32] {
    witness_governance_identity_digest(batch.batch_id(), batch.digest())
}

pub fn witness_governance_identity_digest(
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/witnessed-governance-batch/1\0");
    hash.update(batch_id.as_bytes());
    hash.update(batch_digest);
    hash.finalize().into()
}

/// Source observations supplied by the transaction owner for one exact scope.
/// Neither the observations nor their hashes prove freshness or completeness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicScopeChange {
    pub scope: PublicationScope,
    pub before_generation: NonZeroU64,
    pub before_hash: [u8; 32],
    pub before_commitment: [u8; 32],
    pub after_generation: NonZeroU64,
    pub after_hash: [u8; 32],
}

/// One structurally checked scope and its batch-bound commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicScopeCommitment {
    change: AtomicScopeChange,
    events: Vec<GovernanceEvent>,
    digest: [u8; 32],
}

impl AtomicScopeCommitment {
    pub fn change(&self) -> &AtomicScopeChange {
        &self.change
    }

    pub fn events(&self) -> &[GovernanceEvent] {
        &self.events
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// A complete candidate for exactly the scopes named by one governance batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicCommitPlan {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    scopes: Vec<AtomicScopeCommitment>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AtomicCommitPlanError {
    #[error("batch identity, actor, event order or digest conflicts")]
    BatchConflict,
    #[error("source observations do not cover exactly the batch scopes")]
    ScopeCoverage,
    #[error("source hashes or generation transitions are invalid")]
    SourceConflict,
    #[error("batch event is invalid or has a non-contiguous generation")]
    EventConflict,
}

fn scope_key(scope: PublicationScope) -> ScopeKey {
    let kind = match scope.kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    };
    (scope.tenant_id, kind, scope.aggregate_id)
}

fn event_scope(event: &GovernanceEvent) -> PublicationScope {
    PublicationScope {
        tenant_id: event.tenant_id,
        aggregate_id: event.aggregate_id,
        kind: match event.kind {
            GovernanceEventKind::CardBindingChanged => PublicationScopeKind::CardBindings,
            GovernanceEventKind::RuleSetVersionChanged => PublicationScopeKind::SharedRuleSet,
        },
    }
}

impl AtomicCommitPlan {
    /// Bind every batch event to exactly one source before/after observation.
    /// Scope ordering is canonical; each scope's events retain batch order.
    pub fn prepare(
        batch: &GovernanceBatch,
        observations: &[AtomicScopeChange],
    ) -> Result<Self, AtomicCommitPlanError> {
        let events: Vec<_> = batch
            .changes()
            .iter()
            .map(|change| change.event().clone())
            .collect();
        Self::from_event_rows(
            batch.batch_id(),
            batch.actor(),
            batch.target_tenant_id(),
            batch.digest(),
            &events,
            observations,
        )
    }

    /// Reconstruct a candidate from complete durable event rows. The caller
    /// must still verify the signed admission, audit, selected writer, source
    /// and transaction outcome; this is not a committed receipt.
    pub fn from_event_rows(
        batch_id: AuthorizationId,
        actor: CandidateIdentity,
        target_tenant_id: AuthorizationId,
        expected_batch_digest: &[u8; 32],
        batch_events: &[GovernanceEvent],
        observations: &[AtomicScopeChange],
    ) -> Result<Self, AtomicCommitPlanError> {
        use AtomicCommitPlanError as Error;
        let actual = governance_batch_digest(batch_id, actor, target_tenant_id, batch_events)
            .map_err(|_| Error::BatchConflict)?;
        if &actual != expected_batch_digest {
            return Err(Error::BatchConflict);
        }
        let mut events = BTreeMap::<ScopeKey, Vec<GovernanceEvent>>::new();
        for event in batch_events {
            event.encode_json().map_err(|_| Error::EventConflict)?;
            events
                .entry(scope_key(event_scope(event)))
                .or_default()
                .push(event.clone());
        }
        let mut sources = BTreeMap::new();
        for observation in observations {
            if observation.scope.tenant_id != target_tenant_id
                || observation.scope.tenant_id.as_bytes() == &[0; 16]
                || observation.scope.aggregate_id.as_bytes() == &[0; 16]
                || sources
                    .insert(scope_key(observation.scope), observation)
                    .is_some()
            {
                return Err(Error::ScopeCoverage);
            }
        }
        if sources.len() != events.len() {
            return Err(Error::ScopeCoverage);
        }

        let mut scopes = Vec::with_capacity(events.len());
        for (key, scope_events) in events {
            let source = sources.remove(&key).ok_or(Error::ScopeCoverage)?;
            if source.before_hash == [0; 32]
                || source.before_commitment == [0; 32]
                || source.after_hash == [0; 32]
                || source.after_generation.get() == u64::MAX
            {
                return Err(Error::SourceConflict);
            }
            let mut next = source.before_generation;
            for event in &scope_events {
                if event.previous_generation != next {
                    return Err(Error::EventConflict);
                }
                next = event.next_generation;
            }
            if next != source.after_generation {
                return Err(Error::SourceConflict);
            }

            let mut hash = Sha256::new();
            hash.update(b"astrallight/unified-authorization/atomic-commit-scope/1\0");
            hash.update(batch_id.as_bytes());
            hash.update(expected_batch_digest);
            hash.update(key.0.as_bytes());
            hash.update([key.1]);
            hash.update(key.2.as_bytes());
            hash.update(source.before_generation.get().to_be_bytes());
            hash.update(source.before_hash);
            hash.update(source.before_commitment);
            hash.update(source.after_generation.get().to_be_bytes());
            hash.update(source.after_hash);
            hash.update((scope_events.len() as u64).to_be_bytes());
            for event in &scope_events {
                hash.update(event.operation_id.as_bytes());
                hash.update(event.message_id.as_bytes());
                hash.update(event.previous_generation.get().to_be_bytes());
                hash.update(event.next_generation.get().to_be_bytes());
                hash.update(event.change_digest);
            }
            scopes.push(AtomicScopeCommitment {
                change: source.clone(),
                events: scope_events,
                digest: hash.finalize().into(),
            });
        }
        Ok(Self {
            batch_id,
            batch_digest: *expected_batch_digest,
            scopes,
        })
    }

    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }

    pub fn batch_digest(&self) -> &[u8; 32] {
        &self.batch_digest
    }

    pub fn scopes(&self) -> &[AtomicScopeCommitment] {
        &self.scopes
    }
}

#[cfg(test)]
mod tests;
