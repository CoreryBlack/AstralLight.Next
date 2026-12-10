//! Deterministic publication plans for the distributed unified model.
//!
//! A plan is not a durable publication, source admission, lease or coverage
//! proof. The projector must read the complete ordered event range and source
//! facts from the authoritative database, verify admission/audit and ownership,
//! then commit the exact head under lease and generation fences. Readers must
//! independently prove that commitment and compare it with current authority.

use std::{collections::BTreeSet, num::NonZeroU64};

use sha2::{Digest, Sha256};

use super::{AuthorizationId, GovernanceEvent, GovernanceEventKind};

const MAX_EVENTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationScopeKind {
    CardBindings,
    SharedRuleSet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationScope {
    pub tenant_id: AuthorizationId,
    pub aggregate_id: AuthorizationId,
    pub kind: PublicationScopeKind,
}

/// The previous committed-head *observation*. Provenance is an external gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationBoundary {
    pub scope: PublicationScope,
    pub publication_revision: NonZeroU64,
    pub source_generation: NonZeroU64,
    pub artifact_hash: [u8; 32],
    pub commitment_hash: [u8; 32],
}

/// Complete requested transition to be persisted atomically by a projector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationPlan {
    pub previous: PublicationBoundary,
    pub next: PublicationBoundary,
    pub event_count: usize,
    pub events_hash: [u8; 32],
    pub last_operation_id: AuthorizationId,
    pub last_message_id: AuthorizationId,
}

/// Candidate bootstrap anchor for one publication scope.
///
/// Preparing this value does not approve a bootstrap. A caller must establish
/// its provenance independently: either an approved deployment pin, or a
/// verified governed creation proof under the configured signing authority.
/// A database row or a client request alone is never such proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationBootstrapAnchor {
    scope: PublicationScope,
    bootstrap_id: AuthorizationId,
    artifact_hash: [u8; 32],
    approval_digest: [u8; 32],
    evidence_reference: Vec<u8>,
    created_at: i64,
    commitment_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationBootstrapError {
    #[error("invalid bootstrap scope, identity, evidence or time")]
    Invalid,
}

impl PublicationBootstrapAnchor {
    /// Bind the complete bootstrap scope, artifact and operator evidence using
    /// one deterministic versioned encoding. No authorization is implied.
    pub fn prepare(
        scope: PublicationScope,
        bootstrap_id: AuthorizationId,
        artifact_hash: [u8; 32],
        approval_digest: [u8; 32],
        evidence_reference: Vec<u8>,
        created_at: i64,
    ) -> Result<Self, PublicationBootstrapError> {
        if !nonzero(scope.tenant_id)
            || !nonzero(scope.aggregate_id)
            || !nonzero(bootstrap_id)
            || approval_digest == [0; 32]
            || evidence_reference.is_empty()
            || evidence_reference.len() > 255
            || created_at <= 0
        {
            return Err(PublicationBootstrapError::Invalid);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/publication-bootstrap/1\0");
        hash.update([scope_kind_byte(scope.kind)]);
        hash.update(scope.tenant_id.as_bytes());
        hash.update(scope.aggregate_id.as_bytes());
        hash.update(bootstrap_id.as_bytes());
        hash.update(1u64.to_be_bytes());
        hash.update(artifact_hash);
        hash.update(approval_digest);
        hash.update((evidence_reference.len() as u64).to_be_bytes());
        hash.update(&evidence_reference);
        hash.update(created_at.to_be_bytes());
        Ok(Self {
            scope,
            bootstrap_id,
            artifact_hash,
            approval_digest,
            evidence_reference,
            created_at,
            commitment_hash: hash.finalize().into(),
        })
    }

    pub fn scope(&self) -> PublicationScope {
        self.scope
    }
    pub fn bootstrap_id(&self) -> AuthorizationId {
        self.bootstrap_id
    }
    pub fn approval_digest(&self) -> &[u8; 32] {
        &self.approval_digest
    }
    pub fn evidence_reference(&self) -> &[u8] {
        &self.evidence_reference
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }

    pub fn boundary(&self) -> PublicationBoundary {
        PublicationBoundary {
            scope: self.scope,
            publication_revision: NonZeroU64::MIN,
            source_generation: NonZeroU64::MIN,
            artifact_hash: self.artifact_hash,
            commitment_hash: self.commitment_hash,
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationPlanError {
    #[error("publication scope or version is invalid")]
    InvalidBoundary,
    #[error("source generation and digest disagree at the same version")]
    SourceDigestConflict,
    #[error("source is already covered")]
    NoChanges,
    #[error("event set is empty, incomplete or non-contiguous")]
    IncompleteCoverage,
    #[error("event does not belong to the requested publication scope")]
    ScopeMismatch,
    #[error("event identifiers or generations are duplicated")]
    DuplicateEvent,
    #[error("event encoding or fields are invalid")]
    InvalidEvent,
    #[error("publication event budget is exceeded")]
    TooManyEvents,
    #[error("publication revision is exhausted")]
    ExhaustedRevision,
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn scope_kind_byte(kind: PublicationScopeKind) -> u8 {
    match kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    }
}

fn expected_event_kind(kind: PublicationScopeKind) -> GovernanceEventKind {
    match kind {
        PublicationScopeKind::CardBindings => GovernanceEventKind::CardBindingChanged,
        PublicationScopeKind::SharedRuleSet => GovernanceEventKind::RuleSetVersionChanged,
    }
}

fn next_revision(revision: NonZeroU64) -> Result<NonZeroU64, PublicationPlanError> {
    revision
        .get()
        .checked_add(1)
        .filter(|next| *next < u64::MAX)
        .and_then(NonZeroU64::new)
        .ok_or(PublicationPlanError::ExhaustedRevision)
}

/// Assemble a bounded, gap-free range of source events, independent of their
/// delivery order. A changed source version must have exactly one event for
/// every generation; no duplicate, truncated or cross-scope range is accepted.
///
/// Callers must still prove that the previous boundary is committed, that the
/// database returned *all* relevant admitted events and complete source facts,
/// and that every source writer advances its generation in the same transaction.
pub fn plan_publication(
    previous: &PublicationBoundary,
    current_source_generation: NonZeroU64,
    current_artifact_hash: [u8; 32],
    events: &[GovernanceEvent],
) -> Result<PublicationPlan, PublicationPlanError> {
    if !nonzero(previous.scope.tenant_id)
        || !nonzero(previous.scope.aggregate_id)
        || previous.source_generation.get() == u64::MAX
        || current_source_generation.get() == u64::MAX
        || previous.publication_revision.get() == u64::MAX
        || current_source_generation < previous.source_generation
    {
        return Err(PublicationPlanError::InvalidBoundary);
    }
    if events.len() > MAX_EVENTS {
        return Err(PublicationPlanError::TooManyEvents);
    }
    if current_source_generation == previous.source_generation {
        if current_artifact_hash != previous.artifact_hash {
            return Err(PublicationPlanError::SourceDigestConflict);
        }
        return if events.is_empty() {
            Err(PublicationPlanError::NoChanges)
        } else {
            Err(PublicationPlanError::IncompleteCoverage)
        };
    }
    if events.is_empty() {
        return Err(PublicationPlanError::IncompleteCoverage);
    }

    let mut ordered: Vec<_> = events.iter().collect();
    ordered.sort_unstable_by_key(|event| event.previous_generation);
    let mut operation_ids = BTreeSet::new();
    let mut message_ids = BTreeSet::new();
    let mut generations = BTreeSet::new();
    let mut source_generation = previous.source_generation;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/publication-events/1\0");
    hash.update([scope_kind_byte(previous.scope.kind)]);
    hash.update(previous.scope.tenant_id.as_bytes());
    hash.update(previous.scope.aggregate_id.as_bytes());
    hash.update((events.len() as u64).to_be_bytes());
    for event in &ordered {
        event
            .encode_json()
            .map_err(|_| PublicationPlanError::InvalidEvent)?;
        if event.kind != expected_event_kind(previous.scope.kind)
            || event.tenant_id != previous.scope.tenant_id
            || event.aggregate_id != previous.scope.aggregate_id
        {
            return Err(PublicationPlanError::ScopeMismatch);
        }
        if !operation_ids.insert(event.operation_id)
            || !message_ids.insert(event.message_id)
            || !generations.insert(event.previous_generation)
        {
            return Err(PublicationPlanError::DuplicateEvent);
        }
        if event.previous_generation != source_generation {
            return Err(PublicationPlanError::IncompleteCoverage);
        }
        source_generation = event.next_generation;
        hash.update(event.operation_id.as_bytes());
        hash.update(event.message_id.as_bytes());
        hash.update(event.previous_generation.get().to_be_bytes());
        hash.update(event.next_generation.get().to_be_bytes());
        hash.update(event.change_digest);
    }
    if source_generation != current_source_generation {
        return Err(PublicationPlanError::IncompleteCoverage);
    }
    let events_hash: [u8; 32] = hash.finalize().into();
    let publication_revision = next_revision(previous.publication_revision)?;
    let mut commitment = Sha256::new();
    commitment.update(b"astrallight/unified-authorization/publication-head/1\0");
    commitment.update([scope_kind_byte(previous.scope.kind)]);
    commitment.update(previous.scope.tenant_id.as_bytes());
    commitment.update(previous.scope.aggregate_id.as_bytes());
    commitment.update(previous.commitment_hash);
    commitment.update(previous.publication_revision.get().to_be_bytes());
    commitment.update(previous.source_generation.get().to_be_bytes());
    commitment.update(previous.artifact_hash);
    commitment.update(publication_revision.get().to_be_bytes());
    commitment.update(current_source_generation.get().to_be_bytes());
    commitment.update(current_artifact_hash);
    commitment.update(events_hash);
    let last = ordered
        .last()
        .ok_or(PublicationPlanError::IncompleteCoverage)?;
    Ok(PublicationPlan {
        previous: previous.clone(),
        next: PublicationBoundary {
            scope: previous.scope,
            publication_revision,
            source_generation: current_source_generation,
            artifact_hash: current_artifact_hash,
            commitment_hash: commitment.finalize().into(),
        },
        event_count: events.len(),
        events_hash,
        last_operation_id: last.operation_id,
        last_message_id: last.message_id,
    })
}

#[cfg(test)]
mod tests;
