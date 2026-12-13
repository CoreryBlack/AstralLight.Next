//! Strict, bounded reads of signed atomic scope versions and genesis anchors.
//!
//! A checked chain proves only that the selected database returned a consistent
//! committed head, event history and associated ledger rows matching the trusted
//! bootstrap anchor. It is not a policy admission: the caller must still prove
//! the database topology, source-writer admission, complete current source and
//! identity/target facts, final freshness and applicable audit requirements.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationBoundary, SignedGovernanceAdmission,
};
use sqlx::{MySql, MySqlPool, Transaction};

mod dynamic_anchor;
mod dynamic_card;
mod dynamic_rule_set;
mod publisher;
mod read;

pub use dynamic_card::{
    reconcile_dynamic_card_creation, reconcile_dynamic_card_creation_in_transaction,
    resolve_dynamic_card_bootstrap, resolve_dynamic_card_bootstrap_in_transaction,
    stage_dynamic_card_creation, verify_dynamic_card_bootstrap, DynamicCardBootstrapError,
    DynamicCardBootstrapMaterial, DynamicCardCreationReceipt,
};
pub use dynamic_rule_set::{
    reconcile_dynamic_rule_set_creation, reconcile_dynamic_rule_set_creation_in_transaction,
    resolve_dynamic_rule_set_bootstrap, resolve_dynamic_rule_set_bootstrap_in_transaction,
    stage_dynamic_rule_set_creation, verify_dynamic_rule_set_bootstrap,
    DynamicRuleSetBootstrapError, DynamicRuleSetBootstrapMaterial, DynamicRuleSetCreationReceipt,
};
pub(crate) use publisher::stage_scope_bootstrap_in_tx;
pub use publisher::{
    bootstrap_unified_scope, inspect_uninitialized_scope, reconcile_unified_scope_bootstrap,
    CommittedScopeBootstrap, ScopeBootstrapBudget, ScopeBootstrapCandidate, ScopeBootstrapError,
};

/// Compatibility name for the shared, externally configured writer identity.
pub use crate::UnifiedDatabaseAuthority as PublicationReadAuthority;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REVISIONS: usize = 4096;
const MAX_EVENTS: usize = 4096;
const MAX_BATCHES: usize = 256;
const MAX_BATCH_ITEMS: usize = 4096;
pub(crate) const MAX_AUDIT_CHANGE_BYTES: usize = 64 * 1024 * 1024;

/// Explicit bounds apply to the entire chain and all referenced batch items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationReadBudget {
    max_revisions: usize,
    max_events: usize,
    max_batches: usize,
    max_batch_items: usize,
    max_audit_change_bytes: usize,
    timeout: Duration,
}

impl PublicationReadBudget {
    pub fn new(
        max_revisions: usize,
        max_events: usize,
        max_batches: usize,
        max_batch_items: usize,
        timeout: Duration,
    ) -> Result<Self, PublicationReadError> {
        if !(1..=MAX_REVISIONS).contains(&max_revisions)
            || !(1..=MAX_EVENTS).contains(&max_events)
            || !(1..=MAX_BATCHES).contains(&max_batches)
            || !(1..=MAX_BATCH_ITEMS).contains(&max_batch_items)
            || timeout.is_zero()
            || timeout > MAX_TIMEOUT
        {
            return Err(PublicationReadError::InvalidRequest);
        }
        Ok(Self {
            max_revisions,
            max_events,
            max_batches,
            max_batch_items,
            max_audit_change_bytes: MAX_AUDIT_CHANGE_BYTES,
            timeout,
        })
    }

    pub(crate) fn limit_audit_change_bytes(mut self, remaining: usize) -> Self {
        self.max_audit_change_bytes = self.max_audit_change_bytes.min(remaining);
        self
    }

    /// Bound the total canonical change material hashed by one publication
    /// read. Zero permits only event-free bootstrap scopes.
    pub fn with_max_audit_change_bytes(mut self, max: usize) -> Result<Self, PublicationReadError> {
        if max > MAX_AUDIT_CHANGE_BYTES {
            return Err(PublicationReadError::InvalidRequest);
        }
        self.max_audit_change_bytes = max;
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationReadError {
    #[error("invalid publication reader configuration or budget")]
    InvalidRequest,
    #[error("the requested publication head is absent")]
    Missing,
    #[error("publication, event, batch or audit coverage is incomplete")]
    Incomplete,
    #[error("publication commitment, bootstrap or source association conflicts")]
    Conflict,
    #[error("publication chain exceeds its bounded read budget")]
    BudgetExceeded,
    #[error("publication database or authority state is unknown")]
    Unknown,
}

/// A successful committed-chain read, not an ALLOW or current source proof.
#[derive(Debug)]
pub struct DurablePublicationChain {
    head: PublicationBoundary,
    revision_count: usize,
    event_count: usize,
    batch_count: usize,
    batch_item_count: usize,
    audit_change_bytes: usize,
    admissions: Vec<PublicationAdmission>,
}

/// A constant-size proof of one scope's current atomic version. It carries the
/// pinned bootstrap boundary and, when the scope has advanced, only the signed
/// batch that installed the current head. It does not prove historical
/// continuity by itself; callers using this form must enforce the independent
/// source rollback witness around the complete request and verify current
/// source facts in the same database snapshot.
#[derive(Debug)]
pub struct CurrentAtomicScopeProof {
    pub(crate) change: Option<astral_types::unified_authorization::AtomicScopeChange>,
    head: PublicationBoundary,
    batch_id: Option<AuthorizationId>,
    admission: Option<PublicationAdmission>,
    revision_count: usize,
    event_count: usize,
    batch_item_count: usize,
    audit_change_bytes: usize,
}

impl CurrentAtomicScopeProof {
    pub fn head(&self) -> &PublicationBoundary {
        &self.head
    }

    pub fn revision_count(&self) -> usize {
        self.revision_count
    }

    pub fn event_count(&self) -> usize {
        self.event_count
    }

    pub fn batch_count(&self) -> usize {
        usize::from(self.admission.is_some())
    }

    pub fn batch_id(&self) -> Option<AuthorizationId> {
        self.batch_id
    }

    pub fn verify_governance_admissions(
        &self,
        verifier: &crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), PublicationReadError> {
        let Some(admission) = &self.admission else {
            return if self.event_count == 0 {
                Ok(())
            } else {
                Err(PublicationReadError::Incomplete)
            };
        };
        crate::unified_atomic_commit::verify_scope_signatures(verifier, &admission.signatures)
            .map_err(|_| PublicationReadError::Conflict)?;
        let signed = admission
            .signed
            .as_ref()
            .ok_or(PublicationReadError::Incomplete)?;
        verifier
            .verify_ledger_header(&admission.header, signed)
            .map_err(|_| PublicationReadError::Conflict)
    }

    pub(crate) fn batch_item_count(&self) -> usize {
        self.batch_item_count
    }

    pub(crate) fn audit_change_bytes(&self) -> usize {
        self.audit_change_bytes
    }
}

#[derive(Debug)]
struct PublicationAdmission {
    signatures: Vec<crate::unified_atomic_commit::ScopeSignature>,
    header: crate::unified_governance_ledger::BatchLedgerHeader,
    signed: Option<SignedGovernanceAdmission>,
}

impl DurablePublicationChain {
    pub fn head(&self) -> &PublicationBoundary {
        &self.head
    }
    pub fn revision_count(&self) -> usize {
        self.revision_count
    }
    pub fn event_count(&self) -> usize {
        self.event_count
    }
    pub fn batch_count(&self) -> usize {
        self.batch_count
    }

    /// A structural chain may contain unsigned internal-test events. A formal
    /// reader must separately verify every referenced batch with its pinned key.
    pub fn verify_governance_admissions(
        &self,
        verifier: &crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), PublicationReadError> {
        if self.admissions.len() != self.batch_count
            || (self.event_count != 0 && self.admissions.is_empty())
        {
            return Err(PublicationReadError::Incomplete);
        }
        for admission in &self.admissions {
            crate::unified_atomic_commit::verify_scope_signatures(verifier, &admission.signatures)
                .map_err(|_| PublicationReadError::Conflict)?;
            let signed = admission
                .signed
                .as_ref()
                .ok_or(PublicationReadError::Incomplete)?;
            verifier
                .verify_ledger_header(&admission.header, signed)
                .map_err(|_| PublicationReadError::Conflict)?;
        }
        Ok(())
    }
    pub(crate) fn batch_item_count(&self) -> usize {
        self.batch_item_count
    }
    pub(crate) fn audit_change_bytes(&self) -> usize {
        self.audit_change_bytes
    }
}

/// Caller must use the same consistent snapshot for source and session reads,
/// and independently apply authority checks, timeout and final freshness.
pub(crate) async fn read_committed_publication_chain_in_tx(
    tx: &mut Transaction<'_, MySql>,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, PublicationReadError> {
    read::read_chain_in_tx(tx, anchor, budget).await
}

/// Read only the pinned bootstrap or the single batch that installed the
/// current scope head. The caller must compare the captured source generation
/// and artifact hash and enforce an independent rollback witness.
pub(crate) async fn read_current_atomic_scope_in_tx(
    tx: &mut Transaction<'_, MySql>,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<CurrentAtomicScopeProof, PublicationReadError> {
    read::read_current_scope_in_tx(tx, anchor, budget).await
}

/// Verify only rows after a content root's previously checked scope boundary.
/// The caller must keep the checkpoint root current and verify current source
/// in the same transaction before accepting the returned head.
pub(crate) async fn read_committed_publication_suffix_in_tx(
    tx: &mut Transaction<'_, MySql>,
    anchor: &PublicationBootstrapAnchor,
    checkpoint: &PublicationBoundary,
    checkpoint_time: i64,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, PublicationReadError> {
    read::read_suffix_in_tx(tx, anchor, checkpoint, checkpoint_time, budget).await
}

/// Reconstruct and check the whole bounded chain from a pinned bootstrap through
/// the current head, in one read-only consistent snapshot on the selected writer.
/// No authority failure, truncation, missing audit or mismatch yields a receipt.
pub async fn read_committed_publication_chain(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, PublicationReadError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        read::read_chain(pool, authority, anchor, budget),
    )
    .await
    .unwrap_or(Err(PublicationReadError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(PublicationReadError::InvalidRequest) => "invalid",
        Err(PublicationReadError::Missing) => "missing",
        Err(PublicationReadError::Incomplete) => "incomplete",
        Err(PublicationReadError::Conflict) => "conflict",
        Err(PublicationReadError::BudgetExceeded) => "budget",
        Err(PublicationReadError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_publication_read_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_publication_read_total", "outcome" => outcome).increment(1);
    result
}

#[cfg(test)]
mod tests;
