//! Constant-size current scope proofs, anchored by the independent rollback witness.

use std::time::Duration;

use astral_types::unified_authorization::{
    AtomicScopeChange, PublicationBootstrapAnchor, PublicationScope, RuleSetContent,
    RuleVersionRead,
};
use sqlx::{MySql, Transaction};

use super::{
    capture_publication_source_in_tx, AtomicGovernanceStageError as Error,
    UnifiedDatabaseAuthority, UnifiedGovernanceAdmissionVerifier,
};

/// A verified current head and its source facts in one database snapshot.
/// Historical continuity comes from the independent rollback witness; this is
/// not node readiness, fencing, complete writer coverage or admission.
pub struct AtomicScopeCurrentObservation {
    change: Option<AtomicScopeChange>,
    rules: Option<RuleSetContent>,
    scope: PublicationScope,
    generation: u64,
    artifact_hash: [u8; 32],
    commitment_hash: [u8; 32],
    publication_revision: u64,
    batch_id: Option<astral_types::unified_authorization::AuthorizationId>,
    observed_at: i64,
}

impl AtomicScopeCurrentObservation {
    /// The signed transition for this publication, absent at bootstrap.
    pub fn change(&self) -> Option<&AtomicScopeChange> {
        self.change.as_ref()
    }
    pub fn rule_count(&self) -> usize {
        self.rules.as_ref().map_or(0, |rules| rules.rules().len())
    }
    /// Consume the exact version already checked against the current signed head.
    pub fn into_rule_content(self) -> Option<RuleSetContent> {
        self.rules
    }

    pub fn scope(&self) -> PublicationScope {
        self.scope
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn artifact_hash(&self) -> &[u8; 32] {
        &self.artifact_hash
    }
    pub fn commitment_hash(&self) -> &[u8; 32] {
        &self.commitment_hash
    }
    pub fn publication_revision(&self) -> u64 {
        self.publication_revision
    }
    pub fn batch_id(&self) -> Option<astral_types::unified_authorization::AuthorizationId> {
        self.batch_id
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

/// Verify only the pinned bootstrap or current signed batch, plus current source
/// facts, in the caller's repeatable-read transaction. The caller must enforce
/// the independent rollback witness over the complete interval and separately
/// establish topology, scope inventory and writer coverage.
pub async fn verify_atomic_scope_current_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    anchor: &PublicationBootstrapAnchor,
    max_batch_items: usize,
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicScopeCurrentObservation, Error> {
    observe_source(
        tx,
        authority,
        verifier,
        anchor,
        max_batch_items,
        (max_bindings, RuleVersionRead::Full),
        timeout,
    )
    .await
}

/// Rebuild the source commitment from headers only. Callers must authenticate
/// the signed transition and an already verified base before applying a delta.
pub async fn verify_atomic_scope_metadata_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    anchor: &PublicationBootstrapAnchor,
    max_batch_items: usize,
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicScopeCurrentObservation, Error> {
    observe_source(
        tx,
        authority,
        verifier,
        anchor,
        max_batch_items,
        (max_bindings, RuleVersionRead::Metadata),
        timeout,
    )
    .await
}

async fn observe_source(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    anchor: &PublicationBootstrapAnchor,
    max_batch_items: usize,
    (max_bindings, read): (usize, RuleVersionRead),
    timeout: Duration,
) -> Result<AtomicScopeCurrentObservation, Error> {
    if max_batch_items == 0
        || max_batch_items > 64
        || max_bindings == 0
        || timeout.is_zero()
        || timeout > Duration::from_secs(30)
    {
        return Err(Error::Conflict);
    }
    tokio::time::timeout(timeout, async {
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let observed_at = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if observed_at < anchor.created_at() {
            return Err(Error::Unknown);
        }
        use crate::unified_publication::{read_current_atomic_scope_in_tx, PublicationReadBudget};
        let budget = PublicationReadBudget::new(1, max_batch_items, 1, max_batch_items, timeout)
            .map_err(|_| Error::Conflict)?;
        let current = read_current_atomic_scope_in_tx(tx, anchor, budget)
            .await
            .map_err(|_| Error::Unknown)?;
        if verifier.database_fingerprint() != authority.fingerprint() {
            return Err(Error::Conflict);
        }
        current
            .verify_governance_admissions(verifier)
            .map_err(|_| Error::Unknown)?;
        let scope = anchor.scope();
        let generation = current.head().source_generation;
        let artifact = current.head().artifact_hash;
        let commitment = current.head().commitment_hash;
        let publication_revision = current.head().publication_revision.get();
        let source =
            capture_publication_source_in_tx(tx, scope, observed_at, max_bindings, timeout, read)
                .await
                .map_err(|_| Error::Unknown)?;
        if source.generation != generation || source.artifact_hash != artifact {
            return Err(Error::Unknown);
        }
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?
            < observed_at
        {
            return Err(Error::Unknown);
        }
        Ok(AtomicScopeCurrentObservation {
            rules: source.rules,
            change: current.change.clone(),
            scope,
            generation: generation.get(),
            artifact_hash: artifact,
            commitment_hash: commitment,
            publication_revision,
            batch_id: current.batch_id(),
            observed_at,
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_recheck_requires_the_installed_head_to_match_signed_history() {
        use crate::unified_content_mirror::{
            compare_verified_publication_scopes, CandidateContentImage, CandidateContentRow,
            ContentFamily, ContentMirror, ContentMirrorLimits, VerifiedPublicationScopeCheck,
        };
        use astral_types::unified_authorization::{AuthorizationId, PublicationScopeKind};
        use std::time::Duration;

        let scope = PublicationScope {
            tenant_id: AuthorizationId::from_bytes([1; 16]),
            aggregate_id: AuthorizationId::from_bytes([2; 16]),
            kind: PublicationScopeKind::CardBindings,
        };
        let artifact_hash = [3; 32];
        let commitment_hash = [4; 32];
        let mut key = scope.tenant_id.as_bytes().to_vec();
        key.push(1);
        key.extend_from_slice(scope.aggregate_id.as_bytes());
        let mut value = vec![1, ContentFamily::PublicationHeads as u8];
        value.extend_from_slice(&1_u64.to_be_bytes());
        value.extend_from_slice(&2_u64.to_be_bytes());
        value.extend_from_slice(&artifact_hash);
        value.extend_from_slice(&commitment_hash);
        let families = CandidateContentImage::families()
            .iter()
            .map(|family| {
                let rows = if *family == ContentFamily::PublicationHeads {
                    vec![CandidateContentRow {
                        key: key.clone(),
                        value: value.clone(),
                    }]
                } else {
                    Vec::new()
                };
                (*family, rows)
            })
            .collect::<Vec<_>>();
        let limits = ContentMirrorLimits::new(32, 4096, Duration::from_secs(30)).unwrap();
        let image = CandidateContentImage::prepare(families, limits).unwrap();
        let mirror = ContentMirror::new();
        let local = mirror.publish(&mirror.observe(), image).unwrap();
        let checked = AtomicScopeCurrentObservation {
            change: None,
            rules: None,
            scope,
            generation: 2,
            artifact_hash,
            commitment_hash,
            publication_revision: 2,
            batch_id: Some(AuthorizationId::from_bytes([8; 16])),
            observed_at: 1,
        };
        let comparison = compare_verified_publication_scopes(
            &mirror,
            local.clone(),
            VerifiedPublicationScopeCheck {
                checked: std::slice::from_ref(&checked),
                writer: [5; 32],
                governance_key: [6; 32],
                snapshot_scope_count: 1,
                checked_sdk_mappings: 0,
                timeout: Duration::from_secs(1),
            },
        )
        .unwrap();
        assert_eq!(comparison.checked_scopes(), 1);
        assert_eq!(comparison.checked_sdk_mappings(), 0);
        assert!(comparison.commitment(&mirror).is_some());

        let mismatched = AtomicScopeCurrentObservation {
            artifact_hash: [7; 32],
            ..checked
        };
        assert!(compare_verified_publication_scopes(
            &mirror,
            local,
            VerifiedPublicationScopeCheck {
                checked: &[mismatched],
                writer: [5; 32],
                governance_key: [6; 32],
                snapshot_scope_count: 1,
                checked_sdk_mappings: 0,
                timeout: Duration::from_secs(1),
            },
        )
        .is_err());
    }
}
