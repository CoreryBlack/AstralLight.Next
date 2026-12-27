//! Stable scope identities and independently approved genesis anchors.
//!
//! Governance changes use `AtomicCommitPlan` and write source facts and signed
//! scope versions in one transaction. A genesis anchor is an external trust
//! root; its database row alone does not establish authorization or coverage.

use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::AuthorizationId;

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationScopeKind {
    CardBindings,
    SharedRuleSet,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationScope {
    pub tenant_id: AuthorizationId,
    pub aggregate_id: AuthorizationId,
    pub kind: PublicationScopeKind,
}

/// The last observed scope version. Its authority and current source are
/// verified by the database owner under a consistent transaction.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicationBoundary {
    pub scope: PublicationScope,
    pub publication_revision: NonZeroU64,
    pub source_generation: NonZeroU64,
    pub artifact_hash: [u8; 32],
    pub commitment_hash: [u8; 32],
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

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn scope_kind_byte(kind: PublicationScopeKind) -> u8 {
    match kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    }
}

#[cfg(test)]
mod tests;
