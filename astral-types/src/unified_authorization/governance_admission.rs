//! Canonical material for a transaction-bound governance admission signature.
//!
//! Encoding these fields is not admission. Only the deployed decision owner
//! may sign after every required PolicyEngine check and held-scope recheck.

use sha2::{Digest, Sha256};

use super::{AuthorizationId, CandidateIdentity, GovernanceBatch};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceAdmissionMaterial {
    pub batch_id: AuthorizationId,
    pub batch_digest: [u8; 32],
    pub actor: CandidateIdentity,
    pub target_tenant_id: AuthorizationId,
    /// Fresh for this particular held transaction; not a replay identity.
    pub scope_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub scope_digest: [u8; 32],
    pub decisions_digest: [u8; 32],
    pub observed_at: i64,
    pub issued_at: i64,
    /// Exclusive upper bound for staging and commit checks.
    pub valid_until: i64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid governance admission material")]
pub struct GovernanceAdmissionMaterialError;

impl GovernanceAdmissionMaterial {
    pub fn validate(&self) -> Result<(), GovernanceAdmissionMaterialError> {
        if [
            self.batch_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.target_tenant_id,
            self.scope_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || [
                self.batch_digest,
                self.database_fingerprint,
                self.scope_digest,
                self.decisions_digest,
            ]
            .contains(&[0; 32])
            || self.observed_at <= 0
            || self.issued_at < self.observed_at
            || self.valid_until <= self.issued_at
        {
            return Err(GovernanceAdmissionMaterialError);
        }
        Ok(())
    }

    pub fn matches_batch(&self, batch: &GovernanceBatch) -> bool {
        self.batch_id == batch.batch_id()
            && self.batch_digest == *batch.digest()
            && self.actor == batch.actor()
            && self.target_tenant_id == batch.target_tenant_id()
    }

    /// Hash the fixed-width, domain-separated representation. It is neither
    /// a signature nor proof that any decision was actually made.
    pub fn signature_message(&self) -> Result<[u8; 32], GovernanceAdmissionMaterialError> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance/admission/1\0");
        hash.update(self.batch_id.as_bytes());
        hash.update(self.batch_digest);
        for id in [
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.target_tenant_id,
            self.scope_id,
        ] {
            hash.update(id.as_bytes());
        }
        hash.update(self.database_fingerprint);
        hash.update(self.scope_digest);
        hash.update(self.decisions_digest);
        hash.update(self.observed_at.to_be_bytes());
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.valid_until.to_be_bytes());
        Ok(hash.finalize().into())
    }
}

/// Signature bytes from a configured governance authority. The verifier must
/// use a separately pinned public key, never a key supplied by this value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGovernanceAdmission {
    pub material: GovernanceAdmissionMaterial,
    pub signature: [u8; 64],
}
