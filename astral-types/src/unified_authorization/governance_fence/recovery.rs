//! A recovering incarnation's separate, deny-only fence claim.
//!
//! This is never the original FENCED acknowledgement or an APPLIED proof.

use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FenceMember, FenceMembership, FencePlan,
    FenceProtocolError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceRecoveryPhase {
    Preparing,
    Committed,
    Published,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceRecoveryMaterial {
    pub fence: FenceAckMaterial,
    pub request_digest: [u8; 32],
    pub cluster_revision: NonZeroU64,
    pub phase: FenceRecoveryPhase,
    /// For PREPARING only, the normal drain digest expected after an exact
    /// single-generation local recovery release. This does not admit a node.
    pub next_live_digest: Option<[u8; 32]>,
}

impl FenceRecoveryMaterial {
    pub fn signature_message(&self, plan: &FencePlan) -> Result<[u8; 32], FenceProtocolError> {
        if self.fence.phase != FenceAckPhase::Fenced
            || self.request_digest == [0; 32]
            || self.cluster_revision.get() == u64::MAX
        {
            return Err(FenceProtocolError::Invalid);
        }
        match (self.phase, self.next_live_digest) {
            (FenceRecoveryPhase::Preparing, Some(digest)) if digest != [0; 32] => {}
            (FenceRecoveryPhase::Committed | FenceRecoveryPhase::Published, None) => {}
            _ => return Err(FenceProtocolError::Invalid),
        }
        let fence_message = self.fence.signature_message(plan)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-recovery-fence/2\0");
        hash.update(fence_message);
        hash.update(self.request_digest);
        hash.update(self.cluster_revision.get().to_be_bytes());
        hash.update([match self.phase {
            FenceRecoveryPhase::Preparing => 1,
            FenceRecoveryPhase::Committed => 2,
            FenceRecoveryPhase::Published => 3,
        }]);
        hash.update([u8::from(self.next_live_digest.is_some())]);
        if let Some(digest) = self.next_live_digest {
            hash.update(digest);
        }
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFenceRecovery {
    pub material: FenceRecoveryMaterial,
    pub signature: [u8; 64],
}

/// Stable operation identity and a commitment to the complete ordered set,
/// including an empty set. This only signs a recovery observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceRecoverySetMaterial {
    pub operation_id: AuthorizationId,
    pub cluster_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub membership_generation: NonZeroU64,
    pub membership_digest: [u8; 32],
    pub node_id: AuthorizationId,
    pub incarnation_id: AuthorizationId,
    pub node_generation: NonZeroU64,
    pub cluster_revision: NonZeroU64,
    pub claim_count: u32,
    pub claims_digest: [u8; 32],
}

impl FenceRecoverySetMaterial {
    pub fn signature_message(
        &self,
        membership: &FenceMembership,
    ) -> Result<[u8; 32], FenceProtocolError> {
        if self.operation_id.as_bytes() == &[0; 16]
            || self.incarnation_id.as_bytes() == &[0; 16]
            || self.cluster_id != membership.cluster_id()
            || &self.database_fingerprint != membership.database_fingerprint()
            || self.membership_generation != membership.generation()
            || &self.membership_digest != membership.digest()
            || self.node_generation.get() == u64::MAX
            || self.cluster_revision.get() == u64::MAX
            || self.claim_count > 4096
            || self.claims_digest == [0; 32]
        {
            return Err(FenceProtocolError::Mismatch);
        }
        membership
            .member(self.node_id)
            .ok_or(FenceProtocolError::Mismatch)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-recovery-set/1\0");
        hash.update(self.operation_id.as_bytes());
        hash.update(self.cluster_id.as_bytes());
        hash.update(self.database_fingerprint);
        hash.update(self.membership_generation.get().to_be_bytes());
        hash.update(self.membership_digest);
        hash.update(self.node_id.as_bytes());
        hash.update(self.incarnation_id.as_bytes());
        hash.update(self.node_generation.get().to_be_bytes());
        hash.update(self.cluster_revision.get().to_be_bytes());
        hash.update(self.claim_count.to_be_bytes());
        hash.update(self.claims_digest);
        Ok(hash.finalize().into())
    }

    pub fn member<'a>(
        &self,
        membership: &'a FenceMembership,
    ) -> Result<&'a FenceMember, FenceProtocolError> {
        self.signature_message(membership)?;
        membership
            .member(self.node_id)
            .ok_or(FenceProtocolError::Mismatch)
    }
}

/// Deterministically commits to exact plans, node claims and their signatures.
/// Cryptographic verification and snapshot completeness remain caller duties.
pub fn fence_recovery_claims_digest(
    claims: &[(&FencePlan, &SignedFenceRecovery)],
) -> Result<[u8; 32], FenceProtocolError> {
    if claims.len() > 4096 {
        return Err(FenceProtocolError::Capacity);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-recovery-claims/1\0");
    hash.update((claims.len() as u32).to_be_bytes());
    let mut previous: Option<AuthorizationId> = None;
    for (plan, signed) in claims {
        if previous.is_some_and(|value| value.as_bytes() >= plan.batch_id().as_bytes()) {
            return Err(FenceProtocolError::Invalid);
        }
        previous = Some(plan.batch_id());
        hash.update(plan.batch_id().as_bytes());
        hash.update(signed.material.signature_message(plan)?);
        hash.update(signed.signature);
    }
    Ok(hash.finalize().into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFenceRecoverySet {
    pub material: FenceRecoverySetMaterial,
    pub signature: [u8; 64],
}
