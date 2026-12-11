//! Domain-separated node claim about compared candidate content.
//!
//! This claim is intentionally distinct from APPLIED and is not a durable
//! acknowledgement, completeness proof or permission to release a fence.

use sha2::{Digest, Sha256};

use super::{AuthorizationId, FenceAckMaterial, FenceAckPhase, FencePlan, FenceProtocolError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateContentMaterial {
    pub fenced: FenceAckMaterial,
    pub request_digest: [u8; 32],
    pub notice_id: AuthorizationId,
    pub notice_digest: [u8; 32],
    pub content_commitment: [u8; 32],
}
impl CandidateContentMaterial {
    pub fn signature_message(&self, plan: &FencePlan) -> Result<[u8; 32], FenceProtocolError> {
        if self.fenced.phase != FenceAckPhase::Fenced
            || self.notice_id.as_bytes() == &[0; 16]
            || self.request_digest == [0; 32]
            || self.notice_digest == [0; 32]
            || self.content_commitment == [0; 32]
        {
            return Err(FenceProtocolError::Invalid);
        }
        let fenced = self.fenced.signature_message(plan)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-candidate-content/1\0");
        hash.update(fenced);
        hash.update(self.request_digest);
        hash.update(self.notice_id.as_bytes());
        hash.update(self.notice_digest);
        hash.update(self.content_commitment);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCandidateContent {
    pub material: CandidateContentMaterial,
    pub signature: [u8; 64],
}
