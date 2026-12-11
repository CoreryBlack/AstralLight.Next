//! Signed, deny-only transitions for a fixed member's recovery lifecycle.
//!
//! These facts do not prove local isolation, exclusive process ownership,
//! content equality, or permission to serve.

use super::{AuthorizationId, FenceMember, FenceMembership, FenceProtocolError};
use sha2::{Digest, Sha256};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceMemberTransitionKind {
    IsolateReady,
    IsolateRecovering,
    BeginRecovery,
    FinishRecovery,
}
impl FenceMemberTransitionKind {
    pub fn from_state(self) -> &'static str {
        match self {
            Self::IsolateReady => "READY",
            Self::IsolateRecovering => "RECOVERING",
            Self::BeginRecovery => "ISOLATED",
            Self::FinishRecovery => "RECOVERING",
        }
    }
    pub fn to_state(self) -> &'static str {
        match self {
            Self::IsolateReady | Self::IsolateRecovering => "ISOLATED",
            Self::BeginRecovery => "RECOVERING",
            Self::FinishRecovery => "READY",
        }
    }
    fn tag(self) -> u8 {
        match self {
            Self::IsolateReady => 1,
            Self::IsolateRecovering => 2,
            Self::BeginRecovery => 3,
            Self::FinishRecovery => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceMemberTransitionMaterial {
    pub operation_id: AuthorizationId,
    pub cluster_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub membership_generation: NonZeroU64,
    pub membership_digest: [u8; 32],
    pub node_id: AuthorizationId,
    pub expected_revision: NonZeroU64,
    pub expected_node_generation: u64,
    pub expected_incarnation: Option<AuthorizationId>,
    pub next_incarnation: AuthorizationId,
    pub kind: FenceMemberTransitionKind,
}
impl FenceMemberTransitionMaterial {
    pub fn next_generation(&self) -> Result<u64, FenceProtocolError> {
        self.expected_node_generation
            .checked_add(1)
            .filter(|next| *next < u64::MAX)
            .ok_or(FenceProtocolError::Invalid)
    }
    pub fn validate_for<'a>(
        &self,
        membership: &'a FenceMembership,
    ) -> Result<&'a FenceMember, FenceProtocolError> {
        let nonzero = |id: AuthorizationId| id.as_bytes() != &[0; 16];
        if !nonzero(self.operation_id)
            || !nonzero(self.next_incarnation)
            || self.cluster_id != membership.cluster_id()
            || &self.database_fingerprint != membership.database_fingerprint()
            || self.membership_generation != membership.generation()
            || &self.membership_digest != membership.digest()
            || self.expected_revision.get() >= u64::MAX - 1
            || self.expected_incarnation.is_some_and(|id| !nonzero(id))
        {
            return Err(FenceProtocolError::Invalid);
        }
        self.next_generation()?;
        match self.kind {
            FenceMemberTransitionKind::IsolateReady
            | FenceMemberTransitionKind::IsolateRecovering
                if self.expected_node_generation > 0
                    && self.expected_incarnation == Some(self.next_incarnation) => {}
            FenceMemberTransitionKind::BeginRecovery
                if ((self.expected_node_generation == 0
                    && self.expected_incarnation.is_none())
                    || (self.expected_node_generation > 0
                        && self.expected_incarnation.is_some()))
                    && self.expected_incarnation != Some(self.next_incarnation) => {}
            FenceMemberTransitionKind::FinishRecovery
                if self.expected_node_generation > 0
                    && self.expected_incarnation == Some(self.next_incarnation) => {}
            _ => return Err(FenceProtocolError::Invalid),
        }
        membership
            .member(self.node_id)
            .ok_or(FenceProtocolError::Mismatch)
    }
    pub fn canonical_bytes(
        &self,
        membership: &FenceMembership,
    ) -> Result<Vec<u8>, FenceProtocolError> {
        self.validate_for(membership)?;
        let mut bytes = Vec::with_capacity(200);
        bytes.extend_from_slice(b"astrallight/unified-fence-member-transition/1\0");
        bytes.extend_from_slice(self.operation_id.as_bytes());
        bytes.extend_from_slice(self.cluster_id.as_bytes());
        bytes.extend_from_slice(&self.database_fingerprint);
        bytes.extend_from_slice(&self.membership_generation.get().to_be_bytes());
        bytes.extend_from_slice(&self.membership_digest);
        bytes.extend_from_slice(self.node_id.as_bytes());
        bytes.extend_from_slice(&self.expected_revision.get().to_be_bytes());
        bytes.extend_from_slice(&self.expected_node_generation.to_be_bytes());
        bytes.push(u8::from(self.expected_incarnation.is_some()));
        bytes.extend_from_slice(
            self.expected_incarnation
                .map_or([0; 16], |id| *id.as_bytes())
                .as_slice(),
        );
        bytes.extend_from_slice(self.next_incarnation.as_bytes());
        bytes.push(self.kind.tag());
        Ok(bytes)
    }
    pub fn signature_message(
        &self,
        membership: &FenceMembership,
    ) -> Result<[u8; 32], FenceProtocolError> {
        Ok(Sha256::digest(self.canonical_bytes(membership)?).into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFenceMemberTransition {
    pub material: FenceMemberTransitionMaterial,
    pub signature: [u8; 64],
}
