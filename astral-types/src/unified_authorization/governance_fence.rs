//! Canonical identities for a distributed governance fence.
//!
//! These structures are candidates and signed-message preimages only. A
//! deployment owner must independently approve the complete membership and
//! writer topology; a node must actually fence and drain its requests, and a
//! storage owner must verify signatures, durable state and node incarnation.
//! No value constructed here grants permission or proves a barrier completed.

use std::{collections::BTreeSet, num::NonZeroU64};

use sha2::{Digest, Sha256};

use super::{
    AuthorizationId, GovernanceBatch, GovernanceEvent, GovernanceEventKind,
    SignedGovernanceAdmission,
};

mod member_transition;
mod recovery;
pub use member_transition::{
    FenceMemberTransitionKind, FenceMemberTransitionMaterial, SignedFenceMemberTransition,
};
pub use recovery::{
    fence_recovery_claims_digest, FenceRecoveryMaterial, FenceRecoveryPhase,
    FenceRecoverySetMaterial, SignedFenceRecovery, SignedFenceRecoverySet,
};

const MAX_MEMBERS: usize = 256;
const MAX_SCOPES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FenceProtocolError {
    #[error("fence identity, generation, digest, or membership is invalid")]
    Invalid,
    #[error("duplicate node identity, failure domain or verification key")]
    DuplicateMember,
    #[error("scope or membership exceeds the bounded protocol size")]
    Capacity,
    #[error("acknowledgement does not match the exact plan and member")]
    Mismatch,
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

/// The same globally unique rule set may be consumed by multiple tenants.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FenceScope {
    Card {
        tenant: AuthorizationId,
        card: AuthorizationId,
    },
    SharedRuleSet {
        rule_set: AuthorizationId,
    },
}

impl FenceScope {
    fn validate(self) -> bool {
        match self {
            Self::Card { tenant, card } => nonzero(tenant) && nonzero(card),
            Self::SharedRuleSet { rule_set } => nonzero(rule_set),
        }
    }

    fn feed(self, hash: &mut Sha256) {
        match self {
            Self::Card { tenant, card } => {
                hash.update([1]);
                hash.update(tenant.as_bytes());
                hash.update(card.as_bytes());
            }
            Self::SharedRuleSet { rule_set } => {
                hash.update([2]);
                hash.update([0; 16]);
                hash.update(rule_set.as_bytes());
            }
        }
    }
}

/// Exact canonical scope union derived from a structurally checked batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceScopes(Vec<FenceScope>);

impl FenceScopes {
    /// Structurally canonicalize recovered scope rows. This is not proof that
    /// they originated in a governance batch; the authority signature and
    /// independently pinned membership must be verified before any use.
    pub fn recover(
        scopes: impl IntoIterator<Item = FenceScope>,
    ) -> Result<Self, FenceProtocolError> {
        let mut ordered = BTreeSet::new();
        for scope in scopes {
            if !scope.validate() || !ordered.insert(scope) {
                return Err(FenceProtocolError::Invalid);
            }
            if ordered.len() > MAX_SCOPES {
                return Err(FenceProtocolError::Capacity);
            }
        }
        if ordered.is_empty() {
            return Err(FenceProtocolError::Invalid);
        }
        Ok(Self(ordered.into_iter().collect()))
    }

    pub fn from_batch(batch: &GovernanceBatch) -> Result<Self, FenceProtocolError> {
        Self::from_events(batch.changes().iter().map(|change| change.event()))
    }

    /// Derive the same bounded scope union from independently verified
    /// committed event rows. The events themselves remain untrusted inputs.
    pub fn from_events<'a>(
        events: impl IntoIterator<Item = &'a GovernanceEvent>,
    ) -> Result<Self, FenceProtocolError> {
        let mut scopes = BTreeSet::new();
        let mut count = 0_usize;
        for event in events {
            count += 1;
            if count > 64 {
                return Err(FenceProtocolError::Capacity);
            }
            let scope = match event.kind {
                GovernanceEventKind::CardBindingChanged => FenceScope::Card {
                    tenant: event.tenant_id,
                    card: event.aggregate_id,
                },
                GovernanceEventKind::RuleSetVersionChanged => FenceScope::SharedRuleSet {
                    rule_set: event.aggregate_id,
                },
            };
            if !scope.validate() {
                return Err(FenceProtocolError::Invalid);
            }
            scopes.insert(scope);
            if scopes.len() > MAX_SCOPES {
                return Err(FenceProtocolError::Capacity);
            }
        }
        if scopes.is_empty() {
            return Err(FenceProtocolError::Invalid);
        }
        Ok(Self(scopes.into_iter().collect()))
    }

    pub fn items(&self) -> &[FenceScope] {
        &self.0
    }
}

/// One vote per declared failure domain. Placement itself must be verified by
/// the deployer. A signed pin cannot establish physical independence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "MemberPin")]
pub struct FenceMember {
    node_id: AuthorizationId,
    failure_domain: AuthorizationId,
    verification_key: [u8; 32],
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MemberPin {
    node_id: AuthorizationId,
    failure_domain: AuthorizationId,
    verification_key: String,
}

impl TryFrom<MemberPin> for FenceMember {
    type Error = FenceProtocolError;

    fn try_from(pin: MemberPin) -> Result<Self, Self::Error> {
        let mut key = [0; 32];
        if pin.verification_key.bytes().any(|b| b.is_ascii_uppercase())
            || hex::decode_to_slice(pin.verification_key, &mut key).is_err()
        {
            return Err(FenceProtocolError::Invalid);
        }
        Self::new(pin.node_id, pin.failure_domain, key)
    }
}

impl FenceMember {
    pub fn new(
        node_id: AuthorizationId,
        failure_domain: AuthorizationId,
        verification_key: [u8; 32],
    ) -> Result<Self, FenceProtocolError> {
        if !nonzero(node_id) || !nonzero(failure_domain) || verification_key == [0; 32] {
            return Err(FenceProtocolError::Invalid);
        }
        Ok(Self {
            node_id,
            failure_domain,
            verification_key,
        })
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn failure_domain(&self) -> AuthorizationId {
        self.failure_domain
    }
    pub fn verification_key(&self) -> &[u8; 32] {
        &self.verification_key
    }
}

/// Canonically ordered membership pinned to one cluster and writer identity.
/// Isolated nodes remain members; this type never removes them automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceMembership {
    cluster_id: AuthorizationId,
    database_fingerprint: [u8; 32],
    generation: NonZeroU64,
    members: Vec<FenceMember>,
    digest: [u8; 32],
}

impl FenceMembership {
    pub fn prepare(
        cluster_id: AuthorizationId,
        database_fingerprint: [u8; 32],
        generation: NonZeroU64,
        members: impl IntoIterator<Item = FenceMember>,
    ) -> Result<Self, FenceProtocolError> {
        if !nonzero(cluster_id) || database_fingerprint == [0; 32] || generation.get() == u64::MAX {
            return Err(FenceProtocolError::Invalid);
        }
        let mut ordered = Vec::new();
        let mut identities = BTreeSet::new();
        let mut domains = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for member in members {
            if ordered.len() >= MAX_MEMBERS {
                return Err(FenceProtocolError::Capacity);
            }
            if !identities.insert(member.node_id)
                || !domains.insert(member.failure_domain)
                || !keys.insert(member.verification_key)
            {
                return Err(FenceProtocolError::DuplicateMember);
            }
            ordered.push(member);
        }
        if ordered.is_empty() {
            return Err(FenceProtocolError::Invalid);
        }
        ordered.sort_unstable_by_key(|member| member.node_id);
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-fence-membership/2\0");
        hash.update(cluster_id.as_bytes());
        hash.update(database_fingerprint);
        hash.update(generation.get().to_be_bytes());
        hash.update((ordered.len() as u32).to_be_bytes());
        for member in &ordered {
            hash.update(member.node_id.as_bytes());
            hash.update(member.failure_domain.as_bytes());
            hash.update(member.verification_key);
        }
        Ok(Self {
            cluster_id,
            database_fingerprint,
            generation,
            members: ordered,
            digest: hash.finalize().into(),
        })
    }
    pub fn cluster_id(&self) -> AuthorizationId {
        self.cluster_id
    }
    pub fn database_fingerprint(&self) -> &[u8; 32] {
        &self.database_fingerprint
    }
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn members(&self) -> &[FenceMember] {
        &self.members
    }
    pub fn member(&self, node: AuthorizationId) -> Option<&FenceMember> {
        self.members
            .binary_search_by_key(&node, |member| member.node_id)
            .ok()
            .map(|index| &self.members[index])
    }
}

/// Exact change and membership to which every node acknowledgement must bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FencePlan {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    membership: FenceMembership,
    scopes: FenceScopes,
    digest: [u8; 32],
}

impl FencePlan {
    pub fn prepare(
        batch: &GovernanceBatch,
        membership: FenceMembership,
    ) -> Result<Self, FenceProtocolError> {
        Self::recover(
            batch.batch_id(),
            *batch.digest(),
            membership,
            FenceScopes::from_batch(batch)?,
        )
    }

    /// Rebuild candidate bytes from durable facts without an original body.
    /// Recovery does not prove origin, scope coverage, admission or durability;
    /// callers must verify the signed plan against their pinned authority.
    pub fn recover(
        batch_id: AuthorizationId,
        batch_digest: [u8; 32],
        membership: FenceMembership,
        scopes: FenceScopes,
    ) -> Result<Self, FenceProtocolError> {
        if !nonzero(batch_id) || batch_digest == [0; 32] {
            return Err(FenceProtocolError::Invalid);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-fence-plan/1\0");
        hash.update(batch_id.as_bytes());
        hash.update(batch_digest);
        hash.update(membership.digest());
        hash.update((scopes.0.len() as u32).to_be_bytes());
        for scope in &scopes.0 {
            scope.feed(&mut hash);
        }
        Ok(Self {
            batch_id,
            batch_digest,
            membership,
            scopes,
            digest: hash.finalize().into(),
        })
    }
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn batch_digest(&self) -> &[u8; 32] {
        &self.batch_digest
    }
    pub fn membership(&self) -> &FenceMembership {
        &self.membership
    }
    pub fn scopes(&self) -> &FenceScopes {
        &self.scopes
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Bind the complete membership and scope plan to one exact governance
/// admission. This only constructs the signature preimage; the verifier must
/// independently validate both signatures and the deployment-pinned writer.
pub fn fence_plan_admission_message(
    plan: &FencePlan,
    admission: &SignedGovernanceAdmission,
    request_digest: &[u8; 32],
) -> Result<[u8; 32], FenceProtocolError> {
    let material = &admission.material;
    if material.batch_id != plan.batch_id
        || material.batch_digest != plan.batch_digest
        || &material.database_fingerprint != plan.membership.database_fingerprint()
        || request_digest == &[0; 32]
    {
        return Err(FenceProtocolError::Mismatch);
    }
    let admission_message = material
        .signature_message()
        .map_err(|_| FenceProtocolError::Invalid)?;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-fence-admission/1\0");
    hash.update(plan.batch_id.as_bytes());
    hash.update(plan.batch_digest);
    hash.update(plan.membership.digest());
    hash.update(plan.digest);
    hash.update(request_digest);
    hash.update(admission_message);
    hash.update(admission.signature);
    Ok(hash.finalize().into())
}

/// Both signatures still need verification. The first approves a specific
/// locked governance request; the second binds that approval to the exact
/// membership and affected scopes. Neither proves a durable commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedFencePlanAdmission {
    pub governance_admission: SignedGovernanceAdmission,
    /// Digest of the exact Gateway-verified governance request body.
    pub request_digest: [u8; 32],
    pub plan_signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceAckPhase {
    /// Node installed the exact fence and drained affected request lifetimes.
    Fenced,
    /// Node has independently reconciled its local content with the writer.
    Applied,
}

/// Material signed by a node. Signature, durable receipt, current incarnation,
/// actual drain and database comparison are verified by separate owners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceAckMaterial {
    pub cluster_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub membership_generation: NonZeroU64,
    pub membership_digest: [u8; 32],
    pub node_id: AuthorizationId,
    pub incarnation_id: AuthorizationId,
    pub node_generation: NonZeroU64,
    pub batch_id: AuthorizationId,
    pub batch_digest: [u8; 32],
    pub plan_digest: [u8; 32],
    pub phase: FenceAckPhase,
    pub evidence_digest: [u8; 32],
}

impl FenceAckMaterial {
    pub fn validate_for<'a>(
        &self,
        plan: &'a FencePlan,
    ) -> Result<&'a FenceMember, FenceProtocolError> {
        let membership = plan.membership();
        if self.cluster_id != membership.cluster_id
            || self.database_fingerprint != membership.database_fingerprint
            || self.membership_generation != membership.generation
            || self.membership_digest != membership.digest
            || self.batch_id != plan.batch_id
            || self.batch_digest != plan.batch_digest
            || self.plan_digest != plan.digest
            || !nonzero(self.incarnation_id)
            || self.evidence_digest == [0; 32]
            || self.node_generation.get() == u64::MAX
        {
            return Err(FenceProtocolError::Mismatch);
        }
        membership
            .member(self.node_id)
            .ok_or(FenceProtocolError::Mismatch)
    }

    /// Digest of fixed-width canonical fields for an independent signature.
    pub fn signature_message(&self, plan: &FencePlan) -> Result<[u8; 32], FenceProtocolError> {
        self.validate_for(plan)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-fence-ack/1\0");
        hash.update(self.cluster_id.as_bytes());
        hash.update(self.database_fingerprint);
        hash.update(self.membership_generation.get().to_be_bytes());
        hash.update(self.membership_digest);
        hash.update(self.node_id.as_bytes());
        hash.update(self.incarnation_id.as_bytes());
        hash.update(self.node_generation.get().to_be_bytes());
        hash.update(self.batch_id.as_bytes());
        hash.update(self.batch_digest);
        hash.update(self.plan_digest);
        hash.update([match self.phase {
            FenceAckPhase::Fenced => 1,
            FenceAckPhase::Applied => 2,
        }]);
        hash.update(self.evidence_digest);
        Ok(hash.finalize().into())
    }
}

/// Signature bytes are not verified by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedFenceAck {
    pub material: FenceAckMaterial,
    pub signature: [u8; 64],
}

#[cfg(test)]
mod tests;
