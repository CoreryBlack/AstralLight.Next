//! Cryptographic checks for the independent Identity session-fence protocol.
//!
//! No result from this module proves a durable PREPARE, node drain, current
//! membership state, source-writer coverage or a committed acknowledgement.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    session_fence_plan_signature_message, AuthorizationId, FenceMembership, SessionFenceAckPhase,
    SignedSessionFenceAck, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use ed25519_dalek::{Signature, VerifyingKey};

use super::GovernanceFenceVerifier;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionFenceVerificationError {
    #[error("session fence key or signature is invalid")]
    Invalid,
    #[error("session fence does not match the independently pinned state")]
    Conflict,
}

#[derive(Clone)]
pub struct SessionFenceVerifier {
    membership: FenceMembership,
    identity_key: VerifyingKey,
}

/// Correlation and signature check only; this is not an authorization.
pub struct VerifiedSessionFencePlan {
    signed: SignedSessionFencePlan,
}

/// Signature and exact-request binding only; source freshness and the policy
/// decision still require the Identity owner and commit-time revalidation.
pub struct VerifiedSessionFenceAdmission {
    signed: SignedSessionFenceAdmission,
}

impl VerifiedSessionFenceAdmission {
    pub fn signed(&self) -> &SignedSessionFenceAdmission {
        &self.signed
    }
}

impl VerifiedSessionFencePlan {
    pub fn signed(&self) -> &SignedSessionFencePlan {
        &self.signed
    }
}

/// Values must come from the locked durable member and barrier, not the ack.
pub struct ExpectedSessionFenceAck {
    pub cluster_revision: NonZeroU64,
    pub node_id: AuthorizationId,
    pub incarnation_id: AuthorizationId,
    pub node_generation: NonZeroU64,
    pub phase: SessionFenceAckPhase,
}

pub struct VerifiedSessionFenceAck {
    signed: SignedSessionFenceAck,
}

impl VerifiedSessionFenceAck {
    pub fn signed(&self) -> &SignedSessionFenceAck {
        &self.signed
    }
}

impl SessionFenceVerifier {
    pub fn matches_membership(&self, membership: &FenceMembership) -> bool {
        &self.membership == membership
    }

    pub fn matches_identity_key(&self, key: &[u8; 32]) -> bool {
        &self.identity_key.to_bytes() == key
    }

    pub fn new(
        database_fingerprint: [u8; 32],
        membership: FenceMembership,
        identity_key: [u8; 32],
    ) -> Result<Self, SessionFenceVerificationError> {
        // Reuse the existing pinned membership validation, including weak keys.
        GovernanceFenceVerifier::new(database_fingerprint, membership.clone())
            .map_err(|_| SessionFenceVerificationError::Conflict)?;
        let identity_key = VerifyingKey::from_bytes(&identity_key)
            .map_err(|_| SessionFenceVerificationError::Invalid)?;
        if identity_key.is_weak() {
            return Err(SessionFenceVerificationError::Invalid);
        }
        Ok(Self {
            membership,
            identity_key,
        })
    }

    pub fn verify_plan(
        &self,
        signed: &SignedSessionFencePlan,
    ) -> Result<VerifiedSessionFencePlan, SessionFenceVerificationError> {
        if signed.material.database_fingerprint() != self.membership.database_fingerprint() {
            return Err(SessionFenceVerificationError::Conflict);
        }
        let message = session_fence_plan_signature_message(&signed.material)
            .map_err(|_| SessionFenceVerificationError::Conflict)?;
        self.identity_key
            .verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| SessionFenceVerificationError::Invalid)?;
        Ok(VerifiedSessionFencePlan {
            signed: signed.clone(),
        })
    }

    pub fn verify_ack(
        &self,
        plan: &SignedSessionFencePlan,
        ack: &SignedSessionFenceAck,
        expected: &ExpectedSessionFenceAck,
    ) -> Result<VerifiedSessionFenceAck, SessionFenceVerificationError> {
        self.verify_plan(plan)?;
        if expected.cluster_revision.get() == u64::MAX
            || expected.node_generation.get() == u64::MAX
            || expected.incarnation_id.as_bytes() == &[0; 16]
            || ack.material.incarnation_id != expected.incarnation_id
            || ack.material.node_generation != expected.node_generation
            || ack.material.phase != expected.phase
        {
            return Err(SessionFenceVerificationError::Conflict);
        }
        let member = self
            .membership
            .member(expected.node_id)
            .ok_or(SessionFenceVerificationError::Conflict)?;
        let message = ack
            .material
            .signature_message(
                &plan.material,
                self.membership.cluster_id(),
                self.membership.generation(),
                self.membership.digest(),
                expected.cluster_revision,
                expected.node_id,
            )
            .map_err(|_| SessionFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| SessionFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&ack.signature))
            .map_err(|_| SessionFenceVerificationError::Invalid)?;
        Ok(VerifiedSessionFenceAck {
            signed: ack.clone(),
        })
    }

    pub fn verify_admission(
        &self,
        plan: &SignedSessionFencePlan,
        admission: &SignedSessionFenceAdmission,
    ) -> Result<VerifiedSessionFenceAdmission, SessionFenceVerificationError> {
        self.verify_plan(plan)?;
        let message = admission
            .material
            .signature_message(&plan.material)
            .map_err(|_| SessionFenceVerificationError::Conflict)?;
        self.identity_key
            .verify_strict(&message, &Signature::from_bytes(&admission.signature))
            .map_err(|_| SessionFenceVerificationError::Invalid)?;
        Ok(VerifiedSessionFenceAdmission {
            signed: admission.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::{
        FenceMember, SessionFenceAckMaterial, SessionFenceAdmissionMaterial, SessionFenceKind,
        SessionFenceMaterial,
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    #[test]
    fn verifies_identity_and_exact_pinned_node_ack() {
        let identity = SigningKey::from_bytes(&[1; 32]);
        let node = SigningKey::from_bytes(&[2; 32]);
        let one = NonZeroU64::new(1).unwrap();
        let two = NonZeroU64::new(2).unwrap();
        let membership = FenceMembership::prepare(
            id(1),
            [3; 32],
            one,
            [FenceMember::new(id(2), id(2), node.verifying_key().to_bytes()).unwrap()],
        )
        .unwrap();
        let verifier = SessionFenceVerifier::new(
            [3; 32],
            membership.clone(),
            identity.verifying_key().to_bytes(),
        )
        .unwrap();
        let material = SessionFenceMaterial::prepare(
            id(3),
            [3; 32],
            SessionFenceKind::Refresh,
            id(4),
            id(5),
            id(6),
            id(7),
            id(8),
            id(9),
            id(8),
            id(9),
            one,
            two,
            one,
            two,
            None,
            None,
            None,
            vec![],
        )
        .unwrap();
        let signature = identity
            .sign(&session_fence_plan_signature_message(&material).unwrap())
            .to_bytes();
        let plan = SignedSessionFencePlan {
            material,
            signature,
        };
        assert!(verifier.verify_plan(&plan).is_ok());
        let admission_material = SessionFenceAdmissionMaterial {
            operation_id: plan.material.operation_id(),
            plan_digest: plan.material.digest().unwrap(),
            request_digest: [20; 32],
            source_facts_digest: [21; 32],
            observed_at: 100,
            issued_at: 100,
            valid_until: 400,
        };
        let admission = SignedSessionFenceAdmission {
            signature: identity
                .sign(
                    &admission_material
                        .signature_message(&plan.material)
                        .unwrap(),
                )
                .to_bytes(),
            material: admission_material,
        };
        assert!(verifier.verify_admission(&plan, &admission).is_ok());
        let encoded = admission.encode(&plan.material).unwrap();
        assert_eq!(
            SignedSessionFenceAdmission::decode(&encoded, &plan.material).unwrap(),
            admission
        );
        let mut altered_admission = admission.clone();
        altered_admission.material.request_digest[0] ^= 1;
        assert!(matches!(
            verifier.verify_admission(&plan, &altered_admission),
            Err(SessionFenceVerificationError::Invalid)
        ));
        let mut expired_shape = admission.clone();
        expired_shape.material.valid_until = expired_shape.material.issued_at;
        assert!(expired_shape.material.validate_for(&plan.material).is_err());
        let material = SessionFenceAckMaterial {
            cluster_id: membership.cluster_id(),
            membership_generation: membership.generation(),
            membership_digest: *membership.digest(),
            cluster_revision: two,
            node_id: id(2),
            incarnation_id: id(10),
            node_generation: one,
            operation_id: plan.material.operation_id(),
            plan_digest: plan.material.digest().unwrap(),
            phase: SessionFenceAckPhase::Fenced,
            evidence_digest: [11; 32],
        };
        let message = material
            .signature_message(
                &plan.material,
                membership.cluster_id(),
                membership.generation(),
                membership.digest(),
                two,
                id(2),
            )
            .unwrap();
        let ack = SignedSessionFenceAck {
            material,
            signature: node.sign(&message).to_bytes(),
        };
        let mut expected = ExpectedSessionFenceAck {
            cluster_revision: two,
            node_id: id(2),
            incarnation_id: id(10),
            node_generation: one,
            phase: SessionFenceAckPhase::Fenced,
        };
        assert!(verifier.verify_ack(&plan, &ack, &expected).is_ok());
        expected.node_generation = two;
        assert!(matches!(
            verifier.verify_ack(&plan, &ack, &expected),
            Err(SessionFenceVerificationError::Conflict)
        ));
        expected.node_generation = one;
        expected.phase = SessionFenceAckPhase::Applied;
        assert!(matches!(
            verifier.verify_ack(&plan, &ack, &expected),
            Err(SessionFenceVerificationError::Conflict)
        ));
        expected.phase = SessionFenceAckPhase::Fenced;
        let mut altered = ack.clone();
        altered.material.evidence_digest[0] ^= 1;
        assert!(matches!(
            verifier.verify_ack(&plan, &altered, &expected),
            Err(SessionFenceVerificationError::Invalid)
        ));
        let mut altered_plan = plan.clone();
        altered_plan.signature[0] ^= 1;
        assert!(matches!(
            verifier.verify_ack(&altered_plan, &ack, &expected),
            Err(SessionFenceVerificationError::Invalid)
        ));
    }
}
