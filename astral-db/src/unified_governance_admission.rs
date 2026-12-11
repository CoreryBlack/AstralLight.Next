//! Verify governance admission signatures against a deployment-pinned key.
//!
//! A valid signature on its own is not a transaction or publication receipt.
//! The locked form additionally binds the same active scope and writer clock.

use std::time::Duration;

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::SignedGovernanceAdmission;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::{unified_candidate::LockedGovernanceScope, UnifiedDatabaseAuthority};

mod read;
pub(crate) use read::read_admission_in_tx;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceAdmissionError {
    #[error("governance admission or trusted key is invalid")]
    Invalid,
    #[error("governance admission is expired or does not match the held transaction")]
    Conflict,
    #[error("governance admission cannot be checked against the writer")]
    Unknown,
}

/// Only deployment configuration may choose the key for an actual writer.
pub struct UnifiedGovernanceAdmissionVerifier {
    authority: UnifiedDatabaseAuthority,
    key: VerifyingKey,
}

/// Verification correlated to one still-held scope; not a committed mutation.
pub struct VerifiedLockedGovernanceAdmission {
    signed: SignedGovernanceAdmission,
    key: [u8; 32],
    checked_at: i64,
}

impl VerifiedLockedGovernanceAdmission {
    pub fn signed(&self) -> &SignedGovernanceAdmission {
        &self.signed
    }
    pub fn verifying_key(&self) -> [u8; 32] {
        self.key
    }
    pub fn checked_at(&self) -> i64 {
        self.checked_at
    }
}

impl UnifiedGovernanceAdmissionVerifier {
    pub fn database_fingerprint(&self) -> [u8; 32] {
        self.authority.fingerprint()
    }

    pub fn pinned_key(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub fn new(
        authority: UnifiedDatabaseAuthority,
        pinned_key: [u8; 32],
    ) -> Result<Self, GovernanceAdmissionError> {
        let key =
            VerifyingKey::from_bytes(&pinned_key).map_err(|_| GovernanceAdmissionError::Invalid)?;
        if key.is_weak() {
            return Err(GovernanceAdmissionError::Invalid);
        }
        Ok(Self { authority, key })
    }

    /// Verify a stored signature with the pinned key. Callers must separately
    /// check its exact committed batch, audit and publication associations.
    pub fn verify_signature(
        &self,
        signed: &SignedGovernanceAdmission,
    ) -> Result<(), GovernanceAdmissionError> {
        let message = signed
            .material
            .signature_message()
            .map_err(|_| GovernanceAdmissionError::Invalid)?;
        if signed.material.database_fingerprint != self.authority.fingerprint() {
            return Err(GovernanceAdmissionError::Conflict);
        }
        self.key
            .verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| GovernanceAdmissionError::Invalid)
    }

    /// Verify that the signature covers the exact independently checked batch
    /// header and that the recorded write time was within its validity window.
    pub fn verify_ledger_header(
        &self,
        header: &crate::unified_governance_ledger::BatchLedgerHeader,
        signed: &SignedGovernanceAdmission,
    ) -> Result<(), GovernanceAdmissionError> {
        self.verify_signature(signed)?;
        let material = &signed.material;
        if material.batch_id != header.batch_id
            || material.batch_digest != header.batch_digest
            || material.actor != header.actor
            || material.target_tenant_id != header.target_tenant_id
            || material.scope_digest != header.scope_digest
            || material.decisions_digest != header.admission_digest
            || header.committed_at < material.issued_at
            || header.committed_at >= material.valid_until
        {
            return Err(GovernanceAdmissionError::Conflict);
        }
        Ok(())
    }

    /// Check the signature, exact signed request and scope under held locks,
    /// then read this writer's current clock. The caller must retain the same
    /// transaction and repeat time checks immediately before finalization.
    pub async fn verify_locked(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        request: &BoundUnifiedGovernanceRequest,
        signed: &SignedGovernanceAdmission,
        timeout: Duration,
    ) -> Result<VerifiedLockedGovernanceAdmission, GovernanceAdmissionError> {
        self.verify_signature(signed)?;
        let material = &signed.material;
        if !scope.matches_request(request)
            || !material.matches_batch(request.batch())
            || material.scope_id != scope.scope_id()
            || material.scope_digest != scope.scope_digest()
            || material.actor != scope.actor()
            || material.observed_at != scope.observed_at()
        {
            return Err(GovernanceAdmissionError::Conflict);
        }
        let now = scope
            .database_time(&self.authority, timeout)
            .await
            .map_err(|_| GovernanceAdmissionError::Unknown)?;
        if now < material.issued_at || now >= material.valid_until {
            return Err(GovernanceAdmissionError::Conflict);
        }
        Ok(VerifiedLockedGovernanceAdmission {
            signed: signed.clone(),
            key: self.key.to_bytes(),
            checked_at: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::{
        AuthorizationId, CandidateIdentity, GovernanceAdmissionMaterial,
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    #[test]
    fn pinned_key_and_every_admission_field_are_authenticated() {
        let authority = UnifiedDatabaseAuthority::new(id(1), "test_schema".into()).unwrap();
        let signer = SigningKey::from_bytes(&[3; 32]);
        let verifier = UnifiedGovernanceAdmissionVerifier::new(
            authority.clone(),
            signer.verifying_key().to_bytes(),
        )
        .unwrap();
        let material = GovernanceAdmissionMaterial {
            batch_id: id(2),
            batch_digest: [4; 32],
            actor: CandidateIdentity {
                user_id: id(5),
                identity_card_id: id(6),
                user_card_id: id(7),
                tenant_id: id(8),
            },
            target_tenant_id: id(9),
            scope_id: id(10),
            database_fingerprint: authority.fingerprint(),
            scope_digest: [11; 32],
            decisions_digest: [12; 32],
            observed_at: 100,
            issued_at: 101,
            valid_until: 200,
        };
        let signed = SignedGovernanceAdmission {
            signature: signer
                .sign(&material.signature_message().unwrap())
                .to_bytes(),
            material,
        };
        assert_eq!(verifier.verify_signature(&signed), Ok(()));
        let mut changed = signed.clone();
        changed.material.scope_digest[0] ^= 1;
        assert_eq!(
            verifier.verify_signature(&changed),
            Err(GovernanceAdmissionError::Invalid)
        );
        changed = signed.clone();
        changed.material.valid_until += 1;
        assert_eq!(
            verifier.verify_signature(&changed),
            Err(GovernanceAdmissionError::Invalid)
        );
        changed = signed.clone();
        changed.signature[0] ^= 1;
        assert_eq!(
            verifier.verify_signature(&changed),
            Err(GovernanceAdmissionError::Invalid)
        );
        let other = SigningKey::from_bytes(&[4; 32]);
        let wrong_key =
            UnifiedGovernanceAdmissionVerifier::new(authority, other.verifying_key().to_bytes())
                .unwrap();
        assert_eq!(
            wrong_key.verify_signature(&signed),
            Err(GovernanceAdmissionError::Invalid)
        );
    }
}
