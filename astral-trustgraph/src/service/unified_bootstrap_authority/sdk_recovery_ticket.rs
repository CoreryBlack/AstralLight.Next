//! Signed original SDK business-operation correlation for protected recovery.

use astral_db::unified_sdk_business_operation::UnifiedSdkOriginalBusinessOperation;
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::UnifiedBootstrapSelfAuthority;
use crate::service::unified_target_owner::UnifiedSdkMappedAdmission;

pub(super) const MAX_TICKET_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid or unavailable SDK recovery ticket")]
pub struct UnifiedSdkRecoveryTicketError;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    version: u8,
    app_id: String,
    operation_id: String,
    actor_user_id: AuthorizationId,
    actor_identity_card_id: AuthorizationId,
    actor_user_card_id: AuthorizationId,
    actor_tenant_id: AuthorizationId,
    operation_digest: String,
    request_digest: String,
    client_request_digest: String,
    writer_fingerprint: String,
    registration_digest: String,
    signature: String,
}

/// Signature only authenticates original correlation and deployment pins.
/// It is not a policy decision, commit receipt, bearer or current session.
pub struct UnifiedSdkRecoveryTicket {
    original: UnifiedSdkOriginalBusinessOperation,
    client_request_digest: [u8; 32],
    writer_fingerprint: [u8; 32],
    registration_digest: [u8; 32],
    signature: [u8; 64],
}

fn digest32(value: &str) -> Result<[u8; 32], UnifiedSdkRecoveryTicketError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(UnifiedSdkRecoveryTicketError);
    }
    let decoded: [u8; 32] = hex::decode(value)
        .map_err(|_| UnifiedSdkRecoveryTicketError)?
        .try_into()
        .map_err(|_| UnifiedSdkRecoveryTicketError)?;
    if decoded == [0; 32] {
        return Err(UnifiedSdkRecoveryTicketError);
    }
    Ok(decoded)
}

fn signed_message(
    original: &UnifiedSdkOriginalBusinessOperation,
    client_request_digest: &[u8; 32],
    writer: &[u8; 32],
    registration: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/business-recovery-ticket/2\0");
    for value in [
        original.app_id().as_bytes(),
        original.operation_id().as_bytes(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    let actor = original.actor();
    for id in [
        actor.user_id,
        actor.identity_card_id,
        actor.user_card_id,
        actor.tenant_id,
    ] {
        hash.update(id.as_bytes());
    }
    hash.update(original.operation_digest());
    hash.update(original.request_digest());
    hash.update(client_request_digest);
    hash.update(writer);
    hash.update(registration);
    hash.finalize().into()
}

impl UnifiedSdkRecoveryTicket {
    pub(super) fn issue(
        authority: &UnifiedBootstrapSelfAuthority,
        admission: &UnifiedSdkMappedAdmission,
        original: UnifiedSdkOriginalBusinessOperation,
        client_request_digest: [u8; 32],
    ) -> Result<Self, UnifiedSdkRecoveryTicketError> {
        let writer = authority.sdk_database().fingerprint();
        let registration = admission.registration_digest();
        if registration == [0; 32]
            || client_request_digest == [0; 32]
            || !admission.matches_policy_pins(
                writer,
                &authority.gateway_secret,
                authority.signer.verifying_key().to_bytes(),
            )
        {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        let signature = authority
            .signer
            .sign(&signed_message(
                &original,
                &client_request_digest,
                &writer,
                &registration,
            ))
            .to_bytes();
        Ok(Self {
            original,
            client_request_digest,
            writer_fingerprint: writer,
            registration_digest: registration,
            signature,
        })
    }

    /// Intended for protected host storage before any business COMMIT.
    pub fn to_bytes(&self) -> Result<Vec<u8>, UnifiedSdkRecoveryTicketError> {
        let actor = self.original.actor();
        let wire = Wire {
            version: 2,
            app_id: self.original.app_id().to_owned(),
            operation_id: self.original.operation_id().to_owned(),
            actor_user_id: actor.user_id,
            actor_identity_card_id: actor.identity_card_id,
            actor_user_card_id: actor.user_card_id,
            actor_tenant_id: actor.tenant_id,
            operation_digest: hex::encode(self.original.operation_digest()),
            request_digest: hex::encode(self.original.request_digest()),
            client_request_digest: hex::encode(self.client_request_digest),
            writer_fingerprint: hex::encode(self.writer_fingerprint),
            registration_digest: hex::encode(self.registration_digest),
            signature: hex::encode(self.signature),
        };
        let bytes = serde_json::to_vec(&wire).map_err(|_| UnifiedSdkRecoveryTicketError)?;
        if bytes.len() > MAX_TICKET_BYTES {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        Ok(bytes)
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Verify saved original identity under this authority and pinned app.
    /// This is not current-session authentication or permission to disclose.
    pub fn verify_sdk_recovery_ticket(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        bytes: &[u8],
    ) -> Result<UnifiedSdkOriginalBusinessOperation, UnifiedSdkRecoveryTicketError> {
        self.verify_sdk_recovery_ticket_with_client_digest(admission, bytes)
            .map(|(original, _)| original)
    }

    pub(super) fn verify_sdk_recovery_ticket_with_client_digest(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        bytes: &[u8],
    ) -> Result<(UnifiedSdkOriginalBusinessOperation, [u8; 32]), UnifiedSdkRecoveryTicketError>
    {
        if bytes.is_empty() || bytes.len() > MAX_TICKET_BYTES {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        let wire: Wire =
            serde_json::from_slice(bytes).map_err(|_| UnifiedSdkRecoveryTicketError)?;
        if wire.version != 2 {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        let writer = digest32(&wire.writer_fingerprint)?;
        let registration = digest32(&wire.registration_digest)?;
        let client_request_digest = digest32(&wire.client_request_digest)?;
        if writer != self.sdk_database().fingerprint()
            || registration != admission.registration_digest()
            || !admission.matches_policy_pins(
                writer,
                &self.gateway_secret,
                self.signer.verifying_key().to_bytes(),
            )
        {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        let original = UnifiedSdkOriginalBusinessOperation::new(
            wire.app_id,
            wire.operation_id,
            CandidateIdentity {
                user_id: wire.actor_user_id,
                identity_card_id: wire.actor_identity_card_id,
                user_card_id: wire.actor_user_card_id,
                tenant_id: wire.actor_tenant_id,
            },
            digest32(&wire.operation_digest)?,
            digest32(&wire.request_digest)?,
        )
        .map_err(|_| UnifiedSdkRecoveryTicketError)?;
        if wire.signature.len() != 128
            || !wire
                .signature
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(UnifiedSdkRecoveryTicketError);
        }
        let signature: [u8; 64] = hex::decode(wire.signature)
            .map_err(|_| UnifiedSdkRecoveryTicketError)?
            .try_into()
            .map_err(|_| UnifiedSdkRecoveryTicketError)?;
        self.signer
            .verifying_key()
            .verify_strict(
                &signed_message(&original, &client_request_digest, &writer, &registration),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| UnifiedSdkRecoveryTicketError)?;
        Ok((original, client_request_digest))
    }
}
