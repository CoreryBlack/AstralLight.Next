//! Verify a governed, initially empty user-card publication bootstrap.
//!
//! This encoding replaces a per-card deployment pin only when the configured
//! authority signed an exact creation admission. A signature is not a commit,
//! current-state or policy decision; the publisher and reader still check the
//! full durable chain, current source, session and PolicyEngine decision.

use std::time::Duration;

use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, PublicationBootstrapAnchor, PublicationScope,
    PublicationScopeKind,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use crate::{unified_candidate::empty_card_relation_hash, UnifiedDatabaseAuthority};

mod reconcile;
mod stage;
pub use reconcile::{
    reconcile_dynamic_card_creation, reconcile_dynamic_card_creation_in_transaction,
    DynamicCardCreationReceipt,
};
pub use stage::stage_dynamic_card_creation;

const DOMAIN: &[u8] = b"astrallight/unified-authorization/dynamic-empty-card/1\0";
const EVIDENCE_PREFIX: &[u8; 6] = b"UALDC\x01";
const EVIDENCE_LEN: usize = 254;
const MAX_ADMISSION_WINDOW: i64 = 120;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Exact candidate admission for a card with no initial bindings. Constructing
/// or signing this value does not itself prove an authorized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicCardBootstrapMaterial {
    pub database_fingerprint: [u8; 32],
    /// Stable creation operation identity; also identifies the bootstrap row.
    pub operation_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub beneficiary_user_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub actor_session_id: AuthorizationId,
    /// The still-held transaction scope in which the engine checked the action.
    pub scope_id: AuthorizationId,
    pub request_digest: [u8; 32],
    pub decisions_digest: [u8; 32],
    pub issued_at: i64,
    pub valid_until: i64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum DynamicCardBootstrapError {
    #[error("invalid dynamic card bootstrap material")]
    Invalid,
    #[error("dynamic card bootstrap was not found")]
    Missing,
    #[error("dynamic card bootstrap signature or source conflicts")]
    Conflict,
    #[error("dynamic card bootstrap authority is unavailable")]
    Unknown,
}

impl DynamicCardBootstrapMaterial {
    fn validate(&self) -> Result<(), DynamicCardBootstrapError> {
        let ids = [
            self.operation_id,
            self.tenant_id,
            self.user_card_id,
            self.beneficiary_user_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.actor_session_id,
            self.scope_id,
        ];
        if ids.iter().any(|id| id.as_bytes() == &[0; 16])
            || self.actor.tenant_id != self.tenant_id
            || self.database_fingerprint == [0; 32]
            || self.request_digest == [0; 32]
            || self.decisions_digest == [0; 32]
            || self.issued_at <= 0
            || self.valid_until <= self.issued_at
            || self.valid_until - self.issued_at > MAX_ADMISSION_WINDOW
        {
            return Err(DynamicCardBootstrapError::Invalid);
        }
        Ok(())
    }

    /// The only accepted initial artifact is ACTIVE, without a validity window,
    /// bindings or confirmations. Later changes require the signed event chain.
    pub fn initial_artifact_hash(&self) -> [u8; 32] {
        empty_card_relation_hash(self.user_card_id, self.beneficiary_user_id, self.tenant_id)
    }

    /// Canonical bytes for the deployment-owned signing authority. That owner
    /// must first evaluate the exact request with PolicyEngine and recheck it
    /// under the same transaction locks; this function does not perform that.
    pub fn signature_message(&self) -> Result<Vec<u8>, DynamicCardBootstrapError> {
        self.validate()?;
        let mut out = Vec::with_capacity(320);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.database_fingerprint);
        for id in [
            self.operation_id,
            self.tenant_id,
            self.user_card_id,
            self.beneficiary_user_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.actor_session_id,
            self.scope_id,
        ] {
            out.extend_from_slice(id.as_bytes());
        }
        out.extend_from_slice(&self.initial_artifact_hash());
        out.extend_from_slice(&self.request_digest);
        out.extend_from_slice(&self.decisions_digest);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        Ok(out)
    }

    /// Build the exact row candidate. The caller must verify the signature and
    /// atomically persist the authorized source, audit and publication records.
    pub fn anchor(
        &self,
        signature: [u8; 64],
    ) -> Result<PublicationBootstrapAnchor, DynamicCardBootstrapError> {
        let message = self.signature_message()?;
        let mut evidence = Vec::with_capacity(EVIDENCE_LEN);
        evidence.extend_from_slice(EVIDENCE_PREFIX);
        for id in [
            self.beneficiary_user_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.actor_session_id,
            self.scope_id,
        ] {
            evidence.extend_from_slice(id.as_bytes());
        }
        evidence.extend_from_slice(&self.request_digest);
        evidence.extend_from_slice(&self.decisions_digest);
        evidence.extend_from_slice(&self.valid_until.to_be_bytes());
        evidence.extend_from_slice(&signature);
        debug_assert_eq!(evidence.len(), EVIDENCE_LEN);
        PublicationBootstrapAnchor::prepare(
            PublicationScope {
                tenant_id: self.tenant_id,
                aggregate_id: self.user_card_id,
                kind: PublicationScopeKind::CardBindings,
            },
            self.operation_id,
            self.initial_artifact_hash(),
            Sha256::digest(message).into(),
            evidence,
            self.issued_at,
        )
        .map_err(|_| DynamicCardBootstrapError::Invalid)
    }
}

fn take<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], DynamicCardBootstrapError> {
    let end = offset
        .checked_add(N)
        .ok_or(DynamicCardBootstrapError::Invalid)?;
    let result = bytes
        .get(*offset..end)
        .ok_or(DynamicCardBootstrapError::Invalid)?
        .try_into()
        .map_err(|_| DynamicCardBootstrapError::Invalid)?;
    *offset = end;
    Ok(result)
}

/// Verify a persisted dynamic anchor against the configured writer and signing
/// key. Only the empty card genesis is accepted; this does not verify later
/// publication events, source freshness, approval at commit, or session state.
pub fn verify_dynamic_card_bootstrap(
    anchor: &PublicationBootstrapAnchor,
    authority: &UnifiedDatabaseAuthority,
    pinned_key: [u8; 32],
) -> Result<DynamicCardBootstrapMaterial, DynamicCardBootstrapError> {
    let scope = anchor.scope();
    let evidence = anchor.evidence_reference();
    if scope.kind != PublicationScopeKind::CardBindings
        || evidence.len() != EVIDENCE_LEN
        || !evidence.starts_with(EVIDENCE_PREFIX)
    {
        return Err(DynamicCardBootstrapError::Invalid);
    }
    let mut offset = EVIDENCE_PREFIX.len();
    let beneficiary_user_id = AuthorizationId::from_bytes(take(evidence, &mut offset)?);
    let actor = CandidateIdentity {
        user_id: AuthorizationId::from_bytes(take(evidence, &mut offset)?),
        identity_card_id: AuthorizationId::from_bytes(take(evidence, &mut offset)?),
        user_card_id: AuthorizationId::from_bytes(take(evidence, &mut offset)?),
        tenant_id: AuthorizationId::from_bytes(take(evidence, &mut offset)?),
    };
    let actor_session_id = AuthorizationId::from_bytes(take(evidence, &mut offset)?);
    let scope_id = AuthorizationId::from_bytes(take(evidence, &mut offset)?);
    let request_digest = take(evidence, &mut offset)?;
    let decisions_digest = take(evidence, &mut offset)?;
    let valid_until = i64::from_be_bytes(take(evidence, &mut offset)?);
    let signature = take(evidence, &mut offset)?;
    if offset != evidence.len() {
        return Err(DynamicCardBootstrapError::Invalid);
    }
    let material = DynamicCardBootstrapMaterial {
        database_fingerprint: authority.fingerprint(),
        operation_id: anchor.bootstrap_id(),
        tenant_id: scope.tenant_id,
        user_card_id: scope.aggregate_id,
        beneficiary_user_id,
        actor,
        actor_session_id,
        scope_id,
        request_digest,
        decisions_digest,
        issued_at: anchor.created_at(),
        valid_until,
    };
    let message = material.signature_message()?;
    if material.anchor(signature)? != *anchor {
        return Err(DynamicCardBootstrapError::Conflict);
    }
    let key =
        VerifyingKey::from_bytes(&pinned_key).map_err(|_| DynamicCardBootstrapError::Invalid)?;
    if key.is_weak() {
        return Err(DynamicCardBootstrapError::Invalid);
    }
    key.verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| DynamicCardBootstrapError::Conflict)?;
    Ok(material)
}

/// Resolve in the caller's existing transaction. The caller owns its timeout,
/// snapshot and final freshness checks; no durable state is mutated.
pub async fn resolve_dynamic_card_bootstrap_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
) -> Result<PublicationBootstrapAnchor, DynamicCardBootstrapError> {
    if scope.kind != PublicationScopeKind::CardBindings
        || scope.tenant_id.as_bytes() == &[0; 16]
        || scope.aggregate_id.as_bytes() == &[0; 16]
    {
        return Err(DynamicCardBootstrapError::Invalid);
    }
    let anchor = super::dynamic_anchor::read_dynamic_anchor_in_transaction(tx, authority, scope)
        .await
        .map_err(|error| match error {
            super::PublicationReadError::InvalidRequest => DynamicCardBootstrapError::Invalid,
            super::PublicationReadError::Missing => DynamicCardBootstrapError::Missing,
            super::PublicationReadError::Unknown => DynamicCardBootstrapError::Unknown,
            _ => DynamicCardBootstrapError::Conflict,
        })?;
    verify_dynamic_card_bootstrap(&anchor, authority, pinned_key)?;
    Ok(anchor)
}

/// Resolve on the configured writer in a bounded read-only snapshot. The
/// resulting anchor must still be matched to the full committed publication.
pub async fn resolve_dynamic_card_bootstrap(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<PublicationBootstrapAnchor, DynamicCardBootstrapError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(DynamicCardBootstrapError::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| DynamicCardBootstrapError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| DynamicCardBootstrapError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| DynamicCardBootstrapError::Unknown)?;
        let result =
            resolve_dynamic_card_bootstrap_in_transaction(&mut tx, authority, scope, pinned_key)
                .await;
        tx.rollback()
            .await
            .map_err(|_| DynamicCardBootstrapError::Unknown)?;
        result
    })
    .await
    .unwrap_or(Err(DynamicCardBootstrapError::Unknown))
}

#[cfg(test)]
mod tests;
