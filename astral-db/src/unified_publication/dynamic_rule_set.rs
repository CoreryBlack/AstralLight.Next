//! Signed genesis for an unbound, empty rule set, never an authorization.
//!
//! Later content and binding changes must go through the governance and
//! publication chain. A checked genesis does not prove a committed source,
//! current publication, session validity or a PolicyEngine decision.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, AuthorizationId, CandidateIdentity,
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind, RuleSetRecord,
    RuleSetState, RuleSetVersionRecord,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use crate::{
    unified_candidate::{shared_rule_set_hash, RuleSetCandidateCapture},
    UnifiedDatabaseAuthority,
};

mod reconcile;
mod stage;
pub use reconcile::{
    reconcile_dynamic_rule_set_creation, reconcile_dynamic_rule_set_creation_in_transaction,
    DynamicRuleSetCreationReceipt,
};
pub use stage::stage_dynamic_rule_set_creation;

const DOMAIN: &[u8] = b"astrallight/unified-authorization/dynamic-empty-rule-set/1\0";
const EVIDENCE_PREFIX: &[u8; 6] = b"UALDR\x01";
const EVIDENCE_LEN: usize = 238;
const MAX_ADMISSION_WINDOW: i64 = 120;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const INITIAL_VERSION: &[u8] = b"1";
const INITIAL_CONTENT: &[u8] = br#"{"rules":[]}"#;

/// Exact candidate admission for an initially empty rule set. This material
/// must be produced only after the engine checks the locked creation target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicRuleSetBootstrapMaterial {
    pub database_fingerprint: [u8; 32],
    pub operation_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub actor_session_id: AuthorizationId,
    pub scope_id: AuthorizationId,
    pub request_digest: [u8; 32],
    pub decisions_digest: [u8; 32],
    pub issued_at: i64,
    pub valid_until: i64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum DynamicRuleSetBootstrapError {
    #[error("invalid dynamic rule-set bootstrap material")]
    Invalid,
    #[error("dynamic rule-set bootstrap was not found")]
    Missing,
    #[error("dynamic rule-set bootstrap signature or source conflicts")]
    Conflict,
    #[error("dynamic rule-set bootstrap authority is unavailable")]
    Unknown,
}

impl DynamicRuleSetBootstrapMaterial {
    fn validate(&self) -> Result<(), DynamicRuleSetBootstrapError> {
        let ids = [
            self.operation_id,
            self.tenant_id,
            self.rule_set_id,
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
            return Err(DynamicRuleSetBootstrapError::Invalid);
        }
        Ok(())
    }

    /// Canonical initial version fields. They are facts to reconcile, not a
    /// publication, confirmation, or authorization decision.
    pub fn initial_version(&self) -> RuleSetVersionRecord {
        let version = INITIAL_VERSION.to_vec();
        let content = INITIAL_CONTENT.to_vec();
        let timestamp = self.issued_at.to_string().into_bytes();
        let hash_input = canonical_rule_set_version_bytes(&version, &content, &timestamp);
        let hash = rule_set_version_digest(&version, &content, &timestamp).to_vec();
        RuleSetVersionRecord {
            rule_set_id: self.rule_set_id,
            version,
            content,
            timestamp,
            hash_input,
            hash,
        }
    }

    fn initial_source(&self) -> RuleSetCandidateCapture {
        let version = self.initial_version();
        RuleSetCandidateCapture {
            metadata: None,
            rule_set: Some(RuleSetRecord {
                rule_set_id: self.rule_set_id,
                owner_tenant_id: self.tenant_id,
                current_version: version.version.clone(),
                state: RuleSetState::Active,
            }),
            generation: Some(NonZeroU64::MIN),
            current_version: Some(version),
            change_confirmations: Vec::new(),
        }
    }

    /// The initial version contains no rules or confirmations. Creating it
    /// confers no permission and does not confirm a future version or binding.
    pub fn initial_artifact_hash(&self) -> [u8; 32] {
        shared_rule_set_hash(self.rule_set_id, &self.initial_source())
    }

    pub fn signature_message(&self) -> Result<Vec<u8>, DynamicRuleSetBootstrapError> {
        self.validate()?;
        let mut out = Vec::with_capacity(304);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.database_fingerprint);
        for id in [
            self.operation_id,
            self.tenant_id,
            self.rule_set_id,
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

    pub fn anchor(
        &self,
        signature: [u8; 64],
    ) -> Result<PublicationBootstrapAnchor, DynamicRuleSetBootstrapError> {
        let message = self.signature_message()?;
        let mut evidence = Vec::with_capacity(EVIDENCE_LEN);
        evidence.extend_from_slice(EVIDENCE_PREFIX);
        for id in [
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
                aggregate_id: self.rule_set_id,
                kind: PublicationScopeKind::SharedRuleSet,
            },
            self.operation_id,
            self.initial_artifact_hash(),
            Sha256::digest(message).into(),
            evidence,
            self.issued_at,
        )
        .map_err(|_| DynamicRuleSetBootstrapError::Invalid)
    }
}

fn take<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], DynamicRuleSetBootstrapError> {
    let end = offset
        .checked_add(N)
        .ok_or(DynamicRuleSetBootstrapError::Invalid)?;
    let result = bytes
        .get(*offset..end)
        .ok_or(DynamicRuleSetBootstrapError::Invalid)?
        .try_into()
        .map_err(|_| DynamicRuleSetBootstrapError::Invalid)?;
    *offset = end;
    Ok(result)
}

/// The issuer, configured writer and empty genesis are bound to the signed
/// scope. Verifying this proof alone must never authorize a request.
pub fn verify_dynamic_rule_set_bootstrap(
    anchor: &PublicationBootstrapAnchor,
    authority: &UnifiedDatabaseAuthority,
    pinned_key: [u8; 32],
) -> Result<DynamicRuleSetBootstrapMaterial, DynamicRuleSetBootstrapError> {
    let scope = anchor.scope();
    let evidence = anchor.evidence_reference();
    if scope.kind != PublicationScopeKind::SharedRuleSet
        || evidence.len() != EVIDENCE_LEN
        || !evidence.starts_with(EVIDENCE_PREFIX)
    {
        return Err(DynamicRuleSetBootstrapError::Invalid);
    }
    let mut offset = EVIDENCE_PREFIX.len();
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
        return Err(DynamicRuleSetBootstrapError::Invalid);
    }
    let material = DynamicRuleSetBootstrapMaterial {
        database_fingerprint: authority.fingerprint(),
        operation_id: anchor.bootstrap_id(),
        tenant_id: scope.tenant_id,
        rule_set_id: scope.aggregate_id,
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
        return Err(DynamicRuleSetBootstrapError::Conflict);
    }
    let key =
        VerifyingKey::from_bytes(&pinned_key).map_err(|_| DynamicRuleSetBootstrapError::Invalid)?;
    if key.is_weak() {
        return Err(DynamicRuleSetBootstrapError::Invalid);
    }
    key.verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| DynamicRuleSetBootstrapError::Conflict)?;
    Ok(material)
}

pub async fn resolve_dynamic_rule_set_bootstrap_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
) -> Result<PublicationBootstrapAnchor, DynamicRuleSetBootstrapError> {
    if scope.kind != PublicationScopeKind::SharedRuleSet {
        return Err(DynamicRuleSetBootstrapError::Invalid);
    }
    let anchor = super::dynamic_anchor::read_dynamic_anchor_in_transaction(tx, authority, scope)
        .await
        .map_err(|error| match error {
            super::PublicationReadError::InvalidRequest => DynamicRuleSetBootstrapError::Invalid,
            super::PublicationReadError::Missing => DynamicRuleSetBootstrapError::Missing,
            super::PublicationReadError::Unknown => DynamicRuleSetBootstrapError::Unknown,
            _ => DynamicRuleSetBootstrapError::Conflict,
        })?;
    verify_dynamic_rule_set_bootstrap(&anchor, authority, pinned_key)?;
    Ok(anchor)
}

pub async fn resolve_dynamic_rule_set_bootstrap(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    pinned_key: [u8; 32],
    timeout: Duration,
) -> Result<PublicationBootstrapAnchor, DynamicRuleSetBootstrapError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(DynamicRuleSetBootstrapError::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| DynamicRuleSetBootstrapError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| DynamicRuleSetBootstrapError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| DynamicRuleSetBootstrapError::Unknown)?;
        let result = resolve_dynamic_rule_set_bootstrap_in_transaction(
            &mut tx, authority, scope, pinned_key,
        )
        .await;
        tx.rollback()
            .await
            .map_err(|_| DynamicRuleSetBootstrapError::Unknown)?;
        result
    })
    .await
    .unwrap_or(Err(DynamicRuleSetBootstrapError::Unknown))
}

#[cfg(test)]
mod tests;
