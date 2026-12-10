//! Idempotent storage primitive for a unified-model deny audit.
//!
//! This component is not wired to the formal authorization path. A successful
//! receipt proves only the exact audit insert/commit through the selected DB
//! connection; it does not prove the DB is authoritative, the decision is
//! valid, publication coverage or current identity/session state. A 403 must
//! also satisfy all of those independent gates. Unknown writes are never
//! automatically replayed.

use std::time::Duration;

use astral_types::unified_authorization::{
    valid_resource_action_identifiers, AuthorizationId, CandidateIdentity,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlConnection, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

mod policy;
pub use policy::{UnifiedPolicyAuditedRepository, UnifiedPolicyDenyAuditStore};

const MAX_AUDIT_BYTES: usize = 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    MatchingDeny,
    NoMatchingAllow,
}

/// Input comes from the caller; this type is not an authenticated decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyAuditInput {
    pub audit_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub resource: String,
    pub action: String,
    pub reason: DenyReason,
    pub target_digest: [u8; 32],
    pub dependencies_digest: [u8; 32],
    pub decided_at: i64,
}

/// Exact, bounded bytes to correlate a later commit with one decision.
#[derive(Clone, Debug)]
pub struct DenyAuditIntent {
    input: DenyAuditInput,
    payload: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Debug, thiserror::Error)]
pub enum DenyAuditError {
    #[error("invalid deny audit identity, field, or timeout")]
    InvalidInput,
    #[error("audit identity conflicts with a different durable record")]
    Conflict,
    #[error("audit outcome is unknown; reconcile the original identity before retry")]
    Unknown,
}

/// Exact committed audit observation. It cannot prove a policy decision.
#[derive(Debug)]
pub struct DenyAuditReceipt {
    audit_id: AuthorizationId,
    payload_digest: [u8; 32],
}

impl DenyAuditReceipt {
    pub fn audit_id(&self) -> AuthorizationId {
        self.audit_id
    }

    pub fn payload_digest(&self) -> &[u8; 32] {
        &self.payload_digest
    }
}

fn append_field(payload: &mut Vec<u8>, field: &[u8]) {
    payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
    payload.extend_from_slice(field);
}

impl DenyAuditIntent {
    pub fn prepare(input: DenyAuditInput) -> Result<Self, DenyAuditError> {
        Self::prepare_with_domain(input, b"astrallight/unified-deny-audit/1\0")
    }

    fn prepare_policy(input: DenyAuditInput) -> Result<Self, DenyAuditError> {
        // In this version the two digest slots mean the exact bound request
        // and engine evidence, not the legacy target/dependency inputs.
        Self::prepare_with_domain(input, b"astrallight/unified-policy-deny-audit/1\0")
    }

    fn prepare_with_domain(
        input: DenyAuditInput,
        domain: &'static [u8],
    ) -> Result<Self, DenyAuditError> {
        if [
            input.audit_id,
            input.actor.user_id,
            input.actor.identity_card_id,
            input.actor.user_card_id,
            input.actor.tenant_id,
            input.session_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || !valid_resource_action_identifiers(&input.resource, &input.action)
            || input.decided_at <= 0
        {
            return Err(DenyAuditError::InvalidInput);
        }
        let mut payload = Vec::with_capacity(256);
        payload.extend_from_slice(domain);
        for id in [
            input.audit_id,
            input.actor.user_id,
            input.actor.identity_card_id,
            input.actor.user_card_id,
            input.actor.tenant_id,
            input.session_id,
        ] {
            append_field(&mut payload, id.as_bytes());
        }
        append_field(&mut payload, input.resource.as_bytes());
        append_field(&mut payload, input.action.as_bytes());
        append_field(
            &mut payload,
            &[match input.reason {
                DenyReason::MatchingDeny => 1,
                DenyReason::NoMatchingAllow => 2,
            }],
        );
        append_field(&mut payload, &input.target_digest);
        append_field(&mut payload, &input.dependencies_digest);
        append_field(&mut payload, &input.decided_at.to_be_bytes());
        if payload.len() > MAX_AUDIT_BYTES {
            return Err(DenyAuditError::InvalidInput);
        }
        let digest = Sha256::digest(&payload).into();
        Ok(Self {
            input,
            payload,
            digest,
        })
    }
}

fn unknown(intent: &DenyAuditIntent, phase: &'static str) -> DenyAuditError {
    metrics::counter!("astral_unified_deny_audit_unknown_total", "phase" => phase).increment(1);
    tracing::warn!(audit_id = %intent.input.audit_id, phase, "unified deny audit outcome unknown");
    DenyAuditError::Unknown
}

fn conflict(intent: &DenyAuditIntent) -> DenyAuditError {
    metrics::counter!("astral_unified_deny_audit_conflict_total").increment(1);
    tracing::warn!(audit_id = %intent.input.audit_id, "unified deny audit identity conflict");
    DenyAuditError::Conflict
}

/// Persist one exact audit, committing before returning a receipt.
///
/// All transport/database failures and cancellation deadlines are UNKNOWN,
/// including a failed COMMIT. The caller must reconcile the original ID against
/// the authoritative database and in-flight writer before deciding on retry;
/// an absent row by itself does not prove that no prior transaction can commit.
pub async fn persist_deny_audit(
    pool: &MySqlPool,
    intent: &DenyAuditIntent,
    timeout: Duration,
) -> Result<DenyAuditReceipt, DenyAuditError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(DenyAuditError::InvalidInput);
    }
    tokio::time::timeout(timeout, persist_inner(pool, intent, None))
        .await
        .map_err(|_| unknown(intent, "persist_timeout"))?
}

/// Reconcile an earlier UNKNOWN against the selected authoritative database.
///
/// A matching, locked committed record can yield an exact audit receipt after
/// this read transaction completes. A missing row stays UNKNOWN: the earlier
/// writer may still be in flight. A mismatched row is a conflict. This does not
/// authenticate the database endpoint or establish a valid policy decision.
pub async fn reconcile_deny_audit(
    pool: &MySqlPool,
    intent: &DenyAuditIntent,
    timeout: Duration,
) -> Result<DenyAuditReceipt, DenyAuditError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(DenyAuditError::InvalidInput);
    }
    tokio::time::timeout(timeout, reconcile_inner(pool, intent, None))
        .await
        .map_err(|_| unknown(intent, "reconcile_timeout"))?
}

async fn reconcile_inner(
    pool: &MySqlPool,
    intent: &DenyAuditIntent,
    authority: Option<&UnifiedDatabaseAuthority>,
) -> Result<DenyAuditReceipt, DenyAuditError> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| unknown(intent, "reconcile_acquire"))?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await
        .map_err(|_| unknown(intent, "reconcile_isolation"))?;
    let mut tx = connection
        .begin()
        .await
        .map_err(|_| unknown(intent, "reconcile_begin"))?;
    verify_authority(&mut tx, authority, intent, "reconcile_authority_before").await?;
    check_locked_record(&mut tx, intent).await?;
    verify_authority(&mut tx, authority, intent, "reconcile_authority_after").await?;
    tx.commit()
        .await
        .map_err(|_| unknown(intent, "reconcile_commit"))?;
    Ok(receipt(intent))
}

async fn persist_inner(
    pool: &MySqlPool,
    intent: &DenyAuditIntent,
    authority: Option<&UnifiedDatabaseAuthority>,
) -> Result<DenyAuditReceipt, DenyAuditError> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| unknown(intent, "persist_acquire"))?;
    connection.close_on_drop();
    let mut tx = connection
        .begin()
        .await
        .map_err(|_| unknown(intent, "persist_begin"))?;
    verify_authority(&mut tx, authority, intent, "persist_authority_before").await?;
    let inserted = sqlx::query(
        "INSERT INTO unified_auth_deny_audit \
         (audit_id, tenant_id, resource_type, action_code, decided_at, payload, payload_digest) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(intent.input.audit_id.as_bytes().as_slice())
    .bind(intent.input.actor.tenant_id.as_bytes().as_slice())
    .bind(&intent.input.resource)
    .bind(&intent.input.action)
    .bind(intent.input.decided_at)
    .bind(intent.payload.as_slice())
    .bind(intent.digest.as_slice())
    .execute(&mut *tx)
    .await;

    match inserted {
        Ok(result) if result.rows_affected() == 1 => {}
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|db| db.is_unique_violation()) => {}
        _ => return Err(unknown(intent, "persist_insert")),
    }

    // Check the actual row even for a new insert; affected-rows is not an exact
    // record and an existing row with this ID may belong to another decision.
    check_locked_record(&mut tx, intent).await?;
    verify_authority(&mut tx, authority, intent, "persist_authority_after").await?;
    tx.commit()
        .await
        .map_err(|_| unknown(intent, "persist_commit"))?;
    Ok(receipt(intent))
}

async fn verify_authority(
    tx: &mut Transaction<'_, MySql>,
    authority: Option<&UnifiedDatabaseAuthority>,
    intent: &DenyAuditIntent,
    phase: &'static str,
) -> Result<(), DenyAuditError> {
    if let Some(authority) = authority {
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| unknown(intent, phase))?;
    }
    Ok(())
}

fn receipt(intent: &DenyAuditIntent) -> DenyAuditReceipt {
    DenyAuditReceipt {
        audit_id: intent.input.audit_id,
        payload_digest: intent.digest,
    }
}

async fn check_locked_record(
    connection: &mut MySqlConnection,
    intent: &DenyAuditIntent,
) -> Result<(), DenyAuditError> {
    let row = sqlx::query(
        "SELECT LEFT(tenant_id, 17) AS tenant_id, LEFT(resource_type, 129) AS resource_type, \
                 LEFT(action_code, 65) AS action_code, decided_at, LEFT(payload, 1025) AS payload, \
                 LEFT(payload_digest, 33) AS payload_digest FROM unified_auth_deny_audit \
                 WHERE audit_id = ? FOR UPDATE",
    )
    .bind(intent.input.audit_id.as_bytes().as_slice())
    .fetch_optional(&mut *connection)
    .await
    .map_err(|_| unknown(intent, "record_read"))?
    .ok_or_else(|| unknown(intent, "record_missing"))?;
    let tenant: Vec<u8> = row
        .try_get("tenant_id")
        .map_err(|_| unknown(intent, "record_decode"))?;
    let resource: Vec<u8> = row
        .try_get("resource_type")
        .map_err(|_| unknown(intent, "record_decode"))?;
    let action: Vec<u8> = row
        .try_get("action_code")
        .map_err(|_| unknown(intent, "record_decode"))?;
    let decided_at: i64 = row
        .try_get("decided_at")
        .map_err(|_| unknown(intent, "record_decode"))?;
    let payload: Vec<u8> = row
        .try_get("payload")
        .map_err(|_| unknown(intent, "record_decode"))?;
    let digest: Vec<u8> = row
        .try_get("payload_digest")
        .map_err(|_| unknown(intent, "record_decode"))?;
    if tenant != intent.input.actor.tenant_id.as_bytes()
        || resource != intent.input.resource.as_bytes()
        || action != intent.input.action.as_bytes()
        || decided_at != intent.input.decided_at
        || payload != intent.payload
        || digest != intent.digest
    {
        return Err(conflict(intent));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
