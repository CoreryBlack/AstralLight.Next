//! Bounded database capture of a complete unified-governance batch.
//!
//! This module checks correlation and completeness of the rows it observes;
//! it cannot establish that the original policy admission was valid, that all
//! writers are covered, or that publication committed. Never use a capture as
//! an authorization or a durable-publication receipt.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    governance_batch_digest, verify_governance_change_confirmation, AuthorizationId,
    CandidateIdentity, GovernanceEvent, GovernanceEventKind, MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

const MAX_BATCH_ROWS: usize = 64;
const MAX_READ_TIME: Duration = Duration::from_secs(30);

/// Stored batch metadata. Digests correlate facts; they do not authenticate them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLedgerHeader {
    pub batch_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub target_tenant_id: AuthorizationId,
    pub operation_count: u16,
    pub batch_digest: [u8; 32],
    pub admission_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub committed_at: i64,
}

/// A single observed event and its associated audit and outbox rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLedgerItem {
    pub ordinal: u16,
    pub actor: CandidateIdentity,
    pub event: GovernanceEvent,
    pub audit_admission_digest: Option<[u8; 32]>,
    pub audit_scope_digest: Option<[u8; 32]>,
    /// Verified SHA-256 and length of the canonical change material. These
    /// do not establish its origin, admission or complete source facts.
    pub audit_change_hash: Option<[u8; 32]>,
    pub audit_change_len: Option<u64>,
    pub confirmation_id: Option<AuthorizationId>,
    pub outbox_message_id: Option<AuthorizationId>,
    pub outbox_state: Option<OutboxState>,
    pub committed_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxState {
    Pending,
    Leased,
    Delivered,
    Quarantined,
}

/// Structurally consistent rows from one read-only database snapshot.
#[derive(Debug)]
pub struct BatchLedgerCapture {
    pub header: BatchLedgerHeader,
    pub items: Vec<BatchLedgerItem>,
}

impl BatchLedgerCapture {
    pub(crate) fn audit_change_bytes(&self) -> usize {
        self.items
            .iter()
            .map(|item| item.audit_change_len.unwrap_or(0) as usize)
            .sum()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BatchLedgerError {
    #[error("invalid batch capture budget or identity")]
    InvalidRequest,
    #[error("batch capture exceeded its time budget")]
    Timeout,
    #[error("batch audit material exceeds the remaining read budget")]
    BudgetExceeded,
    #[error("batch does not exist in this snapshot")]
    Missing,
    #[error("batch contains incomplete or mismatched rows")]
    Incomplete,
    #[error("batch commitment or identity conflicts with the observed rows")]
    Conflict,
    #[error("batch contains a malformed database field")]
    InvalidField,
    #[error("batch database read failed")]
    Database(#[from] sqlx::Error),
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, BatchLedgerError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| BatchLedgerError::InvalidField)?;
    let id = AuthorizationId::from_bytes(bytes);
    nonzero(id)
        .then_some(id)
        .ok_or(BatchLedgerError::InvalidField)
}

fn optional_id(bytes: Option<Vec<u8>>) -> Result<Option<AuthorizationId>, BatchLedgerError> {
    bytes.map(id).transpose()
}

fn digest(bytes: Vec<u8>) -> Result<[u8; 32], BatchLedgerError> {
    bytes.try_into().map_err(|_| BatchLedgerError::InvalidField)
}

fn optional_digest(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, BatchLedgerError> {
    bytes.map(digest).transpose()
}

fn generation(value: u64) -> Result<NonZeroU64, BatchLedgerError> {
    if value == u64::MAX {
        return Err(BatchLedgerError::InvalidField);
    }
    NonZeroU64::new(value).ok_or(BatchLedgerError::InvalidField)
}

fn event_kind(value: &[u8]) -> Result<GovernanceEventKind, BatchLedgerError> {
    match value {
        b"CARD_BINDING_CHANGED" => Ok(GovernanceEventKind::CardBindingChanged),
        b"RULE_SET_VERSION_CHANGED" => Ok(GovernanceEventKind::RuleSetVersionChanged),
        _ => Err(BatchLedgerError::InvalidField),
    }
}

fn outbox_state(value: &[u8]) -> Result<OutboxState, BatchLedgerError> {
    match value {
        b"PENDING" => Ok(OutboxState::Pending),
        b"LEASED" => Ok(OutboxState::Leased),
        b"DELIVERED" => Ok(OutboxState::Delivered),
        b"QUARANTINED" => Ok(OutboxState::Quarantined),
        _ => Err(BatchLedgerError::InvalidField),
    }
}

fn validate_capture(
    header: BatchLedgerHeader,
    items: Vec<BatchLedgerItem>,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    let expected_count = usize::from(header.operation_count);
    if header.committed_at <= 0
        || expected_count == 0
        || expected_count > MAX_BATCH_ROWS
        || items.len() != expected_count
    {
        return Err(BatchLedgerError::Incomplete);
    }
    // A zero association is not a governance or scope record. Even matching
    // nonzero digests are only correlation, never proof of admission.
    if header.admission_digest == [0; 32] || header.scope_digest == [0; 32] {
        return Err(BatchLedgerError::Conflict);
    }
    for (ordinal, item) in items.iter().enumerate() {
        if usize::from(item.ordinal) != ordinal
            || item.actor != header.actor
            || item.event.tenant_id != header.target_tenant_id
            || item.committed_at <= 0
            || item.audit_admission_digest != Some(header.admission_digest)
            || item.audit_scope_digest != Some(header.scope_digest)
            || item.audit_change_hash.is_none()
            || item.audit_change_len.is_none()
            || item.outbox_message_id != Some(item.event.message_id)
            || item.outbox_state.is_none()
        {
            return Err(BatchLedgerError::Incomplete);
        }
        if item.committed_at != header.committed_at {
            return Err(BatchLedgerError::Conflict);
        }
        let length = item.audit_change_len.unwrap_or(0);
        if length == 0
            || length > MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES as u64
            || item.audit_change_hash != Some(item.event.change_digest)
        {
            return Err(BatchLedgerError::Conflict);
        }
    }
    let events: Vec<_> = items.iter().map(|item| item.event.clone()).collect();
    let recomputed = governance_batch_digest(
        header.batch_id,
        header.actor,
        header.target_tenant_id,
        &events,
    )
    .map_err(|_| BatchLedgerError::Conflict)?;
    if recomputed != header.batch_digest {
        return Err(BatchLedgerError::Conflict);
    }
    Ok(BatchLedgerCapture { header, items })
}

/// Capture every operation, audit association and outbox identity in a batch.
///
/// The close-on-drop connection retains its pool permit and prevents a
/// transaction setting from leaking into the pool. A timeout, malformed record,
/// missing row, or mismatch fails closed;
/// no retry or mutation is performed. This read is not an admission decision.
pub async fn capture_batch_ledger(
    pool: &MySqlPool,
    batch_id: AuthorizationId,
    timeout: Duration,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    if !nonzero(batch_id) || timeout.is_zero() || timeout > MAX_READ_TIME {
        return Err(BatchLedgerError::InvalidRequest);
    }
    tokio::time::timeout(timeout, capture_inner(pool, batch_id))
        .await
        .map_err(|_| BatchLedgerError::Timeout)?
}

async fn capture_inner(
    pool: &MySqlPool,
    batch_id: AuthorizationId,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await?;
    let capture = capture_batch_ledger_in_tx(&mut tx, batch_id).await?;
    tx.commit().await?;
    Ok(capture)
}

/// Read and validate one full batch in the caller's existing database snapshot.
/// This retains the same structural-only guarantee as the standalone capture;
/// caller-owned time bounds, source authority and admission proof remain separate.
pub(crate) async fn capture_batch_ledger_in_tx(
    tx: &mut Transaction<'_, MySql>,
    batch_id: AuthorizationId,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    capture_batch_ledger_in_tx_with_budget(
        tx,
        batch_id,
        MAX_BATCH_ROWS * MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
    )
    .await
}

/// Metadata preflight and content checks share the caller's repeatable-read
/// snapshot. No audit body is read until all lengths fit the remaining budget.
pub(crate) async fn capture_batch_ledger_in_tx_with_budget(
    tx: &mut Transaction<'_, MySql>,
    batch_id: AuthorizationId,
    max_audit_bytes: usize,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    capture_batch_ledger_inner(tx, batch_id, max_audit_bytes, false).await
}

/// Exact signed-ledger capture additionally checks that the audit association
/// matches the confirmation encoded in each verified change material.
pub(crate) async fn capture_batch_ledger_with_signed_confirmations(
    tx: &mut Transaction<'_, MySql>,
    batch_id: AuthorizationId,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    capture_batch_ledger_inner(
        tx,
        batch_id,
        MAX_BATCH_ROWS * MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
        true,
    )
    .await
}

async fn capture_batch_ledger_inner(
    tx: &mut Transaction<'_, MySql>,
    batch_id: AuthorizationId,
    max_audit_bytes: usize,
    require_exact_confirmation: bool,
) -> Result<BatchLedgerCapture, BatchLedgerError> {
    if !nonzero(batch_id) {
        return Err(BatchLedgerError::InvalidRequest);
    }
    let row = sqlx::query(
        "SELECT LEFT(actor_user_id, 17) AS actor_user_id, LEFT(actor_identity_card_id, 17) AS actor_identity_card_id, \
         LEFT(actor_user_card_id, 17) AS actor_user_card_id, LEFT(actor_tenant_id, 17) AS actor_tenant_id, \
         LEFT(target_tenant_id, 17) AS target_tenant_id, operation_count, LEFT(batch_digest, 33) AS batch_digest, \
         LEFT(admission_digest, 33) AS admission_digest, LEFT(scope_digest, 33) AS scope_digest, committed_at \
         FROM unified_auth_governance_batch WHERE batch_id = ?",
    )
    .bind(batch_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(BatchLedgerError::Missing)?;
    let header = BatchLedgerHeader {
        batch_id,
        actor: CandidateIdentity {
            user_id: id(row.try_get("actor_user_id")?)?,
            identity_card_id: id(row.try_get("actor_identity_card_id")?)?,
            user_card_id: id(row.try_get("actor_user_card_id")?)?,
            tenant_id: id(row.try_get("actor_tenant_id")?)?,
        },
        target_tenant_id: id(row.try_get("target_tenant_id")?)?,
        operation_count: row.try_get("operation_count")?,
        batch_digest: digest(row.try_get("batch_digest")?)?,
        admission_digest: digest(row.try_get("admission_digest")?)?,
        scope_digest: digest(row.try_get("scope_digest")?)?,
        committed_at: row.try_get("committed_at")?,
    };
    let sizes = sqlx::query(
        "SELECT CAST(OCTET_LENGTH(a.change_bytes) AS UNSIGNED) AS audit_change_len \
         FROM unified_auth_operation op \
         LEFT JOIN unified_auth_governance_audit a ON a.operation_id = op.operation_id \
         WHERE op.batch_id = ? ORDER BY op.batch_ordinal LIMIT 65",
    )
    .bind(batch_id.as_bytes().as_slice())
    .fetch_all(&mut **tx)
    .await?;
    if header.operation_count == 0
        || sizes.len() != usize::from(header.operation_count)
        || sizes.len() > MAX_BATCH_ROWS
    {
        return Err(BatchLedgerError::Incomplete);
    }
    let mut total_bytes = 0usize;
    for row in sizes {
        let len: Option<u64> = row.try_get("audit_change_len")?;
        let len = len.ok_or(BatchLedgerError::Incomplete)?;
        if len == 0 || len > MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES as u64 {
            return Err(BatchLedgerError::Conflict);
        }
        total_bytes = total_bytes
            .checked_add(len as usize)
            .ok_or(BatchLedgerError::BudgetExceeded)?;
        if total_bytes > max_audit_bytes {
            return Err(BatchLedgerError::BudgetExceeded);
        }
    }
    let rows = sqlx::query(
        "SELECT op.batch_ordinal, LEFT(op.actor_user_id, 17) AS actor_user_id, \
         LEFT(op.actor_identity_card_id, 17) AS actor_identity_card_id, LEFT(op.actor_user_card_id, 17) AS actor_user_card_id, \
         LEFT(op.actor_tenant_id, 17) AS actor_tenant_id, LEFT(op.target_tenant_id, 17) AS target_tenant_id, \
         LEFT(op.operation_id, 17) AS operation_id, LEFT(op.message_id, 17) AS message_id, \
         op.event_schema_version, LEFT(op.event_kind, 33) AS event_kind, LEFT(op.aggregate_id, 17) AS aggregate_id, \
         op.previous_generation, op.next_generation, LEFT(op.change_digest, 33) AS change_digest, op.committed_at, \
         LEFT(a.admission_digest, 33) AS audit_admission_digest, LEFT(a.scope_digest, 33) AS audit_scope_digest, \
         LEFT(a.change_bytes, 131073) AS audit_change_bytes, \
         LEFT(a.confirmation_id, 17) AS confirmation_id, LEFT(o.message_id, 17) AS outbox_message_id, \
         LEFT(o.delivery_state, 17) AS outbox_state \
         FROM unified_auth_operation op \
         LEFT JOIN unified_auth_governance_audit a ON a.operation_id = op.operation_id \
         LEFT JOIN unified_auth_mutation_outbox o ON o.operation_id = op.operation_id AND o.message_id = op.message_id \
         WHERE op.batch_id = ? ORDER BY op.batch_ordinal LIMIT 65",
    )
    .bind(batch_id.as_bytes().as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: Vec<u8> = row.try_get("event_kind")?;
        let state: Option<Vec<u8>> = row.try_get("outbox_state")?;
        let actor = CandidateIdentity {
            user_id: id(row.try_get("actor_user_id")?)?,
            identity_card_id: id(row.try_get("actor_identity_card_id")?)?,
            user_card_id: id(row.try_get("actor_user_card_id")?)?,
            tenant_id: id(row.try_get("actor_tenant_id")?)?,
        };
        let event = GovernanceEvent {
            schema_version: row.try_get("event_schema_version")?,
            operation_id: id(row.try_get("operation_id")?)?,
            message_id: id(row.try_get("message_id")?)?,
            tenant_id: id(row.try_get("target_tenant_id")?)?,
            kind: event_kind(&kind)?,
            aggregate_id: id(row.try_get("aggregate_id")?)?,
            previous_generation: generation(row.try_get("previous_generation")?)?,
            next_generation: generation(row.try_get("next_generation")?)?,
            change_digest: digest(row.try_get("change_digest")?)?,
        };
        let change_bytes: Option<Vec<u8>> = row.try_get("audit_change_bytes")?;
        let audit_change_len = change_bytes.as_ref().map(|bytes| bytes.len() as u64);
        let committed_at: i64 = row.try_get("committed_at")?;
        let confirmation_id = optional_id(row.try_get("confirmation_id")?)?;
        let audit_change_hash = if let Some(bytes) = change_bytes {
            let material_confirmation =
                verify_governance_change_confirmation(&bytes, actor, &event, committed_at)
                    .map_err(|_| BatchLedgerError::Conflict)?;
            if require_exact_confirmation && confirmation_id != material_confirmation {
                return Err(BatchLedgerError::Conflict);
            }
            Some(event.change_digest)
        } else {
            None
        };
        items.push(BatchLedgerItem {
            ordinal: row.try_get("batch_ordinal")?,
            actor,
            event,
            audit_admission_digest: optional_digest(row.try_get("audit_admission_digest")?)?,
            audit_scope_digest: optional_digest(row.try_get("audit_scope_digest")?)?,
            audit_change_hash,
            audit_change_len,
            confirmation_id,
            outbox_message_id: optional_id(row.try_get("outbox_message_id")?)?,
            outbox_state: state.as_deref().map(outbox_state).transpose()?,
            committed_at,
        });
    }
    validate_capture(header, items)
}

#[cfg(test)]
mod tests;
