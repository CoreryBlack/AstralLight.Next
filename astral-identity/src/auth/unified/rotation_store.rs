//! Transactional storage for one prepared dual-card session rotation.
//!
//! The HTTP owner shares the internal staging operation; the direct receipt
//! API is not itself a token-delivery handler. A receipt proves only the exact
//! committed operation and notification intent on the checked database. It
//! cannot prove current token validity, other identity writers, trusted time,
//! deployment topology or external eligibility, and cannot release tokens.

use std::time::{Duration, Instant};

use astral_common::{middleware::constant_time_eq, unified_gateway::VerifiedUnifiedRefresh};
use astral_db::{
    unified_session_candidate::{lock_session_switch_candidate, LockedSessionSwitchCandidate},
    unified_session_operation::{
        claim_session_writer_in_tx, verify_session_writer_in_tx, SessionOperationClaim,
        SessionOperationError, SessionOperationWriter,
    },
    UnifiedDatabaseAuthority,
};
use astral_mq::unified_session_fence::{
    SessionFenceContext, SessionFenceKind, UnifiedSessionFence, UnifiedSessionFencePayload,
};
use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{PreparedSessionRotation, SessionRotationIntent};

#[path = "rotation_store/notification.rs"]
mod notification;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ACTIVE_ACCESS_TOKENS: usize = 256;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionRotationCommitError {
    #[error("invalid rotation deadline")]
    InvalidBudget,
    #[error("session or target no longer matches the prepared rotation")]
    Changed,
    #[error("the session has too many active access credentials")]
    Capacity,
    #[error("rotation operation identity conflicts with a committed record")]
    Conflict,
    #[error("rotation outcome is unknown; reconcile the original operation")]
    Unknown,
}

/// Exact committed operation observation, not authorization or token delivery.
pub struct SessionRotationReceipt {
    operation_id: AuthorizationId,
    intent_digest: [u8; 32],
    authority: UnifiedDatabaseAuthority,
    context: SessionFenceContext,
    recorded_at: i64,
}

impl SessionRotationReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }

    /// Time recorded inside the transaction, not the exact commit timestamp.
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }

    /// Correlate the receipt to the same prepared credentials and endpoint.
    /// This does not establish that either credential is currently usable.
    pub fn matches(
        &self,
        authority: &UnifiedDatabaseAuthority,
        prepared: &PreparedSessionRotation,
        context: &SessionFenceContext,
    ) -> bool {
        self.authority == *authority
            && self.context == *context
            && self.operation_id == prepared.intent().operation_id
            && constant_time_eq(&self.intent_digest, &prepared.intent().intent_digest)
    }
}

fn receipt(
    authority: &UnifiedDatabaseAuthority,
    intent: &SessionRotationIntent,
    context: &SessionFenceContext,
    recorded_at: i64,
) -> SessionRotationReceipt {
    SessionRotationReceipt {
        operation_id: intent.operation_id,
        intent_digest: intent.intent_digest,
        authority: authority.clone(),
        context: context.clone(),
        recorded_at,
    }
}

fn valid_timeout(timeout: Duration) -> Result<(), SessionRotationCommitError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(SessionRotationCommitError::InvalidBudget)
    } else {
        Ok(())
    }
}

fn report(
    operation: &'static str,
    started: Instant,
    operation_id: AuthorizationId,
    outcome: &'static str,
) {
    metrics::histogram!("astral_unified_session_rotation_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_rotation_total", "operation" => operation, "outcome" => outcome)
        .increment(1);
    tracing::debug!(
        operation,
        outcome,
        %operation_id,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "unified session rotation storage completed"
    );
}

fn outcome(result: &Result<SessionRotationReceipt, SessionRotationCommitError>) -> &'static str {
    match result {
        Ok(_) => "committed",
        Err(SessionRotationCommitError::InvalidBudget) => "invalid_budget",
        Err(SessionRotationCommitError::Changed) => "changed",
        Err(SessionRotationCommitError::Capacity) => "capacity",
        Err(SessionRotationCommitError::Conflict) => "conflict",
        Err(SessionRotationCommitError::Unknown) => "unknown",
    }
}

/// Commit a switch using the verified old refresh and the exact prepared pair.
///
/// The authority must come from deployment configuration. All other identity
/// writers must use the same lock order and session fences before this can be
/// used in a runtime. No retries are performed. Any ambiguous database result
/// is UNKNOWN and must be reconciled using the same prepared credentials and
/// operation ID; absence of a record is not proof of rollback.
pub async fn commit_session_rotation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    refresh: &VerifiedUnifiedRefresh,
    prepared: &PreparedSessionRotation,
    context: &SessionFenceContext,
    timeout: Duration,
) -> Result<SessionRotationReceipt, SessionRotationCommitError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        commit_inner(pool, authority, refresh, prepared, context),
    )
    .await
    .unwrap_or(Err(SessionRotationCommitError::Unknown));
    report(
        "commit",
        started,
        prepared.intent().operation_id,
        outcome(&result),
    );
    result
}

async fn database_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, SessionRotationCommitError> {
    // Pooled sessions can retain a MySQL timestamp override. Clear it before
    // using the writer's clock for token expiry or the durable audit time.
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    if now <= 0 {
        return Err(SessionRotationCommitError::Unknown);
    }
    Ok(now)
}

async fn commit_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    refresh: &VerifiedUnifiedRefresh,
    prepared: &PreparedSessionRotation,
    context: &SessionFenceContext,
) -> Result<SessionRotationReceipt, SessionRotationCommitError> {
    let intent = prepared.intent();
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    // A canceled/failed transaction never returns its session to the pool.
    connection.close_on_drop();
    let mut tx = connection
        .begin()
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;

    let claim = claim_session_writer_in_tx(
        &mut tx,
        authority,
        intent.operation_id,
        intent.source_identity.user_id,
        SessionOperationWriter::RotationOnly,
    )
    .await
    .map_err(|error| match error {
        SessionOperationError::Conflict => SessionRotationCommitError::Conflict,
        _ => SessionRotationCommitError::Unknown,
    })?;
    if claim != SessionOperationClaim::New {
        // Never stage a second mutation. Prove that this is the exact prior
        // commit before preserving the existing Changed response contract.
        tx.rollback()
            .await
            .map_err(|_| SessionRotationCommitError::Unknown)?;
        drop(connection);
        reconcile_inner(pool, authority, prepared, context).await?;
        return Err(SessionRotationCommitError::Changed);
    }

    let now = database_time(&mut tx).await?;
    let mut locked =
        lock_session_switch_candidate(&mut tx, refresh, intent.target_identity, now, MAX_TIMEOUT)
            .await
            .map_err(|error| match error {
                astral_db::unified_session_candidate::SessionCandidateError::Missing
                | astral_db::unified_session_candidate::SessionCandidateError::Invalid
                | astral_db::unified_session_candidate::SessionCandidateError::Inactive => {
                    SessionRotationCommitError::Changed
                }
                _ => SessionRotationCommitError::Unknown,
            })?;
    stage_session_rotation(&mut locked, authority, refresh, prepared, context, now).await?;
    tx.commit()
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    drop(connection);
    reconcile_inner(pool, authority, prepared, context).await
}

/// Stage the same switch in a transaction that the Identity owner already
/// holds. The caller must commit, reconcile the exact operation, and prove
/// current token validity before considering delivery.
pub(super) async fn stage_session_rotation(
    locked: &mut LockedSessionSwitchCandidate<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    refresh: &VerifiedUnifiedRefresh,
    prepared: &PreparedSessionRotation,
    context: &SessionFenceContext,
    now: i64,
) -> Result<(), SessionRotationCommitError> {
    let intent = prepared.intent();
    prepared
        .check_locked_candidates(locked, now)
        .map_err(|_| SessionRotationCommitError::Changed)?;

    // A session lock serializes writers that obey the required owner protocol.
    // Bound old token fanout so a corrupted session cannot hold unlimited locks.
    let active = sqlx::query(
        "SELECT token_id FROM unified_auth_access_token WHERE session_id=? AND family_id=? \
         AND token_state='ACTIVE' ORDER BY token_id LIMIT 257 FOR UPDATE",
    )
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .fetch_all(&mut **locked.transaction())
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;
    if active.len() > MAX_ACTIVE_ACCESS_TOKENS {
        return Err(SessionRotationCommitError::Capacity);
    }
    let updated = sqlx::query(
        "UPDATE unified_auth_access_token SET token_state='REVOKED' \
         WHERE session_id=? AND family_id=? AND token_state='ACTIVE' ORDER BY token_id LIMIT 257",
    )
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .execute(&mut **locked.transaction())
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;
    if updated.rows_affected() != active.len() as u64 {
        return Err(SessionRotationCommitError::Unknown);
    }

    let updated = sqlx::query(
        "UPDATE unified_auth_refresh_token SET token_state='REVOKED' WHERE token_id=? \
         AND session_id=? AND family_id=? AND generation=? AND token_state='ACTIVE' AND token_digest=?",
    )
    .bind(intent.previous_refresh_token_id.as_bytes().as_slice())
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .bind(intent.previous_refresh_generation.get())
    .bind(refresh.token_digest().as_slice())
    .execute(&mut **locked.transaction()).await.map_err(|_| SessionRotationCommitError::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionRotationCommitError::Unknown);
    }

    let updated = sqlx::query(
        "UPDATE unified_auth_session SET user_card_id=?, tenant_id=?, session_version=?, session_epoch=? \
         WHERE session_id=? AND family_id=? AND user_id=? AND identity_card_id=? AND user_card_id=? \
         AND tenant_id=? AND session_version=? AND session_epoch=? AND session_state='ACTIVE'",
    )
    .bind(intent.target_identity.user_card_id.as_bytes().as_slice())
    .bind(intent.target_identity.tenant_id.as_bytes().as_slice())
    .bind(intent.next_session.generation.get())
    .bind(intent.next_session.epoch.get())
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .bind(intent.source_identity.user_id.as_bytes().as_slice())
    .bind(intent.source_identity.identity_card_id.as_bytes().as_slice())
    .bind(intent.source_identity.user_card_id.as_bytes().as_slice())
    .bind(intent.source_identity.tenant_id.as_bytes().as_slice())
    .bind(intent.previous_session_version.get())
    .bind(intent.previous_session_epoch.get())
    .execute(&mut **locked.transaction()).await.map_err(|_| SessionRotationCommitError::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionRotationCommitError::Unknown);
    }

    let access_expiry =
        i64::try_from(intent.access_expires_at).map_err(|_| SessionRotationCommitError::Unknown)?;
    let refresh_expiry = i64::try_from(intent.refresh_expires_at)
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let next_refresh_generation = intent
        .previous_refresh_generation
        .get()
        .checked_add(1)
        .filter(|generation| *generation < u64::MAX)
        .ok_or(SessionRotationCommitError::Unknown)?;
    sqlx::query(
        "INSERT INTO unified_auth_access_token \
        (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) \
        VALUES (?,?,?,?,?,'ACTIVE',?)",
    )
    .bind(intent.next_session.token_id.as_bytes().as_slice())
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .bind(intent.access_token_digest.as_slice())
    .bind(intent.next_session.generation.get())
    .bind(access_expiry)
    .execute(&mut **locked.transaction())
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;
    sqlx::query(
        "INSERT INTO unified_auth_refresh_token \
        (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) \
        VALUES (?,?,?,?,?,'ACTIVE',?)",
    )
    .bind(intent.new_refresh_token_id.as_bytes().as_slice())
    .bind(intent.next_session.session_id.as_bytes().as_slice())
    .bind(intent.next_session.family_id.as_bytes().as_slice())
    .bind(intent.refresh_token_digest.as_slice())
    .bind(next_refresh_generation)
    .bind(refresh_expiry)
    .execute(&mut **locked.transaction())
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;

    let (wire, wire_digest) = notification::notification(intent, context, now)?;
    insert_rotation(locked.transaction(), intent, now, &wire_digest).await?;
    sqlx::query(
        "INSERT INTO unified_auth_session_rotation_outbox \
        (message_id,operation_id,wire_envelope,wire_sha256,delivery_state,lease_generation,attempt_count,available_at) \
        VALUES (?,?,?,?,'PENDING',0,0,?)",
    )
    .bind(intent.operation_id.as_bytes().as_slice())
    .bind(intent.operation_id.as_bytes().as_slice())
    .bind(wire.as_slice())
    .bind(wire_digest.as_slice())
    .bind(now)
    .execute(&mut **locked.transaction())
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;

    let final_time = database_time(locked.transaction()).await?;
    if final_time < now {
        return Err(SessionRotationCommitError::Unknown);
    }
    // On failure after writes the outcome stays UNKNOWN until reconciliation.
    prepared
        .check_locked_candidates(locked, final_time)
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    authority
        .verify_in_tx(locked.transaction())
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    Ok(())
}

async fn insert_rotation(
    tx: &mut Transaction<'_, MySql>,
    intent: &SessionRotationIntent,
    now: i64,
    wire_digest: &[u8; 32],
) -> Result<(), SessionRotationCommitError> {
    sqlx::query("INSERT INTO unified_auth_session_rotation \
      (operation_id,rotation_kind,session_id,family_id,user_id,identity_card_id,previous_user_card_id,previous_tenant_id,\
       target_user_card_id,target_tenant_id,previous_refresh_token_id,new_access_token_id,new_refresh_token_id,\
       previous_session_version,session_version,previous_session_epoch,session_epoch,switch_digest,intent_digest,wire_sha256,committed_at) \
      VALUES (?,'SWITCH',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(intent.operation_id.as_bytes().as_slice())
      .bind(intent.next_session.session_id.as_bytes().as_slice())
      .bind(intent.next_session.family_id.as_bytes().as_slice())
      .bind(intent.source_identity.user_id.as_bytes().as_slice())
      .bind(intent.source_identity.identity_card_id.as_bytes().as_slice())
      .bind(intent.source_identity.user_card_id.as_bytes().as_slice())
      .bind(intent.source_identity.tenant_id.as_bytes().as_slice())
      .bind(intent.target_identity.user_card_id.as_bytes().as_slice())
      .bind(intent.target_identity.tenant_id.as_bytes().as_slice())
      .bind(intent.previous_refresh_token_id.as_bytes().as_slice())
      .bind(intent.next_session.token_id.as_bytes().as_slice())
      .bind(intent.new_refresh_token_id.as_bytes().as_slice())
      .bind(intent.previous_session_version.get())
      .bind(intent.next_session.generation.get())
      .bind(intent.previous_session_epoch.get())
      .bind(intent.next_session.epoch.get())
      .bind(intent.switch_digest.as_slice())
      .bind(intent.intent_digest.as_slice())
      .bind(wire_digest.as_slice())
      .bind(now)
      .execute(&mut **tx).await.map_err(|_| SessionRotationCommitError::Unknown)?;
    Ok(())
}

/// The exact committed facts needed to publish a same-card session fence.
/// Refresh and logout share the rotation/outbox transport with card switches,
/// but never carry a different target card or a new target tenant.
pub(crate) struct SessionInvalidationRecord {
    pub kind: SessionFenceKind,
    pub operation_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub identity_card_id: AuthorizationId,
    pub session_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub previous_refresh_token_id: AuthorizationId,
    pub new_access_token_id: Option<AuthorizationId>,
    pub new_refresh_token_id: Option<AuthorizationId>,
    pub previous_session_version: u64,
    pub session_version: u64,
    pub previous_session_epoch: u64,
    pub session_epoch: u64,
}

fn invalidation_kind(kind: SessionFenceKind) -> &'static str {
    kind.as_str()
}

pub(crate) fn exact_invalidation_kind(record: &SessionInvalidationRecord) -> bool {
    match record.kind {
        SessionFenceKind::CardSwitch => false,
        SessionFenceKind::SessionRefresh => {
            record.new_access_token_id.is_some() && record.new_refresh_token_id.is_some()
        }
        SessionFenceKind::Logout => {
            record.new_access_token_id.is_none() && record.new_refresh_token_id.is_none()
        }
    }
}

/// Canonical digest shared by staging and independent read-only proof.
pub(crate) fn invalidation_source_digest(record: &SessionInvalidationRecord) -> [u8; 32] {
    let mut source = Sha256::new();
    source.update(b"astrallight/unified-identity/session-invalidation/1\0");
    source.update(invalidation_kind(record.kind).as_bytes());
    source.update([0]);
    source.update(record.user_id.as_bytes());
    source.update(record.identity_card_id.as_bytes());
    source.update(record.session_id.as_bytes());
    source.update(record.family_id.as_bytes());
    source.update(record.user_card_id.as_bytes());
    source.update(record.tenant_id.as_bytes());
    source.update(record.previous_session_version.to_be_bytes());
    source.update(record.session_version.to_be_bytes());
    source.update(record.previous_session_epoch.to_be_bytes());
    source.update(record.session_epoch.to_be_bytes());
    source.finalize().into()
}

pub(crate) fn invalidation_intent_digest(source: &[u8; 32], wire: &[u8; 32]) -> [u8; 32] {
    let mut intent = Sha256::new();
    intent.update(b"astrallight/unified-identity/session-invalidation-intent/1\0");
    intent.update(source);
    intent.update(wire);
    intent.finalize().into()
}

/// Commit the rotation audit row and canonical outbox wire in the caller's
/// existing session transaction. The caller must have already applied the
/// session/token mutation under the same writer snapshot.
pub(crate) async fn stage_session_invalidation(
    tx: &mut Transaction<'_, MySql>,
    record: &SessionInvalidationRecord,
    context: &SessionFenceContext,
    recorded_at: i64,
) -> Result<(), SessionRotationCommitError> {
    use SessionRotationCommitError::Unknown;
    if !exact_invalidation_kind(record)
        || record.operation_id.as_bytes() == &[0; 16]
        || [
            record.user_id,
            record.identity_card_id,
            record.session_id,
            record.family_id,
            record.user_card_id,
            record.tenant_id,
            record.previous_refresh_token_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
        || record.previous_session_version == 0
        || record.previous_session_version.checked_add(1) != Some(record.session_version)
        || record.previous_session_epoch == 0
        || record.previous_session_epoch.checked_add(1) != Some(record.session_epoch)
        || recorded_at <= 0
    {
        return Err(Unknown);
    }
    let payload = UnifiedSessionFencePayload {
        kind: record.kind,
        user_id: record.user_id,
        identity_card_id: record.identity_card_id,
        session_id: record.session_id,
        family_id: record.family_id,
        previous_user_card_id: record.user_card_id,
        previous_tenant_id: record.tenant_id,
        target_user_card_id: record.user_card_id,
        target_tenant_id: record.tenant_id,
        previous_session_version: record.previous_session_version,
        session_version: record.session_version,
        previous_session_epoch: record.previous_session_epoch,
        session_epoch: record.session_epoch,
    };
    let wire = UnifiedSessionFence::new(record.operation_id, payload, context, recorded_at)
        .and_then(|event| event.encode())
        .map_err(|_| Unknown)?;
    let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
    let switch_digest = invalidation_source_digest(record);
    let intent_digest = invalidation_intent_digest(&switch_digest, &wire_digest);

    sqlx::query("INSERT INTO unified_auth_session_rotation \
      (operation_id,rotation_kind,session_id,family_id,user_id,identity_card_id,previous_user_card_id,previous_tenant_id,\
       target_user_card_id,target_tenant_id,previous_refresh_token_id,new_access_token_id,new_refresh_token_id,\
       previous_session_version,session_version,previous_session_epoch,session_epoch,switch_digest,intent_digest,wire_sha256,committed_at) \
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(record.operation_id.as_bytes().as_slice())
    .bind(invalidation_kind(record.kind))
    .bind(record.session_id.as_bytes().as_slice())
    .bind(record.family_id.as_bytes().as_slice())
    .bind(record.user_id.as_bytes().as_slice())
    .bind(record.identity_card_id.as_bytes().as_slice())
    .bind(record.user_card_id.as_bytes().as_slice())
    .bind(record.tenant_id.as_bytes().as_slice())
    .bind(record.user_card_id.as_bytes().as_slice())
    .bind(record.tenant_id.as_bytes().as_slice())
    .bind(record.previous_refresh_token_id.as_bytes().as_slice())
    .bind(record.new_access_token_id.map(|id| id.as_bytes().to_vec()))
    .bind(record.new_refresh_token_id.map(|id| id.as_bytes().to_vec()))
    .bind(record.previous_session_version)
    .bind(record.session_version)
    .bind(record.previous_session_epoch)
    .bind(record.session_epoch)
    .bind(switch_digest.as_slice())
    .bind(intent_digest.as_slice())
    .bind(wire_digest.as_slice())
    .bind(recorded_at)
    .execute(&mut **tx)
    .await
    .map_err(|_| Unknown)?;
    sqlx::query(
        "INSERT INTO unified_auth_session_rotation_outbox \
        (message_id,operation_id,wire_envelope,wire_sha256,delivery_state,lease_generation,attempt_count,available_at) \
        VALUES (?,?,?,?,'PENDING',0,0,?)",
    )
    .bind(record.operation_id.as_bytes().as_slice())
    .bind(record.operation_id.as_bytes().as_slice())
    .bind(wire.as_slice())
    .bind(wire_digest.as_slice())
    .bind(recorded_at)
    .execute(&mut **tx)
    .await
    .map_err(|_| Unknown)?;
    Ok(())
}

/// Reconcile an uncertain operation with the original prepared pair. Missing
/// rows remain UNKNOWN, and a receipt is not proof that tokens remain active.
pub async fn reconcile_session_rotation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    prepared: &PreparedSessionRotation,
    context: &SessionFenceContext,
    timeout: Duration,
) -> Result<SessionRotationReceipt, SessionRotationCommitError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, reconcile_inner(pool, authority, prepared, context))
        .await
        .unwrap_or(Err(SessionRotationCommitError::Unknown));
    report(
        "reconcile",
        started,
        prepared.intent().operation_id,
        outcome(&result),
    );
    result
}

async fn reconcile_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    prepared: &PreparedSessionRotation,
    context: &SessionFenceContext,
) -> Result<SessionRotationReceipt, SessionRotationCommitError> {
    let intent = prepared.intent();
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    verify_session_writer_in_tx(
        &mut tx,
        authority,
        intent.operation_id,
        intent.source_identity.user_id,
        SessionOperationWriter::RotationOnly,
    )
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?;
    let row = sqlx::query(
        "SELECT r.*, o.message_id, o.delivery_state, o.wire_envelope, o.wire_sha256 AS outbox_wire_sha256 FROM unified_auth_session_rotation r \
        LEFT JOIN unified_auth_session_rotation_outbox o ON o.operation_id=r.operation_id \
        WHERE r.operation_id=? AND r.rotation_kind='SWITCH'",
    )
    .bind(intent.operation_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| SessionRotationCommitError::Unknown)?
    .ok_or(SessionRotationCommitError::Unknown)?;

    let ids = [
        ("session_id", intent.next_session.session_id),
        ("family_id", intent.next_session.family_id),
        ("user_id", intent.source_identity.user_id),
        ("identity_card_id", intent.source_identity.identity_card_id),
        ("previous_user_card_id", intent.source_identity.user_card_id),
        ("previous_tenant_id", intent.source_identity.tenant_id),
        ("target_user_card_id", intent.target_identity.user_card_id),
        ("target_tenant_id", intent.target_identity.tenant_id),
        (
            "previous_refresh_token_id",
            intent.previous_refresh_token_id,
        ),
        ("new_access_token_id", intent.next_session.token_id),
        ("new_refresh_token_id", intent.new_refresh_token_id),
    ];
    for (column, expected) in ids {
        let actual: Vec<u8> = row
            .try_get(column)
            .map_err(|_| SessionRotationCommitError::Unknown)?;
        if actual.as_slice() != expected.as_bytes() {
            return Err(SessionRotationCommitError::Conflict);
        }
    }
    for (column, expected) in [
        (
            "previous_session_version",
            intent.previous_session_version.get(),
        ),
        ("session_version", intent.next_session.generation.get()),
        (
            "previous_session_epoch",
            intent.previous_session_epoch.get(),
        ),
        ("session_epoch", intent.next_session.epoch.get()),
    ] {
        let actual: u64 = row
            .try_get(column)
            .map_err(|_| SessionRotationCommitError::Unknown)?;
        if actual != expected {
            return Err(SessionRotationCommitError::Conflict);
        }
    }
    for (column, expected) in [
        ("switch_digest", &intent.switch_digest),
        ("intent_digest", &intent.intent_digest),
    ] {
        let actual: Vec<u8> = row
            .try_get(column)
            .map_err(|_| SessionRotationCommitError::Unknown)?;
        if !constant_time_eq(&actual, expected) {
            return Err(SessionRotationCommitError::Conflict);
        }
    }
    let message: Option<Vec<u8>> = row
        .try_get("message_id")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let state: Option<Vec<u8>> = row
        .try_get("delivery_state")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    if message.as_deref() != Some(intent.operation_id.as_bytes().as_slice())
        || !matches!(
            state.as_deref(),
            Some(b"PENDING" | b"LEASED" | b"SENDING" | b"DELIVERED" | b"IN_DOUBT" | b"QUARANTINED")
        )
    {
        return Err(SessionRotationCommitError::Unknown);
    }
    let recorded_at: i64 = row
        .try_get("committed_at")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    if recorded_at <= 0 {
        return Err(SessionRotationCommitError::Conflict);
    }
    let actual_wire: Option<Vec<u8>> = row
        .try_get("wire_envelope")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let outbox_digest: Option<Vec<u8>> = row
        .try_get("outbox_wire_sha256")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let audit_digest: Vec<u8> = row
        .try_get("wire_sha256")
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    let (expected_wire, expected_digest) =
        notification::notification(intent, context, recorded_at)?;
    if actual_wire.as_deref() != Some(expected_wire.as_slice())
        || outbox_digest.as_deref() != Some(expected_digest.as_slice())
        || !constant_time_eq(&audit_digest, &expected_digest)
    {
        return Err(SessionRotationCommitError::Conflict);
    }
    tx.rollback()
        .await
        .map_err(|_| SessionRotationCommitError::Unknown)?;
    Ok(receipt(authority, intent, context, recorded_at))
}
