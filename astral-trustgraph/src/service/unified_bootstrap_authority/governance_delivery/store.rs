//! Short writer transactions for one exact governance notice attempt.

use astral_db::unified_governance_fence::{
    lock_fence_membership_in_transaction, recover_published_fence_ledger_in_transaction,
    verify_preparing_plan_under_membership,
};
use astral_db::UnifiedConnection;
use astral_mq::unified_governance_fence::{
    GovernanceFenceNoticePhase, GovernanceFencePublishOutcome, UnifiedGovernanceFenceNotice,
};
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{AuthorizationId, FencePlan, GovernanceBatch};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};
use std::time::{Duration, Instant};

use super::{
    FenceDeliveryAttempt as Attempt, FenceDeliveryError as Error, FenceDeliveryState as State,
    UnifiedBootstrapSelfAuthority, MAX_ATTEMPTS, PUBLISH_BUDGET,
};
use crate::service::unified_bootstrap_authority::governance_published::verify_notice_in_transaction;

struct OutboxRow {
    state: String,
    generation: u64,
    attempts: u32,
    token: Option<Vec<u8>>,
    owner: Option<Vec<u8>>,
    until: Option<i64>,
    available: i64,
    wire: Vec<u8>,
}

fn instance(authority: &UnifiedBootstrapSelfAuthority, attempt: &Attempt) -> Result<(), Error> {
    if attempt.authority_instance != authority.instance_id
        || !authority
            .governance_fence_verifier
            .as_ref()
            .is_some_and(|v| v.matches_membership(attempt.plan.membership()))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

async fn verify_original(
    authority: &UnifiedBootstrapSelfAuthority,
    tx: &mut Transaction<'_, MySql>,
    attempt: &Attempt,
) -> Result<(), Error> {
    instance(authority, attempt)?;
    let verifier = authority
        .governance_fence_verifier
        .as_ref()
        .ok_or(Error::Invalid)?;
    let governance = authority
        .governance_admission_verifier()
        .map_err(|_| Error::Unknown)?;
    let (created, updated) = match attempt.phase {
        GovernanceFenceNoticePhase::Prepare => {
            let mut locked = lock_fence_membership_in_transaction(
                tx,
                &authority.database,
                attempt.plan.membership(),
                authority.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            if locked.active_barriers() == 0 {
                return Err(Error::Unknown);
            }
            let times = verify_preparing_plan_under_membership(
                &mut locked,
                &attempt.plan,
                &attempt.request_digest,
                verifier,
                &governance,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            times
        }
        GovernanceFenceNoticePhase::Published => {
            recover_published_fence_ledger_in_transaction(
                tx,
                &authority.database,
                &attempt.plan,
                &attempt.request_digest,
                verifier,
                &governance,
                authority.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            authority
                .verify_atomic_governance_plan(tx, &attempt.plan, &governance)
                .await
                .map_err(|_| Error::Unknown)?;
            let row = sqlx::query(
        "SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
    )
    .bind(attempt.plan.batch_id().as_bytes().as_slice())
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
            let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
            let updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            (created, updated)
        }
        GovernanceFenceNoticePhase::Cancelled => return Err(Error::Invalid),
    };
    verify_notice_in_transaction(
        tx,
        &attempt.plan,
        GovernanceFenceNoticePhase::Prepare,
        1,
        &attempt.context,
        created,
        None,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    if attempt.phase == GovernanceFenceNoticePhase::Published {
        verify_notice_in_transaction(
            tx,
            &attempt.plan,
            GovernanceFenceNoticePhase::Published,
            3,
            &attempt.context,
            updated,
            Some(governance.pinned_key()),
        )
        .await
        .map_err(|_| Error::Unknown)?;
    }
    Ok(())
}

async fn load(tx: &mut Transaction<'_, MySql>, attempt: &Attempt) -> Result<OutboxRow, Error> {
    let row = sqlx::query("SELECT batch_id,transition_generation,CAST(notice_kind AS CHAR) AS notice_kind,CAST(delivery_state AS CHAR) AS delivery_state,lease_generation,attempt_count,lease_token,lease_owner,lease_until,available_at,LEFT(wire_bytes,8388609) AS wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE message_id=? FOR UPDATE")
        .bind(attempt.message_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let batch: Vec<u8> = row.try_get("batch_id").map_err(|_| Error::Unknown)?;
    let transition: u64 = row
        .try_get("transition_generation")
        .map_err(|_| Error::Unknown)?;
    let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let computed: [u8; 32] = Sha256::digest(&wire).into();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).map_err(|_| Error::Unknown)?;
    let payload = notice.payload();
    let (expected_kind, expected_transition) = match attempt.phase {
        GovernanceFenceNoticePhase::Prepare => ("PREPARE", 1),
        GovernanceFenceNoticePhase::Published => ("PUBLISHED", 3),
        GovernanceFenceNoticePhase::Cancelled => return Err(Error::Invalid),
    };
    if batch.as_slice() != attempt.plan.batch_id().as_bytes()
        || transition != expected_transition
        || kind != expected_kind
        || notice.message_id() != attempt.message_id
        || digest.as_slice() != computed.as_slice()
        || computed != attempt.wire_digest
        || payload.phase != attempt.phase
        || payload.transition_generation != expected_transition
        || payload.cluster_id != attempt.plan.membership().cluster_id()
        || payload.database_fingerprint != *attempt.plan.membership().database_fingerprint()
        || payload.membership_generation != attempt.plan.membership().generation().get()
        || payload.membership_digest != *attempt.plan.membership().digest()
        || payload.batch_id != attempt.plan.batch_id()
        || payload.batch_digest != *attempt.plan.batch_digest()
        || payload.plan_digest != *attempt.plan.digest()
    {
        return Err(Error::Unknown);
    }
    let result = OutboxRow {
        state: row.try_get("delivery_state").map_err(|_| Error::Unknown)?,
        generation: row
            .try_get("lease_generation")
            .map_err(|_| Error::Unknown)?,
        attempts: row.try_get("attempt_count").map_err(|_| Error::Unknown)?,
        token: row.try_get("lease_token").map_err(|_| Error::Unknown)?,
        owner: row.try_get("lease_owner").map_err(|_| Error::Unknown)?,
        until: row.try_get("lease_until").map_err(|_| Error::Unknown)?,
        available: row.try_get("available_at").map_err(|_| Error::Unknown)?,
        wire,
    };
    let active = matches!(result.state.as_str(), "LEASED" | "SENDING");
    if !matches!(
        result.state.as_str(),
        "PENDING" | "LEASED" | "SENDING" | "DELIVERED" | "IN_DOUBT" | "QUARANTINED"
    ) || result.generation != u64::from(result.attempts)
        || result.generation > MAX_ATTEMPTS
        || result.available <= 0
        || (result.generation == 0) != result.token.is_none()
        || result
            .token
            .as_ref()
            .is_some_and(|v| v.len() != 16 || v.as_slice() == [0; 16])
        || (active
            && (result
                .owner
                .as_ref()
                .is_none_or(|v| v.len() != 16 || v.as_slice() == [0; 16])
                || result.until.is_none_or(|v| v <= 0)))
        || (!active && (result.owner.is_some() || result.until.is_some()))
    {
        return Err(Error::Unknown);
    }
    Ok(result)
}

fn exact(row: &OutboxRow, attempt: &Attempt) -> bool {
    row.generation == attempt.generation()
        && row.token.as_deref() == Some(attempt.token.as_bytes().as_slice())
}
fn owner(row: &OutboxRow, attempt: &Attempt) -> bool {
    exact(row, attempt) && row.owner.as_deref() == Some(attempt.owner.as_bytes().as_slice())
}
fn backoff(now: i64, generation: u64) -> Result<i64, Error> {
    now.checked_add((1_u64 << generation.min(6)).min(60) as i64)
        .ok_or(Error::Unknown)
}

/// The unlocked first row is only a lookup hint. The plan and exact immutable
/// bytes are subsequently verified under the canonical cluster/outbox locks.
pub(super) async fn recover_expired(
    authority: &UnifiedBootstrapSelfAuthority,
    plan: &FencePlan,
    batch: &GovernanceBatch,
    request_digest: &[u8; 32],
    context: &SessionFenceContext,
    phase: GovernanceFenceNoticePhase,
) -> Result<Attempt, Error> {
    if request_digest == &[0; 32]
        || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Invalid)?
            != *plan
        || !authority
            .governance_fence_verifier
            .as_ref()
            .is_some_and(|v| v.matches_membership(plan.membership()))
    {
        return Err(Error::Invalid);
    }
    let transition = match phase {
        GovernanceFenceNoticePhase::Prepare => 1,
        GovernanceFenceNoticePhase::Published => 3,
        GovernanceFenceNoticePhase::Cancelled => return Err(Error::Invalid),
    };
    // Message ID does not depend on the recorded time. Exact wire bytes are
    // reconstructed and checked later using the locked barrier timestamp.
    let notice = UnifiedGovernanceFenceNotice::new(plan, phase, transition, context, 1)
        .map_err(|_| Error::Invalid)?;
    let mut connection = UnifiedConnection::acquire(&authority.pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let observed = async {
    let hint = sqlx::query("SELECT lease_generation,lease_owner,lease_token,wire_sha256 FROM unified_auth_gf_outbox WHERE message_id=?")
        .bind(notice.message_id().as_bytes().as_slice()).fetch_optional(&mut *tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let generation: u64 = hint
        .try_get("lease_generation")
        .map_err(|_| Error::Unknown)?;
    if generation == 0 || generation > MAX_ATTEMPTS {
        return Err(Error::Unknown);
    }
    let lease_owner: Option<Vec<u8>> = hint.try_get("lease_owner").map_err(|_| Error::Unknown)?;
    let token: Option<Vec<u8>> = hint.try_get("lease_token").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = hint.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let owner_id = AuthorizationId::from_bytes(
        lease_owner
            .ok_or(Error::Unknown)?
            .try_into()
            .map_err(|_| Error::Unknown)?,
    );
    let token_id = AuthorizationId::from_bytes(
        token
            .ok_or(Error::Unknown)?
            .try_into()
            .map_err(|_| Error::Unknown)?,
    );
    let digest: [u8; 32] = digest.try_into().map_err(|_| Error::Unknown)?;
    if owner_id.as_bytes() == &[0; 16]
        || token_id.as_bytes() == &[0; 16]
        || owner_id == token_id
        || digest == [0; 32]
    {
        return Err(Error::Unknown);
    }
    let attempt = Attempt {
        plan: plan.clone(),
        request_digest: *request_digest,
        context: context.clone(),
        phase,
        message_id: notice.message_id(),
        wire_digest: digest,
        authority_instance: authority.instance_id,
        expected_generation: generation - 1,
        owner: owner_id,
        token: token_id,
        ttl_seconds: 20,
    };
    verify_original(authority, &mut tx, &attempt).await?;
    let row = load(&mut tx, &attempt).await?;
    let now = authority
        .database
        .verified_time(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if !matches!(row.state.as_str(), "LEASED" | "SENDING")
        || !owner(&row, &attempt)
        || row.until.is_none_or(|until| until > now)
    {
        return Err(Error::Unknown);
    }
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(attempt)
    }.await;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    connection.release();
    observed
}

pub(super) enum SendStart {
    Claim,
    Resume,
}

pub(super) async fn begin_send(
    authority: &UnifiedBootstrapSelfAuthority,
    attempt: &Attempt,
    start: SendStart,
) -> Result<(Vec<u8>, Instant), Error> {
    instance(authority, attempt)?;
    let mut connection = UnifiedConnection::acquire(&authority.pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    verify_original(authority, &mut tx, attempt).await?;
    // A fresh claim and SENDING share the original plan locks. Re-read the
    // claimed row under those locks and commit before contacting the broker.
    // Resuming an observed LEASED row still verifies the full plan above.
    if matches!(start, SendStart::Claim) {
        let row = load(&mut tx, attempt).await?;
        let now = authority
            .database
            .verified_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if row.state != "PENDING"
            || row.generation != attempt.expected_generation
            || row.available > now
            || row.token.as_deref() == Some(attempt.token.as_bytes().as_slice())
        {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            connection.release();
            return Err(Error::Unknown);
        }
        let until = now
            .checked_add(i64::from(attempt.ttl_seconds))
            .ok_or(Error::Unknown)?;
        let updated = sqlx::query("UPDATE unified_auth_gf_outbox SET delivery_state='LEASED',lease_owner=?,lease_token=?,lease_generation=lease_generation+1,attempt_count=attempt_count+1,lease_until=? WHERE message_id=? AND delivery_state='PENDING' AND lease_generation=? AND attempt_count=?")
        .bind(attempt.owner.as_bytes().as_slice()).bind(attempt.token.as_bytes().as_slice()).bind(until)
        .bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.expected_generation).bind(row.attempts)
        .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if updated.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
    }
    let row = load(&mut tx, attempt).await?;
    let clock_started = Instant::now();
    let now = authority
        .database
        .verified_time(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let publish_deadline = now
        .checked_add(PUBLISH_BUDGET.as_secs() as i64)
        .ok_or(Error::Unknown)?;
    if row.state != "LEASED"
        || !owner(&row, attempt)
        || row.until.is_none_or(|v| v <= publish_deadline)
        || row
            .until
            .and_then(|v| v.checked_sub(i64::from(attempt.ttl_seconds)))
            .is_none_or(|start| now < start)
        || now < row.available
    {
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        connection.release();
        return Err(Error::Unknown);
    }
    let seconds = row
        .until
        .ok_or(Error::Unknown)?
        .checked_sub(now)
        .ok_or(Error::Unknown)?;
    let local_deadline = clock_started
        .checked_add(Duration::from_secs(
            u64::try_from(seconds).map_err(|_| Error::Unknown)?,
        ))
        .and_then(|deadline| deadline.checked_sub(Duration::from_secs(1)))
        .ok_or(Error::Unknown)?;
    let updated = sqlx::query("UPDATE unified_auth_gf_outbox SET delivery_state='SENDING' WHERE message_id=? AND delivery_state='LEASED' AND lease_generation=? AND lease_owner=? AND lease_token=? AND lease_until>?")
        .bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.generation()).bind(attempt.owner.as_bytes().as_slice())
        .bind(attempt.token.as_bytes().as_slice()).bind(now).execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Unknown);
    }
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.commit().await.map_err(|_| Error::Unknown)?;
    connection.release();
    if Instant::now()
        .checked_add(PUBLISH_BUDGET)
        .is_none_or(|end| end >= local_deadline)
    {
        return Err(Error::Unknown);
    }
    Ok((row.wire, local_deadline))
}

pub(super) async fn settle(
    authority: &UnifiedBootstrapSelfAuthority,
    attempt: &Attempt,
    outcome: GovernanceFencePublishOutcome,
) -> Result<State, Error> {
    instance(authority, attempt)?;
    let mut connection = UnifiedConnection::acquire(&authority.pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = load(&mut tx, attempt).await?;
    let now = authority
        .database
        .verified_time(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if row.state != "SENDING"
        || !owner(&row, attempt)
        || row.until.is_none_or(|v| v <= now)
        || row
            .until
            .and_then(|v| v.checked_sub(i64::from(attempt.ttl_seconds)))
            .is_none_or(|start| now < start)
        || now < row.available
    {
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        connection.release();
        return Err(Error::Unknown);
    }
    let (state, result, available) = match outcome {
        GovernanceFencePublishOutcome::Confirmed => ("DELIVERED", State::BrokerConfirmed, now),
        GovernanceFencePublishOutcome::Unknown => ("IN_DOUBT", State::InDoubt, now),
        GovernanceFencePublishOutcome::Unroutable if row.generation >= MAX_ATTEMPTS => {
            ("QUARANTINED", State::Quarantined, now)
        }
        GovernanceFencePublishOutcome::Unroutable => (
            "PENDING",
            State::RetryScheduled,
            backoff(now, row.generation)?,
        ),
    };
    let updated = sqlx::query("UPDATE unified_auth_gf_outbox SET delivery_state=?,lease_owner=NULL,lease_until=NULL,available_at=? WHERE message_id=? AND delivery_state='SENDING' AND lease_generation=? AND lease_owner=? AND lease_token=? AND lease_until>?")
        .bind(state).bind(available).bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.generation())
        .bind(attempt.owner.as_bytes().as_slice()).bind(attempt.token.as_bytes().as_slice()).bind(now)
        .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Unknown);
    }
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.commit().await.map_err(|_| Error::Unknown)?;
    connection.release();
    Ok(result)
}

pub(super) async fn reconcile(
    authority: &UnifiedBootstrapSelfAuthority,
    attempt: &Attempt,
) -> Result<State, Error> {
    instance(authority, attempt)?;
    let mut connection = UnifiedConnection::acquire(&authority.pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let observed = async {
        let row = load(&mut tx, attempt).await?;
        if !exact(&row, attempt)
            || (matches!(row.state.as_str(), "LEASED" | "SENDING") && !owner(&row, attempt))
        {
            return Err(Error::Unknown);
        }
        let result = match row.state.as_str() {
            "LEASED" => State::Leased,
            "SENDING" => State::Sending,
            "DELIVERED" => State::BrokerConfirmed,
            "PENDING" => State::RetryScheduled,
            "IN_DOUBT" => State::InDoubt,
            "QUARANTINED" => State::Quarantined,
            _ => return Err(Error::Unknown),
        };
        authority
            .database
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(result)
    }
    .await;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    connection.release();
    observed
}

pub(super) async fn expire(
    authority: &UnifiedBootstrapSelfAuthority,
    attempt: &Attempt,
) -> Result<State, Error> {
    instance(authority, attempt)?;
    let mut connection = UnifiedConnection::acquire(&authority.pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = load(&mut tx, attempt).await?;
    let now = authority
        .database
        .verified_time(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if !owner(&row, attempt) || row.until.is_none_or(|v| v > now) {
        return Err(Error::Unknown);
    }
    let (state, result, available) = match row.state.as_str() {
        "LEASED" if row.generation >= MAX_ATTEMPTS => ("QUARANTINED", State::Quarantined, now),
        "LEASED" => (
            "PENDING",
            State::RetryScheduled,
            backoff(now, row.generation)?,
        ),
        "SENDING" => ("IN_DOUBT", State::InDoubt, now),
        _ => return Err(Error::Unknown),
    };
    let updated = sqlx::query("UPDATE unified_auth_gf_outbox SET delivery_state=?,lease_owner=NULL,lease_until=NULL,available_at=? WHERE message_id=? AND delivery_state=? AND lease_generation=? AND lease_owner=? AND lease_token=? AND lease_until<=?")
        .bind(state).bind(available).bind(attempt.message_id.as_bytes().as_slice()).bind(&row.state).bind(attempt.generation())
        .bind(attempt.owner.as_bytes().as_slice()).bind(attempt.token.as_bytes().as_slice()).bind(now)
        .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Unknown);
    }
    authority
        .database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.commit().await.map_err(|_| Error::Unknown)?;
    connection.release();
    Ok(result)
}
