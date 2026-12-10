//! Same-snapshot proof of the exact refresh/logout audit and outbox intent.
//! It is a source receipt, not a broker or all-node delivery guarantee.

use astral_common::middleware::constant_time_eq;
use astral_mq::unified_session_fence::{
    SessionFenceContext, UnifiedSessionFence, UnifiedSessionFencePayload,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::{unknown, UnifiedLoginError};
use crate::auth::unified::rotation_store::{
    exact_invalidation_kind, invalidation_intent_digest, invalidation_source_digest,
    SessionInvalidationRecord,
};

pub(super) enum ProofTime {
    Exact(i64),
    NotBefore(i64),
}

pub(super) async fn verify_invalidation_proof(
    tx: &mut Transaction<'_, MySql>,
    expected: &SessionInvalidationRecord,
    context: &SessionFenceContext,
    proof_time: ProofTime,
    observed_at: i64,
) -> Result<(), UnifiedLoginError> {
    if !exact_invalidation_kind(expected) {
        return Err(UnifiedLoginError::Unknown);
    }
    let row=sqlx::query("SELECT r.rotation_kind,r.user_id,r.identity_card_id,r.session_id,r.family_id,r.previous_user_card_id,r.previous_tenant_id,r.target_user_card_id,r.target_tenant_id,r.previous_refresh_token_id,r.new_access_token_id,r.new_refresh_token_id,r.previous_session_version,r.session_version,r.previous_session_epoch,r.session_epoch,r.switch_digest,r.intent_digest,r.wire_sha256 AS audit_sha,r.committed_at,o.message_id,o.delivery_state,LEFT(o.wire_envelope,4097) AS wire,o.wire_sha256 AS outbox_sha FROM unified_auth_session_rotation r LEFT JOIN unified_auth_session_rotation_outbox o ON o.operation_id=r.operation_id WHERE r.operation_id=?")
        .bind(expected.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)?;
    let kind: Vec<u8> = row.try_get("rotation_kind").map_err(unknown)?;
    if kind != expected.kind.as_str().as_bytes() {
        return Err(UnifiedLoginError::Unknown);
    }
    for (column, id) in [
        ("user_id", expected.user_id),
        ("identity_card_id", expected.identity_card_id),
        ("session_id", expected.session_id),
        ("family_id", expected.family_id),
        ("previous_user_card_id", expected.user_card_id),
        ("target_user_card_id", expected.user_card_id),
        ("previous_tenant_id", expected.tenant_id),
        ("target_tenant_id", expected.tenant_id),
        (
            "previous_refresh_token_id",
            expected.previous_refresh_token_id,
        ),
    ] {
        let actual: Vec<u8> = row.try_get(column).map_err(unknown)?;
        if actual.as_slice() != id.as_bytes() {
            return Err(UnifiedLoginError::Unknown);
        }
    }
    for (column, id) in [
        ("new_access_token_id", expected.new_access_token_id),
        ("new_refresh_token_id", expected.new_refresh_token_id),
    ] {
        let actual: Option<Vec<u8>> = row.try_get(column).map_err(unknown)?;
        if actual.as_deref() != id.as_ref().map(|value| value.as_bytes().as_slice()) {
            return Err(UnifiedLoginError::Unknown);
        }
    }
    for (column, value) in [
        (
            "previous_session_version",
            expected.previous_session_version,
        ),
        ("session_version", expected.session_version),
        ("previous_session_epoch", expected.previous_session_epoch),
        ("session_epoch", expected.session_epoch),
    ] {
        if value == 0 || row.try_get::<u64, _>(column).map_err(unknown)? != value {
            return Err(UnifiedLoginError::Unknown);
        }
    }
    if expected.previous_session_version.checked_add(1) != Some(expected.session_version)
        || expected.previous_session_epoch.checked_add(1) != Some(expected.session_epoch)
    {
        return Err(UnifiedLoginError::Unknown);
    }
    let message: Option<Vec<u8>> = row.try_get("message_id").map_err(unknown)?;
    let state: Option<Vec<u8>> = row.try_get("delivery_state").map_err(unknown)?;
    if message.as_deref() != Some(expected.operation_id.as_bytes().as_slice())
        || !matches!(
            state.as_deref(),
            Some(b"PENDING" | b"LEASED" | b"SENDING" | b"DELIVERED" | b"IN_DOUBT" | b"QUARANTINED")
        )
    {
        return Err(UnifiedLoginError::Unknown);
    }
    let wire: Vec<u8> = row
        .try_get::<Option<Vec<u8>>, _>("wire")
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)?;
    let actual: [u8; 32] = Sha256::digest(&wire).into();
    let audit: Vec<u8> = row.try_get("audit_sha").map_err(unknown)?;
    let outbox: Vec<u8> = row
        .try_get::<Option<Vec<u8>>, _>("outbox_sha")
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)?;
    let source = invalidation_source_digest(expected);
    let intent = invalidation_intent_digest(&source, &actual);
    let stored_source: Vec<u8> = row.try_get("switch_digest").map_err(unknown)?;
    let stored_intent: Vec<u8> = row.try_get("intent_digest").map_err(unknown)?;
    if !constant_time_eq(&actual, &audit)
        || !constant_time_eq(&actual, &outbox)
        || !constant_time_eq(&source, &stored_source)
        || !constant_time_eq(&intent, &stored_intent)
    {
        return Err(UnifiedLoginError::Unknown);
    }
    let committed: i64 = row.try_get("committed_at").map_err(unknown)?;
    let valid_time = match proof_time {
        ProofTime::Exact(at) => committed == at,
        ProofTime::NotBefore(at) => committed >= at && at > 0,
    };
    if committed <= 0 || observed_at < committed || !valid_time {
        return Err(UnifiedLoginError::Unknown);
    }
    let fence = UnifiedSessionFence::decode(&wire).map_err(unknown)?;
    let payload = UnifiedSessionFencePayload {
        kind: expected.kind,
        user_id: expected.user_id,
        identity_card_id: expected.identity_card_id,
        session_id: expected.session_id,
        family_id: expected.family_id,
        previous_user_card_id: expected.user_card_id,
        target_user_card_id: expected.user_card_id,
        previous_tenant_id: expected.tenant_id,
        target_tenant_id: expected.tenant_id,
        previous_session_version: expected.previous_session_version,
        session_version: expected.session_version,
        previous_session_epoch: expected.previous_session_epoch,
        session_epoch: expected.session_epoch,
    };
    if fence.operation_id().map_err(unknown)? != expected.operation_id
        || fence.context().map_err(unknown)? != *context
        || fence.recorded_at().map_err(unknown)? != committed
        || fence.payload() != &payload
    {
        return Err(UnifiedLoginError::Unknown);
    }
    Ok(())
}
