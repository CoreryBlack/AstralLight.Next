//! Read-only verification of the exact committed switch audit and outbox.

use astral_common::middleware::constant_time_eq;
use astral_mq::unified_session_fence::{
    SessionFenceContext, SessionFenceKind, UnifiedSessionFence, UnifiedSessionFencePayload,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::{decode_id, refresh::Rotation, unknown, UnifiedLoginError};

/// Called on the same consistent writer snapshot as the current-token check.
/// Neither an outbox row nor this proof alone authorizes a request.
pub(super) async fn verify_switch_proof(
    tx: &mut Transaction<'_, MySql>,
    rotation: &Rotation,
    context: &SessionFenceContext,
) -> Result<(), UnifiedLoginError> {
    let row = sqlx::query(
        "SELECT r.*, o.message_id, o.delivery_state, o.wire_envelope, \
         o.wire_sha256 AS outbox_wire_sha256 FROM unified_auth_session_rotation r \
         LEFT JOIN unified_auth_session_rotation_outbox o ON o.operation_id=r.operation_id \
         WHERE r.operation_id=? AND r.rotation_kind='SWITCH'",
    )
    .bind(rotation.operation.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(unknown)?
    .ok_or(UnifiedLoginError::Unknown)?;

    for (column, expected) in [
        ("session_id", rotation.session),
        ("family_id", rotation.family),
        ("user_id", rotation.identity.user_id),
        ("identity_card_id", rotation.identity.identity_card_id),
        ("target_user_card_id", rotation.identity.user_card_id),
        ("target_tenant_id", rotation.identity.tenant_id),
        ("previous_refresh_token_id", rotation.previous_refresh),
        ("new_access_token_id", rotation.access_token),
        ("new_refresh_token_id", rotation.refresh_token),
    ] {
        let actual: Vec<u8> = row.try_get(column).map_err(unknown)?;
        if actual.as_slice() != expected.as_bytes() {
            return Err(UnifiedLoginError::Unknown);
        }
    }
    let previous_version = rotation
        .version
        .get()
        .checked_sub(1)
        .ok_or(UnifiedLoginError::Unknown)?;
    let previous_epoch = rotation
        .epoch
        .get()
        .checked_sub(1)
        .ok_or(UnifiedLoginError::Unknown)?;
    for (column, expected) in [
        ("previous_session_version", previous_version),
        ("session_version", rotation.version.get()),
        ("previous_session_epoch", previous_epoch),
        ("session_epoch", rotation.epoch.get()),
    ] {
        if row.try_get::<u64, _>(column).map_err(unknown)? != expected || expected == 0 {
            return Err(UnifiedLoginError::Unknown);
        }
    }

    let switch_digest: Vec<u8> = row.try_get("switch_digest").map_err(unknown)?;
    let intent_digest: Vec<u8> = row.try_get("intent_digest").map_err(unknown)?;
    if switch_digest.len() != 32 || intent_digest.len() != 32 {
        return Err(UnifiedLoginError::Unknown);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-identity/session-rotation-intent/1\0");
    hash.update(&switch_digest);
    hash.update(rotation.access_digest);
    hash.update(rotation.refresh_digest);
    if !constant_time_eq(&hash.finalize(), &intent_digest) {
        return Err(UnifiedLoginError::Unknown);
    }
    let message: Option<Vec<u8>> = row.try_get("message_id").map_err(unknown)?;
    let state: Option<Vec<u8>> = row.try_get("delivery_state").map_err(unknown)?;
    if message.as_deref() != Some(rotation.operation.as_bytes().as_slice())
        || !matches!(
            state.as_deref(),
            Some(b"PENDING" | b"LEASED" | b"SENDING" | b"DELIVERED" | b"IN_DOUBT" | b"QUARANTINED")
        )
    {
        return Err(UnifiedLoginError::Unknown);
    }
    let wire: Vec<u8> = row
        .try_get::<Option<Vec<u8>>, _>("wire_envelope")
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)?;
    let outbox_digest: Vec<u8> = row
        .try_get::<Option<Vec<u8>>, _>("outbox_wire_sha256")
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::Unknown)?;
    let audit_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
    let actual_digest = Sha256::digest(&wire);
    if !constant_time_eq(&actual_digest, &outbox_digest)
        || !constant_time_eq(&actual_digest, &audit_digest)
    {
        return Err(UnifiedLoginError::Unknown);
    }

    let source_card = decode_id(row.try_get("previous_user_card_id").map_err(unknown)?)?;
    let source_tenant = decode_id(row.try_get("previous_tenant_id").map_err(unknown)?)?;
    let payload = UnifiedSessionFencePayload {
        kind: SessionFenceKind::CardSwitch,
        user_id: rotation.identity.user_id,
        identity_card_id: rotation.identity.identity_card_id,
        session_id: rotation.session,
        family_id: rotation.family,
        previous_user_card_id: source_card,
        previous_tenant_id: source_tenant,
        target_user_card_id: rotation.identity.user_card_id,
        target_tenant_id: rotation.identity.tenant_id,
        previous_session_version: previous_version,
        session_version: rotation.version.get(),
        previous_session_epoch: previous_epoch,
        session_epoch: rotation.epoch.get(),
    };
    let fence = UnifiedSessionFence::decode(&wire).map_err(unknown)?;
    let recorded_at: i64 = row.try_get("committed_at").map_err(unknown)?;
    if source_card == rotation.identity.user_card_id
        || fence.operation_id().map_err(unknown)? != rotation.operation
        || fence.context().map_err(unknown)? != *context
        || fence.recorded_at().map_err(unknown)? != recorded_at
        || fence.payload() != &payload
    {
        return Err(UnifiedLoginError::Unknown);
    }
    Ok(())
}
