//! Correlate credential-fence bytes with the current writer's revocation facts.
//! A verified event can only accelerate local denial; it never grants access.

use astral_common::middleware::constant_time_eq;
use astral_db::{
    unified_session_operation::{verify_session_writer_in_tx, SessionOperationWriter},
    UnifiedDatabaseAuthority,
};
use astral_mq::unified_credential_fence::{
    UnifiedCredentialFence, MAX_CREDENTIAL_FENCE_SESSIONS, MAX_CREDENTIAL_FENCE_WIRE_BYTES,
};
use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::FenceError;
use crate::auth::unified::credential_revocation_digest::request_digest;

pub(super) async fn verify_source(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    operation: AuthorizationId,
    received: Option<&[u8]>,
) -> Result<(UnifiedCredentialFence, Vec<u8>), FenceError> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    let row = sqlx::query("SELECT LEFT(o.wire_envelope,?) AS wire, o.wire_sha256, r.user_id, r.credential_id, r.previous_generation, r.new_generation, r.committed_at, r.actor_session_id, r.previous_refresh_token_id, r.request_digest, t.token_digest FROM unified_auth_credential_fence_outbox o JOIN unified_auth_credential_revocation r ON r.operation_id=o.message_id JOIN unified_auth_credential c ON c.credential_id=r.credential_id AND c.user_id=r.user_id JOIN unified_auth_session s ON s.session_id=r.actor_session_id AND s.user_id=r.user_id AND s.credential_id=r.credential_id JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id JOIN unified_auth_refresh_token t ON t.token_id=r.previous_refresh_token_id AND t.session_id=s.session_id AND t.family_id=s.family_id WHERE o.message_id=? AND r.kind='CREDENTIAL_REVOKE' AND r.revoked_sessions BETWEEN 1 AND 1024 AND r.revoked_families BETWEEN 1 AND 1024 AND r.revoked_access_tokens<=262144 AND r.revoked_refresh_tokens<=262144 AND c.credential_state='REVOKED' AND c.generation=r.new_generation AND s.credential_generation=r.previous_generation AND s.session_state='REVOKED' AND f.family_state='REVOKED' AND t.token_state='REVOKED' FOR UPDATE")
        .bind((MAX_CREDENTIAL_FENCE_WIRE_BYTES + 1) as u64).bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| FenceError::Unknown)?.ok_or(FenceError::Conflict)?;
    let wire: Vec<u8> = row.try_get("wire").map_err(|_| FenceError::Unknown)?;
    let stored: Vec<u8> = row
        .try_get("wire_sha256")
        .map_err(|_| FenceError::Unknown)?;
    // MySQL 8.0.22+ permits this current locking read with SELECT privilege
    // alone, so a relay does not need UPDATE access to the source intent.
    let intent: Vec<u8> = sqlx::query_scalar("SELECT wire_sha256 FROM unified_auth_credential_fence_intent WHERE operation_id=? FOR SHARE")
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?
        .ok_or(FenceError::Conflict)?;
    let digest: [u8; 32] = Sha256::digest(&wire).into();
    if !constant_time_eq(&stored, &digest)
        || !constant_time_eq(&intent, &digest)
        || received.is_some_and(|bytes| bytes != wire.as_slice())
    {
        return Err(FenceError::Conflict);
    }
    let event = UnifiedCredentialFence::decode(&wire).map_err(|_| FenceError::Conflict)?;
    let payload = event.payload();
    let user: Vec<u8> = row.try_get("user_id").map_err(|_| FenceError::Unknown)?;
    let credential: Vec<u8> = row
        .try_get("credential_id")
        .map_err(|_| FenceError::Unknown)?;
    let previous: u64 = row
        .try_get("previous_generation")
        .map_err(|_| FenceError::Unknown)?;
    let generation: u64 = row
        .try_get("new_generation")
        .map_err(|_| FenceError::Unknown)?;
    let committed: i64 = row
        .try_get("committed_at")
        .map_err(|_| FenceError::Unknown)?;
    if event.operation_id().map_err(|_| FenceError::Conflict)? != operation
        || event.recorded_at().map_err(|_| FenceError::Conflict)? != committed
        || user.as_slice() != payload.user_id.as_bytes().as_slice()
        || credential.as_slice() != payload.credential_id.as_bytes().as_slice()
        || previous != payload.previous_generation
        || generation != payload.generation
    {
        return Err(FenceError::Conflict);
    }
    let actor: [u8; 16] = row
        .try_get::<Vec<u8>, _>("actor_session_id")
        .map_err(|_| FenceError::Unknown)?
        .try_into()
        .map_err(|_| FenceError::Conflict)?;
    let token: [u8; 16] = row
        .try_get::<Vec<u8>, _>("previous_refresh_token_id")
        .map_err(|_| FenceError::Unknown)?
        .try_into()
        .map_err(|_| FenceError::Conflict)?;
    let token_digest: [u8; 32] = row
        .try_get::<Vec<u8>, _>("token_digest")
        .map_err(|_| FenceError::Unknown)?
        .try_into()
        .map_err(|_| FenceError::Conflict)?;
    let stored_request: Vec<u8> = row
        .try_get("request_digest")
        .map_err(|_| FenceError::Unknown)?;
    let expected_request = request_digest(
        operation,
        payload.user_id,
        payload.credential_id,
        AuthorizationId::from_bytes(actor),
        AuthorizationId::from_bytes(token),
        &token_digest,
    );
    if !constant_time_eq(&stored_request, &expected_request) {
        return Err(FenceError::Conflict);
    }
    verify_session_writer_in_tx(
        tx,
        authority,
        operation,
        payload.user_id,
        SessionOperationWriter::CredentialRevoke,
    )
    .await
    .map_err(|_| FenceError::Unknown)?;
    let rows = sqlx::query("SELECT s.session_id,s.user_id,s.session_state,f.family_state FROM unified_auth_session s JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id WHERE s.credential_id=? ORDER BY s.session_id LIMIT ? FOR UPDATE")
        .bind(payload.credential_id.as_bytes().as_slice()).bind((MAX_CREDENTIAL_FENCE_SESSIONS + 1) as u64)
        .fetch_all(&mut **tx).await.map_err(|_| FenceError::Unknown)?;
    if rows.len() != payload.session_ids.len() {
        return Err(FenceError::Conflict);
    }
    for (row, expected) in rows.iter().zip(&payload.session_ids) {
        let id: Vec<u8> = row.try_get("session_id").map_err(|_| FenceError::Unknown)?;
        let owner: Vec<u8> = row.try_get("user_id").map_err(|_| FenceError::Unknown)?;
        let state: Vec<u8> = row
            .try_get("session_state")
            .map_err(|_| FenceError::Unknown)?;
        let family: Vec<u8> = row
            .try_get("family_state")
            .map_err(|_| FenceError::Unknown)?;
        if id.as_slice() != expected.as_bytes().as_slice()
            || owner.as_slice() != payload.user_id.as_bytes().as_slice()
            || state != b"REVOKED"
            || family != b"REVOKED"
        {
            return Err(FenceError::Conflict);
        }
    }
    // The checks below are conservative observations; they do not replace the
    // authority read on a subsequent request or authorize a cache hit.
    for table in ["unified_auth_access_token", "unified_auth_refresh_token"] {
        let query = format!(
            "SELECT t.token_id FROM {table} t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id WHERE s.credential_id=? AND t.token_state<>'REVOKED' LIMIT 1 FOR UPDATE"
        );
        if sqlx::query(&query)
            .bind(payload.credential_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| FenceError::Unknown)?
            .is_some()
        {
            return Err(FenceError::Conflict);
        }
    }
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    let current: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    if committed <= 0 || current < committed {
        return Err(FenceError::Unknown);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    Ok((event, wire))
}
