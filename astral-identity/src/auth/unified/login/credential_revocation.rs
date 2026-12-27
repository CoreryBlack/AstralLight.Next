//! Credential-wide revocation: one transaction over every bound session.
//!
//! The operation record is the idempotency and audit fact. Strict session
//! candidates re-read the credential state/generation, so subsequent strict
//! authority reads deny bound sessions after commit. This alone does not prove
//! that in-flight operations, caches, or other nodes have stopped using them.

use std::time::Instant;

use astral_common::{middleware::constant_time_eq, unified_gateway::VerifiedUnifiedRefresh};
use astral_mq::{
    unified_credential_fence::{
        UnifiedCredentialFence, UnifiedCredentialFencePayload, MAX_CREDENTIAL_FENCE_SESSIONS,
        MAX_CREDENTIAL_FENCE_WIRE_BYTES,
    },
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::AuthorizationId;
use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};

use crate::auth::unified::credential_revocation_digest::request_digest;

use super::{
    claim_session_writer_in_tx, database_time, decode_id, operation_error, unknown,
    verify_session_writer_in_tx, SessionOperationClaim, SessionOperationWriter, UnifiedLoginError,
    UnifiedLoginService,
};

const MAX_SESSIONS: usize = MAX_CREDENTIAL_FENCE_SESSIONS;
const MAX_TOKENS: u64 = 262_144;

struct RevocationRecord {
    user_id: AuthorizationId,
    credential_id: AuthorizationId,
    actor_session_id: AuthorizationId,
    previous_refresh_token_id: AuthorizationId,
    previous_generation: u64,
    new_generation: u64,
    request_digest: [u8; 32],
    committed_at: i64,
}

fn decode_generation(value: u64) -> Result<u64, UnifiedLoginError> {
    if value == 0 || value == u64::MAX {
        Err(UnifiedLoginError::Unknown)
    } else {
        Ok(value)
    }
}

impl UnifiedLoginService {
    /// Revoke the credential and every session/token bound to it. Replaying
    /// the same operation with the original refresh token returns the same
    /// committed revocation; a different operation cannot reuse a revoked
    /// credential. After an unknown result, callers must use the read-only
    /// reconciliation method rather than submit a new revocation attempt.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn revoke_credential(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            self.revoke_credential_inner(operation, &refresh, context)
                .await?;
            // A successful commit followed by expiry is not proof of rollback.
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| UnifiedLoginError::Unknown)?;
            Ok(())
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(()) => "revoked",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_credential_revocation_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_credential_revocation_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// Reconcile an earlier revocation without creating or retrying it.
    ///
    /// The original refresh token must still pass verification. A missing
    /// record, a changed source state or an unavailable writer remains
    /// unknown; none of those observations proves the earlier transaction
    /// rolled back. This is not a historical query once the token expires.
    pub async fn reconcile_credential_revocation(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
    ) -> Result<(), UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            return self
                .live_change(
                    operation,
                    refresh_token,
                    astral_generation::Change::Credential,
                    None,
                    true,
                )
                .await?
                .map_or(Ok(()), |_| Err(UnifiedLoginError::Unknown));
        }

        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            if self
                .verify_existing_credential_revocation(operation, &refresh)
                .await?
            {
                self.refresh_verifier
                    .verify(refresh_token)
                    .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
                Ok(())
            } else {
                Err(UnifiedLoginError::Unknown)
            }
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(()) => "verified",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_credential_revocation_reconcile_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_credential_revocation_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    async fn revoke_credential_inner(
        &self,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        if self
            .verify_existing_credential_revocation(operation, refresh)
            .await?
        {
            return Ok(());
        }

        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        match self
            .stage_credential_revocation(&mut tx, operation, refresh, context)
            .await
        {
            Ok(true) => self.commit_credential(tx).await.map_err(unknown)?,
            Ok(false) => tx.rollback().await.map_err(unknown)?,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        }
        drop(connection);
        if !self
            .verify_existing_credential_revocation(operation, refresh)
            .await?
        {
            return Err(UnifiedLoginError::Unknown);
        }
        Ok(())
    }

    pub(super) async fn verify_existing_credential_revocation(
        &self,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
    ) -> Result<bool, UnifiedLoginError> {
        if let Some(record) = self.load_revocation(operation).await? {
            let claims = refresh.claims();
            if record.user_id != claims.user_id
                || record.actor_session_id != claims.session_id
                || record.previous_refresh_token_id != claims.token_id
                || record.previous_generation == 0
                || record.previous_generation.checked_add(1) != Some(record.new_generation)
                || record.new_generation == u64::MAX
            {
                return Err(UnifiedLoginError::Conflict);
            }
            let digest = request_digest(
                operation,
                record.user_id,
                record.credential_id,
                record.actor_session_id,
                record.previous_refresh_token_id,
                refresh.token_digest(),
            );
            if !constant_time_eq(&digest, &record.request_digest) || record.committed_at <= 0 {
                return Err(UnifiedLoginError::Conflict);
            }
            self.verify_credential_revocation(operation, &record, refresh)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn load_revocation(
        &self,
        operation: AuthorizationId,
    ) -> Result<Option<RevocationRecord>, UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        let row = sqlx::query(
            "SELECT user_id,credential_id,actor_session_id,previous_refresh_token_id,\
             previous_generation,new_generation,request_digest,committed_at \
             FROM unified_auth_credential_revocation WHERE operation_id=?",
        )
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unknown)?;
        let record = row
            .map(|row| -> Result<RevocationRecord, UnifiedLoginError> {
                Ok(RevocationRecord {
                    user_id: decode_id(row.try_get("user_id").map_err(unknown)?)?,
                    credential_id: decode_id(row.try_get("credential_id").map_err(unknown)?)?,
                    actor_session_id: decode_id(row.try_get("actor_session_id").map_err(unknown)?)?,
                    previous_refresh_token_id: decode_id(
                        row.try_get("previous_refresh_token_id").map_err(unknown)?,
                    )?,
                    previous_generation: row.try_get("previous_generation").map_err(unknown)?,
                    new_generation: row.try_get("new_generation").map_err(unknown)?,
                    request_digest: row
                        .try_get::<Vec<u8>, _>("request_digest")
                        .map_err(unknown)?
                        .try_into()
                        .map_err(unknown)?,
                    committed_at: row.try_get("committed_at").map_err(unknown)?,
                })
            })
            .transpose()?;
        if let Some(record) = &record {
            verify_session_writer_in_tx(
                &mut tx,
                &self.authority,
                operation,
                record.user_id,
                SessionOperationWriter::CredentialRevoke,
            )
            .await
            .map_err(unknown)?;
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        Ok(record)
    }

    pub(super) async fn stage_credential_revocation(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<bool, UnifiedLoginError> {
        let claims = refresh.claims();
        let claim = claim_session_writer_in_tx(
            tx,
            &self.authority,
            operation,
            claims.user_id,
            SessionOperationWriter::CredentialRevoke,
        )
        .await
        .map_err(operation_error)?;
        if claim == SessionOperationClaim::Existing {
            return Ok(false);
        }
        let now = database_time(tx).await?;

        let family = sqlx::query(
            "SELECT LEFT(user_id,17) AS user_id, LEFT(family_state,17) AS family_state, expires_at \
             FROM unified_auth_session_family WHERE family_id=? FOR UPDATE",
        )
        .bind(claims.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let session = sqlx::query(
            "SELECT LEFT(user_id,17) AS user_id, LEFT(family_id,17) AS family_id, \
             LEFT(session_state,17) AS session_state, session_version, session_epoch, expires_at, \
             credential_id, credential_generation \
             FROM unified_auth_session WHERE session_id=? FOR UPDATE",
        )
        .bind(claims.session_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
        if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("family_id").map_err(unknown)?)? != claims.family_id
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let family_state: Vec<u8> = family.try_get("family_state").map_err(unknown)?;
        let session_state: Vec<u8> = session.try_get("session_state").map_err(unknown)?;
        let family_expires: i64 = family.try_get("expires_at").map_err(unknown)?;
        let session_expires: i64 = session.try_get("expires_at").map_err(unknown)?;
        let version: u64 = session.try_get("session_version").map_err(unknown)?;
        let epoch: u64 = session.try_get("session_epoch").map_err(unknown)?;
        if family_state != b"ACTIVE"
            || session_state != b"ACTIVE"
            || family_expires <= now
            || session_expires <= now
            || version != claims.session_version.get()
            || epoch != claims.session_epoch.get()
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let credential_id = decode_id(session.try_get("credential_id").map_err(unknown)?)?;
        let credential_generation: u64 =
            session.try_get("credential_generation").map_err(unknown)?;

        let token = sqlx::query(
            "SELECT LEFT(token_digest,33) AS token_digest, LEFT(token_state,17) AS token_state, expires_at \
             FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? FOR UPDATE",
        )
        .bind(claims.token_id.as_bytes().as_slice())
        .bind(claims.session_id.as_bytes().as_slice())
        .bind(claims.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let token_state: Vec<u8> = token.try_get("token_state").map_err(unknown)?;
        let token_digest: Vec<u8> = token.try_get("token_digest").map_err(unknown)?;
        let token_expires: i64 = token.try_get("expires_at").map_err(unknown)?;
        if token_state != b"ACTIVE"
            || token_expires <= now
            || !constant_time_eq(&token_digest, refresh.token_digest())
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }

        let credential = sqlx::query(
            "SELECT LEFT(user_id,17) AS user_id, LEFT(credential_state,17) AS credential_state, generation \
             FROM unified_auth_credential WHERE credential_id=? FOR UPDATE",
        )
        .bind(credential_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let credential_user = decode_id(credential.try_get("user_id").map_err(unknown)?)?;
        let credential_state: Vec<u8> = credential.try_get("credential_state").map_err(unknown)?;
        let previous_generation: u64 = credential.try_get("generation").map_err(unknown)?;
        if credential_user != claims.user_id
            || credential_state != b"ACTIVE"
            || previous_generation != credential_generation
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let new_generation = decode_generation(previous_generation)?;
        let new_generation = new_generation
            .checked_add(1)
            .filter(|value| *value < u64::MAX)
            .ok_or(UnifiedLoginError::Unknown)?;

        let sessions = sqlx::query(
            "SELECT LEFT(session_id,17) AS session_id FROM unified_auth_session \
             WHERE credential_id=? ORDER BY session_id LIMIT ? FOR UPDATE",
        )
        .bind(credential_id.as_bytes().as_slice())
        .bind(MAX_SESSIONS as u64 + 1)
        .fetch_all(&mut **tx)
        .await
        .map_err(unknown)?;
        if sessions.is_empty() || sessions.len() > MAX_SESSIONS {
            return Err(UnifiedLoginError::Unknown);
        }
        let session_ids: Vec<AuthorizationId> = sessions
            .iter()
            .map(|row| decode_id(row.try_get("session_id").map_err(unknown)?))
            .collect::<Result<_, _>>()?;

        // The operation-key shape check can already have established a
        // REPEATABLE READ snapshot. Use bounded locking reads, not that old
        // snapshot, so tokens committed before the credential lock are seen.
        // The credential lock fences cooperating token writers; the affected
        // row checks remain necessary and this is not a complete writer fence.
        for statement in [
            "SELECT a.token_id FROM unified_auth_access_token a JOIN unified_auth_session s ON s.session_id=a.session_id AND s.family_id=a.family_id WHERE s.credential_id=? AND a.token_state='ACTIVE' LIMIT ? FOR UPDATE",
            "SELECT r.token_id FROM unified_auth_refresh_token r JOIN unified_auth_session s ON s.session_id=r.session_id AND s.family_id=r.family_id WHERE s.credential_id=? AND r.token_state='ACTIVE' LIMIT ? FOR UPDATE",
        ] {
            let mut rows = sqlx::query_scalar::<_, Vec<u8>>(statement)
                .bind(credential_id.as_bytes().as_slice())
                .bind(MAX_TOKENS + 1)
                .fetch(&mut **tx);
            let mut active = 0_u64;
            while rows.try_next().await.map_err(unknown)?.is_some() {
                active += 1;
                if active > MAX_TOKENS {
                    return Err(UnifiedLoginError::Unknown);
                }
            }
            drop(rows);
        }

        let access = sqlx::query(
            "UPDATE unified_auth_access_token a JOIN unified_auth_session s \
             ON s.session_id=a.session_id AND s.family_id=a.family_id \
             SET a.token_state='REVOKED' \
             WHERE s.credential_id=? AND a.token_state='ACTIVE'",
        )
        .bind(credential_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        let refresh_tokens = sqlx::query(
            "UPDATE unified_auth_refresh_token r JOIN unified_auth_session s \
             ON s.session_id=r.session_id AND s.family_id=r.family_id \
             SET r.token_state='REVOKED' \
             WHERE s.credential_id=? AND r.token_state='ACTIVE'",
        )
        .bind(credential_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        let session_update = sqlx::query(
            "UPDATE unified_auth_session SET session_state='REVOKED' \
             WHERE credential_id=? AND session_state='ACTIVE'",
        )
        .bind(credential_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        let family_update = sqlx::query(
            "UPDATE unified_auth_session_family f JOIN unified_auth_session s \
             ON s.family_id=f.family_id AND s.user_id=f.user_id \
             SET f.family_state='REVOKED' \
             WHERE s.credential_id=? AND f.family_state='ACTIVE'",
        )
        .bind(credential_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        let credential_update = sqlx::query(
            "UPDATE unified_auth_credential SET credential_state='REVOKED',generation=? \
             WHERE credential_id=? AND user_id=? AND credential_state='ACTIVE' AND generation=?",
        )
        .bind(new_generation)
        .bind(credential_id.as_bytes().as_slice())
        .bind(claims.user_id.as_bytes().as_slice())
        .bind(previous_generation)
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        if credential_update.rows_affected() != 1 || session_update.rows_affected() == 0 {
            return Err(UnifiedLoginError::Unknown);
        }
        let revoked_sessions = session_update.rows_affected();
        let revoked_families = family_update.rows_affected();
        let revoked_access = access.rows_affected();
        let revoked_refresh = refresh_tokens.rows_affected();
        if revoked_sessions > MAX_SESSIONS as u64
            || revoked_families > MAX_SESSIONS as u64
            || revoked_access > MAX_TOKENS
            || revoked_refresh > MAX_TOKENS
        {
            return Err(UnifiedLoginError::Unknown);
        }
        let digest = request_digest(
            operation,
            claims.user_id,
            credential_id,
            claims.session_id,
            claims.token_id,
            refresh.token_digest(),
        );
        sqlx::query(
            "INSERT INTO unified_auth_credential_revocation \
             (operation_id,kind,user_id,credential_id,actor_session_id,previous_refresh_token_id,\
              previous_generation,new_generation,revoked_sessions,revoked_families,\
              revoked_access_tokens,revoked_refresh_tokens,request_digest,committed_at) \
             VALUES (?,'CREDENTIAL_REVOKE',?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(operation.as_bytes().as_slice())
        .bind(claims.user_id.as_bytes().as_slice())
        .bind(credential_id.as_bytes().as_slice())
        .bind(claims.session_id.as_bytes().as_slice())
        .bind(claims.token_id.as_bytes().as_slice())
        .bind(previous_generation)
        .bind(new_generation)
        .bind(revoked_sessions)
        .bind(revoked_families)
        .bind(revoked_access)
        .bind(revoked_refresh)
        .bind(digest.as_slice())
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(unknown)?;
        let event = UnifiedCredentialFence::new(
            operation,
            UnifiedCredentialFencePayload {
                user_id: claims.user_id,
                credential_id,
                previous_generation,
                generation: new_generation,
                session_ids,
            },
            context,
            now,
        )
        .map_err(unknown)?;
        let wire = event.encode().map_err(unknown)?;
        let wire_hash: [u8; 32] = Sha256::digest(&wire).into();
        sqlx::query("INSERT INTO unified_auth_credential_fence_intent (operation_id,wire_sha256) VALUES (?,?)")
            .bind(operation.as_bytes().as_slice())
            .bind(wire_hash.as_slice())
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_credential_fence_outbox (message_id,wire_envelope,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,?,'PENDING',NULL,NULL,0,NULL,0,?)")
            .bind(operation.as_bytes().as_slice())
            .bind(&wire)
            .bind(wire_hash.as_slice())
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
        let final_time = database_time(tx).await?;
        if final_time < now {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        Ok(true)
    }

    async fn verify_credential_revocation(
        &self,
        operation: AuthorizationId,
        record: &RevocationRecord,
        refresh: &VerifiedUnifiedRefresh,
    ) -> Result<(), UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        let observed_at = database_time(&mut tx).await?;
        if record.committed_at <= 0 || observed_at < record.committed_at {
            return Err(UnifiedLoginError::Unknown);
        }
        verify_session_writer_in_tx(
            &mut tx,
            &self.authority,
            operation,
            record.user_id,
            SessionOperationWriter::CredentialRevoke,
        )
        .await
        .map_err(unknown)?;
        // The operation row is a correlation fact, not proof that every
        // affected source row still reflects the revocation. Check both in
        // one writer snapshot, including on idempotent replay.
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_credential_revocation r \
             JOIN unified_auth_credential c ON c.credential_id=r.credential_id AND c.user_id=r.user_id \
             JOIN unified_auth_session s ON s.session_id=r.actor_session_id AND s.user_id=r.user_id AND s.credential_id=r.credential_id \
             JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id \
             JOIN unified_auth_refresh_token t ON t.token_id=r.previous_refresh_token_id AND t.session_id=s.session_id AND t.family_id=s.family_id \
             WHERE r.operation_id=? AND r.kind='CREDENTIAL_REVOKE' \
             AND r.user_id=? AND r.credential_id=? AND r.actor_session_id=? AND r.previous_refresh_token_id=? \
             AND r.previous_generation=? AND r.new_generation=? AND r.request_digest=? AND r.committed_at=? \
             AND r.revoked_sessions BETWEEN 1 AND 1024 AND r.revoked_families BETWEEN 1 AND 1024 \
             AND r.revoked_access_tokens<=262144 AND r.revoked_refresh_tokens<=262144 \
             AND c.credential_state='REVOKED' AND c.generation=r.new_generation \
             AND s.credential_generation=r.previous_generation AND s.session_state='REVOKED' \
             AND f.family_state='REVOKED' AND t.token_state='REVOKED' AND t.token_digest=? \
             AND NOT EXISTS (SELECT 1 FROM unified_auth_session x WHERE x.credential_id=r.credential_id AND x.session_state<>'REVOKED') \
             AND NOT EXISTS (SELECT 1 FROM unified_auth_session x JOIN unified_auth_session_family y ON y.family_id=x.family_id AND y.user_id=x.user_id WHERE x.credential_id=r.credential_id AND y.family_state<>'REVOKED') \
             AND NOT EXISTS (SELECT 1 FROM unified_auth_session x JOIN unified_auth_access_token y ON y.session_id=x.session_id AND y.family_id=x.family_id WHERE x.credential_id=r.credential_id AND y.token_state<>'REVOKED') \
             AND NOT EXISTS (SELECT 1 FROM unified_auth_session x JOIN unified_auth_refresh_token y ON y.session_id=x.session_id AND y.family_id=x.family_id WHERE x.credential_id=r.credential_id AND y.token_state<>'REVOKED')",
        )
        .bind(operation.as_bytes().as_slice())
        .bind(record.user_id.as_bytes().as_slice())
        .bind(record.credential_id.as_bytes().as_slice())
        .bind(record.actor_session_id.as_bytes().as_slice())
        .bind(record.previous_refresh_token_id.as_bytes().as_slice())
        .bind(record.previous_generation)
        .bind(record.new_generation)
        .bind(record.request_digest.as_slice())
        .bind(record.committed_at)
        .bind(refresh.token_digest().as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(unknown)?;
        let outbox = sqlx::query("SELECT LEFT(o.wire_envelope,?) AS wire_envelope,LEFT(o.wire_sha256,33) AS wire_sha256,LEFT(i.wire_sha256,33) AS intent_sha256 FROM unified_auth_credential_fence_outbox o JOIN unified_auth_credential_fence_intent i ON i.operation_id=o.message_id WHERE o.message_id=?")
            .bind(MAX_CREDENTIAL_FENCE_WIRE_BYTES as u64 + 1)
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::Unknown)?;
        let wire: Vec<u8> = outbox.try_get("wire_envelope").map_err(unknown)?;
        let digest: Vec<u8> = outbox.try_get("wire_sha256").map_err(unknown)?;
        let intent: Vec<u8> = outbox.try_get("intent_sha256").map_err(unknown)?;
        let actual: [u8; 32] = Sha256::digest(&wire).into();
        if !constant_time_eq(&digest, &actual) || !constant_time_eq(&intent, &actual) {
            return Err(UnifiedLoginError::Unknown);
        }
        let event = UnifiedCredentialFence::decode(&wire).map_err(unknown)?;
        let payload = event.payload();
        if event.operation_id().map_err(unknown)? != operation
            || event.recorded_at().map_err(unknown)? != record.committed_at
            || payload.user_id != record.user_id
            || payload.credential_id != record.credential_id
            || payload.previous_generation != record.previous_generation
            || payload.generation != record.new_generation
        {
            return Err(UnifiedLoginError::Unknown);
        }
        let sessions = sqlx::query("SELECT LEFT(session_id,17) AS session_id FROM unified_auth_session WHERE credential_id=? ORDER BY session_id LIMIT ?")
            .bind(record.credential_id.as_bytes().as_slice())
            .bind(MAX_SESSIONS as u64 + 1)
            .fetch_all(&mut *tx)
            .await
            .map_err(unknown)?;
        let session_ids: Vec<AuthorizationId> = sessions
            .iter()
            .map(|row| decode_id(row.try_get("session_id").map_err(unknown)?))
            .collect::<Result<_, _>>()?;
        if session_ids != payload.session_ids {
            return Err(UnifiedLoginError::Unknown);
        }
        if database_time(&mut tx).await? < observed_at {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        if count != 1 {
            return Err(UnifiedLoginError::Unknown);
        }
        Ok(())
    }
}
