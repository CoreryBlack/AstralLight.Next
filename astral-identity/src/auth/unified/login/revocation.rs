//! Logout of one unified session, fenced by the exact refresh credential.

use std::time::Instant;

use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_mq::unified_session_fence::{SessionFenceContext, SessionFenceKind};
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{Connection, MySql, Row, Transaction};

use crate::auth::unified::rotation_store::{stage_session_invalidation, SessionInvalidationRecord};

use super::{
    claim_session_writer_in_tx, database_time, decode_id,
    invalidation_proof::{verify_invalidation_proof, ProofTime},
    operation_error, unknown, verify_session_writer_in_tx, SessionOperationClaim,
    SessionOperationWriter, UnifiedLoginError, UnifiedLoginService,
};

impl UnifiedLoginService {
    /// Read-only reconciliation of the original logout. A missing record is
    /// UNKNOWN and must never trigger another write through this method.
    pub async fn reconcile_logout(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            return self
                .live_change(
                    operation,
                    refresh_token,
                    astral_generation::Change::Session,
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
            self.verify_logout(operation, &refresh, context).await?;
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
            Ok(())
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = if result.is_ok() {
            "verified"
        } else {
            "unavailable"
        };
        metrics::counter!("astral_unified_logout_reconcile_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_logout_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// A successful return proves the exact logout record and revoked session
    /// were reread from the configured writer. No automatic retry is made.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn logout(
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
        let result = tokio::time::timeout(
            self.timeout,
            self.logout_inner(operation, &refresh, context),
        )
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
        metrics::counter!("astral_unified_logout_total", "outcome" => outcome).increment(1);
        metrics::histogram!("astral_unified_logout_seconds")
            .record(started.elapsed().as_secs_f64());
        tracing::info!(operation_id = %operation, outcome, elapsed_ms = started.elapsed().as_millis() as u64, "unified logout finished");
        result
    }

    async fn logout_inner(
        &self,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = self
            .stage_logout(&mut tx, operation, refresh, context)
            .await;
        if let Err(error) = staged {
            tx.rollback().await.map_err(unknown)?;
            return Err(error);
        }
        self.commit_rotation(tx).await.map_err(unknown)?;
        drop(connection);
        self.verify_logout(operation, refresh, context).await
    }

    pub(super) async fn stage_logout(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        let claims = refresh.claims();
        let claim = claim_session_writer_in_tx(
            tx,
            &self.authority,
            operation,
            claims.user_id,
            SessionOperationWriter::Logout,
        )
        .await
        .map_err(operation_error)?;
        let now = database_time(tx).await?;
        // Session writers lock operation key -> family -> session -> token.
        let family = sqlx::query("SELECT LEFT(user_id,17) AS user_id, LEFT(family_state,17) AS family_state, expires_at FROM unified_auth_session_family WHERE family_id=? FOR UPDATE")
            .bind(claims.family_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let session = sqlx::query("SELECT LEFT(user_id,17) AS user_id, LEFT(family_id,17) AS family_id, LEFT(session_state,17) AS session_state, session_version, session_epoch, expires_at, identity_card_id, user_card_id, tenant_id FROM unified_auth_session WHERE session_id=? FOR UPDATE")
            .bind(claims.session_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("family_id").map_err(unknown)?)? != claims.family_id
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let identity_card_id = decode_id(session.try_get("identity_card_id").map_err(unknown)?)?;
        let user_card_id = decode_id(session.try_get("user_card_id").map_err(unknown)?)?;
        let tenant_id = decode_id(session.try_get("tenant_id").map_err(unknown)?)?;

        let previous = sqlx::query("SELECT LEFT(user_id,17) AS user_id, LEFT(session_id,17) AS session_id, LEFT(family_id,17) AS family_id, LEFT(refresh_token_id,17) AS refresh_token_id, LEFT(refresh_digest,33) AS refresh_digest FROM unified_auth_session_logout WHERE operation_id=? FOR UPDATE")
            .bind(operation.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?;
        let previous = match (claim, previous) {
            (SessionOperationClaim::Existing, Some(previous)) => Some(previous),
            (SessionOperationClaim::New, None) => None,
            _ => return Err(UnifiedLoginError::Unknown),
        };
        if let Some(previous) = previous {
            let digest: Vec<u8> = previous.try_get("refresh_digest").map_err(unknown)?;
            if decode_id(previous.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || decode_id(previous.try_get("session_id").map_err(unknown)?)? != claims.session_id
                || decode_id(previous.try_get("family_id").map_err(unknown)?)? != claims.family_id
                || decode_id(previous.try_get("refresh_token_id").map_err(unknown)?)?
                    != claims.token_id
                || !astral_common::middleware::constant_time_eq(&digest, refresh.token_digest())
            {
                return Err(UnifiedLoginError::Conflict);
            }
            return Ok(());
        }
        if self.revoked.contains(claims.session_id) {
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
        let token = sqlx::query("SELECT LEFT(token_digest,33) AS token_digest, LEFT(token_state,17) AS token_state, expires_at FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? FOR UPDATE")
            .bind(claims.token_id.as_bytes().as_slice()).bind(claims.session_id.as_bytes().as_slice())
            .bind(claims.family_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let token_state: Vec<u8> = token.try_get("token_state").map_err(unknown)?;
        let token_digest: Vec<u8> = token.try_get("token_digest").map_err(unknown)?;
        let token_expires: i64 = token.try_get("expires_at").map_err(unknown)?;
        if token_state != b"ACTIVE"
            || token_expires <= now
            || u64::try_from(token_expires).ok() != Some(claims.exp)
            || !astral_common::middleware::constant_time_eq(&token_digest, refresh.token_digest())
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_access_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice())
            .fetch_one(&mut **tx).await.map_err(unknown)?;
        if !(0..=256).contains(&active) {
            return Err(UnifiedLoginError::Unknown);
        }
        sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        let token_update = sqlx::query("UPDATE unified_auth_refresh_token SET token_state='REVOKED' WHERE token_id=? AND session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.token_id.as_bytes().as_slice()).bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        // Logout publishes a fence, so it advances the monotonic session
        // version/epoch even though every token of the family is revoked.
        let next_version = super::refresh::next(version)?;
        let next_epoch = super::refresh::next(epoch)?;
        let session_update = sqlx::query("UPDATE unified_auth_session SET session_state='REVOKED',session_version=?,session_epoch=? WHERE session_id=? AND family_id=? AND session_state='ACTIVE' AND session_version=? AND session_epoch=?")
            .bind(next_version.get()).bind(next_epoch.get()).bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).bind(version).bind(epoch).execute(&mut **tx).await.map_err(unknown)?;
        let family_update = sqlx::query("UPDATE unified_auth_session_family SET family_state='REVOKED' WHERE family_id=? AND user_id=? AND family_state='ACTIVE'")
            .bind(claims.family_id.as_bytes().as_slice()).bind(claims.user_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        if [
            token_update.rows_affected(),
            session_update.rows_affected(),
            family_update.rows_affected(),
        ] != [1, 1, 1]
        {
            return Err(UnifiedLoginError::Unknown);
        }
        sqlx::query("INSERT INTO unified_auth_session_logout (operation_id,user_id,session_id,family_id,refresh_token_id,refresh_digest,revoked_at) VALUES (?,?,?,?,?,?,?)")
            .bind(operation.as_bytes().as_slice()).bind(claims.user_id.as_bytes().as_slice())
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice())
            .bind(claims.token_id.as_bytes().as_slice()).bind(refresh.token_digest().as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(unknown)?;
        stage_session_invalidation(
            tx,
            &SessionInvalidationRecord {
                kind: SessionFenceKind::Logout,
                operation_id: operation,
                user_id: claims.user_id,
                identity_card_id,
                session_id: claims.session_id,
                family_id: claims.family_id,
                user_card_id,
                tenant_id,
                previous_refresh_token_id: claims.token_id,
                new_access_token_id: None,
                new_refresh_token_id: None,
                previous_session_version: version,
                session_version: next_version.get(),
                previous_session_epoch: epoch,
                session_epoch: next_epoch.get(),
            },
            context,
            now,
        )
        .await
        .map_err(|_| UnifiedLoginError::Unknown)?;
        let final_time = database_time(tx).await?;
        if final_time < now || final_time >= token_expires {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        Ok(())
    }

    pub(super) async fn verify_logout(
        &self,
        operation: AuthorizationId,
        refresh: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        let claims = refresh.claims();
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
        verify_session_writer_in_tx(
            &mut tx,
            &self.authority,
            operation,
            claims.user_id,
            SessionOperationWriter::Logout,
        )
        .await
        .map_err(unknown)?;
        let row = sqlx::query("SELECT s.identity_card_id,s.user_card_id,s.tenant_id,s.session_version,s.session_epoch,l.revoked_at FROM unified_auth_session_logout l JOIN unified_auth_session s ON s.session_id=l.session_id AND s.family_id=l.family_id AND s.user_id=l.user_id JOIN unified_auth_session_family f ON f.family_id=l.family_id AND f.user_id=l.user_id JOIN unified_auth_refresh_token r ON r.token_id=l.refresh_token_id AND r.session_id=l.session_id AND r.family_id=l.family_id WHERE l.operation_id=? AND l.user_id=? AND l.session_id=? AND l.family_id=? AND l.refresh_token_id=? AND l.refresh_digest=? AND l.revoked_at>0 AND s.session_state='REVOKED' AND f.family_state='REVOKED' AND r.token_state='REVOKED' AND r.token_digest=l.refresh_digest AND NOT EXISTS (SELECT 1 FROM unified_auth_access_token a WHERE a.session_id=l.session_id AND a.family_id=l.family_id AND a.token_state='ACTIVE') AND NOT EXISTS (SELECT 1 FROM unified_auth_refresh_token x WHERE x.session_id=l.session_id AND x.family_id=l.family_id AND x.token_state='ACTIVE')")
            .bind(operation.as_bytes().as_slice()).bind(claims.user_id.as_bytes().as_slice())
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice())
            .bind(claims.token_id.as_bytes().as_slice()).bind(refresh.token_digest().as_slice())
            .fetch_optional(&mut *tx).await.map_err(unknown)?.ok_or(UnifiedLoginError::Unknown)?;
        let session_version: u64 = row.try_get("session_version").map_err(unknown)?;
        let session_epoch: u64 = row.try_get("session_epoch").map_err(unknown)?;
        if claims.session_version.get().checked_add(1) != Some(session_version)
            || claims.session_epoch.get().checked_add(1) != Some(session_epoch)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        let revoked_at: i64 = row.try_get("revoked_at").map_err(unknown)?;
        let now = database_time(&mut tx).await?;
        let invalidation = SessionInvalidationRecord {
            kind: SessionFenceKind::Logout,
            operation_id: operation,
            user_id: claims.user_id,
            identity_card_id: decode_id(row.try_get("identity_card_id").map_err(unknown)?)?,
            session_id: claims.session_id,
            family_id: claims.family_id,
            user_card_id: decode_id(row.try_get("user_card_id").map_err(unknown)?)?,
            tenant_id: decode_id(row.try_get("tenant_id").map_err(unknown)?)?,
            previous_refresh_token_id: claims.token_id,
            new_access_token_id: None,
            new_refresh_token_id: None,
            previous_session_version: claims.session_version.get(),
            session_version,
            previous_session_epoch: claims.session_epoch.get(),
            session_epoch,
        };
        verify_invalidation_proof(
            &mut tx,
            &invalidation,
            context,
            ProofTime::Exact(revoked_at),
            now,
        )
        .await?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        Ok(())
    }
}
