//! Atomic refresh rotation for the unified session owner.

use std::{num::NonZeroU64, time::Instant};

use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_mq::unified_session_fence::{SessionFenceContext, SessionFenceKind};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::CandidateSessionBinding;
use sqlx::{MySql, Row, Transaction};

use crate::auth::unified::rotation_store::{stage_session_invalidation, SessionInvalidationRecord};

use super::{
    claim_session_writer_in_tx, database_time, decode_generation, decode_id, digest,
    has_other_active_tokens, id,
    invalidation_proof::{verify_invalidation_proof, ProofTime},
    operation_error, unknown, verify_session_writer_in_tx, IssuedUnifiedSession,
    PreparedUnifiedAccess, PreparedUnifiedRefresh, SessionOperationClaim, SessionOperationWriter,
    UnifiedLoginError, UnifiedLoginService,
};

pub(super) struct Rotation {
    pub(super) operation: AuthorizationId,
    pub(super) identity: CandidateIdentity,
    pub(super) credential: AuthorizationId,
    pub(super) credential_generation: NonZeroU64,
    pub(super) session: AuthorizationId,
    pub(super) family: AuthorizationId,
    pub(super) previous_refresh: AuthorizationId,
    pub(super) previous_digest: [u8; 32],
    pub(super) version: NonZeroU64,
    pub(super) epoch: NonZeroU64,
    pub(super) access_token: AuthorizationId,
    pub(super) refresh_token: AuthorizationId,
    pub(super) refresh_generation: NonZeroU64,
    pub(super) issued_at: i64,
    pub(super) access_expires: i64,
    pub(super) refresh_expires: i64,
    pub(super) access_digest: [u8; 32],
    pub(super) refresh_digest: [u8; 32],
}

pub(super) fn next(value: u64) -> Result<NonZeroU64, UnifiedLoginError> {
    value
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .filter(|v| v.get() < u64::MAX)
        .ok_or(UnifiedLoginError::Unknown)
}

fn read_digest(row: &sqlx::mysql::MySqlRow, name: &str) -> Result<[u8; 32], UnifiedLoginError> {
    row.try_get::<Vec<u8>, _>(name)
        .map_err(unknown)?
        .try_into()
        .map_err(unknown)
}

fn active_window(from: Option<i64>, until: Option<i64>, now: i64) -> bool {
    from.is_none_or(|value| value <= now)
        && until.is_none_or(|value| now < value)
        && match (from, until) {
            (Some(from), Some(until)) => from < until,
            _ => true,
        }
}

impl UnifiedLoginService {
    /// Read-only recovery of an already committed refresh. Missing or changed
    /// source remains UNKNOWN; this method never claims an operation key.
    pub async fn reconcile_refresh(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            return self
                .live_change(
                    operation,
                    refresh_token,
                    astral_generation::Change::Rotation,
                    None,
                    true,
                )
                .await?
                .ok_or(UnifiedLoginError::Unknown);
        }

        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let previous = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        if self.revoked.contains(previous.claims().session_id) {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let rotation = self
                .load_reconciled_rotation(operation, &previous, SessionOperationWriter::Refresh)
                .await?;
            let (access, refresh) = self.recreate_rotation(&rotation)?;
            self.verify_refresh(&rotation, context).await?;
            if self.revoked.contains(rotation.session) {
                return Err(UnifiedLoginError::InvalidCredentials);
            }
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
            let now = jsonwebtoken::get_current_timestamp();
            if access.claims.exp <= now || refresh.claims.exp <= now {
                return Err(UnifiedLoginError::Unknown);
            }
            Ok(IssuedUnifiedSession {
                issuance: None,
                identity: rotation.identity,
                access,
                refresh,
            })
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = if result.is_ok() {
            "verified"
        } else {
            "unavailable"
        };
        metrics::counter!("astral_unified_refresh_reconcile_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_refresh_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// Both refresh and switch recover the old token through the same source
    /// table. The writer shape and switch discriminator cannot be interchanged.
    pub(super) async fn load_reconciled_rotation(
        &self,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        writer: SessionOperationWriter,
    ) -> Result<Rotation, UnifiedLoginError> {
        if !matches!(
            writer,
            SessionOperationWriter::Refresh | SessionOperationWriter::Switch
        ) {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let claims = previous.claims();
        let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(unknown)?;
        let mut tx = connection.snapshot().await.map_err(unknown)?;
        // The first operation verifies the writer, time and exact source shape.
        verify_session_writer_in_tx(&mut tx, &self.authority, operation, claims.user_id, writer)
            .await
            .map_err(operation_error)?;
        let is_switch = Self::switch_record_exists(&mut tx, operation, false).await?;
        if is_switch != (writer == SessionOperationWriter::Switch) {
            return Err(UnifiedLoginError::Unknown);
        }
        let rotation = self
            .load_rotation(&mut tx, operation, false)
            .await?
            .ok_or(UnifiedLoginError::Unknown)?;
        if rotation.identity.user_id != claims.user_id
            || rotation.session != claims.session_id
            || rotation.family != claims.family_id
            || rotation.previous_refresh != claims.token_id
            || claims.session_version.get().checked_add(1) != Some(rotation.version.get())
            || claims.session_epoch.get().checked_add(1) != Some(rotation.epoch.get())
            || !astral_common::middleware::constant_time_eq(
                &rotation.previous_digest,
                previous.token_digest(),
            )
        {
            return Err(UnifiedLoginError::Conflict);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        connection.release();
        Ok(rotation)
    }

    /// Rotate the exact current refresh credential once per stable operation.
    /// An unknown result must be reconciled with the same operation and token.
    pub async fn refresh_session(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            return self
                .live_change(
                    operation,
                    refresh_token,
                    astral_generation::Change::Rotation,
                    None,
                    false,
                )
                .await?
                .ok_or(UnifiedLoginError::Unknown);
        }

        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        if self.revoked.contains(refresh.claims().session_id) {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.timeout,
            self.refresh_inner(operation, &refresh, context),
        )
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(_) => "rotated",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_refresh_total", "outcome" => outcome).increment(1);
        metrics::histogram!("astral_unified_refresh_seconds")
            .record(started.elapsed().as_secs_f64());
        tracing::info!(operation_id = %operation, outcome, elapsed_ms = started.elapsed().as_millis() as u64, "unified refresh finished");
        result
    }

    async fn refresh_inner(
        &self,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        let stage = astral_generation::Phase::start("rotation_stage", operation);
        let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(unknown)?;
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = self
            .stage_refresh(&mut tx, operation, previous, context)
            .await;
        let (rotation, access, refresh) = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        stage.finish();
        let commit = astral_generation::Phase::start("rotation_commit", operation);
        self.commit_rotation(tx).await.map_err(unknown)?;
        connection.release();
        commit.finish();
        let readback = astral_generation::Phase::start("rotation_readback", operation);
        self.verify_refresh(&rotation, context).await?;
        readback.finish();
        Ok(IssuedUnifiedSession {
            issuance: None,
            identity: rotation.identity,
            access,
            refresh,
        })
    }

    async fn stage_refresh(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
    ) -> Result<(Rotation, PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        let claims = previous.claims();
        let claim = claim_session_writer_in_tx(
            tx,
            &self.authority,
            operation,
            claims.user_id,
            SessionOperationWriter::Refresh,
        )
        .await
        .map_err(operation_error)?;
        self.stage_refresh_after_claim(tx, operation, previous, context, claim)
            .await
    }

    /// The caller has already claimed this exact operation in this same
    /// transaction, before taking any session, identity or fence locks. This
    /// split lets the fenced source owner retain the existing lock order.
    pub(super) async fn stage_refresh_after_claim(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        context: &SessionFenceContext,
        claim: SessionOperationClaim,
    ) -> Result<(Rotation, PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        let claims = previous.claims();
        let now = database_time(tx).await?;
        // Match the other session writers: operation key -> family -> session -> credential -> refresh.
        let family = sqlx::query("SELECT user_id,family_state,expires_at FROM unified_auth_session_family WHERE family_id=? FOR UPDATE")
            .bind(claims.family_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let session = sqlx::query("SELECT user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at FROM unified_auth_session WHERE session_id=? FOR UPDATE")
            .bind(claims.session_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("family_id").map_err(unknown)?)? != claims.family_id
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        // A card switch and a refresh share recovery storage, but their
        // operation identities must never be interchangeable across endpoints.
        if Self::switch_record_exists(tx, operation, true).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        let stored = match (claim, self.load_rotation(tx, operation, true).await?) {
            (SessionOperationClaim::Existing, Some(rotation)) => Some(rotation),
            (SessionOperationClaim::New, None) => None,
            _ => return Err(UnifiedLoginError::Unknown),
        };
        if let Some(rotation) = stored {
            if rotation.identity.user_id != claims.user_id
                || rotation.session != claims.session_id
                || rotation.family != claims.family_id
                || rotation.previous_refresh != claims.token_id
                || claims.session_version.get().checked_add(1) != Some(rotation.version.get())
                || claims.session_epoch.get().checked_add(1) != Some(rotation.epoch.get())
                || !astral_common::middleware::constant_time_eq(
                    &rotation.previous_digest,
                    previous.token_digest(),
                )
            {
                return Err(UnifiedLoginError::Conflict);
            }
            let (access, refresh) = self.recreate_rotation(&rotation)?;
            return Ok((rotation, access, refresh));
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
        let identity = CandidateIdentity {
            user_id: claims.user_id,
            identity_card_id: decode_id(session.try_get("identity_card_id").map_err(unknown)?)?,
            user_card_id: decode_id(session.try_get("user_card_id").map_err(unknown)?)?,
            tenant_id: decode_id(session.try_get("tenant_id").map_err(unknown)?)?,
        };
        let credential = decode_id(session.try_get("credential_id").map_err(unknown)?)?;
        let credential_generation =
            decode_generation(session.try_get("credential_generation").map_err(unknown)?)?;
        let credential_row = sqlx::query("SELECT user_id,credential_state,generation,mfa_required FROM unified_auth_credential WHERE credential_id=? FOR UPDATE")
            .bind(credential.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let credential_state: Vec<u8> = credential_row
            .try_get("credential_state")
            .map_err(unknown)?;
        if decode_id(credential_row.try_get("user_id").map_err(unknown)?)? != identity.user_id
            || credential_state != b"ACTIVE"
            || decode_generation(credential_row.try_get("generation").map_err(unknown)?)?
                != credential_generation
            || !astral_db::unified_session_candidate::family_has_assurance(
                tx,
                claims.family_id,
                credential,
                identity.user_id,
                credential_generation,
                true,
            )
            .await
            .map_err(unknown)?
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let token = sqlx::query("SELECT token_digest,token_state,generation,expires_at FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? FOR UPDATE")
            .bind(claims.token_id.as_bytes().as_slice()).bind(claims.session_id.as_bytes().as_slice())
            .bind(claims.family_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let token_state: Vec<u8> = token.try_get("token_state").map_err(unknown)?;
        let token_digest: Vec<u8> = token.try_get("token_digest").map_err(unknown)?;
        let token_expires: i64 = token.try_get("expires_at").map_err(unknown)?;
        if token_state != b"ACTIVE"
            || token_expires <= now
            || u64::try_from(token_expires).ok() != Some(claims.exp)
            || !astral_common::middleware::constant_time_eq(&token_digest, previous.token_digest())
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let refresh_generation = next(token.try_get("generation").map_err(unknown)?)?;
        let cap = self
            .lock_refresh_identity(tx, identity, now)
            .await?
            .min(family_expires)
            .min(session_expires);
        let issued_at =
            now.min(i64::try_from(jsonwebtoken::get_current_timestamp()).map_err(unknown)?);
        let binding = CandidateSessionBinding {
            session_id: claims.session_id,
            token_id: id(),
            family_id: claims.family_id,
            generation: next(version)?,
            epoch: next(epoch)?,
        };
        let refresh_id = id();
        let cap = u64::try_from(cap).map_err(unknown)?;
        let at = u64::try_from(issued_at).map_err(unknown)?;
        let refresh = self
            .refresh
            .prepare_capped(identity.user_id, binding, refresh_id, at, cap)
            .map_err(unknown)?;
        let access = self
            .access
            .prepare_capped(identity, binding, at, refresh.claims.exp)
            .map_err(unknown)?;
        let rotation = Rotation {
            operation,
            identity,
            credential,
            credential_generation,
            session: binding.session_id,
            family: binding.family_id,
            previous_refresh: claims.token_id,
            previous_digest: *previous.token_digest(),
            version: binding.generation,
            epoch: binding.epoch,
            access_token: binding.token_id,
            refresh_token: refresh_id,
            refresh_generation,
            issued_at,
            access_expires: i64::try_from(access.claims.exp).map_err(unknown)?,
            refresh_expires: i64::try_from(refresh.claims.exp).map_err(unknown)?,
            access_digest: digest(&access.token),
            refresh_digest: digest(&refresh.token),
        };
        let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_access_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).fetch_one(&mut **tx).await.map_err(unknown)?;
        if !(0..=256).contains(&active) {
            return Err(UnifiedLoginError::Unknown);
        }
        sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        let old = sqlx::query("UPDATE unified_auth_refresh_token SET token_state='REVOKED' WHERE token_id=? AND session_id=? AND family_id=? AND token_state='ACTIVE'")
            .bind(claims.token_id.as_bytes().as_slice()).bind(claims.session_id.as_bytes().as_slice()).bind(claims.family_id.as_bytes().as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        let updated = sqlx::query("UPDATE unified_auth_session SET session_version=?,session_epoch=? WHERE session_id=? AND family_id=? AND session_version=? AND session_epoch=? AND session_state='ACTIVE'")
            .bind(binding.generation.get()).bind(binding.epoch.get()).bind(binding.session_id.as_bytes().as_slice()).bind(binding.family_id.as_bytes().as_slice()).bind(version).bind(epoch).execute(&mut **tx).await.map_err(unknown)?;
        if old.rows_affected() != 1 || updated.rows_affected() != 1 {
            return Err(UnifiedLoginError::Unknown);
        }
        sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,?,'ACTIVE',?)")
            .bind(binding.token_id.as_bytes().as_slice()).bind(binding.session_id.as_bytes().as_slice()).bind(binding.family_id.as_bytes().as_slice()).bind(rotation.access_digest.as_slice()).bind(binding.generation.get()).bind(rotation.access_expires).execute(&mut **tx).await.map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_refresh_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,?,'ACTIVE',?)")
            .bind(refresh_id.as_bytes().as_slice()).bind(binding.session_id.as_bytes().as_slice()).bind(binding.family_id.as_bytes().as_slice()).bind(rotation.refresh_digest.as_slice()).bind(refresh_generation.get()).bind(rotation.refresh_expires).execute(&mut **tx).await.map_err(unknown)?;
        self.insert_rotation(tx, &rotation).await?;
        stage_session_invalidation(
            tx,
            &SessionInvalidationRecord {
                kind: SessionFenceKind::SessionRefresh,
                operation_id: rotation.operation,
                user_id: rotation.identity.user_id,
                identity_card_id: rotation.identity.identity_card_id,
                session_id: rotation.session,
                family_id: rotation.family,
                user_card_id: rotation.identity.user_card_id,
                tenant_id: rotation.identity.tenant_id,
                previous_refresh_token_id: rotation.previous_refresh,
                new_access_token_id: Some(rotation.access_token),
                new_refresh_token_id: Some(rotation.refresh_token),
                previous_session_version: version,
                session_version: rotation.version.get(),
                previous_session_epoch: epoch,
                session_epoch: rotation.epoch.get(),
            },
            context,
            now,
        )
        .await
        .map_err(|_| UnifiedLoginError::Unknown)?;
        let final_time = database_time(tx).await?;
        if final_time < now
            || final_time >= token_expires
            || final_time >= rotation.access_expires
            || final_time >= rotation.refresh_expires
        {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        Ok((rotation, access, refresh))
    }

    pub(super) async fn lock_refresh_identity(
        &self,
        tx: &mut Transaction<'_, MySql>,
        identity: CandidateIdentity,
        now: i64,
    ) -> Result<i64, UnifiedLoginError> {
        let user = sqlx::query("SELECT user_state FROM memory_user WHERE user_id=? FOR UPDATE")
            .bind(identity.user_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let card = sqlx::query("SELECT identity_state,valid_from,valid_until FROM memory_identity_card WHERE identity_card_id=? AND user_id=? FOR UPDATE")
            .bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(UnifiedLoginError::InvalidCredentials)?;
        let tenant =
            sqlx::query("SELECT tenant_state FROM memory_tenant WHERE tenant_id=? FOR UPDATE")
                .bind(identity.tenant_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx)
                .await
                .map_err(unknown)?
                .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let user_card = sqlx::query("SELECT status,valid_from,valid_until FROM memory_user_card WHERE user_card_id=? AND user_id=? AND tenant_id=? FOR UPDATE")
            .bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(UnifiedLoginError::InvalidCredentials)?;
        let identity_from: Option<i64> = card.try_get("valid_from").map_err(unknown)?;
        let identity_until: Option<i64> = card.try_get("valid_until").map_err(unknown)?;
        let card_from: Option<i64> = user_card.try_get("valid_from").map_err(unknown)?;
        let card_until: Option<i64> = user_card.try_get("valid_until").map_err(unknown)?;
        if user.try_get::<Vec<u8>, _>("user_state").map_err(unknown)? != b"ACTIVE"
            || card
                .try_get::<Vec<u8>, _>("identity_state")
                .map_err(unknown)?
                != b"ACTIVE"
            || tenant
                .try_get::<Vec<u8>, _>("tenant_state")
                .map_err(unknown)?
                != b"ACTIVE"
            || user_card.try_get::<Vec<u8>, _>("status").map_err(unknown)? != b"ACTIVE"
            || !active_window(identity_from, identity_until, now)
            || !active_window(card_from, card_until, now)
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        Ok(identity_until
            .into_iter()
            .chain(card_until)
            .min()
            .unwrap_or(i64::MAX))
    }

    pub(super) async fn insert_rotation(
        &self,
        tx: &mut Transaction<'_, MySql>,
        r: &Rotation,
    ) -> Result<(), UnifiedLoginError> {
        sqlx::query("INSERT INTO unified_auth_session_refresh (operation_id,user_id,identity_card_id,user_card_id,tenant_id,credential_id,credential_generation,session_id,family_id,previous_refresh_token_id,previous_refresh_digest,session_version,session_epoch,access_token_id,refresh_token_id,refresh_generation,issued_at,access_expires_at,refresh_expires_at,access_digest,refresh_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(r.operation.as_bytes().as_slice()).bind(r.identity.user_id.as_bytes().as_slice()).bind(r.identity.identity_card_id.as_bytes().as_slice()).bind(r.identity.user_card_id.as_bytes().as_slice()).bind(r.identity.tenant_id.as_bytes().as_slice()).bind(r.credential.as_bytes().as_slice()).bind(r.credential_generation.get()).bind(r.session.as_bytes().as_slice()).bind(r.family.as_bytes().as_slice()).bind(r.previous_refresh.as_bytes().as_slice()).bind(r.previous_digest.as_slice()).bind(r.version.get()).bind(r.epoch.get()).bind(r.access_token.as_bytes().as_slice()).bind(r.refresh_token.as_bytes().as_slice()).bind(r.refresh_generation.get()).bind(r.issued_at).bind(r.access_expires).bind(r.refresh_expires).bind(r.access_digest.as_slice()).bind(r.refresh_digest.as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        Ok(())
    }

    pub(super) async fn switch_record_exists(
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        locking: bool,
    ) -> Result<bool, UnifiedLoginError> {
        let sql = if locking {
            "SELECT operation_id FROM unified_auth_session_rotation WHERE operation_id=? AND rotation_kind='SWITCH' FOR UPDATE"
        } else {
            "SELECT operation_id FROM unified_auth_session_rotation WHERE operation_id=? AND rotation_kind='SWITCH'"
        };
        Ok(sqlx::query(sql)
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?
            .is_some())
    }

    pub(super) async fn load_rotation(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        locking: bool,
    ) -> Result<Option<Rotation>, UnifiedLoginError> {
        let sql = if locking {
            "SELECT * FROM unified_auth_session_refresh WHERE operation_id=? FOR UPDATE"
        } else {
            "SELECT * FROM unified_auth_session_refresh WHERE operation_id=?"
        };
        let row = sqlx::query(sql)
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?;
        row.map(|row| {
            Ok(Rotation {
                operation,
                identity: CandidateIdentity {
                    user_id: decode_id(row.try_get("user_id").map_err(unknown)?)?,
                    identity_card_id: decode_id(row.try_get("identity_card_id").map_err(unknown)?)?,
                    user_card_id: decode_id(row.try_get("user_card_id").map_err(unknown)?)?,
                    tenant_id: decode_id(row.try_get("tenant_id").map_err(unknown)?)?,
                },
                credential: decode_id(row.try_get("credential_id").map_err(unknown)?)?,
                credential_generation: decode_generation(
                    row.try_get("credential_generation").map_err(unknown)?,
                )?,
                session: decode_id(row.try_get("session_id").map_err(unknown)?)?,
                family: decode_id(row.try_get("family_id").map_err(unknown)?)?,
                previous_refresh: decode_id(
                    row.try_get("previous_refresh_token_id").map_err(unknown)?,
                )?,
                previous_digest: read_digest(&row, "previous_refresh_digest")?,
                version: decode_generation(row.try_get("session_version").map_err(unknown)?)?,
                epoch: decode_generation(row.try_get("session_epoch").map_err(unknown)?)?,
                access_token: decode_id(row.try_get("access_token_id").map_err(unknown)?)?,
                refresh_token: decode_id(row.try_get("refresh_token_id").map_err(unknown)?)?,
                refresh_generation: decode_generation(
                    row.try_get("refresh_generation").map_err(unknown)?,
                )?,
                issued_at: row.try_get("issued_at").map_err(unknown)?,
                access_expires: row.try_get("access_expires_at").map_err(unknown)?,
                refresh_expires: row.try_get("refresh_expires_at").map_err(unknown)?,
                access_digest: read_digest(&row, "access_digest")?,
                refresh_digest: read_digest(&row, "refresh_digest")?,
            })
        })
        .transpose()
    }

    pub(super) fn recreate_rotation(
        &self,
        r: &Rotation,
    ) -> Result<(PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        let binding = CandidateSessionBinding {
            session_id: r.session,
            token_id: r.access_token,
            family_id: r.family,
            generation: r.version,
            epoch: r.epoch,
        };
        let at = u64::try_from(r.issued_at).map_err(unknown)?;
        let access = self
            .access
            .prepare_capped(
                r.identity,
                binding,
                at,
                u64::try_from(r.access_expires).map_err(unknown)?,
            )
            .map_err(unknown)?;
        let refresh = self
            .refresh
            .prepare_capped(
                r.identity.user_id,
                binding,
                r.refresh_token,
                at,
                u64::try_from(r.refresh_expires).map_err(unknown)?,
            )
            .map_err(unknown)?;
        if !astral_common::middleware::constant_time_eq(&digest(&access.token), &r.access_digest)
            || !astral_common::middleware::constant_time_eq(
                &digest(&refresh.token),
                &r.refresh_digest,
            )
        {
            return Err(UnifiedLoginError::Unknown);
        }
        Ok((access, refresh))
    }

    pub(super) fn verify_recorded_rotation(
        &self,
        recorded: &Rotation,
        expected: &Rotation,
    ) -> Result<(), UnifiedLoginError> {
        let (recorded_access, recorded_refresh) = self.recreate_rotation(recorded)?;
        if recorded.operation != expected.operation
            || recorded.identity != expected.identity
            || recorded.credential != expected.credential
            || recorded.credential_generation != expected.credential_generation
            || recorded.session != expected.session
            || recorded.family != expected.family
            || recorded.previous_refresh != expected.previous_refresh
            || !astral_common::middleware::constant_time_eq(
                &recorded.previous_digest,
                &expected.previous_digest,
            )
            || recorded.version != expected.version
            || recorded.epoch != expected.epoch
            || recorded.access_token != expected.access_token
            || recorded.refresh_token != expected.refresh_token
            || recorded.refresh_generation != expected.refresh_generation
            || recorded.issued_at != expected.issued_at
            || recorded.access_expires != expected.access_expires
            || recorded.refresh_expires != expected.refresh_expires
            || !astral_common::middleware::constant_time_eq(
                &digest(&recorded_access.token),
                &expected.access_digest,
            )
            || !astral_common::middleware::constant_time_eq(
                &digest(&recorded_refresh.token),
                &expected.refresh_digest,
            )
        {
            return Err(UnifiedLoginError::Unknown);
        }
        Ok(())
    }

    async fn verify_refresh(
        &self,
        r: &Rotation,
        context: &SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(unknown)?;
        let mut tx = connection.snapshot().await.map_err(unknown)?;
        // The first operation verifies the writer, time and exact source shape.
        verify_session_writer_in_tx(
            &mut tx,
            &self.authority,
            r.operation,
            r.identity.user_id,
            SessionOperationWriter::Refresh,
        )
        .await
        .map_err(unknown)?;
        let now = database_time(&mut tx).await?;
        if Self::switch_record_exists(&mut tx, r.operation, false).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        let recorded = self
            .load_rotation(&mut tx, r.operation, false)
            .await?
            .ok_or(UnifiedLoginError::Unknown)?;
        self.verify_recorded_rotation(&recorded, r)?;
        let invalidation = SessionInvalidationRecord {
            kind: SessionFenceKind::SessionRefresh,
            operation_id: r.operation,
            user_id: r.identity.user_id,
            identity_card_id: r.identity.identity_card_id,
            session_id: r.session,
            family_id: r.family,
            user_card_id: r.identity.user_card_id,
            tenant_id: r.identity.tenant_id,
            previous_refresh_token_id: r.previous_refresh,
            new_access_token_id: Some(r.access_token),
            new_refresh_token_id: Some(r.refresh_token),
            previous_session_version: r
                .version
                .get()
                .checked_sub(1)
                .ok_or(UnifiedLoginError::Unknown)?,
            session_version: r.version.get(),
            previous_session_epoch: r
                .epoch
                .get()
                .checked_sub(1)
                .ok_or(UnifiedLoginError::Unknown)?,
            session_epoch: r.epoch.get(),
        };
        verify_invalidation_proof(
            &mut tx,
            &invalidation,
            context,
            ProofTime::NotBefore(r.issued_at),
            now,
        )
        .await?;
        if has_other_active_tokens(
            &mut tx,
            r.session,
            r.family,
            r.access_token,
            r.refresh_token,
        )
        .await?
        {
            return Err(UnifiedLoginError::Unknown);
        }
        if !Self::rotation_valid_at(&mut tx, r, now).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        let final_time = database_time(&mut tx).await?;
        if final_time < now || !Self::rotation_valid_at(&mut tx, r, final_time).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        connection.release();
        Ok(())
    }

    pub(super) async fn rotation_valid_at(
        tx: &mut Transaction<'_, MySql>,
        r: &Rotation,
        now: i64,
    ) -> Result<bool, UnifiedLoginError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session s JOIN memory_user u ON u.user_id=s.user_id JOIN memory_identity_card i ON i.identity_card_id=s.identity_card_id AND i.user_id=s.user_id JOIN memory_user_card c ON c.user_card_id=s.user_card_id AND c.user_id=s.user_id AND c.tenant_id=s.tenant_id JOIN memory_tenant t ON t.tenant_id=s.tenant_id JOIN unified_auth_credential k ON k.credential_id=s.credential_id AND k.user_id=s.user_id JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id JOIN unified_auth_access_token a ON a.session_id=s.session_id AND a.family_id=s.family_id JOIN unified_auth_refresh_token x ON x.session_id=s.session_id AND x.family_id=s.family_id WHERE s.session_id=? AND s.user_id=? AND s.identity_card_id=? AND s.user_card_id=? AND s.tenant_id=? AND s.family_id=? AND s.credential_id=? AND s.credential_generation=? AND s.session_version=? AND s.session_epoch=? AND s.session_state='ACTIVE' AND s.expires_at>? AND u.user_state='ACTIVE' AND i.identity_state='ACTIVE' AND (i.valid_from IS NULL OR i.valid_from<=?) AND (i.valid_until IS NULL OR i.valid_until>?) AND c.status='ACTIVE' AND (c.valid_from IS NULL OR c.valid_from<=?) AND (c.valid_until IS NULL OR c.valid_until>?) AND t.tenant_state='ACTIVE' AND k.credential_state='ACTIVE' AND k.generation=? AND f.family_state='ACTIVE' AND f.expires_at>? AND a.token_id=? AND a.token_state='ACTIVE' AND a.generation=? AND a.token_digest=? AND a.expires_at=? AND a.expires_at>? AND x.token_id=? AND x.token_state='ACTIVE' AND x.generation=? AND x.token_digest=? AND x.expires_at=? AND x.expires_at>?")
            .bind(r.session.as_bytes().as_slice()).bind(r.identity.user_id.as_bytes().as_slice()).bind(r.identity.identity_card_id.as_bytes().as_slice()).bind(r.identity.user_card_id.as_bytes().as_slice()).bind(r.identity.tenant_id.as_bytes().as_slice()).bind(r.family.as_bytes().as_slice()).bind(r.credential.as_bytes().as_slice()).bind(r.credential_generation.get()).bind(r.version.get()).bind(r.epoch.get()).bind(now).bind(now).bind(now).bind(now).bind(now).bind(r.credential_generation.get()).bind(now).bind(r.access_token.as_bytes().as_slice()).bind(r.version.get()).bind(r.access_digest.as_slice()).bind(r.access_expires).bind(now).bind(r.refresh_token.as_bytes().as_slice()).bind(r.refresh_generation.get()).bind(r.refresh_digest.as_slice()).bind(r.refresh_expires).bind(now).fetch_one(&mut **tx).await.map_err(unknown)?;
        let previous: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? AND token_state='REVOKED' AND token_digest=?")
            .bind(r.previous_refresh.as_bytes().as_slice()).bind(r.session.as_bytes().as_slice())
            .bind(r.family.as_bytes().as_slice()).bind(r.previous_digest.as_slice())
            .fetch_one(&mut **tx).await.map_err(unknown)?;
        Ok(count == 1
            && previous == 1
            && astral_db::unified_session_candidate::family_has_assurance(
                tx,
                r.family,
                r.credential,
                r.identity.user_id,
                r.credential_generation,
                false,
            )
            .await
            .map_err(unknown)?)
    }
}
