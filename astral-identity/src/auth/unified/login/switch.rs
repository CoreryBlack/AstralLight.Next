//! Refresh-authenticated card switch owned by the unified Identity service.

use std::time::Instant;

use astral_common::{middleware::constant_time_eq, unified_gateway::VerifiedUnifiedRefresh};
use astral_db::unified_session_candidate::{lock_session_switch_candidate, SessionCandidateError};
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sqlx::{MySql, Row, Transaction};

use super::{
    claim_session_writer_in_tx, database_time, decode_generation, decode_id, id, operation_error,
    refresh::{next, Rotation},
    switch_proof::verify_switch_proof,
    unknown, verify_session_writer_in_tx, IssuedUnifiedSession, PreparedUnifiedAccess,
    PreparedUnifiedRefresh, SessionOperationClaim, SessionOperationWriter, UnifiedLoginError,
    UnifiedLoginService,
};
use crate::auth::unified::{
    rotation::prepare_session_rotation_at, rotation_store::stage_session_rotation,
    SessionRotationCommitError,
};

pub(super) fn switch_error(error: SessionCandidateError) -> UnifiedLoginError {
    match error {
        SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => UnifiedLoginError::InvalidCredentials,
        _ => UnifiedLoginError::Unknown,
    }
}

fn commit_error(error: SessionRotationCommitError) -> UnifiedLoginError {
    match error {
        SessionRotationCommitError::Changed => UnifiedLoginError::InvalidCredentials,
        SessionRotationCommitError::Conflict => UnifiedLoginError::Conflict,
        _ => UnifiedLoginError::Unknown,
    }
}

impl UnifiedLoginService {
    /// Reconstruct only an already committed, still-current switch using the
    /// original token, operation, target and notification context.
    pub async fn reconcile_switch(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            return self
                .live_change(
                    operation,
                    refresh_token,
                    astral_generation::Change::Rotation,
                    Some((target_card, target_tenant)),
                    true,
                )
                .await?
                .ok_or(UnifiedLoginError::Unknown);
        }

        if [operation, target_card, target_tenant]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
        {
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
                .load_reconciled_rotation(operation, &previous, SessionOperationWriter::Switch)
                .await?;
            if rotation.identity.user_card_id != target_card
                || rotation.identity.tenant_id != target_tenant
            {
                return Err(UnifiedLoginError::Conflict);
            }
            let (access, refresh) = self.recreate_rotation(&rotation)?;
            self.verify_switch(&rotation, context).await?;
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
        metrics::counter!("astral_unified_switch_reconcile_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_switch_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    /// Switch one authenticated session once. The same operation, old refresh,
    /// target and trusted context are required to recover an unknown outcome.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn switch_session(
        &self,
        operation: AuthorizationId,
        refresh_token: &str,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if [operation, target_card, target_tenant]
            .into_iter()
            .any(|value| value.as_bytes() == &[0; 16])
        {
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
            self.switch_inner(operation, &refresh, target_card, target_tenant, context),
        )
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(_) => "switched",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_card_switch_total", "outcome" => outcome).increment(1);
        metrics::histogram!("astral_unified_card_switch_seconds")
            .record(started.elapsed().as_secs_f64());
        tracing::info!(operation_id = %operation, outcome, elapsed_ms = started.elapsed().as_millis() as u64, "unified card switch finished");
        result
    }

    async fn switch_inner(
        &self,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &SessionFenceContext,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(unknown)?;
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = self
            .stage_switch(
                &mut tx,
                operation,
                previous,
                target_card,
                target_tenant,
                context,
            )
            .await;
        let (rotation, access, refresh) = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        self.commit_rotation(tx).await.map_err(unknown)?;
        connection.release();
        self.verify_switch(&rotation, context).await?;
        Ok(IssuedUnifiedSession {
            issuance: None,
            identity: rotation.identity,
            access,
            refresh,
        })
    }

    pub(super) async fn stage_switch(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        previous: &VerifiedUnifiedRefresh,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &SessionFenceContext,
    ) -> Result<(Rotation, PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        let claims = previous.claims();
        let claim = claim_session_writer_in_tx(
            tx,
            &self.authority,
            operation,
            claims.user_id,
            SessionOperationWriter::Switch,
        )
        .await
        .map_err(operation_error)?;
        let now = database_time(tx).await?;
        // Match refresh and governance: operation key -> family -> session ->
        // credential -> refresh -> user -> identity -> target tenant/card.
        let family = sqlx::query(
            "SELECT user_id FROM unified_auth_session_family WHERE family_id=? FOR UPDATE",
        )
        .bind(claims.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let session = sqlx::query("SELECT user_id,identity_card_id,family_id,credential_id,credential_generation FROM unified_auth_session WHERE session_id=? FOR UPDATE")
            .bind(claims.session_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
            || decode_id(session.try_get("family_id").map_err(unknown)?)? != claims.family_id
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let identity_card = decode_id(session.try_get("identity_card_id").map_err(unknown)?)?;
        let credential = decode_id(session.try_get("credential_id").map_err(unknown)?)?;
        let credential_generation =
            decode_generation(session.try_get("credential_generation").map_err(unknown)?)?;
        if !astral_db::unified_session_candidate::family_has_assurance(
            tx,
            claims.family_id,
            credential,
            claims.user_id,
            credential_generation,
            true,
        )
        .await
        .map_err(unknown)?
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        let is_switch = Self::switch_record_exists(tx, operation, true).await?;
        let stored = match (
            claim,
            is_switch,
            self.load_rotation(tx, operation, true).await?,
        ) {
            (SessionOperationClaim::Existing, true, Some(rotation)) => Some(rotation),
            (SessionOperationClaim::New, false, None) => None,
            _ => return Err(UnifiedLoginError::Unknown),
        };
        if let Some(rotation) = stored {
            if rotation.identity.user_id != claims.user_id
                || rotation.identity.identity_card_id != identity_card
                || rotation.identity.user_card_id != target_card
                || rotation.identity.tenant_id != target_tenant
                || rotation.session != claims.session_id
                || rotation.family != claims.family_id
                || rotation.previous_refresh != claims.token_id
                || claims.session_version.get().checked_add(1) != Some(rotation.version.get())
                || claims.session_epoch.get().checked_add(1) != Some(rotation.epoch.get())
                || !constant_time_eq(&rotation.previous_digest, previous.token_digest())
            {
                return Err(UnifiedLoginError::Conflict);
            }
            let (access, refresh) = self.recreate_rotation(&rotation)?;
            return Ok((rotation, access, refresh));
        }
        let target = CandidateIdentity {
            user_id: claims.user_id,
            identity_card_id: identity_card,
            user_card_id: target_card,
            tenant_id: target_tenant,
        };
        let mut locked = lock_session_switch_candidate(tx, previous, target, now, self.timeout)
            .await
            .map_err(switch_error)?;
        let candidate = locked
            .source()
            .prepare_locked_switch_candidate(locked.target(), operation, id(), id(), now)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let stage_time = database_time(locked.transaction()).await?;
        if stage_time < now {
            return Err(UnifiedLoginError::Unknown);
        }
        let issued_at = u64::try_from(stage_time)
            .map_err(unknown)?
            .min(jsonwebtoken::get_current_timestamp());
        let prepared =
            prepare_session_rotation_at(candidate, &self.access, &self.refresh, issued_at)
                .map_err(|_| UnifiedLoginError::Unknown)?;
        let intent = prepared.intent();
        let rotation = Rotation {
            operation,
            identity: target,
            credential,
            credential_generation,
            session: intent.next_session.session_id,
            family: intent.next_session.family_id,
            previous_refresh: intent.previous_refresh_token_id,
            previous_digest: *previous.token_digest(),
            version: intent.next_session.generation,
            epoch: intent.next_session.epoch,
            access_token: intent.next_session.token_id,
            refresh_token: intent.new_refresh_token_id,
            refresh_generation: next(intent.previous_refresh_generation.get())?,
            issued_at: i64::try_from(prepared.access_claims().iat).map_err(unknown)?,
            access_expires: i64::try_from(intent.access_expires_at).map_err(unknown)?,
            refresh_expires: i64::try_from(intent.refresh_expires_at).map_err(unknown)?,
            access_digest: intent.access_token_digest,
            refresh_digest: intent.refresh_token_digest,
        };
        stage_session_rotation(
            &mut locked,
            &self.authority,
            previous,
            &prepared,
            context,
            stage_time,
        )
        .await
        .map_err(commit_error)?;
        self.insert_rotation(locked.transaction(), &rotation)
            .await?;
        let final_time = database_time(locked.transaction()).await?;
        if final_time < stage_time {
            return Err(UnifiedLoginError::Unknown);
        }
        prepared
            .check_locked_candidates(&locked, final_time)
            .map_err(|_| UnifiedLoginError::Unknown)?;
        self.authority
            .verify_in_tx(locked.transaction())
            .await
            .map_err(unknown)?;
        let (access, refresh) = prepared.into_tokens();
        Ok((rotation, access, refresh))
    }

    pub(super) async fn verify_switch(
        &self,
        rotation: &Rotation,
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
            rotation.operation,
            rotation.identity.user_id,
            SessionOperationWriter::Switch,
        )
        .await
        .map_err(unknown)?;
        let now = database_time(&mut tx).await?;
        let recorded = self
            .load_rotation(&mut tx, rotation.operation, false)
            .await?
            .ok_or(UnifiedLoginError::Unknown)?;
        self.verify_recorded_rotation(&recorded, rotation)?;
        verify_switch_proof(&mut tx, rotation, context).await?;
        if super::has_other_active_tokens(
            &mut tx,
            rotation.session,
            rotation.family,
            rotation.access_token,
            rotation.refresh_token,
        )
        .await?
            || !Self::rotation_valid_at(&mut tx, rotation, now).await?
        {
            return Err(UnifiedLoginError::Unknown);
        }
        let final_time = database_time(&mut tx).await?;
        if final_time < now || !Self::rotation_valid_at(&mut tx, rotation, final_time).await? {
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
}
