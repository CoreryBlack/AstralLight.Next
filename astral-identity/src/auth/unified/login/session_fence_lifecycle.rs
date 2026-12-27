//! Shared transactional PREPARE storage for all session lifecycle writers.
//!
//! The caller has already locked and authenticated its exact source facts and
//! acquired the unaffected-writer guard. This function stages the signed
//! plan, all scopes, every pinned member and canonical PREPARE bytes in that
//! transaction; it never commits or authorizes the source mutation.
use std::{num::NonZeroU64, time::Duration};

use astral_db::{
    unified_session_barrier::{
        lock_all_session_fenced, lock_combined_recovery_fences, lock_unaffected_session_writer,
        session_fenced_receipts_from_store, AllSessionFencedError, LockedUnaffectedSessionWriter,
        SessionFencedAckReceipt, SessionWriterGuardError, SessionWriterScopeSet,
    },
    unified_session_candidate::LockedSessionSwitchCandidate,
};
use astral_mq::{
    unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    session_fence_plan_signature_message, AuthorizationId, FenceMembership, FenceScope,
    SessionFenceAdmissionMaterial, SessionFenceKind, SessionFenceMaterial, SessionFenceScopeKind,
    SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use sqlx::{Acquire, Row};

use super::{
    database_time, decode_generation, decode_id, id,
    refresh::next,
    session_fence_coordinator::RefreshFenceCoordinatorAuthorities,
    session_fence_prepare::{
        refresh_fence_request_digest, RefreshFencePrepareAuthorities, RefreshFencePrepareError,
        UncommittedRefreshFencePrepare,
    },
    session_fence_reconcile::{
        RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
    },
    session_fence_source::RefreshFencedSourceError,
    unknown, UnifiedLoginError, UnifiedLoginService,
};

pub(super) struct LockedLifecycleFenceState {
    pub membership: FenceMembership,
    pub cluster_revision: NonZeroU64,
    pub session_revision: NonZeroU64,
    pub active_count: u32,
}

pub(super) struct LifecycleFencePrepareRequest<'a> {
    pub operation_id: AuthorizationId,
    pub material: SessionFenceMaterial,
    pub source_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub context: &'a SessionFenceContext,
    pub checked_at: i64,
    pub observed_at: i64,
    pub valid_until: i64,
}

pub struct SwitchFenceCommitRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub refresh_token: &'a str,
    pub target_card: AuthorizationId,
    pub target_tenant: AuthorizationId,
    pub context: &'a SessionFenceContext,
    pub node_receipts: &'a [SessionFencedAckReceipt],
}

pub struct LifecyclePublishedNotice {
    pub message_id: AuthorizationId,
    pub wire_digest: [u8; 32],
    pub recorded_at: i64,
}

pub struct LogoutFenceCommitRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub refresh_token: &'a str,
    pub context: &'a SessionFenceContext,
    pub node_receipts: &'a [SessionFencedAckReceipt],
}

pub struct CredentialRevokeFenceCommitRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub refresh_token: &'a str,
    pub context: &'a SessionFenceContext,
    pub node_receipts: &'a [SessionFencedAckReceipt],
}

fn lifecycle_times_valid(observed_at: i64, checked_at: i64, valid_until: i64) -> bool {
    observed_at > 0 && checked_at >= observed_at && checked_at < valid_until
}

impl UnifiedLoginService {
    // Reset any session override and pin the writer in the same round trip.
    async fn lifecycle_time(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    ) -> Result<i64, RefreshFencedSourceError> {
        let now = self
            .authority
            .verified_time(tx)
            .await
            .map_err(|_| RefreshFencedSourceError::Unknown)?;
        let local = i64::try_from(jsonwebtoken::get_current_timestamp())
            .map_err(|_| RefreshFencedSourceError::Unknown)?;
        (now.abs_diff(local) <= 30)
            .then_some(now)
            .ok_or(RefreshFencedSourceError::Unknown)
    }

    pub(super) async fn stage_lifecycle_fence_prepare(
        &self,
        mut guard: LockedUnaffectedSessionWriter<'_, '_>,
        state: LockedLifecycleFenceState,
        authorities: RefreshFencePrepareAuthorities<'_>,
        request: LifecycleFencePrepareRequest<'_>,
    ) -> Result<UncommittedRefreshFencePrepare, RefreshFencePrepareError> {
        if request.operation_id.as_bytes() == &[0; 16]
            || request.material.operation_id() != request.operation_id
            || request.material.database_fingerprint() != &self.authority.fingerprint()
            || !authorities.verifier.matches_membership(&state.membership)
            || !authorities
                .verifier
                .matches_identity_key(&authorities.signer.verification_key())
            || !lifecycle_times_valid(request.observed_at, request.checked_at, request.valid_until)
        {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let session_id = request.material.session_id();
        let family_id = request.material.family_id();
        let plan_digest = request
            .material
            .digest()
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
        let mut scopes = request
            .material
            .scopes()
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
        scopes.sort_by_key(|scope| (scope.kind(), scope.id()));
        scopes.dedup();
        let credential_scope = request
            .material
            .credential_id()
            .map(|credential| (credential, "CREDENTIAL"));
        let scope_count = scopes.len() + usize::from(credential_scope.is_some());
        if scope_count == 0 || scope_count > 1025 {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let scope_count =
            u16::try_from(scope_count).map_err(|_| UnifiedLoginError::InvalidInput)?;
        tokio::time::timeout(self.timeout, async {
            let tx = guard.transaction();
            let now = self.lifecycle_time(tx).await.map_err(|_|UnifiedLoginError::Unknown)?;
            if now < request.checked_at
                || now >= request.valid_until
                || self
                    .revoked
                    .contains(request.material.session_id())
            {
                return Err(UnifiedLoginError::InvalidCredentials.into());
            }
            let plan_signature = authorities
                .signer
                .key
                .sign(&session_fence_plan_signature_message(&request.material).map_err(|_| UnifiedLoginError::Unknown)?)
                .to_bytes();
            let signed_plan = SignedSessionFencePlan {
                material: request.material,
                signature: plan_signature,
            };
            let admission_material = SessionFenceAdmissionMaterial {
                operation_id: request.operation_id,
                plan_digest,
                request_digest: request.request_digest,
                source_facts_digest: request.source_digest,
                observed_at: request.observed_at,
                issued_at: now,
                valid_until: request.valid_until,
            };
            let admission_signature = authorities
                .signer
                .key
                .sign(
                    &admission_material
                        .signature_message(&signed_plan.material)
                        .map_err(|_| UnifiedLoginError::Unknown)?,
                )
                .to_bytes();
            let signed_admission = SignedSessionFenceAdmission {
                material: admission_material,
                signature: admission_signature,
            };
            authorities
                .verifier
                .verify_admission(&signed_plan, &signed_admission)
                .map_err(|_| UnifiedLoginError::Unknown)?;
            let notice = UnifiedSessionBarrierNotice::new(
                &signed_plan.material,
                &state.membership,
                state.cluster_revision.get(),
                SessionBarrierNoticePhase::Prepare,
                1,
                request.context,
                now,
            )
            .map_err(|_| UnifiedLoginError::Unknown)?;
            let wire = notice.encode().map_err(|_| UnifiedLoginError::Unknown)?;
            let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
            let plan_wire = signed_plan.encode().map_err(|_| UnifiedLoginError::Unknown)?;
            let admission_wire = signed_admission
                .encode(&signed_plan.material)
                .map_err(|_| UnifiedLoginError::Unknown)?;
            let updated = sqlx::query(
                "UPDATE unified_auth_sf_cluster_state SET barrier_count=barrier_count+1,revision=revision+1 \
                 WHERE cluster_id=? AND barrier_count=? AND revision=? AND barrier_count<4096",
            )
            .bind(state.membership.cluster_id().as_bytes().as_slice())
            .bind(state.active_count)
            .bind(state.session_revision.get())
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
            if updated.rows_affected() != 1 {
                return Err(UnifiedLoginError::Unknown.into());
            }
            sqlx::query(
                "INSERT INTO unified_auth_sf_barrier (operation_id,cluster_id,plan_digest,signed_plan,signed_admission,request_digest, \
                 membership_generation,membership_digest,cluster_revision,expected_nodes,scope_count,barrier_state, \
                 transition_generation,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'PREPARING',1,?,?)",
            )
            .bind(request.operation_id.as_bytes().as_slice())
            .bind(state.membership.cluster_id().as_bytes().as_slice())
            .bind(plan_digest.as_slice())
            .bind(&plan_wire)
            .bind(&admission_wire)
            .bind(request.request_digest.as_slice())
            .bind(state.membership.generation().get())
            .bind(state.membership.digest().as_slice())
            .bind(state.cluster_revision.get())
            .bind(state.membership.members().len() as u16)
            .bind(scope_count)
            .bind(now)
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
            let mut rows = Vec::with_capacity(usize::from(scope_count));
            for scope in scopes {
                let (kind, family) = match scope.kind() {
                    SessionFenceScopeKind::Session => ("SESSION", Some(family_id)),
                    SessionFenceScopeKind::SessionFamily => ("FAMILY", None),
                    SessionFenceScopeKind::PrincipalSessions => {
                        return Err(UnifiedLoginError::InvalidInput.into())
                    }
                };
                rows.push((kind, scope.id(), family));
            }
            if let Some((credential, kind)) = credential_scope {
                rows.push((kind, credential, None));
            }
            let mut insert = sqlx::QueryBuilder::<sqlx::MySql>::new(
                "INSERT INTO unified_auth_sf_scope (operation_id,scope_ordinal,scope_kind,aggregate_id,session_family_id) ");
            insert.push_values((0..scope_count).zip(rows), |mut row,(ordinal,(kind,id,family))| {
                row.push_bind(request.operation_id.as_bytes().as_slice())
                    .push_bind(ordinal).push_bind(kind).push_bind(id.as_bytes().to_vec())
                    .push_bind(family.map(|value| value.as_bytes().to_vec()));
            });
            if insert.build().execute(&mut **tx).await.map_err(unknown)?.rows_affected() != u64::from(scope_count) {
                return Err(UnifiedLoginError::Unknown.into());
            }
            let members = state.membership.members();
            if members.is_empty() { return Err(UnifiedLoginError::Unknown.into()); }
            let mut insert = sqlx::QueryBuilder::<sqlx::MySql>::new(
                "INSERT INTO unified_auth_sf_participant (cluster_id,operation_id,node_id,participant_state,row_generation,updated_at) ");
            insert.push_values(members, |mut row, member| {
                row.push_bind(state.membership.cluster_id().as_bytes().to_vec())
                    .push_bind(request.operation_id.as_bytes().as_slice())
                    .push_bind(member.node_id().as_bytes().to_vec())
                    .push("'WAITING'").push("1").push_bind(now);
            });
            if insert.build().execute(&mut **tx).await.map_err(unknown)?.rows_affected() != members.len() as u64 {
                return Err(UnifiedLoginError::Unknown.into());
            }
            sqlx::query(
                "INSERT INTO unified_auth_sf_outbox (message_id,operation_id,transition_generation,notice_kind,wire_bytes,wire_sha256, \
                 delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,created_at,delivered_at) \
                 VALUES (?,?,1,'PREPARE',?,?,'PENDING',NULL,NULL,0,NULL,0,?,NULL)",
            )
            .bind(notice.message_id().as_bytes().as_slice())
            .bind(request.operation_id.as_bytes().as_slice())
            .bind(&wire)
            .bind(wire_digest.as_slice())
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
            let final_time = database_time(tx).await?;
            if final_time < now
                || final_time >= request.valid_until
                || self.revoked.contains(session_id)
            {
                return Err(UnifiedLoginError::InvalidCredentials.into());
            }
            self.authority
                .verify_in_tx(tx)
                .await
                .map_err(unknown)?;
            Ok(UncommittedRefreshFencePrepare::new(
                signed_plan,
                signed_admission,
                notice.message_id(),
                wire_digest,
            ))
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown.into()))
    }

    /// Prepare one authenticated card switch without mutating source tokens.
    /// The caller must wait for every node's FENCED receipt before committing
    /// the actual switch; this receipt alone is never authorization to commit.
    pub async fn prepare_switch_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        operation: AuthorizationId,
        refresh_token: &str,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &SessionFenceContext,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        use RefreshFencePrepareError as Error;
        if operation.as_bytes() == &[0; 16]
            || [target_card, target_tenant]
                .into_iter()
                .any(|value| value.as_bytes() == &[0; 16])
        {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        if self.revoked.contains(refresh.claims().session_id) {
            return Err(UnifiedLoginError::InvalidCredentials.into());
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(unknown)?;
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = async {
            let now = self.lifecycle_time(&mut tx).await.map_err(|_| UnifiedLoginError::Unknown)?;
            let operation_key = sqlx::query(
                "SELECT operation_id FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE",
            )
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?;
            if operation_key.is_some() {
                return Err(Error::Login(UnifiedLoginError::Conflict));
            }
            let locked = LockedSessionSwitchCandidate::lock_for_card(
                &mut tx,
                &refresh,
                target_card,
                target_tenant,
                now,
                self.timeout,
            )
            .await
            .map_err(super::switch::switch_error)?;
            let credential = locked.credential_id();
            let candidate = locked
                .source()
                .prepare_locked_switch_candidate(locked.target(), operation, id(), id(), now)
                .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
            let material = SessionFenceMaterial::prepare(
                operation,
                self.authority.fingerprint(),
                SessionFenceKind::CardSwitch,
                candidate.source_identity.user_id,
                candidate.source_identity.identity_card_id,
                candidate.next_session.session_id,
                candidate.next_session.family_id,
                candidate.source_identity.user_card_id,
                candidate.source_identity.tenant_id,
                candidate.target_identity.user_card_id,
                candidate.target_identity.tenant_id,
                candidate.previous_session_version,
                candidate.next_session.generation,
                candidate.previous_session_epoch,
                candidate.next_session.epoch,
                None,
                None,
                None,
                vec![],
            )
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
            let scopes = SessionWriterScopeSet::for_session(
                candidate.next_session.session_id,
                candidate.next_session.family_id,
                credential,
            )
            .map_err(|_| UnifiedLoginError::Unknown)?;
            let source_digest = candidate.source_session_facts_hash;
            let valid_until = candidate.source_valid_until;
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                self.timeout,
            )
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
            if combined
                .governance()
                .iter()
                .any(|item| {
                    item.plan().scopes().items().iter().any(|scope| {
                        matches!(scope, FenceScope::Card { tenant, card } if *tenant == target_tenant && *card == target_card)
                    })
                })
            {
                return Err(Error::Pending);
            }
            let lifecycle_state = LockedLifecycleFenceState {
                membership: authorities.recovery.membership.clone(),
                cluster_revision: combined.sessions().state().membership().cluster_revision(),
                session_revision: combined.sessions().state().session_revision(),
                active_count: combined.sessions().state().active_barriers(),
            };
            let guard = lock_unaffected_session_writer(
                combined.into_session_snapshot(),
                &self.authority,
                &scopes,
                self.timeout,
            )
            .await
            .map_err(|error| match error {
                SessionWriterGuardError::Blocked => Error::Pending,
                _ => Error::Login(UnifiedLoginError::Unknown),
            })?;
            self.stage_lifecycle_fence_prepare(
                guard,
                lifecycle_state,
                RefreshFencePrepareAuthorities {
                    verifier: authorities.recovery.session_fence,
                    signer: authorities.signer,
                },
                LifecycleFencePrepareRequest {
                    operation_id: operation,
                    material,
                    source_digest,
                    request_digest,
                    context,
                    checked_at: now,
                    observed_at: now,
                    valid_until,
                },
            )
            .await
        }
        .await;
        let staged = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        let expected_plan = staged.signed_plan().clone();
        let expected_admission = staged.signed_admission().clone();
        let expected_message = staged.message_id();
        let expected_wire = *staged.wire_digest();
        let commit_result = tx.commit().await;
        if commit_result.is_ok() {
            connection.release();
        } else {
            drop(connection);
        }
        let receipt = self
            .reconcile_lifecycle_fence_prepare(
                authorities.recovery,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token,
                },
                context,
            )
            .await
            .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
        if receipt.signed_plan() != &expected_plan
            || receipt.signed_admission() != &expected_admission
            || receipt.notice().message_id() != expected_message
            || receipt.wire_digest() != &expected_wire
        {
            return Err(Error::Login(UnifiedLoginError::Unknown));
        }
        let _ = commit_result;
        Ok(receipt)
    }
    /// Prepare one authenticated logout of the exact session and family. No
    /// token state changes here; source commit waits for all FENCED receipts.
    pub async fn prepare_logout_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        use RefreshFencePrepareError as Error;
        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let claims = refresh.claims();
        if self.revoked.contains(claims.session_id) {
            return Err(UnifiedLoginError::InvalidCredentials.into());
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = async {
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(unknown)?;
            let now = database_time(&mut tx).await?;
            let operation_key = sqlx::query(
                "SELECT operation_id FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE",
            )
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?;
            if operation_key.is_some() {
                return Err(Error::Login(UnifiedLoginError::Conflict));
            }
            let family = sqlx::query(
                "SELECT LEFT(user_id,17) AS user_id,LEFT(family_state,17) AS family_state,expires_at FROM unified_auth_session_family WHERE family_id=? FOR UPDATE",
            )
            .bind(claims.family_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            let session = sqlx::query(
                "SELECT LEFT(user_id,17) AS user_id,LEFT(family_id,17) AS family_id,LEFT(session_state,17) AS session_state,session_version,session_epoch,expires_at,identity_card_id,user_card_id,tenant_id,credential_id,credential_generation FROM unified_auth_session WHERE session_id=? FOR UPDATE",
            )
            .bind(claims.session_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || decode_id(session.try_get("family_id").map_err(unknown)?)?
                    != claims.family_id
            {
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let identity_card =
                decode_id(session.try_get("identity_card_id").map_err(unknown)?)?;
            let user_card = decode_id(session.try_get("user_card_id").map_err(unknown)?)?;
            let tenant = decode_id(session.try_get("tenant_id").map_err(unknown)?)?;
            let credential =
                decode_id(session.try_get("credential_id").map_err(unknown)?)?;
            let credential_generation =
                decode_generation(session.try_get("credential_generation").map_err(unknown)?)?;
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
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let token = sqlx::query(
                "SELECT LEFT(token_digest,33) AS token_digest,LEFT(token_state,17) AS token_state,expires_at FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? FOR UPDATE",
            )
            .bind(claims.token_id.as_bytes().as_slice())
            .bind(claims.session_id.as_bytes().as_slice())
            .bind(claims.family_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            let token_state: Vec<u8> = token.try_get("token_state").map_err(unknown)?;
            let token_digest: Vec<u8> = token.try_get("token_digest").map_err(unknown)?;
            let token_expires: i64 = token.try_get("expires_at").map_err(unknown)?;
            if token_state != b"ACTIVE"
                || token_expires <= now
                || !astral_common::middleware::constant_time_eq(
                    &token_digest,
                    refresh.token_digest(),
                )
            {
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let mut source = Sha256::new();
            source.update(b"astrallight/unified-identity/logout-fence-source/1\0");
            for value in [
                claims.user_id.as_bytes(),
                identity_card.as_bytes(),
                claims.session_id.as_bytes(),
                claims.family_id.as_bytes(),
                user_card.as_bytes(),
                tenant.as_bytes(),
                credential.as_bytes(),
                claims.token_id.as_bytes(),
                token_digest.as_slice(),
            ] {
                source.update(value);
            }
            source.update(credential_generation.get().to_be_bytes());
            source.update(version.to_be_bytes());
            source.update(epoch.to_be_bytes());
            let source_digest: [u8; 32] = source.finalize().into();
            let valid_until = session_expires.min(family_expires).min(token_expires);
            let material = SessionFenceMaterial::prepare(
                operation,
                self.authority.fingerprint(),
                SessionFenceKind::Logout,
                claims.user_id,
                identity_card,
                claims.session_id,
                claims.family_id,
                user_card,
                tenant,
                user_card,
                tenant,
                claims.session_version,
                next(claims.session_version.get())?,
                claims.session_epoch,
                next(claims.session_epoch.get())?,
                None,
                None,
                None,
                vec![],
            )
            .map_err(|_| Error::Login(UnifiedLoginError::InvalidInput))?;
            let scopes = SessionWriterScopeSet::for_logout(
                claims.session_id,
                claims.family_id,
                credential,
            )
            .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                self.timeout,
            )
            .await
            .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
            let lifecycle_state = LockedLifecycleFenceState {
                membership: authorities.recovery.membership.clone(),
                cluster_revision: combined.sessions().state().membership().cluster_revision(),
                session_revision: combined.sessions().state().session_revision(),
                active_count: combined.sessions().state().active_barriers(),
            };
            let guard = lock_unaffected_session_writer(
                combined.into_session_snapshot(),
                &self.authority,
                &scopes,
                self.timeout,
            )
            .await
            .map_err(|error| match error {
                SessionWriterGuardError::Blocked => Error::Pending,
                _ => Error::Login(UnifiedLoginError::Unknown),
            })?;
            self.stage_lifecycle_fence_prepare(
                guard,
                lifecycle_state,
                RefreshFencePrepareAuthorities {
                    verifier: authorities.recovery.session_fence,
                    signer: authorities.signer,
                },
                LifecycleFencePrepareRequest {
                    operation_id: operation,
                    material,
                    source_digest,
                    request_digest,
                    context,
                    checked_at: now,
                    observed_at: now,
                    valid_until,
                },
            )
            .await
        }
        .await;
        self.finish_lifecycle_prepare(
            tx,
            authorities.recovery,
            operation,
            refresh_token,
            context,
            staged,
        )
        .await
    }

    /// Poll durable per-node receipts without acquiring source rows. Every
    /// receipt is signature-checked from the complete participant set.
    pub async fn wait_lifecycle_fenced(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        prepare: &RefreshFencePrepareReceipt,
        timeout: Duration,
    ) -> Result<Vec<SessionFencedAckReceipt>, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        let operation = prepare.signed_plan().material.operation_id();
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Conflict);
        }
        let started = std::time::Instant::now();
        if let Some(control) = astral_generation::request_control() {
            control
                .cluster()
                .wait(timeout, |b| {
                    b.receipt(operation)
                        .is_some_and(|r| r.barrier_position().is_some())
                })
                .await
                .map_err(|_| Error::Unknown)?;
        }
        loop {
            let remaining = timeout
                .checked_sub(started.elapsed())
                .filter(|value| !value.is_zero())
                .ok_or(Error::Unknown)?;
            // A nonlocking hint only schedules the expensive verification.
            // Polling the exclusive snapshot while nodes are persisting
            // their receipts would serialize them behind this waiter.
            let count: i64 = if astral_generation::request_control().is_some() {
                authorities.membership.members().len() as i64
            } else {
                tokio::time::timeout(remaining, sqlx::query_scalar(
                "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? AND participant_state='FENCED'"
            ).bind(authorities.membership.cluster_id().as_bytes().as_slice())
            .bind(operation.as_bytes().as_slice()).fetch_one(&self.pool))
            .await.map_err(|_|Error::Unknown)?.map_err(|_|Error::Unknown)?
            };
            let remaining = timeout
                .checked_sub(started.elapsed())
                .filter(|v| !v.is_zero())
                .ok_or(Error::Unknown)?;
            if count != authorities.membership.members().len() as i64 {
                tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
                continue;
            }
            let receipts = tokio::time::timeout(
                remaining,
                session_fenced_receipts_from_store(
                    &self.pool,
                    &self.authority,
                    authorities.membership,
                    authorities.session_fence,
                    operation,
                    remaining,
                ),
            )
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?;
            if receipts.len() == authorities.membership.members().len() {
                return Ok(receipts);
            }
            if started.elapsed() >= timeout {
                return Err(Error::Pending);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Commit a card switch only while every pinned member's signed FENCED
    /// receipt remains current; source mutation and COMMITTED transition are
    /// staged in the same transaction and independently reverified.
    pub async fn commit_switch_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        request: SwitchFenceCommitRequest<'_>,
        timeout: Duration,
    ) -> Result<crate::auth::unified::IssuedUnifiedSession, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        let SwitchFenceCommitRequest {
            prepare,
            refresh_token,
            target_card,
            target_tenant,
            context,
            node_receipts,
        } = request;
        let plan = prepare.signed_plan();
        let operation = plan.material.operation_id();
        if plan.material.kind() != SessionFenceKind::CardSwitch
            || plan.material.target_user_card_id() != target_card
            || plan.material.target_tenant_id() != target_tenant
            || node_receipts.len() != authorities.recovery.membership.members().len()
        {
            return Err(Error::Conflict);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| Error::Conflict)?;
        let durable_context = prepare.notice().context().map_err(|_| Error::Conflict)?;
        if durable_context != *context {
            return Err(Error::Conflict);
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        if prepare.signed_admission().material.request_digest != request_digest
            || self.revoked.contains(plan.material.session_id())
        {
            return Err(Error::Conflict);
        }
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let issued = async {
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let session_revision = combined.sessions().state().session_revision();
            let active_count = combined.sessions().state().active_barriers();
            let mut all = lock_all_session_fenced(
                combined.into_session_snapshot(),
                &self.authority,
                authorities.recovery.session_fence,
                operation,
                &request_digest,
                node_receipts,
                timeout,
            )
            .await
            .map_err(|error| match error {
                AllSessionFencedError::Pending => Error::Pending,
                AllSessionFencedError::Invalid | AllSessionFencedError::Conflict => Error::Conflict,
                AllSessionFencedError::Unknown => Error::Unknown,
            })?;
            if all.plan() != plan || all.admission() != prepare.signed_admission() {
                return Err(Error::Conflict);
            }
            let (rotation, access, refresh_issued) = self
                .stage_switch(
                    all.transaction(),
                    operation,
                    &refresh,
                    target_card,
                    target_tenant,
                    context,
                )
                .await
                .map_err(|error| match error {
                    UnifiedLoginError::Conflict | UnifiedLoginError::InvalidCredentials => {
                        Error::Conflict
                    }
                    _ => Error::Unknown,
                })?;
            let final_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_barrier SET barrier_state='COMMITTED',transition_generation=2,updated_at=? \
                 WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? \
                 AND barrier_state IN ('PREPARING','FENCED') AND transition_generation=1",
            )
            .bind(final_time)
            .bind(operation.as_bytes().as_slice())
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(plan.material.digest().map_err(|_| Error::Unknown)?.as_slice())
            .bind(request_digest.as_slice())
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?",
            )
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(session_revision.get())
            .bind(active_count)
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            self.publish_committed_lifecycle(
                &mut all,
                authorities.recovery.membership,
                prepare,
                context,
                session_revision,
                active_count,
            )
            .await?;
            let commit_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if commit_time < final_time
                || commit_time >= prepare.signed_admission().material.valid_until
                || self.revoked.contains(plan.material.session_id())
            {
                return Err(Error::Unknown);
            }
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| Error::Conflict)?;
            self.authority
                .verify_in_tx(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if let Some(control)=astral_generation::request_control(){
                control.check_write(operation).map_err(|_|Error::Unknown)?;
            }
            // A cancelled readback still wakes the local outbox owner.
            // On success complete_lifecycle signals the entire membership.
            let wake = super::CommitWake::new(&self.relay_ready);
            self.commit_rotation(tx).await.map_err(|_| Error::Unknown)?;
            self.verify_switch(&rotation, context)
                .await
                .map_err(|error| match error {
                    UnifiedLoginError::Conflict | UnifiedLoginError::InvalidCredentials => {
                        Error::Conflict
                    }
                    _ => Error::Unknown,
                })?;
            if astral_generation::request_control().is_some() {
                wake.disarm();
            }
            Ok(crate::auth::unified::IssuedUnifiedSession {
                issuance:None,
                identity: rotation.identity,
                access,
                refresh: refresh_issued,
            })
        }
        .await;
        issued
    }

    /// Commit an authenticated logout while every member remains FENCED.
    /// Token, session, family, source record, COMMITTED transition and cluster
    /// revision advance in one transaction before independent source reproof.
    pub async fn commit_logout_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        request: LogoutFenceCommitRequest<'_>,
        timeout: Duration,
    ) -> Result<(), RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        let LogoutFenceCommitRequest {
            prepare,
            refresh_token,
            context,
            node_receipts,
        } = request;
        let plan = prepare.signed_plan();
        let operation = plan.material.operation_id();
        if plan.material.kind() != SessionFenceKind::Logout
            || node_receipts.len() != authorities.recovery.membership.members().len()
        {
            return Err(Error::Conflict);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| Error::Conflict)?;
        let durable_context = prepare.notice().context().map_err(|_| Error::Conflict)?;
        if durable_context != *context {
            return Err(Error::Conflict);
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        if prepare.signed_admission().material.request_digest != request_digest
            || self.revoked.contains(plan.material.session_id())
        {
            return Err(Error::Conflict);
        }
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let result = async {
            // Stage only in this transaction. Acquire source locks before
            // cluster locks, as in refresh. No effect can commit unless the
            // exact plan, admission and every signed receipt still match.
            self.stage_logout(
                &mut tx,
                operation,
                &refresh,
                context,
            )
            .await
            .map_err(|error| match error {
                UnifiedLoginError::Conflict | UnifiedLoginError::InvalidCredentials => Error::Conflict,
                _ => Error::Unknown,
            })?;
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let session_revision = combined.sessions().state().session_revision();
            let active_count = combined.sessions().state().active_barriers();
            let mut all = lock_all_session_fenced(
                combined.into_session_snapshot(),
                &self.authority,
                authorities.recovery.session_fence,
                operation,
                &request_digest,
                node_receipts,
                timeout,
            )
            .await
            .map_err(|error| match error {
                AllSessionFencedError::Pending => Error::Pending,
                AllSessionFencedError::Invalid | AllSessionFencedError::Conflict => Error::Conflict,
                AllSessionFencedError::Unknown => Error::Unknown,
            })?;
            if all.plan() != plan || all.admission() != prepare.signed_admission() {
                return Err(Error::Conflict);
            }
            let final_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_barrier SET barrier_state='COMMITTED',transition_generation=2,updated_at=? \
                 WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? \
                 AND barrier_state IN ('PREPARING','FENCED') AND transition_generation=1",
            )
            .bind(final_time)
            .bind(operation.as_bytes().as_slice())
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(plan.material.digest().map_err(|_| Error::Unknown)?.as_slice())
            .bind(request_digest.as_slice())
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?",
            )
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(session_revision.get())
            .bind(active_count)
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            self.publish_committed_lifecycle(
                &mut all,
                authorities.recovery.membership,
                prepare,
                context,
                session_revision,
                active_count,
            )
            .await?;
            let commit_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if commit_time < final_time
                || commit_time >= prepare.signed_admission().material.valid_until
                || self.revoked.contains(plan.material.session_id())
            {
                return Err(Error::Unknown);
            }
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| Error::Conflict)?;
            self.authority
                .verify_in_tx(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if let Some(control)=astral_generation::request_control(){
                control.check_write(operation).map_err(|_|Error::Unknown)?;
            }
            self.commit_rotation(tx).await.map_err(|_| Error::Unknown)?;
            self.verify_logout(operation, &refresh, context)
                .await
                .map_err(|error| match error {
                    UnifiedLoginError::Conflict | UnifiedLoginError::InvalidCredentials => Error::Conflict,
                    _ => Error::Unknown,
                })
        }
        .await;
        result
    }

    /// Commit credential revocation under the complete signed FENCED set.
    /// The source writer independently checks the actor, credential CAS and
    /// every session/family/token side effect before COMMIT is accepted.
    pub async fn commit_credential_revoke_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        request: CredentialRevokeFenceCommitRequest<'_>,
        timeout: Duration,
    ) -> Result<(), RefreshFencedSourceError> {
        self.commit_family_fence(authorities, request, timeout, None)
            .await
    }

    pub(super) async fn commit_family_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        request: CredentialRevokeFenceCommitRequest<'_>,
        timeout: Duration,
        change: Option<&super::factor_change::FactorChange>,
    ) -> Result<(), RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        let CredentialRevokeFenceCommitRequest {
            prepare,
            refresh_token,
            context,
            node_receipts,
        } = request;
        let plan = prepare.signed_plan();
        let operation = plan.material.operation_id();
        if plan.material.kind()
            != (if change.is_some() {
                SessionFenceKind::UserFactorChange
            } else {
                SessionFenceKind::CredentialRevoke
            })
            || node_receipts.len() != authorities.recovery.membership.members().len()
        {
            return Err(Error::Conflict);
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| Error::Conflict)?;
        let durable_context = prepare.notice().context().map_err(|_| Error::Conflict)?;
        if durable_context != *context {
            return Err(Error::Conflict);
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        if prepare.signed_admission().material.request_digest != request_digest
            || self.revoked.contains(plan.material.session_id())
        {
            return Err(Error::Conflict);
        }
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let result = async {
            // Stage only in this transaction. Acquire source locks before
            // cluster locks, as in refresh. No effect can commit unless the
            // exact plan, admission and every signed receipt still match.
            // A login may have added another family while remote nodes were draining.
            // Pin the credential and its complete dependency set before revocation.
            let credential = plan.material.credential_id().ok_or(Error::Conflict)?;
            let generation: u64 = sqlx::query_scalar(
                "SELECT generation FROM unified_auth_credential WHERE credential_id=? AND user_id=? AND credential_state='ACTIVE' FOR UPDATE",
            ).bind(credential.as_bytes().as_slice()).bind(plan.material.user_id().as_bytes().as_slice())
                .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
            if let Some(c)=change {
                c.lock_credentials(&mut tx,&plan.material).await?;
            }
            let families: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT family_id FROM unified_auth_session WHERE (credential_id=? OR ?=1) AND user_id=? ORDER BY family_id LIMIT 1025 FOR UPDATE",
            ).bind(credential.as_bytes().as_slice()).bind(change.is_some()).bind(plan.material.user_id().as_bytes().as_slice()).fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
            if generation != plan.material.previous_credential_generation().ok_or(Error::Conflict)?.get()
                || !families.iter().map(Vec::as_slice).eq(plan.material.affected_families().iter().map(|id| id.as_bytes().as_slice())) {
                return Err(Error::Conflict);
            }
            if let Some(c)=change {
                c.stage(self,&mut tx,&plan.material).await?;
            }else{
            let mutated = self
                .stage_credential_revocation(
                    &mut tx,
                    operation,
                    &refresh,
                    context,
                )
                .await
                .map_err(|error| match error {
                    UnifiedLoginError::Conflict | UnifiedLoginError::InvalidCredentials => Error::Conflict,
                    _ => Error::Unknown,
                })?;
            if !mutated {
                return Err(Error::Conflict);
            }
            }
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let session_revision = combined.sessions().state().session_revision();
            let active_count = combined.sessions().state().active_barriers();
            let mut all = lock_all_session_fenced(
                combined.into_session_snapshot(),
                &self.authority,
                authorities.recovery.session_fence,
                operation,
                &request_digest,
                node_receipts,
                timeout,
            )
            .await
            .map_err(|error| match error {
                AllSessionFencedError::Pending => Error::Pending,
                AllSessionFencedError::Invalid | AllSessionFencedError::Conflict => Error::Conflict,
                AllSessionFencedError::Unknown => Error::Unknown,
            })?;
            if all.plan() != plan || all.admission() != prepare.signed_admission() {
                return Err(Error::Conflict);
            }
            let final_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_barrier SET barrier_state='COMMITTED',transition_generation=2,updated_at=? \
                 WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? \
                 AND barrier_state IN ('PREPARING','FENCED') AND transition_generation=1",
            )
            .bind(final_time)
            .bind(operation.as_bytes().as_slice())
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(plan.material.digest().map_err(|_| Error::Unknown)?.as_slice())
            .bind(request_digest.as_slice())
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            let changed = sqlx::query(
                "UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?",
            )
            .bind(authorities.recovery.membership.cluster_id().as_bytes().as_slice())
            .bind(session_revision.get())
            .bind(active_count)
            .execute({
                let tx = all.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            self.publish_committed_lifecycle(
                &mut all,
                authorities.recovery.membership,
                prepare,
                context,
                session_revision,
                active_count,
            )
            .await?;
            let commit_time = self.lifecycle_time(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if commit_time < final_time
                || commit_time >= prepare.signed_admission().material.valid_until
                || self.revoked.contains(plan.material.session_id())
            {
                return Err(Error::Unknown);
            }
            self.refresh_verifier
                .verify(refresh_token)
                .map_err(|_| Error::Conflict)?;
            self.authority
                .verify_in_tx(all.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if let Some(c)=change{
                if !c.current(){return Err(Error::Conflict);}
                if let Some(control)=astral_generation::request_control(){
                    control.check_write(operation).map_err(|_|Error::Unknown)?;
                }
                let _commit=self.commit_credential(tx).await;
                return c.reconcile(self).await;
            }
            if let Some(control)=astral_generation::request_control(){
                control.check_write(operation).map_err(|_|Error::Unknown)?;
            }
            self.commit_credential(tx).await.map_err(|_| Error::Unknown)?;
            if self
                .verify_existing_credential_revocation(operation, &refresh)
                .await
                .map_err(|_| Error::Unknown)?
            {
                Ok(())
            } else {
                Err(Error::Unknown)
            }
        }
        .await;
        result
    }

    async fn publish_committed_lifecycle(
        &self,
        all: &mut astral_db::unified_session_barrier::LockedAllSessionFenced<'_, '_>,
        membership: &FenceMembership,
        prepare: &RefreshFencePrepareReceipt,
        context: &SessionFenceContext,
        session_revision: NonZeroU64,
        active_count: u32,
    ) -> Result<LifecyclePublishedNotice, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        let plan = prepare.signed_plan();
        let operation = plan.material.operation_id();
        let plan_digest = plan.material.digest().map_err(|_| Error::Unknown)?;
        if session_revision.get() >= u64::MAX - 2 || active_count == 0 {
            return Err(Error::Unknown);
        }
        let now = self
            .lifecycle_time(all.transaction())
            .await
            .map_err(|_| Error::Unknown)?;
        let notice = UnifiedSessionBarrierNotice::new(
            &plan.material,
            membership,
            prepare.notice().payload().cluster_revision,
            SessionBarrierNoticePhase::Published,
            3,
            context,
            now,
        )
        .map_err(|_| Error::Unknown)?;
        let wire = notice.encode().map_err(|_| Error::Unknown)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        let changed = sqlx::query(
            "UPDATE unified_auth_sf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=? \
             WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? \
             AND barrier_state='COMMITTED' AND transition_generation=2",
        )
        .bind(now)
        .bind(operation.as_bytes().as_slice())
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(plan_digest.as_slice())
        .bind(prepare.signed_admission().material.request_digest.as_slice())
        .execute({
            let tx = all.transaction();
            &mut **tx
        })
        .await
        .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        let changed = sqlx::query(
            "UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?",
        )
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(session_revision.get().checked_add(1).ok_or(Error::Unknown)?)
        .bind(active_count)
        .execute({
            let tx = all.transaction();
            &mut **tx
        })
        .await
        .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        sqlx::query(
            "INSERT INTO unified_auth_sf_outbox (message_id,operation_id,transition_generation,notice_kind,wire_bytes,wire_sha256, \
             delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,created_at,delivered_at) \
             VALUES (?,?,3,'PUBLISHED',?,?,'PENDING',NULL,NULL,0,NULL,0,?,NULL)",
        )
        .bind(notice.message_id().as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(&wire)
        .bind(wire_digest.as_slice())
        .bind(now)
        .execute({
            let tx = all.transaction();
            &mut **tx
        })
        .await
        .map_err(|_| Error::Unknown)?;
        let final_time = self
            .lifecycle_time(all.transaction())
            .await
            .map_err(|_| Error::Unknown)?;
        if final_time < now {
            return Err(Error::Unknown);
        }
        Ok(LifecyclePublishedNotice {
            message_id: notice.message_id(),
            wire_digest,
            recorded_at: now,
        })
    }

    async fn finish_lifecycle_prepare(
        &self,
        tx: sqlx::Transaction<'_, sqlx::MySql>,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
        staged: Result<UncommittedRefreshFencePrepare, RefreshFencePrepareError>,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        use RefreshFencePrepareError as Error;
        let staged = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        let expected_plan = staged.signed_plan().clone();
        let expected_admission = staged.signed_admission().clone();
        let expected_message = staged.message_id();
        let expected_wire = *staged.wire_digest();
        let commit_result = tx.commit().await;
        let receipt = self
            .reconcile_lifecycle_fence_prepare(
                authorities,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token,
                },
                context,
            )
            .await
            .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
        if receipt.signed_plan() != &expected_plan
            || receipt.signed_admission() != &expected_admission
            || receipt.notice().message_id() != expected_message
            || receipt.wire_digest() != &expected_wire
        {
            return Err(Error::Login(UnifiedLoginError::Unknown));
        }
        let _ = commit_result;
        Ok(receipt)
    }
    /// Prepare credential revocation with the complete locked family inventory.
    /// The inventory is signed into the plan; source mutation still waits for
    /// every node's FENCED receipt and is committed only with CAS revalidation.
    pub async fn prepare_credential_revoke_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        self.prepare_family_fence(authorities, operation, refresh_token, context, None)
            .await
    }

    pub(super) async fn prepare_family_fence(
        &self,
        authorities: RefreshFenceCoordinatorAuthorities<'_>,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &SessionFenceContext,
        change: Option<&super::factor_change::FactorChange>,
    ) -> Result<RefreshFencePrepareReceipt, RefreshFencePrepareError> {
        use RefreshFencePrepareError as Error;
        if operation.as_bytes() == &[0; 16] {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let refresh = self
            .refresh_verifier
            .verify(refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let claims = refresh.claims();
        if change.is_some_and(|c| {
            c.session != claims.session_id || c.user != claims.user_id || c.operation != operation
        }) {
            return Err(UnifiedLoginError::InvalidCredentials.into());
        }
        if self.revoked.contains(claims.session_id) {
            return Err(UnifiedLoginError::InvalidCredentials.into());
        }
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            context,
        );
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        let staged = async {
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(unknown)?;
            let now = database_time(&mut tx).await?;
            let operation_key = sqlx::query(
                "SELECT operation_id FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE",
            )
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?;
            if operation_key.is_some() {
                return Err(Error::Login(UnifiedLoginError::Conflict));
            }
            let family = sqlx::query(
                "SELECT LEFT(user_id,17) AS user_id,LEFT(family_state,17) AS family_state,expires_at FROM unified_auth_session_family WHERE family_id=? FOR UPDATE",
            )
            .bind(claims.family_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            let session = sqlx::query(
                "SELECT LEFT(user_id,17) AS user_id,LEFT(family_id,17) AS family_id,LEFT(session_state,17) AS session_state,session_version,session_epoch,expires_at,identity_card_id,user_card_id,tenant_id,credential_id,credential_generation FROM unified_auth_session WHERE session_id=? FOR UPDATE",
            )
            .bind(claims.session_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            if decode_id(family.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || decode_id(session.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || decode_id(session.try_get("family_id").map_err(unknown)?)?
                    != claims.family_id
            {
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let identity_card =
                decode_id(session.try_get("identity_card_id").map_err(unknown)?)?;
            let user_card = decode_id(session.try_get("user_card_id").map_err(unknown)?)?;
            let tenant = decode_id(session.try_get("tenant_id").map_err(unknown)?)?;
            let credential =
                decode_id(session.try_get("credential_id").map_err(unknown)?)?;
            let previous_generation =
                decode_generation(session.try_get("credential_generation").map_err(unknown)?)?;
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
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let token = sqlx::query(
                "SELECT LEFT(token_digest,33) AS token_digest,LEFT(token_state,17) AS token_state,expires_at FROM unified_auth_refresh_token WHERE token_id=? AND session_id=? AND family_id=? FOR UPDATE",
            )
            .bind(claims.token_id.as_bytes().as_slice())
            .bind(claims.session_id.as_bytes().as_slice())
            .bind(claims.family_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            let token_state: Vec<u8> = token.try_get("token_state").map_err(unknown)?;
            let token_digest: Vec<u8> = token.try_get("token_digest").map_err(unknown)?;
            let token_expires: i64 = token.try_get("expires_at").map_err(unknown)?;
            if token_state != b"ACTIVE"
                || token_expires <= now
                || !astral_common::middleware::constant_time_eq(
                    &token_digest,
                    refresh.token_digest(),
                )
            {
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let credential_row = sqlx::query(
                "SELECT LEFT(user_id,17) AS user_id,LEFT(credential_state,17) AS credential_state,generation FROM unified_auth_credential WHERE credential_id=? FOR UPDATE",
            )
            .bind(credential.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)
            .map_err(Error::Login)?;
            if decode_id(credential_row.try_get("user_id").map_err(unknown)?)? != claims.user_id
                || credential_row.try_get::<Vec<u8>, _>("credential_state").map_err(unknown)?
                    != b"ACTIVE"
                || credential_row.try_get::<u64, _>("generation").map_err(unknown)?
                    != previous_generation.get()
            {
                return Err(Error::Login(UnifiedLoginError::InvalidCredentials));
            }
            let family_rows = sqlx::query(
                "SELECT LEFT(family_id,17) AS family_id FROM unified_auth_session WHERE (credential_id=? OR ?=1) AND user_id=? ORDER BY family_id LIMIT ? FOR UPDATE",
            )
            .bind(credential.as_bytes().as_slice())
            .bind(change.is_some())
            .bind(claims.user_id.as_bytes().as_slice())
            .bind(1025_u64)
            .fetch_all(&mut *tx)
            .await
            .map_err(unknown)?;
            if family_rows.is_empty() || family_rows.len() > 1024 {
                return Err(Error::Login(UnifiedLoginError::Unknown));
            }
            let affected: Vec<_> = family_rows
                .iter()
                .map(|row| decode_id(row.try_get("family_id").map_err(unknown)?))
                .collect::<Result<_, _>>()
                .map_err(Error::Login)?;
            if affected.windows(2).any(|pair| pair[0] >= pair[1])
                || !affected.contains(&claims.family_id)
            {
                return Err(Error::Login(UnifiedLoginError::Unknown));
            }
            let next_generation = previous_generation
                .get()
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .filter(|value| value.get() < u64::MAX)
                .ok_or(Error::Login(UnifiedLoginError::Unknown))?;
            let mut source = Sha256::new();
            source.update(b"astrallight/unified-identity/credential-revoke-fence-source/1\0");
            if let Some(c)=change{source.update(b"user-factor");source.update(c.digest());}
            source.update(claims.user_id.as_bytes());
            source.update(identity_card.as_bytes());
            source.update(claims.session_id.as_bytes());
            source.update(claims.family_id.as_bytes());
            source.update(user_card.as_bytes());
            source.update(tenant.as_bytes());
            source.update(credential.as_bytes());
            source.update(claims.token_id.as_bytes());
            source.update(token_digest.as_slice());
            source.update(previous_generation.get().to_be_bytes());
            source.update(next_generation.get().to_be_bytes());
            source.update(version.to_be_bytes());
            source.update(epoch.to_be_bytes());
            source.update((affected.len() as u16).to_be_bytes());
            for family_id in &affected {
                source.update(family_id.as_bytes());
            }
            let source_digest: [u8; 32] = source.finalize().into();
            let material = SessionFenceMaterial::prepare(
                operation,
                self.authority.fingerprint(),
                if change.is_some(){SessionFenceKind::UserFactorChange}else{SessionFenceKind::CredentialRevoke},
                claims.user_id,
                identity_card,
                claims.session_id,
                claims.family_id,
                user_card,
                tenant,
                user_card,
                tenant,
                claims.session_version,
                claims.session_version,
                claims.session_epoch,
                claims.session_epoch,
                Some(credential),
                Some(previous_generation),
                Some(next_generation),
                affected.clone(),
            )
            .map_err(|_| Error::Login(UnifiedLoginError::InvalidInput))?;
            let scopes = SessionWriterScopeSet::for_credential(credential, &affected)
                .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
            let valid_until = session_expires.min(family_expires).min(token_expires);
            let combined = lock_combined_recovery_fences(
                &mut tx,
                &self.authority,
                authorities.recovery.membership,
                authorities.recovery.governance_fence,
                authorities.recovery.governance_admission,
                authorities.recovery.session_fence,
                self.timeout,
            )
            .await
            .map_err(|_| Error::Login(UnifiedLoginError::Unknown))?;
            let lifecycle_state = LockedLifecycleFenceState {
                membership: authorities.recovery.membership.clone(),
                cluster_revision: combined.sessions().state().membership().cluster_revision(),
                session_revision: combined.sessions().state().session_revision(),
                active_count: combined.sessions().state().active_barriers(),
            };
            let guard = lock_unaffected_session_writer(
                combined.into_session_snapshot(),
                &self.authority,
                &scopes,
                self.timeout,
            )
            .await
            .map_err(|error| match error {
                SessionWriterGuardError::Blocked => Error::Pending,
                _ => Error::Login(UnifiedLoginError::Unknown),
            })?;
            self.stage_lifecycle_fence_prepare(
                guard,
                lifecycle_state,
                RefreshFencePrepareAuthorities {
                    verifier: authorities.recovery.session_fence,
                    signer: authorities.signer,
                },
                LifecycleFencePrepareRequest {
                    operation_id: operation,
                    material,
                    source_digest,
                    request_digest,
                    context,
                    checked_at: now,
                    observed_at: now,
                    valid_until,
                },
            )
            .await
        }
        .await;
        self.finish_lifecycle_prepare(
            tx,
            authorities.recovery,
            operation,
            refresh_token,
            context,
            staged,
        )
        .await
    }
}

#[cfg(test)]
mod lifecycle_time_tests {
    use super::lifecycle_times_valid;

    #[test]
    fn later_check_is_valid_only_before_expiry_and_without_clock_reversal() {
        assert!(lifecycle_times_valid(100, 101, 102));
        assert!(lifecycle_times_valid(100, 100, 101));
        assert!(!lifecycle_times_valid(101, 100, 102));
        assert!(!lifecycle_times_valid(100, 102, 102));
        assert!(!lifecycle_times_valid(0, 1, 2));
    }
}
