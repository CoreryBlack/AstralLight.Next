//! Source transaction for a refresh after all pinned nodes are FENCED.
//!
//! This is an unwired staging component. The caller owns the transaction and
//! must roll back on any error or cancellation. No token is returned, and an
//! uncommitted result is neither publication nor end-to-end success.
use std::time::Duration;

use astral_db::{
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::ReservedWitnessIntent,
    unified_session_barrier::{
        lock_all_session_fenced, lock_combined_recovery_fences, AllSessionFencedError,
        SessionFencedAckReceipt,
    },
    unified_session_operation::{
        claim_session_writer_in_tx, SessionOperationClaim, SessionOperationWriter,
    },
};
use astral_types::unified_authorization::{AuthorizationId, FenceScope, SessionFenceKind};
use policy_engine::unified_request_fence::{
    LocalFenceError, LocalFenceObservation, LocalRequestFence, LocalSessionDrainEvidence,
    LocalSessionFencePlan,
};
use sqlx::{MySql, Transaction};

use super::{
    database_time,
    session_fence_prepare::refresh_fence_request_digest,
    session_fence_reconcile::{RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities},
    UnifiedLoginService,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RefreshFencedSourceError {
    #[error("the affected authorization scope is still changing")]
    Pending,
    #[error("the refresh request, plan or authority does not match")]
    Conflict,
    #[error("the fenced refresh source outcome is unknown")]
    Unknown,
}

/// Exact original PREPARE and independently reconciled node receipts.
/// The refresh token remains sensitive and must not be logged.
#[derive(Clone, Copy)]
pub struct RefreshFencedSourceRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub refresh_token: &'a str,
    pub node_receipts: &'a [SessionFencedAckReceipt],
    /// Same-owner session observation retained by this initiating request. The
    /// strict FENCED wait may exclude exactly these preflight observations;
    /// all other overlapping requests must still drain before commit.
    pub local_fence: Option<&'a LocalRequestFence>,
    pub local_drain: Option<&'a LocalSessionDrainEvidence>,
    pub owned_preflight: &'a [&'a LocalFenceObservation],
}

/// Only staged source and barrier writes. Tokens remain withheld until the
/// independent publication and all-node completion path is proven.
pub struct UncommittedFencedRefreshSource {
    operation: AuthorizationId,
    plan_digest: [u8; 32],
}

impl UncommittedFencedRefreshSource {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
}

impl UnifiedLoginService {
    pub(super) fn matches_refresh_witness(
        &self,
        prepare: &RefreshFencePrepareReceipt,
        source: &RollbackSourceWriter,
        reservation: &ReservedWitnessIntent,
    ) -> bool {
        let transition = &reservation.signed().transition;
        self.rollback_witness_pin
            == Some((*reservation.witness_fingerprint(), *reservation.root_key()))
            && source.matches_witness(&self.authority.fingerprint(), reservation.root_key())
            && transition.source_authority() == &self.authority.fingerprint()
            && transition.operation_id() == prepare.signed_plan().material.operation_id()
            && prepare.refresh_witness_mutation_digest().ok().as_ref()
                == Some(transition.mutation_digest())
            && transition.previous().keyset_commitment == transition.next().keyset_commitment
            && reservation.is_live()
    }

    /// Stage the exact fenced refresh and the independently reserved rollback
    /// transition in the same source transaction. On any error or cancellation
    /// the caller must roll back the transaction and keep all fences closed.
    /// The caller must recheck the reservation immediately before COMMIT and
    /// independently reconcile source and witness before any node can serve.
    pub async fn stage_witnessed_fenced_refresh_source(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceRequest<'_>,
        source: &RollbackSourceWriter,
        reservation: &ReservedWitnessIntent,
        timeout: Duration,
    ) -> Result<UncommittedFencedRefreshSource, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        if !self.matches_refresh_witness(request.prepare, source, reservation) {
            return Err(Error::Conflict);
        }
        let staged = self
            .stage_fenced_refresh_source(tx, authorities, request, timeout)
            .await?;
        if !reservation.is_live() {
            return Err(Error::Unknown);
        }
        source
            .stage_transition(tx, reservation.signed())
            .await
            .map_err(|_| Error::Unknown)?;
        if !reservation.is_live() {
            return Err(Error::Unknown);
        }
        Ok(staged)
    }

    /// Claim operation identity first, lock its authenticated source and
    /// identity, then lock both fence families and all signed FENCED receipts.
    /// Source mutation, existing invalidation intent and COMMITTED barrier
    /// transition are staged atomically in this same caller-owned transaction.
    /// This is not a commit or an APPLIED/publication proof.
    pub async fn stage_fenced_refresh_source(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceRequest<'_>,
        timeout: Duration,
    ) -> Result<UncommittedFencedRefreshSource, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(Error::Conflict);
        }
        let plan = request.prepare.signed_plan();
        let admission = request.prepare.signed_admission();
        let operation = plan.material.operation_id();
        if plan.material.kind() != SessionFenceKind::Refresh {
            return Err(Error::Conflict);
        }
        let context = request
            .prepare
            .notice()
            .context()
            .map_err(|_| Error::Conflict)?;
        let refresh = self
            .refresh_verifier
            .verify(request.refresh_token)
            .map_err(|_| Error::Conflict)?;
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            operation,
            &refresh,
            &context,
        );
        if admission.material.request_digest != request_digest
            || self.revoked.contains(plan.material.session_id())
        {
            return Err(Error::Conflict);
        }
        let local_commit_check = || -> Result<Option<(&LocalRequestFence, &LocalSessionDrainEvidence)>, RefreshFencedSourceError> {
            let fence = request.local_fence;
            let evidence = request.local_drain;
            match (fence, evidence) {
                (Some(fence), Some(evidence)) => {
                    if request.owned_preflight.is_empty()
                        || !request
                            .node_receipts
                            .iter()
                            .any(|receipt| receipt.evidence_digest() == evidence.digest())
                    {
                        return Err(Error::Conflict);
                    }
                    Ok(Some((fence, evidence)))
                }
                (None, None) if request.owned_preflight.is_empty() => Ok(None),
                _ => Err(Error::Conflict),
            }
        };
        let owned = local_commit_check()?;
        tokio::time::timeout(timeout, async {
            let claim = claim_session_writer_in_tx(tx, &self.authority, operation,
                refresh.claims().user_id, SessionOperationWriter::Refresh).await.map_err(|_| Error::Unknown)?;
            if claim != SessionOperationClaim::New { return Err(Error::Unknown); }
            let source = self.prelock_refresh_source(tx, &refresh).await.map_err(|_| Error::Unknown)?;
            if source.identity.user_id != plan.material.user_id()
                || source.identity.identity_card_id != plan.material.identity_card_id()
                || source.identity.user_card_id != plan.material.previous_user_card_id()
                || source.identity.tenant_id != plan.material.previous_tenant_id()
                || source.session != plan.material.session_id() || source.family != plan.material.family_id()
                || source.version != plan.material.previous_session_version()
                || source.epoch != plan.material.previous_session_epoch()
                || source.source_digest != admission.material.source_facts_digest
                || admission.material.valid_until > source.valid_until
            { return Err(Error::Conflict); }
            let combined = lock_combined_recovery_fences(tx, &self.authority, authorities.membership,
                authorities.governance_fence, authorities.governance_admission, authorities.session_fence,
                timeout).await.map_err(|_| Error::Unknown)?;
            if combined.governance().iter().any(|item| item.plan().scopes().items().iter().any(|scope| {
                matches!(scope, FenceScope::Card { tenant, card } if *tenant == source.identity.tenant_id && *card == source.identity.user_card_id)
            })) { return Err(Error::Pending); }
            let session_revision = combined.sessions().state().session_revision();
            let active_count = combined.sessions().state().active_barriers();
            if session_revision.get() >= u64::MAX - 1 { return Err(Error::Unknown); }
            if let Some((fence, evidence)) = owned {
                let local_plan = LocalSessionFencePlan::from_material(&plan.material)
                    .map_err(|_| Error::Conflict)?;
                fence
                    .recheck_session_drain_for_owned_commit(
                        evidence,
                        &local_plan,
                        request.owned_preflight,
                    )
                    .map_err(|error| match error {
                        LocalFenceError::Blocked => Error::Pending,
                        LocalFenceError::Invalid
                        | LocalFenceError::Changed
                        | LocalFenceError::Conflict => Error::Conflict,
                        LocalFenceError::Capacity | LocalFenceError::Unavailable => Error::Unknown,
                    })?;
            }
            let mut all = lock_all_session_fenced(combined.into_session_snapshot(), &self.authority,
                authorities.session_fence, operation, &request_digest, request.node_receipts, timeout)
                .await.map_err(|error| match error {
                    AllSessionFencedError::Pending => Error::Pending,
                    AllSessionFencedError::Invalid | AllSessionFencedError::Conflict => Error::Conflict,
                    AllSessionFencedError::Unknown => Error::Unknown,
                })?;
            if all.plan() != plan || all.admission() != admission { return Err(Error::Conflict); }
            let now = database_time(all.transaction()).await.map_err(|_| Error::Unknown)?;
            if now < source.checked_at || now >= all.admission_valid_until() || now >= source.valid_until {
                return Err(Error::Unknown);
            }
            let (rotation, _access, _refresh) = self.stage_refresh_after_claim(all.transaction(), operation,
                &refresh, &context, claim).await.map_err(|_| Error::Unknown)?;
            if rotation.identity != source.identity || rotation.session != source.session || rotation.family != source.family
                || rotation.credential != source.credential || rotation.credential_generation != source.credential_generation
                || rotation.version != plan.material.session_version() || rotation.epoch != plan.material.session_epoch()
            { return Err(Error::Conflict); }
            if let Some((fence, evidence)) = owned {
                let local_plan = LocalSessionFencePlan::from_material(&plan.material)
                    .map_err(|_| Error::Conflict)?;
                fence
                    .recheck_session_drain_for_owned_commit(
                        evidence,
                        &local_plan,
                        request.owned_preflight,
                    )
                    .map_err(|error| match error {
                        LocalFenceError::Blocked => Error::Pending,
                        LocalFenceError::Invalid
                        | LocalFenceError::Changed
                        | LocalFenceError::Conflict => Error::Conflict,
                        LocalFenceError::Capacity | LocalFenceError::Unavailable => Error::Unknown,
                    })?;
                self.refresh_verifier
                    .verify(request.refresh_token)
                    .map_err(|_| Error::Conflict)?;
            }
            let final_time = database_time(all.transaction()).await.map_err(|_| Error::Unknown)?;
            if final_time < now || final_time >= all.admission_valid_until() || final_time >= source.valid_until
                || self.revoked.contains(source.session)
            { return Err(Error::Unknown); }
            self.refresh_verifier.verify(request.refresh_token).map_err(|_| Error::Unknown)?;
            let tx = all.transaction();
            let changed = sqlx::query("UPDATE unified_auth_sf_barrier SET barrier_state='COMMITTED',transition_generation=2,updated_at=? WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? AND barrier_state IN ('PREPARING','FENCED') AND transition_generation=1")
                .bind(final_time).bind(operation.as_bytes().as_slice()).bind(authorities.membership.cluster_id().as_bytes().as_slice())
                .bind(plan.material.digest().map_err(|_| Error::Unknown)?.as_slice()).bind(request_digest.as_slice())
                .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 { return Err(Error::Unknown); }
            let changed = sqlx::query("UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?")
                .bind(authorities.membership.cluster_id().as_bytes().as_slice()).bind(session_revision.get()).bind(active_count)
                .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 { return Err(Error::Unknown); }
            let commit_check = database_time(tx).await.map_err(|_| Error::Unknown)?;
            if commit_check < final_time || commit_check >= admission.material.valid_until
                || commit_check >= source.valid_until || self.revoked.contains(source.session)
            { return Err(Error::Unknown); }
            self.refresh_verifier.verify(request.refresh_token).map_err(|_| Error::Unknown)?;
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok(UncommittedFencedRefreshSource { operation, plan_digest: plan.material.digest().map_err(|_| Error::Unknown)? })
        }).await.unwrap_or(Err(Error::Unknown))
    }
}
