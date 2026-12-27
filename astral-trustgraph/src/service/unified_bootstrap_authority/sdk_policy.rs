//! SDK read and mutation-probe observations for the unified policy engine.
//!
//! This adapter does not install an HTTP endpoint or make business commits.
//! A real mapping governance writer and owner-side operation guard are still
//! required before adopting the candidate SDK authorization path.

use std::time::Instant;

#[cfg(any(test, feature = "test-support"))]
use astral_db::unified_snapshot::capture_bound_unified_snapshot_in_transaction;
use astral_types::unified_authorization::AuthorizationId;
use policy_engine::{
    unified_rules::TargetDependency, UnifiedCaptureNonce, UnifiedDenyAuditIntent,
    UnifiedDenyAuditReceipt, UnifiedMutationProbe, UnifiedMutationProbeDecision,
    UnifiedPolicyEvidence, UnifiedPolicyRepository, UnifiedPolicyRepositoryError,
    UnifiedPolicyRequest, UnifiedRequestKind,
};
#[cfg(any(test, feature = "test-support"))]
use sqlx::Connection;
use uuid::Uuid;

use crate::service::unified_target_owner::{
    UnifiedSdkAdmittedRequest, UnifiedSdkAdmittedWrite, UnifiedSdkMappedAdmission,
};

use super::{UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority};

/// Request-bound SDK evidence source. Only a protected deployment authority
/// can attest its observations; it does not itself return an authorization.
pub struct UnifiedSdkPolicyRepository<'a> {
    authority: &'a UnifiedBootstrapSelfAuthority,
    admission: &'a UnifiedSdkMappedAdmission,
    admitted: &'a UnifiedSdkAdmittedRequest,
}

/// An engine probe and its exact input, not a write authorization or receipt.
pub struct UnifiedSdkWriteProbe {
    request: UnifiedPolicyRequest,
    decision: UnifiedMutationProbeDecision,
}

impl UnifiedSdkWriteProbe {
    pub fn request(&self) -> &UnifiedPolicyRequest {
        &self.request
    }

    pub fn decision(&self) -> &UnifiedMutationProbeDecision {
        &self.decision
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Bind an SDK read to this authority's writer, Gateway and governance
    /// signing key. The same engine still evaluates and rechecks every fact.
    pub fn sdk_policy_repository<'a>(
        &'a self,
        admission: &'a UnifiedSdkMappedAdmission,
        admitted: &'a UnifiedSdkAdmittedRequest,
    ) -> Result<UnifiedSdkPolicyRepository<'a>, UnifiedBootstrapAuthorityError> {
        self.sdk_repository_for_kind(admission, admitted, UnifiedRequestKind::Read)
    }

    fn sdk_repository_for_kind<'a>(
        &'a self,
        admission: &'a UnifiedSdkMappedAdmission,
        admitted: &'a UnifiedSdkAdmittedRequest,
        kind: UnifiedRequestKind,
    ) -> Result<UnifiedSdkPolicyRepository<'a>, UnifiedBootstrapAuthorityError> {
        let bound = admitted.bound();
        if bound.kind() != kind
            || !bound.requires_fresh_target_observation()
            || bound.target_dependency() == TargetDependency::TypeOnly
            || bound.gateway().context().audience != self.route.audience
            || !admission.matches_policy_pins(
                self.sdk_database().fingerprint(),
                &self.gateway_secret,
                self.signer.verifying_key().to_bytes(),
            )
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        Ok(UnifiedSdkPolicyRepository {
            authority: self,
            admission,
            admitted,
        })
    }

    /// Run the sole policy engine against a claimed, bound write candidate.
    /// The resulting candidate cannot commit: the owner must re-establish all
    /// relevant authority under the business commit protocol and transaction.
    pub async fn probe_sdk_write(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        write: &UnifiedSdkAdmittedWrite,
    ) -> Result<UnifiedSdkWriteProbe, UnifiedBootstrapAuthorityError> {
        let admitted = write.request();
        let repository =
            self.sdk_repository_for_kind(admission, admitted, UnifiedRequestKind::Mutation)?;
        let request = admitted
            .bound()
            .policy_request(
                AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                self.limits.timeout,
            )
            .and_then(|r| r.with_sdk_fence(admission.application_id()))
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let probe = UnifiedMutationProbe::new(&request)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let decision = self.policy_engine()?.evaluate(&probe, &repository).await;
        Ok(UnifiedSdkWriteProbe { request, decision })
    }
}

impl UnifiedSdkPolicyRepository<'_> {
    async fn capture_inner(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        #[cfg(any(test, feature = "test-support"))]
        let started = Instant::now();
        let authority = self.authority;
        let bound = self.admitted.bound();
        if authority.replica_stage.get().is_some() {
            use ed25519_dalek::Signer;
            let mut tx = authority
                .sdk_pool()
                .begin()
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            self.admission
                .recheck_mappings_in_transaction(self.admitted, &mut tx)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            tx.rollback()
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            let owner = self
                .admission
                .refresh_for_policy(self.admitted, nonce)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            self.admission
                .check_replay_for_policy(self.admitted)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            let evidence = authority
                .sdk_evidence(bound, request, authority.authority_digest, true)?
                .with_fresh_target_observation(
                    owner.valid_until,
                    owner.started_offset_ms,
                    owner.valid_for_ms,
                )?;
            let message =
                policy_engine::unified_authority_attestation_message(request, &evidence, nonce)?;
            return Ok(evidence.with_authority_proof(
                policy_engine::UnifiedAuthorityProof::from_signature(
                    authority.signer.sign(&message).to_bytes(),
                ),
            ));
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            Err(UnifiedPolicyRepositoryError)
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            if authority.distributed_governance_required {
                return Err(UnifiedPolicyRepositoryError);
            }
            let anchors = authority.anchors_for(bound).await?;
            phase("anchors", started);
            let mut connection = authority
                .sdk_pool()
                .acquire()
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            let mut transaction = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            let captured = async {
                self.admission
                    .recheck_mappings_in_transaction(self.admitted, &mut transaction)
                    .await
                    .map_err(|_| UnifiedPolicyRepositoryError)?;
                capture_bound_unified_snapshot_in_transaction(
                    &mut transaction,
                    authority.sdk_database(),
                    bound,
                    &anchors,
                    request.rule_read_plan(),
                    authority.limits,
                )
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)
            }
            .await;
            let rolled_back = transaction
                .rollback()
                .await
                .map_err(|_| UnifiedPolicyRepositoryError);
            let snapshot = captured?;
            rolled_back?;
            drop(connection);
            phase("snapshot", started);
            // Refresh the owner only after the database snapshot has closed. A
            // slow snapshot must not consume a short owner observation before it
            // can be used, and no owner network call occurs inside a transaction.
            let owner = self
                .admission
                .refresh_for_policy(self.admitted, nonce)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            phase("owner", started);
            // The receipt is never renewed: its original monotonic deadline and
            // exact committed row are rechecked before signing the observation.
            self.admission
                .check_replay_for_policy(self.admitted)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError)?;
            phase("replay", started);
            let evidence = authority.attest_snapshot(
                bound,
                request,
                nonce,
                &anchors,
                &snapshot,
                Some((
                    owner.valid_until,
                    owner.started_offset_ms,
                    owner.valid_for_ms,
                )),
            )?;
            phase("attested", started);
            Ok(evidence)
        }
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedSdkPolicyRepository<'_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.authority.limits.timeout,
            self.capture_inner(request, nonce),
        )
        .await
        .unwrap_or(Err(UnifiedPolicyRepositoryError));
        metrics::histogram!("astral_unified_sdk_policy_capture_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_policy_capture_total", "outcome" => if result.is_ok() { "ok" } else { "unavailable" })
            .increment(1);
        result
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.authority.sdk_denial(intent).await
    }
}

#[cfg(any(test, feature = "test-support"))]
fn phase(name: &'static str, started: Instant) {
    metrics::histogram!("astral_unified_sdk_policy_phase_seconds", "phase" => name)
        .record(started.elapsed().as_secs_f64());
}
