//! Verify a governance batch using this deployment's Gateway trust boundary.

use std::time::Instant;

use astral_common::unified_gateway::{
    bind_unified_governance_request, verify_unified_gateway_headers_local,
    BoundUnifiedGovernanceRequest, ObservedGatewayRequest, MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;
use astral_types::unified_authorization::{AuthorizationId, GovernanceAction};
use axum::http::HeaderMap;

use super::{UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority};

/// A batch verified with this authority's configured Gateway key and route.
/// It is an authenticated input only, never permission or a commit receipt.
pub struct TrustedUnifiedGovernanceRequest {
    pub(super) material: Vec<u8>,
    pub(super) request: BoundUnifiedGovernanceRequest,
    pub(super) authority_digest: [u8; 32],
    pub(super) instance_id: AuthorizationId,
    pub(super) gateway_deadline: Instant,
}

impl TrustedUnifiedGovernanceRequest {
    // Standalone cold-store fixtures have no decision book. Retain the
    // original authenticated action time without backdating the retry.
    #[cfg(feature = "test-support")]
    pub fn with_fixture_submission(
        mut self,
        original: &Self,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        let first = original.request.gateway().context();
        let retry = self.request.gateway();
        if first.path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || first.operation_id != retry.context().operation_id
            || first.identity != retry.context().identity
            || self.authority_digest != original.authority_digest
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        // Preserve the retry bytes and their independently verified digest.
        // Even semantically identical JSON must fail the signed ledger check.
        self.request = astral_common::unified_gateway::bind_governance_receipt(
            retry,
            &self.material,
            first.issued_at_ms / 1_000,
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if self.request.batch().digest() != original.request.batch().digest() {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        Ok(self)
    }

    pub fn request(&self) -> &BoundUnifiedGovernanceRequest {
        &self.request
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Construct the writer-side verifier using the deployment-owned key.
    pub fn governance_admission_verifier(
        &self,
    ) -> Result<UnifiedGovernanceAdmissionVerifier, UnifiedBootstrapAuthorityError> {
        UnifiedGovernanceAdmissionVerifier::new(
            self.database.clone(),
            self.signer.verifying_key().to_bytes(),
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Configuration)
    }

    /// Verify the exact POST body and operation identity before any lock or
    /// policy evaluation. No handler is registered by this method.
    pub fn bind_governance(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError> {
        self.bind_governance_path(headers, actual, UNIFIED_GOVERNANCE_BATCH_PATH)
    }

    /// Verify the exact owner-only reconciliation route and body.
    pub async fn bind_governance_reconcile(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError> {
        let mut trusted =
            self.bind_governance_path(headers, actual, UNIFIED_GOVERNANCE_RECONCILE_PATH)?;
        let gateway = trusted.request.gateway();
        let identity = gateway.context().identity;
        let batch_id = trusted.request.batch().batch_id();
        // A disputed edit deliberately has no source row. The HTTP owner
        // checks actor, exact request bytes and the original action time
        // against this immutable submission before returning any status.
        if let Some(submission) = self
            .replica_stage
            .get()
            .and_then(|stage| stage.control.cluster().book().receipt(batch_id))
            .and_then(|r| r.submission)
        {
            if submission.actor == identity.user_id
                && submission.request == gateway.context().body_digest
            {
                trusted.request = astral_common::unified_gateway::bind_governance_receipt(
                    gateway,
                    actual.body,
                    submission.action_at,
                )
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
            }
            return Ok(trusted);
        }
        Ok(trusted)
    }

    fn bind_governance_path(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        expected_path: &str,
    ) -> Result<TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError> {
        if actual.audience != self.route.audience
            || actual.method != "POST"
            || actual.path_and_query != expected_path
            || actual.operation_id.is_none()
            || actual.body.is_empty()
            || actual.body.len() > MAX_UNIFIED_GOVERNANCE_BODY_BYTES
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let gateway = verify_unified_gateway_headers_local(
            &self.gateway_secret,
            headers,
            actual,
            self.max_gateway_skew_ms,
            MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let gateway_deadline = gateway
            .local_transport_deadline()
            .ok_or(UnifiedBootstrapAuthorityError::Request)?;
        let request = bind_unified_governance_request(&gateway, actual.body)
            .map_err(|_| UnifiedBootstrapAuthorityError::InvalidBatch)?;
        if expected_path == UNIFIED_GOVERNANCE_BATCH_PATH {
            let count = request
                .batch()
                .changes()
                .iter()
                .filter(|change| {
                    matches!(
                        change.draft().action,
                        GovernanceAction::ConfirmBinding { .. }
                            | GovernanceAction::BindRuleSet { .. }
                    )
                })
                .count();
            if count > self.confirmation_limit {
                return Err(UnifiedBootstrapAuthorityError::InvalidBatch);
            }
        }
        Ok(TrustedUnifiedGovernanceRequest {
            material: actual.body.to_vec(),
            request,
            authority_digest: self.authority_digest,
            instance_id: self.instance_id,
            gateway_deadline,
        })
    }
}
