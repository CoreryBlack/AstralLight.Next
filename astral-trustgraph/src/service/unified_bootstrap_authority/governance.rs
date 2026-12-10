//! Verify a governance batch using this deployment's Gateway trust boundary.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astral_common::unified_gateway::{
    bind_unified_governance_request, verify_unified_gateway_headers, BoundUnifiedGovernanceRequest,
    ObservedGatewayRequest, MAX_UNIFIED_GOVERNANCE_BODY_BYTES, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;
use astral_types::unified_authorization::AuthorizationId;
use axum::http::HeaderMap;

use super::{UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority};

/// A batch verified with this authority's configured Gateway key and route.
/// It is an authenticated input only, never permission or a commit receipt.
pub struct TrustedUnifiedGovernanceRequest {
    pub(super) request: BoundUnifiedGovernanceRequest,
    pub(super) authority_digest: [u8; 32],
    pub(super) instance_id: AuthorizationId,
    pub(super) gateway_deadline: Instant,
}

impl TrustedUnifiedGovernanceRequest {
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
    pub fn bind_governance_reconcile(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError> {
        self.bind_governance_path(headers, actual, UNIFIED_GOVERNANCE_RECONCILE_PATH)
    }

    /// Bind an exact owner-only publication observation of the original batch.
    pub fn bind_governance_publication_reconcile(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError> {
        self.bind_governance_path(
            headers,
            actual,
            UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH,
        )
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
        let clock_started = Instant::now();
        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?
            .as_millis()
            .try_into()
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let gateway = verify_unified_gateway_headers(
            &self.gateway_secret,
            headers,
            actual,
            now_ms,
            self.max_gateway_skew_ms,
            MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let gateway_deadline = gateway
            .transport_deadline(clock_started, now_ms, self.max_gateway_skew_ms)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let request = bind_unified_governance_request(&gateway, actual.body)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        Ok(TrustedUnifiedGovernanceRequest {
            request,
            authority_digest: self.authority_digest,
            instance_id: self.instance_id,
            gateway_deadline,
        })
    }
}
