//! Diagnostic reads for retained storage, projection and organizational workflows.
//! These ports cannot produce a policy decision.
use astral_types::org_scope::OrgAdmissionEvidence;
#[derive(Debug, Clone)]
pub enum OrgAuthorityRead {
    /// Tenant is outside the organization scope.
    Unmanaged,
    /// The tenant is durably managed but the startup-frozen feature is disabled.
    Disabled,
    /// A completed ORG read established a deterministic business pending state
    /// (for example stale publication, membership mismatch, or missing proof).
    /// This remains fail-closed but is not an infrastructure dependency failure.
    Pending {
        code: String,
    },
    /// The ORG gate or authoritative evidence reader was unavailable. The engine
    /// must fail closed and record a dependency failure so outages remain visible
    /// to the circuit breaker instead of being laundered into business pending.
    Unavailable {
        code: String,
    },
    Ready(Box<OrgAdmissionEvidence>),
}

#[cfg(test)]
use astral_types::{
    PolicyContext, PolicyError, PublishedCardAuthorization, PublishedCardEvidenceScope,
};

#[cfg(test)]
#[async_trait::async_trait]
pub trait ProjectionEvidenceReader: Send + Sync {
    /// Verify the selected user-card context against authoritative identity facts.
    async fn check_card_active(&self, ctx: &PolicyContext) -> Result<bool, PolicyError>;

    /// Load the complete CURRENT V6 published authorization evidence for this scope.
    /// `Ok(None)`, errors, malformed data, or non-Ready evidence never authorize.
    async fn load_published_card_authorization(
        &self,
        scope: &PublishedCardEvidenceScope,
    ) -> Result<Option<std::sync::Arc<PublishedCardAuthorization>>, PolicyError>;

    /// Resolve the authoritative ORG_SCOPE state for the request.
    /// `Unmanaged` is valid only when the owner has established that the tenant is
    /// outside durable ORG_SCOPE management; it is not a permissive default.
    async fn load_org_authorization(
        &self,
        ctx: &PolicyContext,
    ) -> Result<OrgAuthorityRead, PolicyError>;
}
