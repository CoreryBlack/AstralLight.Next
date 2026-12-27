//! Bind a verified Gateway context to one candidate authorization request.
//!
//! This encoding detects substituted request fields; it does not establish
//! route metadata, target ownership, trusted time or an authorization decision.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    valid_resource_action_identifiers, AuthorizationId, CandidateIdentity,
};
use policy_engine::unified_rules::{
    CandidateRequest, CandidateTarget, CandidateTokenSession, TargetDependency, TenantRelation,
};
use policy_engine::{
    UnifiedPolicyRequest, UnifiedPolicyRequestError, UnifiedPolicyRequestInput, UnifiedRequestKind,
};
use sha2::{Digest, Sha256};

use super::VerifiedUnifiedGatewayContext;

mod sdk;
pub use sdk::{
    bind_verified_unified_sdk_request, verify_unified_sdk_read_execution,
    verify_unified_sdk_write_execution, UnifiedSdkEnvelopeInput, UnifiedSdkMappedTarget,
    VerifiedUnifiedSdkEnvelope, VerifiedUnifiedSdkWriteEnvelope, VerifiedUnifiedSdkWriteExecution,
};

const MAX_OBJECT_KEY: usize = 255;

/// Object fields must come from the business owner, never an identity header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedTargetCandidate {
    TypeOnly,
    Object {
        object_key: Vec<u8>,
        owner: AuthorizationId,
        tenant: AuthorizationId,
        relation: TenantRelation,
        revision: NonZeroU64,
        /// Optional exclusive expiry of the owner observation, in Unix seconds.
        valid_until: Option<i64>,
    },
    /// Owner-attested object belonging to a tenant without a personal owner.
    TenantObject {
        object_key: Vec<u8>,
        tenant: AuthorizationId,
        relation: TenantRelation,
        revision: NonZeroU64,
        valid_until: Option<i64>,
    },
}

/// Immutable request fields and a domain-separated digest. This is a candidate
/// only: the service must independently establish the supplied route and owner.
#[derive(Clone)]
pub struct BoundUnifiedRequest {
    gateway: VerifiedUnifiedGatewayContext,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    resource: String,
    action: String,
    target: UnifiedTargetCandidate,
    target_dependency: TargetDependency,
    gateway_issued_at: i64,
    kind: UnifiedRequestKind,
    require_fresh_target_observation: bool,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedAuthorizationRequestError {
    #[error("resource, action or target representation is invalid")]
    Invalid,
    #[error("request, session or target is outside its validity window")]
    Expired,
}

fn part(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn target_fields(
    target: &UnifiedTargetCandidate,
) -> Result<(TargetDependency, [u8; 32]), UnifiedAuthorizationRequestError> {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/target/1\0");
    let (kind, object_key, owner, tenant, relation, revision, valid_until) = match target {
        UnifiedTargetCandidate::TypeOnly => {
            part(&mut hash, &[0]);
            return Ok((TargetDependency::TypeOnly, hash.finalize().into()));
        }
        UnifiedTargetCandidate::Object {
            object_key,
            owner,
            tenant,
            relation,
            revision,
            valid_until,
        } => (
            1,
            object_key,
            Some(*owner),
            *tenant,
            *relation,
            *revision,
            *valid_until,
        ),
        UnifiedTargetCandidate::TenantObject {
            object_key,
            tenant,
            relation,
            revision,
            valid_until,
        } => (
            2,
            object_key,
            None,
            *tenant,
            *relation,
            *revision,
            *valid_until,
        ),
    };
    if object_key.is_empty()
        || object_key.len() > MAX_OBJECT_KEY
        || owner.is_some_and(|owner| !nonzero(owner))
        || !nonzero(tenant)
        || revision.get() == u64::MAX
        || valid_until.is_some_and(|value| value <= 0)
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    part(&mut hash, &[kind]);
    part(&mut hash, object_key);
    if let Some(owner) = owner {
        part(&mut hash, owner.as_bytes());
    }
    part(&mut hash, tenant.as_bytes());
    part(
        &mut hash,
        &[match relation {
            TenantRelation::Descendant => 1,
            TenantRelation::Unrelated => 2,
            TenantRelation::Unknown => 3,
        }],
    );
    match valid_until {
        Some(value) => {
            part(&mut hash, &[1]);
            part(&mut hash, &value.to_be_bytes());
        }
        None => part(&mut hash, &[0]),
    }
    let identity_digest = hash.finalize().into();
    Ok((
        TargetDependency::Object {
            identity_digest,
            revision,
        },
        identity_digest,
    ))
}

/// Build the exact candidate request from a previously verified Gateway context.
/// `resource`/`action` must come from the service's registered route declaration;
/// `target` must come from the corresponding owner and be independently re-read.
pub fn prepare_unified_authorization_request(
    gateway: &VerifiedUnifiedGatewayContext,
    resource: &str,
    action: &str,
    target: UnifiedTargetCandidate,
) -> Result<BoundUnifiedRequest, UnifiedAuthorizationRequestError> {
    if !valid_resource_action_identifiers(resource, action) {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let (target_dependency, target_digest) = target_fields(&target)?;
    let context = gateway.context();
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/request/1\0");
    for id in [
        context.identity.user_id,
        context.identity.identity_card_id,
        context.identity.user_card_id,
        context.identity.tenant_id,
        context.session_id,
        context.token_id,
        context.family_id,
    ] {
        part(&mut hash, id.as_bytes());
    }
    for value in [
        context.session_generation.get(),
        context.session_epoch.get(),
    ] {
        part(&mut hash, &value.to_be_bytes());
    }
    part(&mut hash, &context.token_expires_at.to_be_bytes());
    part(&mut hash, &context.token_digest);
    for value in [
        context.audience.as_bytes(),
        context.method.as_bytes(),
        context.path_and_query.as_bytes(),
        resource.as_bytes(),
        action.as_bytes(),
    ] {
        part(&mut hash, value);
    }
    part(&mut hash, &context.body_digest);
    match context.operation_id {
        Some(id) => {
            part(&mut hash, &[1]);
            part(&mut hash, id.as_bytes());
        }
        None => part(&mut hash, &[0]),
    }
    part(&mut hash, &context.issued_at_ms.to_be_bytes());
    part(&mut hash, &target_digest);
    if let TargetDependency::Object { revision, .. } = &target_dependency {
        part(&mut hash, &revision.get().to_be_bytes());
    }
    Ok(BoundUnifiedRequest {
        gateway: gateway.clone(),
        identity: context.identity,
        token: gateway.candidate_token_session(),
        resource: resource.to_owned(),
        action: action.to_owned(),
        target,
        target_dependency,
        gateway_issued_at: context.issued_at_ms / 1_000,
        kind: match context.method.as_str() {
            "GET" | "HEAD" => UnifiedRequestKind::Read,
            _ => UnifiedRequestKind::Mutation,
        },
        require_fresh_target_observation: false,
        digest: hash.finalize().into(),
    })
}

/// The SDK outcome POST inspects a historical result without executing it.
/// The target must be proved by the caller's locked authoritative owner.
pub fn prepare_unified_sdk_recovery_request(
    gateway: &VerifiedUnifiedGatewayContext,
    target: UnifiedTargetCandidate,
) -> Result<BoundUnifiedRequest, UnifiedAuthorizationRequestError> {
    let context = gateway.context();
    if context.method != "POST"
        || context.path_and_query != super::UNIFIED_SDK_BUSINESS_RECOVERY_PATH
        || context.operation_id.is_some()
        || !matches!(&target, UnifiedTargetCandidate::Object { .. })
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let mut request =
        prepare_unified_authorization_request(gateway, "sdk_business_operation", "read", target)?;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/business-recovery-read/1\0");
    hash.update(request.digest);
    request.digest = hash.finalize().into();
    request.kind = UnifiedRequestKind::Read;
    Ok(request)
}

impl BoundUnifiedRequest {
    pub(super) fn into_edit_receipt_read(mut self) -> Self {
        self.digest = Sha256::new()
            .chain_update(b"astral/whole-edit/receipt/2\0")
            .chain_update(self.digest)
            .finalize()
            .into();
        self.kind = UnifiedRequestKind::Read;
        self
    }

    /// Governance uses a second domain-separated digest that also commits to
    /// the exact batch item. Only the sibling governance binder can install it.
    pub(super) fn bind_governance_action(mut self, digest: [u8; 32]) -> Self {
        self.digest = digest;
        self
    }

    pub fn identity(&self) -> CandidateIdentity {
        self.identity
    }
    pub fn gateway(&self) -> &VerifiedUnifiedGatewayContext {
        &self.gateway
    }
    /// This is derived from the authenticated route, not a request hint.
    pub fn kind(&self) -> UnifiedRequestKind {
        self.kind
    }

    /// The only operation-bearing POST that this replica may interpret as a
    /// read. The governance binder has already domain-separated its digest.
    pub fn is_whole_edit_receipt_read(&self) -> bool {
        let gateway = self.gateway.context();
        self.kind == UnifiedRequestKind::Read
            && self.resource == "rule_set"
            && self.action == "read"
            && gateway.method == "POST"
            && gateway.operation_id.is_some()
            && matches!(
                gateway.path_and_query.as_str(),
                super::UNIFIED_GOVERNANCE_BATCH_PATH | super::UNIFIED_GOVERNANCE_RECONCILE_PATH
            )
            && matches!(&self.target,UnifiedTargetCandidate::TenantObject{tenant,object_key,..} if *tenant==self.identity.tenant_id && object_key.len()==16)
    }

    pub fn requires_fresh_target_observation(&self) -> bool {
        self.require_fresh_target_observation
    }

    /// Preserve this request's exact signed and target-bound digest when
    /// invoking PolicyEngine. Repository authority and completeness remain
    /// separate requirements; this conversion cannot establish either.
    pub fn policy_request(
        &self,
        audit_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<UnifiedPolicyRequest, UnifiedPolicyRequestError> {
        let target = self.candidate_target();
        UnifiedPolicyRequest::new(UnifiedPolicyRequestInput {
            identity: self.identity,
            resource: self.resource.clone(),
            action: self.action.clone(),
            kind: self.kind,
            target,
            target_dependency: self.target_dependency.clone(),
            target_valid_until: self.target_valid_until(),
            require_fresh_target_observation: self.require_fresh_target_observation,
            request_digest: self.digest,
            audit_id,
            timeout,
        })
    }

    fn candidate_target(&self) -> CandidateTarget {
        match &self.target {
            UnifiedTargetCandidate::TypeOnly => CandidateTarget::TypeOnly,
            UnifiedTargetCandidate::Object {
                owner,
                tenant,
                relation,
                ..
            } => CandidateTarget::Object {
                owner: Some(*owner),
                tenant: Some(*tenant),
                relation: *relation,
            },
            UnifiedTargetCandidate::TenantObject {
                tenant, relation, ..
            } => CandidateTarget::TenantObject {
                tenant: Some(*tenant),
                relation: *relation,
            },
        }
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn target_dependency(&self) -> TargetDependency {
        self.target_dependency.clone()
    }
    pub fn target_valid_until(&self) -> Option<i64> {
        match &self.target {
            UnifiedTargetCandidate::TypeOnly => None,
            UnifiedTargetCandidate::Object { valid_until, .. } => *valid_until,
            UnifiedTargetCandidate::TenantObject { valid_until, .. } => *valid_until,
        }
    }

    /// Evaluate only at a caller-provided trusted time; this does not establish
    /// the source of that time, revalidate a target owner or authorize access.
    pub fn candidate_request(
        &self,
        observed_at: i64,
    ) -> Result<CandidateRequest<'_>, UnifiedAuthorizationRequestError> {
        if observed_at <= 0
            || observed_at < self.gateway_issued_at
            || observed_at >= self.token.token_expires_at
            || self
                .target_valid_until()
                .is_some_and(|until| observed_at >= until)
        {
            return Err(UnifiedAuthorizationRequestError::Expired);
        }
        let target = self.candidate_target();
        Ok(CandidateRequest {
            user_id: self.identity.user_id,
            card_tenant_id: self.identity.tenant_id,
            resource: &self.resource,
            action: &self.action,
            observed_at,
            target,
        })
    }
}

#[cfg(test)]
mod tests;
