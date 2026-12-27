//! Stage one owner-filtered read and its sensitive audit under the same locks.
use super::{UnifiedSdkLockedReadError as Error, UnifiedSdkLockedReadPolicy};
use astral_db::unified_sensitive_read_audit::{
    stage_sensitive_read_audit, SensitiveReadAuditInput, SensitiveReadAuditIntent,
};
use astral_sdk_contracts::UnifiedAuthorizationRequest;
use astral_types::unified_authorization::{AuthorizationId, OwnerScope, TenantScope};
use policy_engine::{unified_rules::TargetDependency, UnifiedDecisionValidity};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};
use std::{future::Future, pin::Pin};

pub use astral_sdk_contracts::MAX_UNIFIED_SDK_READ_OUTPUT_BYTES;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("local business read is unavailable")]
pub struct UnifiedSdkLocalBusinessReadError;

/// Deployment-trusted owner. Use only the supplied transaction; filter every
/// returned object to the original request, target and engine scopes. Do not
/// mutate, commit, take another connection, call networks or emit side effects.
/// The host must audit this implementation and all competing source writers.
pub trait UnifiedSdkLocalBusinessReader: Send + Sync {
    fn registration_digest(&self) -> [u8; 32];
    fn read<'a, 'db>(
        &'a self,
        transaction: &'a mut Transaction<'db, MySql>,
        request: &'a UnifiedAuthorizationRequest,
        owner_scope: OwnerScope,
        tenant_scope: TenantScope,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, UnifiedSdkLocalBusinessReadError>> + Send + 'a>>
    where
        'db: 'a;
}

/// Uncommitted bytes and audit are private until the transaction owner commits
/// and independently verifies the exact audit. This is not a response receipt.
pub struct UnifiedSdkStagedRead<'g, 'a, 'db, 'r, 'o> {
    body: Vec<u8>,
    audit: SensitiveReadAuditIntent,
    policy: UnifiedSdkLockedReadPolicy<'g, 'a, 'db, 'r, 'o>,
}

impl<'g, 'a, 'db, 'r, 'o> UnifiedSdkLockedReadPolicy<'g, 'a, 'db, 'r, 'o> {
    pub async fn stage(
        mut self,
        reader: &dyn UnifiedSdkLocalBusinessReader,
    ) -> Result<UnifiedSdkStagedRead<'g, 'a, 'db, 'r, 'o>, Error> {
        let registration = self.target.admission().registration_digest();
        if registration == [0; 32] || reader.registration_digest() != registration {
            return Err(Error::Invalid);
        }
        self.recheck().await?;
        let signed = self.target.request().signed_request().request.clone();
        let remaining = self
            .read
            .validity()
            .remaining()
            .ok_or(Error::Unavailable)?
            .min(self.authority.limits.timeout);
        let body = tokio::time::timeout(
            remaining,
            reader.read(
                self.target.transaction(),
                &signed,
                self.read.owner_scope(),
                self.read.tenant_scope(),
            ),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        if body.len() > MAX_UNIFIED_SDK_READ_OUTPUT_BYTES
            || (signed.method == "HEAD" && !body.is_empty())
        {
            return Err(Error::Unavailable);
        }
        self.target
            .recheck()
            .await
            .map_err(|_| Error::Unavailable)?;
        if self.read.validity().remaining().is_none() {
            return Err(Error::Unavailable);
        }
        let target_digest = match self.read.request().target_dependency() {
            TargetDependency::Object {
                identity_digest, ..
            } => identity_digest,
            TargetDependency::TypeOnly => return Err(Error::Invalid),
        };
        let mut target_hash = Sha256::new();
        target_hash.update(b"astrallight/unified-sdk/read-audit-target/1\0");
        target_hash.update(target_digest);
        let target_hash: [u8; 32] = target_hash.finalize().into();
        let target_id =
            AuthorizationId::from_bytes(target_hash[..16].try_into().map_err(|_| Error::Invalid)?);
        if target_id.as_bytes() == &[0; 16] {
            return Err(Error::Unavailable);
        }
        let audit_id = self.read.request().audit_id();
        let input = SensitiveReadAuditInput {
            audit_id,
            actor: self.bound.identity(),
            session_id: self.bound.gateway().context().session_id,
            target_id,
            resource: self.read.request().resource().to_owned(),
            action: self.read.request().action().to_owned(),
            request_digest: *self.read.request().request_digest(),
            output_digest: Sha256::digest(&body).into(),
        };
        let remaining = self
            .read
            .validity()
            .remaining()
            .ok_or(Error::Unavailable)?
            .min(self.authority.limits.timeout);
        let audit = stage_sensitive_read_audit(
            self.target.transaction(),
            self.authority.sdk_database(),
            input,
            remaining,
        )
        .await
        .map_err(|_| Error::AuditUnknown(audit_id))?;
        self.target
            .recheck()
            .await
            .map_err(|_| Error::AuditUnknown(audit_id))?;
        if self.read.validity().remaining().is_none() {
            return Err(Error::AuditUnknown(audit_id));
        }
        Ok(UnifiedSdkStagedRead {
            body,
            audit,
            policy: self,
        })
    }
}

impl UnifiedSdkStagedRead<'_, '_, '_, '_, '_> {
    pub fn audit_id(&self) -> AuthorizationId {
        self.audit.input.audit_id
    }
    pub async fn recheck_before_commit(&mut self) -> Result<(), Error> {
        let audit_id = self.audit_id();
        self.policy
            .target
            .recheck()
            .await
            .map_err(|_| Error::AuditUnknown(audit_id))?;
        if self.policy.read.validity().remaining().is_none() {
            return Err(Error::AuditUnknown(audit_id));
        }
        Ok(())
    }
    /// Only the owning transaction service can release this after commit and
    /// independent audit reconciliation; this function does not prove either.
    pub(in crate::service::unified_bootstrap_authority) fn into_commit_parts(
        self,
    ) -> (Vec<u8>, UnifiedDecisionValidity, SensitiveReadAuditIntent) {
        (self.body, self.policy.read.into_validity(), self.audit)
    }
}
