//! Local owner-side checks for an already verified unified read decision.
//!
//! This is not a distributed revocation barrier or a write-commit permit.
//! The business owner remains responsible for obtaining an authenticated
//! local context and holding its own source lock or consistent snapshot.

use crate::{unix_millis, AccessToken, SdkClient, SdkError};
use astral_sdk_contracts::{
    ContractError, ExternalSubject, SignedUnifiedAuthorizationRequest, UnifiedAuthorizationRequest,
    UnifiedResourceFacts, VerifiedUnifiedAuthorizationDecision, MAX_DECISION_TTL_MS,
};
use std::{future::Future, time::Duration};
use thiserror::Error;

/// Values derived by the business owner from its authenticated session and
/// registered route, not copied from the caller's authorization payload.
pub struct UnifiedReadContext<'a> {
    pub app_id: &'a str,
    pub subject: &'a ExternalSubject,
    pub session_token_id: &'a str,
    pub method: &'a str,
    /// The actual request's complete path and query, without normalization.
    pub path_and_query: &'a str,
    pub action: &'a str,
    /// V2 has no business-body commitment; read requests must have no body.
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("the business owner's locked read is unavailable")]
pub struct UnifiedReadOwnerError;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnifiedReadGuardError {
    #[error("the authenticated business request does not match the decision")]
    RequestMismatch,
    #[error("the business owner's target changed after authorization")]
    TargetChanged,
    #[error(transparent)]
    Decision(#[from] ContractError),
    #[error(transparent)]
    Owner(#[from] UnifiedReadOwnerError),
}

#[derive(Debug, Error)]
pub enum UnifiedOnlineReadError {
    #[error(transparent)]
    Sdk(#[from] SdkError),
    #[error(transparent)]
    Guard(#[from] UnifiedReadGuardError),
}

/// A single owner-held read. Implementations must derive `facts` from the
/// same locked source or consistent snapshot used by `read`, hold it until
/// `read` finishes, and perform no network calls or externally visible side
/// effects there. The SDK cannot enforce those obligations for an integrator.
pub trait UnifiedLockedRead {
    type Output;

    fn facts(&self) -> &UnifiedResourceFacts;
    fn read(self) -> Result<Self::Output, UnifiedReadOwnerError>;
}

/// Consume this non-Clone verified decision object and materialize the
/// owner's protected data only while its current facts match. If materializing
/// the result outlasts the decision, the value is dropped and not returned.
/// The caller must separately enforce distributed revocation and recovery.
pub fn consume_unified_locked_read<S: UnifiedLockedRead>(
    decision: VerifiedUnifiedAuthorizationDecision,
    request: &UnifiedAuthorizationRequest,
    context: UnifiedReadContext<'_>,
    snapshot: S,
) -> Result<S::Output, UnifiedReadGuardError> {
    decision.require_allow_current(request)?;
    validate_context(request, &context)?;
    if snapshot.facts() != &request.facts {
        return Err(UnifiedReadGuardError::TargetChanged);
    }
    decision.require_allow_current(request)?;
    let output = snapshot.read()?;
    decision.require_allow_current(request)?;
    Ok(output)
}

pub(crate) fn validate_context(
    request: &UnifiedAuthorizationRequest,
    context: &UnifiedReadContext<'_>,
) -> Result<(), UnifiedReadGuardError> {
    if !matches!(context.method, "GET" | "HEAD")
        || !context.body.is_empty()
        || context.method != request.method
        || context.path_and_query != request.path
        || context.app_id != request.app_id
        || context.action != request.action
        || context.subject != &request.subject
        || context.session_token_id != request.session_token_id
    {
        return Err(UnifiedReadGuardError::RequestMismatch);
    }
    Ok(())
}

impl SdkClient {
    /// Start a fresh online decision within this call, then acquire and read
    /// the owner's locked snapshot. `acquire` must return promptly with a
    /// read-only, cancellation-safe future and must not be created while the
    /// caller holds the source lock. The future must cooperate with timeout;
    /// the returned snapshot must satisfy `UnifiedLockedRead`'s obligations.
    /// This helper cannot enforce the owner's implementation, prove the
    /// platform topology, or authorize writes and external side effects.
    pub async fn authorize_and_read_unified<S, F, Fut>(
        &self,
        signed: &SignedUnifiedAuthorizationRequest,
        access_token: &AccessToken,
        context: UnifiedReadContext<'_>,
        acquire: F,
    ) -> Result<S::Output, UnifiedOnlineReadError>
    where
        S: UnifiedLockedRead,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<S, UnifiedReadOwnerError>>,
    {
        validate_context(&signed.request, &context)?;
        let decision = self.authorize_unified(signed, access_token).await?;
        decision
            .require_allow_current(&signed.request)
            .map_err(UnifiedReadGuardError::Decision)?;
        let remaining = decision
            .expires_at_ms()
            .checked_sub(unix_millis()?)
            .filter(|value| *value > 0)
            .ok_or(UnifiedReadGuardError::Decision(
                ContractError::DecisionExpired,
            ))?;
        let snapshot = tokio::time::timeout(
            Duration::from_millis(remaining.min(MAX_DECISION_TTL_MS)),
            acquire(),
        )
        .await
        .map_err(|_| UnifiedReadGuardError::Owner(UnifiedReadOwnerError))?
        .map_err(UnifiedReadGuardError::Owner)?;
        consume_unified_locked_read(decision, &signed.request, context, snapshot)
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests;
