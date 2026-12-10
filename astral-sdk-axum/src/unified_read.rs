//! Bind a local authenticated HTTP read to one signed SDK execution attempt.
use crate::{ApplicationBinding, AuthenticatedActor};
use astral_sdk::{
    SdkBusinessReadError, SdkBusinessReadResult, SdkClient, UnifiedReadContext,
    UnifiedReadGuardError,
};
use astral_sdk_contracts::{
    ContractError, SignedUnifiedSdkBusinessReadRequest, UnifiedAuthorizationRequest,
    UnifiedResourceFacts,
};
use http::request::Parts;
use std::time::{SystemTime, UNIX_EPOCH};

/// The host supplies the actual incoming request, a locally authenticated
/// actor and facts from its trusted owner. `semantic_metadata` contains every
/// header/precondition affecting the result; the current wire supports none.
pub struct UnifiedReadSigningInput<'a> {
    pub request: UnifiedAuthorizationRequest,
    pub parts: &'a Parts,
    pub actor: &'a AuthenticatedActor,
    pub operation_id: &'a str,
    pub facts: &'a UnifiedResourceFacts,
    pub body: &'a [u8],
    pub semantic_metadata: &'a [u8],
}

#[derive(Debug, thiserror::Error)]
pub enum UnifiedReadSigningError {
    #[error("actual owner read and registered authorization input differ")]
    Mismatch,
    #[error("local clock is unavailable")]
    ClockUnavailable,
    #[error(transparent)]
    Contract(#[from] ContractError),
}

/// One original request; it holds neither an ALLOW nor business data.
/// Preparing another value does not make a previous unknown nonce reusable.
pub struct PreparedUnifiedRead<'a> {
    signed: SignedUnifiedSdkBusinessReadRequest,
    binding: &'a ApplicationBinding,
    actor: &'a AuthenticatedActor,
    facts: &'a UnifiedResourceFacts,
    method: &'a str,
    path: &'a str,
    body: &'a [u8],
}

impl PreparedUnifiedRead<'_> {
    /// Send once and return only an authenticated, audit-bound result. The
    /// host still owns its actual identity, owner implementation and topology.
    pub async fn dispatch(
        self,
        client: &SdkClient,
        max_output_bytes: usize,
    ) -> Result<SdkBusinessReadResult, SdkBusinessReadError> {
        if &self.signed.authorization.request.facts != self.facts {
            return Err(SdkBusinessReadError::InvalidContext(
                UnifiedReadGuardError::RequestMismatch,
            ));
        }
        let context = UnifiedReadContext {
            app_id: &self.binding.app_id,
            subject: &self.actor.subject,
            session_token_id: &self.actor.session_token_id,
            method: self.method,
            path_and_query: self.path,
            action: &self.signed.authorization.request.action,
            body: self.body,
        };
        client
            .execute_unified_business_read(
                &self.signed,
                &self.actor.gateway_access_token,
                context,
                max_output_bytes,
            )
            .await
    }
}

impl ApplicationBinding {
    /// Sign only the original method, path, actor, operation and target. This
    /// performs no network request, authorization or business data access.
    pub fn prepare_unified_read<'a>(
        &'a self,
        input: UnifiedReadSigningInput<'a>,
    ) -> Result<PreparedUnifiedRead<'a>, UnifiedReadSigningError> {
        let path = input
            .parts
            .uri
            .path_and_query()
            .map(|value| value.as_str())
            .ok_or(UnifiedReadSigningError::Mismatch)?;
        let method = input.parts.method.as_str();
        if !matches!(method, "GET" | "HEAD")
            || !input.body.is_empty()
            || !input.semantic_metadata.is_empty()
            || input.request.app_id != self.app_id
            || input.request.key_id != self.key_id
            || input.request.method != method
            || input.request.path != path
            || input.request.subject != input.actor.subject
            || input.request.session_token_id != input.actor.session_token_id
            || input.request.operation_id != input.operation_id
            || &input.request.facts != input.facts
            || !self.manifest.permits_unified_request(&input.request)
        {
            return Err(UnifiedReadSigningError::Mismatch);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| UnifiedReadSigningError::ClockUnavailable)?
            .as_millis()
            .try_into()
            .map_err(|_| UnifiedReadSigningError::ClockUnavailable)?;
        input.request.validate_at(now)?;
        let signed = SignedUnifiedSdkBusinessReadRequest::sign(&self.signing_key, input.request)?;
        Ok(PreparedUnifiedRead {
            signed,
            binding: self,
            actor: input.actor,
            facts: input.facts,
            method,
            path,
            body: input.body,
        })
    }
}

#[cfg(test)]
mod tests;
