//! Bind a local authenticated HTTP read to one signed SDK execution attempt.
use crate::{
    unified_request::RegisteredRequest, ApplicationBinding, AuthenticatedActor,
    UnifiedSigningError, UnifiedSigningInput,
};
use astral_sdk::{
    SdkBusinessReadError, SdkBusinessReadResult, SdkClient, UnifiedReadContext,
    UnifiedReadGuardError,
};
use astral_sdk_contracts::{SignedUnifiedSdkBusinessReadRequest, UnifiedResourceFacts};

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
            app_id: &self.binding.manifest.app_id,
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
        input: UnifiedSigningInput<'a>,
    ) -> Result<PreparedUnifiedRead<'a>, UnifiedSigningError> {
        let (body, metadata) = (input.body, input.metadata);
        self.register_candidate(input)?.prepare_read(body, metadata)
    }
}

impl<'a> RegisteredRequest<'a, 'a> {
    pub(super) fn prepare_read(
        self,
        body: &'a [u8],
        metadata: &[u8],
    ) -> Result<PreparedUnifiedRead<'a>, UnifiedSigningError> {
        let method = self.input.parts.method.as_str();
        if !matches!(method, "GET" | "HEAD") || !body.is_empty() || !metadata.is_empty() {
            return Err(UnifiedSigningError::Mismatch);
        }
        let (binding, input, path) = (self.binding, self.input, self.path);
        let signed =
            SignedUnifiedSdkBusinessReadRequest::sign(&binding.signing_key, self.into_request())?;
        Ok(PreparedUnifiedRead {
            signed,
            binding,
            actor: input.actor,
            facts: input.facts,
            method,
            path,
            body,
        })
    }
}

#[cfg(test)]
mod tests;
