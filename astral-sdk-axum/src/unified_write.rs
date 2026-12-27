//! App-local construction of exact unified write inputs, not authorization.

use crate::{
    unified_request::RegisteredRequest, ApplicationBinding, UnifiedSigningError,
    UnifiedSigningInput,
};
use astral_sdk::PreparedUnifiedWrite;
use astral_sdk_contracts::{SignedUnifiedWriteBundle, UnifiedWriteContext, UnifiedWriteIntent};

impl ApplicationBinding {
    /// Prepare a single attempt from this same trusted local request. This
    /// does not dispatch, persist the recovery key or modify business state.
    pub fn prepare_unified_write<'a>(
        &self,
        input: UnifiedSigningInput<'a>,
    ) -> Result<PreparedUnifiedWrite<'a>, UnifiedSigningError> {
        let (body, metadata) = (input.body, input.metadata);
        self.register_candidate(input)?
            .prepare_write(body, metadata)
    }

    /// Sign the actual write's authorization and exact input together.
    /// No network request, nonce reservation, policy decision or commit occurs.
    pub fn sign_unified_write(
        &self,
        input: UnifiedSigningInput<'_>,
    ) -> Result<SignedUnifiedWriteBundle, UnifiedSigningError> {
        let (body, metadata) = (input.body, input.metadata);
        self.register_candidate(input)?.sign_write(body, metadata)
    }
}

impl<'a> RegisteredRequest<'_, 'a> {
    pub(super) fn prepare_write(
        self,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<PreparedUnifiedWrite<'a>, UnifiedSigningError> {
        let token = &self.input.actor.gateway_access_token;
        let bundle = self.sign_write(body, metadata)?;
        Ok(PreparedUnifiedWrite::new(bundle, body, metadata, token)?)
    }

    fn sign_write(
        self,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<SignedUnifiedWriteBundle, UnifiedSigningError> {
        let (binding, input) = (self.binding, self.input);
        let context = UnifiedWriteContext {
            app_id: &binding.manifest.app_id,
            subject: &input.actor.subject,
            session_token_id: &input.actor.session_token_id,
            method: input.parts.method.as_str(),
            path_and_query: self.path,
            action: self.action,
            operation_id: input.operation_id,
            facts: input.facts,
        };
        let intent =
            UnifiedWriteIntent::from_bound_request(self.into_request(), &context, body, metadata)?;
        Ok(SignedUnifiedWriteBundle::sign(
            &binding.signing_key,
            intent,
        )?)
    }
}

#[cfg(test)]
mod tests;
