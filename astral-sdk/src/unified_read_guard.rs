//! Bind the protected read to the actual host request.
use astral_sdk_contracts::{ExternalSubject, UnifiedAuthorizationRequest};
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

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnifiedReadGuardError {
    #[error("authenticated business request mismatch")]
    RequestMismatch,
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
