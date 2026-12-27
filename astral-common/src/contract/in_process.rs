//! Non-serialized response provenance for in-process service composition.

use axum::http::Extensions;
use axum::response::Response;

/// memory—v1: Identity refused a login because the password verification budget
/// was exhausted. This is not authentication, authorization or a health proof.
/// Only the in-process login dispatch may use it for neutral breaker accounting;
/// network responses and client-controlled headers cannot carry this extension.
#[derive(Clone, Copy, Debug)]
pub struct IdentityPasswordBudgetExhausted;

impl IdentityPasswordBudgetExhausted {
    /// Attach only after Identity has verified that its bounded budget is full.
    pub fn attach(response: &mut Response) {
        response.extensions_mut().insert(Self);
    }

    /// Inspect the native response before the gateway reconstructs it.
    pub fn is_attached(extensions: &Extensions) -> bool {
        extensions.get::<Self>().is_some()
    }
}
