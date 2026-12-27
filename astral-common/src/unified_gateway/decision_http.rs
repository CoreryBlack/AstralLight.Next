//! Fail-closed HTTP adaptation for audited unified denials.

use axum::{
    http::{header::CACHE_CONTROL, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use policy_engine::UnifiedPolicyDecision;

/// An expired denial or an unexpected decision remains unavailable, while an
/// existing audit ID is retained for reconciliation. This never authorizes.
pub(super) fn denial_headers(decision: &UnifiedPolicyDecision) -> Response {
    let (audit_id, validity) = match decision {
        UnifiedPolicyDecision::Deny {
            audit_id, validity, ..
        } => (Some(*audit_id), Some(validity)),
        UnifiedPolicyDecision::WithheldDeny { intent, .. } => (Some(intent.audit_id), None),
        UnifiedPolicyDecision::Pending { .. } | UnifiedPolicyDecision::Allow { .. } => (None, None),
    };
    let mut result = StatusCode::SERVICE_UNAVAILABLE.into_response();
    result
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(audit_id) = audit_id {
        if let Ok(value) = HeaderValue::from_str(&audit_id.to_string()) {
            result
                .headers_mut()
                .insert("x-authorization-audit-id", value);
        }
    }
    if validity.is_some_and(|validity| validity.remaining().is_some()) {
        *result.status_mut() = StatusCode::FORBIDDEN;
    }
    result
}
