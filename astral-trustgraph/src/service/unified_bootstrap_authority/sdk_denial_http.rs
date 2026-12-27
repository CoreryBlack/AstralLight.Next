//! A durable, current policy denial signed for one SDK business request.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astral_sdk_contracts::{SignedUnifiedSdkBusinessDenial, MAX_DECISION_TTL_MS};
use axum::{
    http::{header::CACHE_CONTROL, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ed25519_dalek::SigningKey;
use policy_engine::UnifiedPolicyDecision;

pub(super) fn response(
    decision: &UnifiedPolicyDecision,
    key_id: &str,
    key: &SigningKey,
    path: &str,
    request: &[u8],
    gateway_deadline: Instant,
) -> Response {
    let UnifiedPolicyDecision::Deny {
        audit_id, validity, ..
    } = decision
    else {
        return super::guarded_response::hold_denial_response(decision.clone(), gateway_deadline)
            .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let unavailable = || {
        let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
        response
            .headers_mut()
            .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
        response
    };
    let expiry = match conservative_signed_expiry(|| {
        Some(
            validity
                .remaining()?
                .min(gateway_deadline.checked_duration_since(Instant::now())?),
        )
    }) {
        Some(value) => value,
        None => return unavailable(),
    };
    let audit_id = audit_id.to_string();
    let signed = match SignedUnifiedSdkBusinessDenial::sign_until(
        key_id, key, path, request, &audit_id, expiry,
    ) {
        Ok(value) => value,
        Err(_) => return unavailable(),
    };
    let mut response = (StatusCode::FORBIDDEN, Json(signed)).into_response();
    let Ok(header) = audit_id.parse() else {
        return unavailable();
    };
    response
        .headers_mut()
        .insert("x-authorization-audit-id", header);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    if validity.remaining().is_none() || Instant::now() >= gateway_deadline {
        return unavailable();
    }
    super::guarded_response::hold_buffered_response(response, validity.clone(), gateway_deadline)
        .unwrap_or_else(|_| unavailable())
}

/// Convert a remaining local interval to a bounded exclusive wire timestamp.
pub(super) fn conservative_signed_expiry(
    remaining: impl FnOnce() -> Option<Duration>,
) -> Option<u64> {
    let wall_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()?;
    let remaining = remaining()?;
    let remaining_ms: u64 = remaining.as_millis().try_into().ok()?;
    let remaining_ms = remaining_ms.checked_sub(1)?.min(MAX_DECISION_TTL_MS);
    (remaining_ms > 0).then_some(())?;
    wall_ms.checked_add(remaining_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_expiry_requires_remaining_time_and_caps_the_protocol_window() {
        assert_eq!(conservative_signed_expiry(|| None), None);
        assert_eq!(
            conservative_signed_expiry(|| Some(Duration::from_millis(1))),
            None
        );
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let expiry = conservative_signed_expiry(|| Some(Duration::from_secs(20))).unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(expiry >= before);
        assert!(expiry <= after + MAX_DECISION_TTL_MS);
    }
}
