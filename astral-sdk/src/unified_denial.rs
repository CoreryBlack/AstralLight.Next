//! Verify a business denial against the exact request and pinned authority.
use crate::{read_bounded_response, transport};
use astral_sdk_contracts::SignedUnifiedSdkBusinessDenial;
use ed25519_dalek::VerifyingKey;

pub(super) async fn verify_business_denial(
    response: reqwest::Response,
    key: &VerifyingKey,
    key_id: &str,
    path: &str,
    request: &[u8],
) -> Option<String> {
    let audit = transport::audit_id(response.headers())?;
    if !transport::json_headers(response.headers()) {
        return None;
    }
    let bytes = read_bounded_response(response, 8192).await.ok()?;
    let denial: SignedUnifiedSdkBusinessDenial = serde_json::from_slice(&bytes).ok()?;
    denial
        .verify_current(key, key_id, path, request, &audit)
        .ok()?;
    Some(audit)
}
