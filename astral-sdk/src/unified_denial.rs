//! Verify a business denial against the exact request and pinned authority.
use astral_sdk_contracts::SignedUnifiedSdkBusinessDenial;
use ed25519_dalek::VerifyingKey;
use reqwest::header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE};

use crate::{read_bounded_response, unified_recovery::canonical_audit_id};

pub(super) async fn verify_business_denial(
    response: reqwest::Response,
    key: &VerifyingKey,
    key_id: &str,
    path: &str,
    request: &[u8],
) -> Option<String> {
    fn one<'a>(headers: &'a reqwest::header::HeaderMap, name: &str) -> Option<&'a str> {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(value)
    }
    let headers = response.headers();
    let audit = one(headers, "x-authorization-audit-id")
        .filter(|v| canonical_audit_id(v))?
        .to_owned();
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    if one(headers, CACHE_CONTROL.as_str()) != Some("no-store")
        || one(headers, CONTENT_TYPE.as_str()) != Some("application/json")
        || encodings
            .next()
            .is_some_and(|v| v.as_bytes() != b"identity")
        || encodings.next().is_some()
    {
        return None;
    }
    let bytes = read_bounded_response(response, 8192).await.ok()?;
    let denial: SignedUnifiedSdkBusinessDenial = serde_json::from_slice(&bytes).ok()?;
    denial
        .verify_current(key, key_id, path, request, &audit)
        .ok()?;
    Some(audit)
}
