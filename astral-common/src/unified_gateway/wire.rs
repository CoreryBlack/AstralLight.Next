//! Strict wire encoding for the candidate dual-card Gateway context.

use std::num::NonZeroU64;
use std::str::FromStr;

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use axum::http::{HeaderMap, HeaderName, HeaderValue};

use super::{
    sign_unified_gateway_context, unified_gateway_body_digest, verify_unified_gateway_context,
    ObservedGatewayRequest, UnifiedGatewayContext, UnifiedGatewayError,
    VerifiedUnifiedGatewayContext, MAX_BODY_BYTES,
};

const VERSION: &str = "x-gateway-context-version";
const USER: &str = "x-gateway-context-user-id";
const IDENTITY_CARD: &str = "x-gateway-context-identity-card-id";
const USER_CARD: &str = "x-gateway-context-user-card-id";
const TENANT: &str = "x-gateway-context-tenant-id";
const SESSION: &str = "x-gateway-context-session-id";
const SESSION_GENERATION: &str = "x-gateway-context-session-generation";
const SESSION_EPOCH: &str = "x-gateway-context-session-epoch";
const TOKEN_EXPIRES_AT: &str = "x-gateway-context-token-expires-at";
const TOKEN_DIGEST: &str = "x-gateway-context-token-digest";
const TOKEN: &str = "x-gateway-context-token-id";
const FAMILY: &str = "x-gateway-context-family-id";
const OPERATION: &str = "x-gateway-context-operation-id";
const TIMESTAMP: &str = "x-gateway-context-issued-at-ms";
const SIGNATURE: &str = "x-gateway-context-signature";
const CONTEXT_HEADERS: &[&str] = &[
    VERSION,
    USER,
    IDENTITY_CARD,
    USER_CARD,
    TENANT,
    SESSION,
    SESSION_GENERATION,
    SESSION_EPOCH,
    TOKEN_EXPIRES_AT,
    TOKEN_DIGEST,
    TOKEN,
    FAMILY,
    OPERATION,
    TIMESTAMP,
    SIGNATURE,
];
const LEGACY_IDENTITY_HEADERS: &[&str] = &[
    "x-gateway-auth",
    "x-gateway-ts",
    "x-gateway-signature",
    "x-user-id",
    "x-identity-card-id",
    "x-user-card-id",
    "x-user-card-tenant-id",
    "x-user-card-domain-id",
    "x-tenant-id",
    "x-domain-id",
    "x-token-id",
    "x-token-use",
    "x-principal-kind",
    "x-claims-version",
    "x-action-codes",
    "x-user-roles",
    "x-has-required",
    "x-required-permission",
    "x-resource-owner-id",
];

fn insert(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> Result<(), UnifiedGatewayError> {
    headers.insert(
        HeaderName::from_static(name),
        HeaderValue::from_str(value).map_err(|_| UnifiedGatewayError::InvalidHeaders)?,
    );
    Ok(())
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, UnifiedGatewayError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(UnifiedGatewayError::InvalidHeaders);
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| UnifiedGatewayError::InvalidHeaders)
}

fn required<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, UnifiedGatewayError> {
    one(headers, name)?
        .filter(|value| !value.is_empty())
        .ok_or(UnifiedGatewayError::InvalidHeaders)
}

fn parse_id(value: &str) -> Result<AuthorizationId, UnifiedGatewayError> {
    AuthorizationId::from_str(value).map_err(|_| UnifiedGatewayError::InvalidHeaders)
}

fn canonical_u64(value: &str) -> Result<u64, UnifiedGatewayError> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| UnifiedGatewayError::InvalidHeaders)?;
    if parsed.to_string() != value {
        return Err(UnifiedGatewayError::InvalidHeaders);
    }
    Ok(parsed)
}

fn digest32(value: &str) -> Result<[u8; 32], UnifiedGatewayError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(UnifiedGatewayError::InvalidHeaders);
    }
    hex::decode(value)
        .map_err(|_| UnifiedGatewayError::InvalidHeaders)?
        .try_into()
        .map_err(|_| UnifiedGatewayError::InvalidHeaders)
}

/// Return a fresh internal-header map; Gateway must strip all client supplied
/// `x-gateway-*` fields before installing these values. Identity/session source
/// validation and secure service transport remain the caller's responsibility.
pub fn encode_unified_gateway_headers(
    secret: &[u8],
    context: &UnifiedGatewayContext,
) -> Result<HeaderMap, UnifiedGatewayError> {
    let signature = sign_unified_gateway_context(secret, context)?;
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (VERSION, "1".to_owned()),
        (USER, context.identity.user_id.to_string()),
        (IDENTITY_CARD, context.identity.identity_card_id.to_string()),
        (USER_CARD, context.identity.user_card_id.to_string()),
        (TENANT, context.identity.tenant_id.to_string()),
        (SESSION, context.session_id.to_string()),
        (SESSION_GENERATION, context.session_generation.to_string()),
        (SESSION_EPOCH, context.session_epoch.to_string()),
        (TOKEN_EXPIRES_AT, context.token_expires_at.to_string()),
        (TOKEN_DIGEST, hex::encode(context.token_digest)),
        (TOKEN, context.token_id.to_string()),
        (FAMILY, context.family_id.to_string()),
        (TIMESTAMP, context.issued_at_ms.to_string()),
        (SIGNATURE, hex::encode(signature)),
    ] {
        insert(&mut headers, name, &value)?;
    }
    if let Some(operation_id) = context.operation_id {
        insert(&mut headers, OPERATION, &operation_id.to_string())?;
    }
    Ok(headers)
}

/// Decode exactly one value for each field and verify it against the actual
/// request. Neither v3 fallback nor a mixture of v3 and this edition is allowed.
/// `actual.operation_id` must be extracted independently from the actual write
/// request, not copied from an unsigned or unverified client identity header.
pub fn verify_unified_gateway_headers(
    secret: &[u8],
    headers: &HeaderMap,
    actual: &ObservedGatewayRequest<'_>,
    now_ms: i64,
    max_clock_skew_ms: u64,
    max_body_bytes: usize,
) -> Result<VerifiedUnifiedGatewayContext, UnifiedGatewayError> {
    if LEGACY_IDENTITY_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
        || headers.keys().any(|name| {
            name.as_str().starts_with("x-gateway-context-")
                && !CONTEXT_HEADERS.contains(&name.as_str())
        })
        || required(headers, VERSION)? != "1"
    {
        return Err(UnifiedGatewayError::InvalidHeaders);
    }
    if max_body_bytes == 0 || max_body_bytes > MAX_BODY_BYTES || actual.body.len() > max_body_bytes
    {
        return Err(UnifiedGatewayError::BodyTooLarge);
    }
    let session_generation =
        NonZeroU64::new(canonical_u64(required(headers, SESSION_GENERATION)?)?)
            .ok_or(UnifiedGatewayError::InvalidHeaders)?;
    let session_epoch = NonZeroU64::new(canonical_u64(required(headers, SESSION_EPOCH)?)?)
        .ok_or(UnifiedGatewayError::InvalidHeaders)?;
    let token_expires_at = i64::try_from(canonical_u64(required(headers, TOKEN_EXPIRES_AT)?)?)
        .map_err(|_| UnifiedGatewayError::InvalidHeaders)?;
    let issued_at_u64 = canonical_u64(required(headers, TIMESTAMP)?)?;
    let issued_at_ms =
        i64::try_from(issued_at_u64).map_err(|_| UnifiedGatewayError::InvalidHeaders)?;
    let operation_id = one(headers, OPERATION)?.map(parse_id).transpose()?;
    let token_digest = digest32(required(headers, TOKEN_DIGEST)?)?;
    let signature = digest32(required(headers, SIGNATURE)?)?;
    let context = UnifiedGatewayContext {
        identity: CandidateIdentity {
            user_id: parse_id(required(headers, USER)?)?,
            identity_card_id: parse_id(required(headers, IDENTITY_CARD)?)?,
            user_card_id: parse_id(required(headers, USER_CARD)?)?,
            tenant_id: parse_id(required(headers, TENANT)?)?,
        },
        session_id: parse_id(required(headers, SESSION)?)?,
        session_generation,
        session_epoch,
        token_expires_at,
        token_digest,
        token_id: parse_id(required(headers, TOKEN)?)?,
        family_id: parse_id(required(headers, FAMILY)?)?,
        audience: actual.audience.to_owned(),
        method: actual.method.to_owned(),
        path_and_query: actual.path_and_query.to_owned(),
        body_digest: unified_gateway_body_digest(actual.body),
        operation_id,
        issued_at_ms,
    };
    verify_unified_gateway_context(
        secret,
        context,
        &signature,
        actual,
        now_ms,
        max_clock_skew_ms,
        max_body_bytes,
    )
}
