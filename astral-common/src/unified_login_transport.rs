//! Gateway-to-Identity authentication for anonymous session operations.
//!
//! This signature binds the exact request body, but conveys no authenticated
//! user. Identity must independently validate the credential and selected card.

use astral_types::unified_authorization::AuthorizationId;
use axum::http::{HeaderMap, HeaderValue, Method};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const UNIFIED_LOGIN_PATH: &str = "/api/v1/auth/sessions";
pub const UNIFIED_LOGIN_MAX_BODY: usize = 8 * 1024;
pub const UNIFIED_CARD_OPTIONS_PATH: &str = "/api/v1/auth/sessions/card-options";
pub const UNIFIED_CARD_OPTIONS_MAX_BODY: usize = 8 * 1024;
pub const UNIFIED_LOGOUT_PATH: &str = "/api/v1/auth/sessions/logout";
pub const UNIFIED_LOGOUT_MAX_BODY: usize = 20 * 1024;
pub const UNIFIED_REFRESH_PATH: &str = "/api/v1/auth/sessions/refresh";
pub const UNIFIED_REFRESH_MAX_BODY: usize = 20 * 1024;
pub const UNIFIED_SWITCH_PATH: &str = "/api/v1/auth/sessions/switch-card";
pub const UNIFIED_SWITCH_MAX_BODY: usize = 20 * 1024;
pub const UNIFIED_SESSION_RECONCILE_PATH: &str = "/api/v1/auth/session-reconciliations";
pub const UNIFIED_SESSION_RECONCILE_MAX_BODY: usize = 20 * 1024;
pub const UNIFIED_ISSUE_RECONCILE_PATH: &str = "/api/v1/auth/session-issuance-reconciliations";
pub const UNIFIED_ISSUE_RECONCILE_MAX_BODY: usize = 8 * 1024;
pub const UNIFIED_CREDENTIAL_REVOCATION_PATH: &str = "/api/v1/auth/credentials/revocations";
pub const UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY: usize = 20 * 1024;
pub const UNIFIED_CREDENTIAL_RECONCILE_PATH: &str =
    "/api/v1/auth/credentials/revocations/reconcile";
pub const UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY: usize = 20 * 1024;
const TIMESTAMP: &str = "x-gateway-login-timestamp";
const SIGNATURE: &str = "x-gateway-login-signature";
const DOMAIN: &[u8] = b"astrallight/gateway-unified-login/1\0";
const MAX_SKEW_MS: u64 = 30_000;

/// Contains a password and deliberately does not implement Debug or Serialize.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedLoginRequest {
    pub factor_code: Option<String>,
    pub operation_id: AuthorizationId,
    pub login_name: String,
    pub password: String,
    pub user_card_id: AuthorizationId,
}

/// Password-bearing authentication input; no caller-supplied user or tenant.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedCardOptionsRequest {
    pub operation_id: AuthorizationId,
    pub login_name: String,
    pub password: String,
    pub after_user_card_id: Option<AuthorizationId>,
}

/// Contains a bearer credential and deliberately does not implement Debug.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedLogoutRequest {
    pub operation_id: AuthorizationId,
    pub refresh_token: String,
}

/// Refresh and logout have the same sensitive wire fields but separate paths.
pub type UnifiedRefreshRequest = UnifiedLogoutRequest;
/// Reconciliation needs the original refresh credential, not a new one.
pub type UnifiedCredentialReconcileRequest = UnifiedLogoutRequest;
/// Candidate self-revocation uses the original refresh and a stable operation.
pub type UnifiedCredentialRevocationRequest = UnifiedLogoutRequest;

/// A refresh credential and explicit target card/tenant; never log this body.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedSwitchRequest {
    pub operation_id: AuthorizationId,
    pub refresh_token: String,
    pub target_user_card_id: AuthorizationId,
    pub target_tenant_id: AuthorizationId,
}

/// Original token and operation are required; target is present only for a
/// switch. This body is sensitive and deliberately implements no Debug.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedSessionReconcileRequest {
    pub operation_id: AuthorizationId,
    pub refresh_token: String,
    pub kind: UnifiedSessionReconcileKind,
    pub target_user_card_id: Option<AuthorizationId>,
    pub target_tenant_id: Option<AuthorizationId>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnifiedSessionReconcileKind {
    Refresh,
    Switch,
    Logout,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid unified login transport")]
pub struct UnifiedLoginTransportError;

/// Both Gateway and Identity must freeze the same explicit startup selection.
pub fn unified_login_enabled_from_env() -> Result<bool, UnifiedLoginTransportError> {
    match std::env::var("ASTRAL_UNIFIED_LOGIN_ENABLED") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "true" => Ok(true),
        Ok(value) if value == "false" => Ok(false),
        _ => Err(UnifiedLoginTransportError),
    }
}

fn parse_credential_revocation_enabled(
    value: Option<&str>,
) -> Result<bool, UnifiedLoginTransportError> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(UnifiedLoginTransportError),
    }
}

/// Explicit deployment selection; both services must use the same setting.
pub fn unified_credential_revocation_enabled_from_env() -> Result<bool, UnifiedLoginTransportError>
{
    match std::env::var("ASTRAL_UNIFIED_CREDENTIAL_REVOCATION_ENABLED") {
        Ok(value) => parse_credential_revocation_enabled(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_credential_revocation_enabled(None),
        Err(_) => Err(UnifiedLoginTransportError),
    }
}

fn mac(
    secret: &[u8],
    path: &'static str,
    max_body: usize,
    timestamp: i64,
    body: &[u8],
) -> Result<Hmac<Sha256>, UnifiedLoginTransportError> {
    if !(32..=1024).contains(&secret.len()) || timestamp <= 0 || body.len() > max_body {
        return Err(UnifiedLoginTransportError);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| UnifiedLoginTransportError)?;
    mac.update(DOMAIN);
    mac.update(path.as_bytes());
    mac.update(&timestamp.to_be_bytes());
    mac.update(&Sha256::digest(body));
    Ok(mac)
}

/// Produce only the internal headers; never forward caller-provided identity headers.
pub fn sign_login_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_LOGIN_PATH,
        UNIFIED_LOGIN_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_card_options_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_CARD_OPTIONS_PATH,
        UNIFIED_CARD_OPTIONS_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_logout_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_LOGOUT_PATH,
        UNIFIED_LOGOUT_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_refresh_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_REFRESH_PATH,
        UNIFIED_REFRESH_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_switch_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_SWITCH_PATH,
        UNIFIED_SWITCH_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_credential_reconcile_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_CREDENTIAL_RECONCILE_PATH,
        UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_session_reconcile_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_SESSION_RECONCILE_PATH,
        UNIFIED_SESSION_RECONCILE_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_issue_reconcile_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_ISSUE_RECONCILE_PATH,
        UNIFIED_ISSUE_RECONCILE_MAX_BODY,
        timestamp_ms,
        body,
    )
}

pub fn sign_credential_revocation_transport(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    sign_transport(
        secret,
        UNIFIED_CREDENTIAL_REVOCATION_PATH,
        UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY,
        timestamp_ms,
        body,
    )
}

fn sign_transport(
    secret: &[u8],
    path: &'static str,
    max_body: usize,
    timestamp_ms: i64,
    body: &[u8],
) -> Result<HeaderMap, UnifiedLoginTransportError> {
    let signature = mac(secret, path, max_body, timestamp_ms, body)?
        .finalize()
        .into_bytes();
    let mut headers = HeaderMap::new();
    headers.insert(
        TIMESTAMP,
        HeaderValue::from_str(&timestamp_ms.to_string()).map_err(|_| UnifiedLoginTransportError)?,
    );
    headers.insert(
        SIGNATURE,
        HeaderValue::from_str(&hex::encode(signature)).map_err(|_| UnifiedLoginTransportError)?,
    );
    Ok(headers)
}

/// Check an exact POST and body with one canonical header value of each kind.
pub fn verify_login_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (UNIFIED_LOGIN_PATH, UNIFIED_LOGIN_MAX_BODY),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_card_options_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (UNIFIED_CARD_OPTIONS_PATH, UNIFIED_CARD_OPTIONS_MAX_BODY),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_logout_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (UNIFIED_LOGOUT_PATH, UNIFIED_LOGOUT_MAX_BODY),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_refresh_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (UNIFIED_REFRESH_PATH, UNIFIED_REFRESH_MAX_BODY),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_switch_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (UNIFIED_SWITCH_PATH, UNIFIED_SWITCH_MAX_BODY),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_credential_reconcile_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (
            UNIFIED_CREDENTIAL_RECONCILE_PATH,
            UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY,
        ),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_session_reconcile_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (
            UNIFIED_SESSION_RECONCILE_PATH,
            UNIFIED_SESSION_RECONCILE_MAX_BODY,
        ),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_issue_reconcile_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (
            UNIFIED_ISSUE_RECONCILE_PATH,
            UNIFIED_ISSUE_RECONCILE_MAX_BODY,
        ),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

pub fn verify_credential_revocation_transport(
    secret: &[u8],
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    verify_transport(
        secret,
        (
            UNIFIED_CREDENTIAL_REVOCATION_PATH,
            UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY,
        ),
        method,
        path_and_query,
        headers,
        body,
        now_ms,
    )
}

fn verify_transport(
    secret: &[u8],
    route: (&'static str, usize),
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now_ms: i64,
) -> Result<(), UnifiedLoginTransportError> {
    if method != Method::POST
        || path_and_query != route.0
        || now_ms <= 0
        || headers.keys().any(|name| {
            name.as_str().starts_with("x-gateway-login-")
                && ![TIMESTAMP, SIGNATURE].contains(&name.as_str())
        })
    {
        return Err(UnifiedLoginTransportError);
    }
    let one = |name: &str| -> Result<&str, UnifiedLoginTransportError> {
        let mut values = headers.get_all(name).iter();
        let value = values.next().ok_or(UnifiedLoginTransportError)?;
        if values.next().is_some() {
            return Err(UnifiedLoginTransportError);
        }
        value.to_str().map_err(|_| UnifiedLoginTransportError)
    };
    let timestamp_text = one(TIMESTAMP)?;
    let timestamp: i64 = timestamp_text
        .parse()
        .map_err(|_| UnifiedLoginTransportError)?;
    if timestamp.to_string() != timestamp_text || now_ms.abs_diff(timestamp) > MAX_SKEW_MS {
        return Err(UnifiedLoginTransportError);
    }
    let signature = one(SIGNATURE)?;
    if signature.len() != 64
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(UnifiedLoginTransportError);
    }
    let signature = hex::decode(signature).map_err(|_| UnifiedLoginTransportError)?;
    mac(secret, route.0, route.1, timestamp, body)?
        .verify_slice(&signature)
        .map_err(|_| UnifiedLoginTransportError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_revocation_flag_is_explicit_and_strict() {
        assert!(!parse_credential_revocation_enabled(None).unwrap());
        assert!(!parse_credential_revocation_enabled(Some("false")).unwrap());
        assert!(parse_credential_revocation_enabled(Some("true")).unwrap());
        for value in ["", "TRUE", "1", " true", "false "] {
            assert!(parse_credential_revocation_enabled(Some(value)).is_err());
        }
    }

    #[test]
    fn session_reconcile_signature_is_bound_to_its_own_path_and_body() {
        let key = [0x31; 32];
        let body = br#"{"operationId":"test","kind":"LOGOUT"}"#;
        let headers = sign_session_reconcile_transport(&key, 100_000, body).unwrap();
        assert!(verify_session_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_SESSION_RECONCILE_PATH,
            &headers,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_logout_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGOUT_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_refresh_transport(
            &key,
            &Method::POST,
            UNIFIED_REFRESH_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_session_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_SESSION_RECONCILE_PATH,
            &headers,
            b"changed",
            100_001
        )
        .is_err());
    }

    #[test]
    fn issue_reconciliation_cannot_be_signed_as_a_login_write() {
        let key = [0x32; 32];
        let body = br#"{"operationId":"test"}"#;
        let headers = sign_issue_reconcile_transport(&key, 100_000, body).unwrap();
        assert!(verify_issue_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_ISSUE_RECONCILE_PATH,
            &headers,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_issue_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_ISSUE_RECONCILE_PATH,
            &headers,
            b"changed",
            100_001
        )
        .is_err());
    }

    #[test]
    fn credential_revocation_signature_cannot_be_reused_for_reconciliation() {
        let key = [42; 32];
        let body = br#"{"operationId":"test"}"#;
        let headers = sign_credential_revocation_transport(&key, 100_000, body).unwrap();
        assert!(verify_credential_revocation_transport(
            &key,
            &Method::POST,
            UNIFIED_CREDENTIAL_REVOCATION_PATH,
            &headers,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_credential_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_CREDENTIAL_RECONCILE_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_credential_revocation_transport(
            &key,
            &Method::POST,
            UNIFIED_CREDENTIAL_REVOCATION_PATH,
            &headers,
            b"changed",
            100_001
        )
        .is_err());
    }

    #[test]
    fn card_options_signature_is_bound_to_the_exact_authentication_request() {
        let key = [41; 32];
        let operation = AuthorizationId::from_bytes([1; 16]);
        let body = serde_json::to_vec(&serde_json::json!({
            "operationId": operation,
            "loginName": "example-user",
            "password": uuid::Uuid::new_v4().to_string(),
        }))
        .unwrap();
        let input: UnifiedCardOptionsRequest = serde_json::from_slice(&body).unwrap();
        assert_eq!(input.operation_id, operation);
        assert!(input.after_user_card_id.is_none());
        let headers = sign_card_options_transport(&key, 100_000, &body).unwrap();
        assert!(verify_card_options_transport(
            &key,
            &Method::POST,
            UNIFIED_CARD_OPTIONS_PATH,
            &headers,
            &body,
            100_001
        )
        .is_ok());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &headers,
            &body,
            100_001
        )
        .is_err());
        assert!(verify_card_options_transport(
            &key,
            &Method::POST,
            UNIFIED_CARD_OPTIONS_PATH,
            &headers,
            b"changed",
            100_001
        )
        .is_err());
        let mut expanded: serde_json::Value = serde_json::from_slice(&body).unwrap();
        expanded["tenantId"] = serde_json::json!(operation);
        assert!(serde_json::from_value::<UnifiedCardOptionsRequest>(expanded).is_err());
    }

    #[test]
    fn signature_binds_the_body_path_and_clock() {
        let key = [42; 32];
        let body = br#"{"operationId":"test"}"#;
        let headers = sign_login_transport(&key, 100_000, body).unwrap();
        let credential = sign_credential_reconcile_transport(&key, 100_000, body).unwrap();
        assert!(verify_credential_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_CREDENTIAL_RECONCILE_PATH,
            &credential,
            body,
            100_001,
        )
        .is_ok());
        assert!(verify_logout_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGOUT_PATH,
            &credential,
            body,
            100_001,
        )
        .is_err());
        assert!(verify_credential_reconcile_transport(
            &key,
            &Method::POST,
            UNIFIED_CREDENTIAL_RECONCILE_PATH,
            &credential,
            b"changed",
            100_001,
        )
        .is_err());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &headers,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &headers,
            b"changed",
            100_001
        )
        .is_err());
        assert!(verify_logout_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGOUT_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        let switched = sign_switch_transport(&key, 100_000, body).unwrap();
        assert!(verify_switch_transport(
            &key,
            &Method::POST,
            UNIFIED_SWITCH_PATH,
            &switched,
            body,
            100_001,
        )
        .is_ok());
        assert!(verify_refresh_transport(
            &key,
            &Method::POST,
            UNIFIED_REFRESH_PATH,
            &switched,
            body,
            100_001,
        )
        .is_err());
        assert!(verify_switch_transport(
            &key,
            &Method::POST,
            UNIFIED_SWITCH_PATH,
            &switched,
            b"changed",
            100_001,
        )
        .is_err());
        let logout = sign_logout_transport(&key, 100_000, body).unwrap();
        assert!(verify_logout_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGOUT_PATH,
            &logout,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &logout,
            body,
            100_001
        )
        .is_err());
        let refreshed = sign_refresh_transport(&key, 100_000, body).unwrap();
        assert!(verify_refresh_transport(
            &key,
            &Method::POST,
            UNIFIED_REFRESH_PATH,
            &refreshed,
            body,
            100_001
        )
        .is_ok());
        assert!(verify_logout_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGOUT_PATH,
            &refreshed,
            body,
            100_001
        )
        .is_err());
        assert!(verify_login_transport(
            &key,
            &Method::GET,
            UNIFIED_LOGIN_PATH,
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            "/api/v1/auth/sessions?x=1",
            &headers,
            body,
            100_001
        )
        .is_err());
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &headers,
            body,
            130_001
        )
        .is_err());
        let mut duplicated = headers.clone();
        duplicated.append(TIMESTAMP, HeaderValue::from_static("100000"));
        assert!(verify_login_transport(
            &key,
            &Method::POST,
            UNIFIED_LOGIN_PATH,
            &duplicated,
            body,
            100_001
        )
        .is_err());
    }
}
