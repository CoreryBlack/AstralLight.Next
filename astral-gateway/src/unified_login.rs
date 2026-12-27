//! Exact anonymous login transport. Identity verifies the password and card.

use std::{sync::Arc, time::Duration};

use astral_common::unified_login_transport::{
    sign_card_options_transport, sign_credential_reconcile_transport,
    sign_issue_reconcile_transport, sign_login_transport, sign_logout_transport,
    sign_refresh_transport, sign_session_reconcile_transport, sign_switch_transport,
    UNIFIED_CARD_OPTIONS_MAX_BODY, UNIFIED_CARD_OPTIONS_PATH,
    UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY, UNIFIED_CREDENTIAL_RECONCILE_PATH,
    UNIFIED_ISSUE_RECONCILE_MAX_BODY, UNIFIED_ISSUE_RECONCILE_PATH, UNIFIED_LOGIN_MAX_BODY,
    UNIFIED_LOGIN_PATH, UNIFIED_LOGOUT_MAX_BODY, UNIFIED_LOGOUT_PATH, UNIFIED_REFRESH_MAX_BODY,
    UNIFIED_REFRESH_PATH, UNIFIED_SESSION_RECONCILE_MAX_BODY, UNIFIED_SESSION_RECONCILE_PATH,
    UNIFIED_SWITCH_MAX_BODY, UNIFIED_SWITCH_PATH,
};
use astral_common::unified_login_transport::{
    sign_credential_revocation_transport, UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY,
    UNIFIED_CREDENTIAL_REVOCATION_PATH,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified login Gateway configuration")]
pub struct UnifiedLoginGatewayError;

pub struct UnifiedLoginGateway {
    secret: Vec<u8>,
    authority: crate::GatewayTarget,
}

impl UnifiedLoginGateway {
    pub fn new(
        secret: Vec<u8>,
        authority: impl Into<crate::GatewayTarget>,
    ) -> Result<Self, UnifiedLoginGatewayError> {
        if !(32..=1024).contains(&secret.len()) {
            return Err(UnifiedLoginGatewayError);
        }
        Ok(Self {
            secret,
            authority: authority.into(),
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_LOGIN_PATH, post(forward))
            .route(UNIFIED_ISSUE_RECONCILE_PATH, post(forward))
            .route(UNIFIED_CARD_OPTIONS_PATH, post(forward))
            .route(UNIFIED_LOGOUT_PATH, post(forward))
            .route(UNIFIED_REFRESH_PATH, post(forward))
            .route(UNIFIED_SWITCH_PATH, post(forward))
            .route(UNIFIED_SESSION_RECONCILE_PATH, post(forward))
            .route(UNIFIED_CREDENTIAL_RECONCILE_PATH, post(forward))
            .with_state(self)
    }

    pub(crate) fn credential_revocation_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_CREDENTIAL_REVOCATION_PATH, post(forward))
            .with_state(self)
    }

    pub(crate) fn runtime_router(self: Arc<Self>, credential_revocation: bool) -> Router {
        let mut router = self.clone().router();
        if credential_revocation {
            router = router.merge(self.credential_revocation_router());
        }
        router
    }

    /// Isolated fixture assembly; ordinary runtime startup remains closed.
    #[cfg(feature = "test-support")]
    pub fn credential_revocation_router_for_test(self: Arc<Self>) -> Router {
        self.credential_revocation_router()
    }
}

async fn forward(State(gateway): State<Arc<UnifiedLoginGateway>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let content_type = parts.headers.get_all(CONTENT_TYPE);
    let mut content_types = content_type.iter();
    let path = parts.uri.path_and_query().map(|v| v.as_str()).unwrap_or("");
    let max_body = match path {
        UNIFIED_LOGIN_PATH => UNIFIED_LOGIN_MAX_BODY,
        UNIFIED_ISSUE_RECONCILE_PATH => UNIFIED_ISSUE_RECONCILE_MAX_BODY,
        UNIFIED_CARD_OPTIONS_PATH => UNIFIED_CARD_OPTIONS_MAX_BODY,
        UNIFIED_LOGOUT_PATH => UNIFIED_LOGOUT_MAX_BODY,
        UNIFIED_REFRESH_PATH => UNIFIED_REFRESH_MAX_BODY,
        UNIFIED_SWITCH_PATH => UNIFIED_SWITCH_MAX_BODY,
        UNIFIED_SESSION_RECONCILE_PATH => UNIFIED_SESSION_RECONCILE_MAX_BODY,
        UNIFIED_CREDENTIAL_RECONCILE_PATH => UNIFIED_CREDENTIAL_RECONCILE_MAX_BODY,
        UNIFIED_CREDENTIAL_REVOCATION_PATH => UNIFIED_CREDENTIAL_REVOCATION_MAX_BODY,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    if parts.method != Method::POST
        || content_types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || content_types.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, max_body)).await {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let now = match crate::hosted::request_time() {
        Some(time) => time.issued,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let headers = match match path {
        UNIFIED_LOGIN_PATH => sign_login_transport(&gateway.secret, now, &body),
        UNIFIED_ISSUE_RECONCILE_PATH => sign_issue_reconcile_transport(&gateway.secret, now, &body),
        UNIFIED_CARD_OPTIONS_PATH => sign_card_options_transport(&gateway.secret, now, &body),
        UNIFIED_LOGOUT_PATH => sign_logout_transport(&gateway.secret, now, &body),
        UNIFIED_REFRESH_PATH => sign_refresh_transport(&gateway.secret, now, &body),
        UNIFIED_SWITCH_PATH => sign_switch_transport(&gateway.secret, now, &body),
        UNIFIED_SESSION_RECONCILE_PATH => {
            sign_session_reconcile_transport(&gateway.secret, now, &body)
        }
        UNIFIED_CREDENTIAL_RECONCILE_PATH => {
            sign_credential_reconcile_transport(&gateway.secret, now, &body)
        }
        UNIFIED_CREDENTIAL_REVOCATION_PATH => {
            sign_credential_revocation_transport(&gateway.secret, now, &body)
        }
        _ => unreachable!("route checked above"),
    } {
        Ok(headers) => headers,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let Ok(uri) = path.parse::<axum::http::Uri>() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let mut upstream = match gateway
        .authority
        .send(axum::http::Method::POST, uri, headers, body)
        .await
    {
        Ok(response) => response,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let upstream_status = upstream.status();
    tracing::debug!(target:"astral::generation_phase", %path, %upstream_status, "issuer HTTP result");
    if !matches!(
        upstream_status,
        StatusCode::OK
            | StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::CONFLICT
            | StatusCode::SERVICE_UNAVAILABLE
    ) || upstream
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut body = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_RESPONSE_BYTES.saturating_sub(body.len()) => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            _ => {
                tracing::warn!(target:"astral::generation_phase",%path,"issuer response stream interrupted");
                return status(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = upstream_status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        "application/json".parse().expect("static header"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

fn status(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

#[cfg(test)]
mod runtime_route_tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn credential_revocation_is_mounted_only_by_explicit_runtime_option() {
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        )
        .into_bytes();
        let gateway = Arc::new(UnifiedLoginGateway::new(secret, axum::Router::new()).unwrap());
        let request = || {
            Request::builder()
                .method("POST")
                .uri(UNIFIED_CREDENTIAL_REVOCATION_PATH)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            gateway
                .clone()
                .runtime_router(false)
                .oneshot(request())
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            gateway
                .runtime_router(true)
                .oneshot(request())
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
