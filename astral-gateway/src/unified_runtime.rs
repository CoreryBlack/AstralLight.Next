//! Gateway wiring for the distributed unified authorization runtime.
//!
//! Every registered route uses its own unified token or login transport.
//! Unmigrated routes cannot fall through to the old authorization chain.

use std::future::Future;

use anyhow::Context;
use astral_common::config::{AppConfig, MessageTransport};
#[cfg(test)]
use axum::http::StatusCode;
use axum::{middleware as axum_middleware, Router};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

#[path = "local_operation.rs"]
mod local_operation;
use super::{middleware, observability, owned_rate_limit_middleware, RateLimitState};

pub(super) fn routes(reads: Router, sessions: Router, identities: Router) -> Router {
    astral_common::unified_runtime::scoped_requests(reads.merge(sessions).merge(identities))
}

fn app(config: AppConfig, reads: Router, sessions: Router, identities: Router) -> Router {
    let origins: Vec<_> = config
        .cors
        .allowed_origins
        .iter()
        .filter_map(|origin| origin.parse().ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods(Any)
        .allow_headers(Any)
        .allow_credentials(config.cors.allow_credentials);
    routes(reads, sessions, identities)
        .layer(axum_middleware::from_fn(local_operation::accept))
        .fallback(astral_common::unified_runtime::retired_request)
        .layer(axum_middleware::from_fn(
            middleware::sanitize_internal_auth_headers,
        ))
        .layer(axum_middleware::from_fn_with_state(
            std::sync::Arc::new(RateLimitState::new(&config)),
            owned_rate_limit_middleware,
        ))
        .layer(axum_middleware::from_fn(
            astral_common::error::global_exception_handler,
        ))
        .layer(cors)
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!("http_request", method = %request.method(), path = %request.uri().path())
            },
        ))
        .layer(axum_middleware::from_fn(observability::metrics_middleware))
}

pub(super) async fn run<F>(
    config: AppConfig,
    addr: &str,
    shutdown: F,
    reads: Router,
    sessions: Router,
    identities: Router,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    if config.message_transport()? != MessageTransport::Rabbit {
        return Err(anyhow::anyhow!(
            "unified distributed Gateway requires Rabbit transport"
        ));
    }
    let jobs = local_operation::Owner::new();
    let app = app(config, reads, sessions, identities).layer(axum::Extension(jobs.clone()));
    use astral_common::unified_runtime::{bind_terminal, TerminalConnection, TerminalListener};
    let listener = TerminalListener(tokio::net::TcpListener::bind(addr).await?);
    axum::serve(
        listener,
        app.layer(axum_middleware::from_fn(bind_terminal))
            .into_make_service_with_connect_info::<TerminalConnection>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("unified Gateway HTTP server failed")?;
    jobs.drain().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{HeaderMap, Request},
        routing::post,
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn retired_routes_never_dispatch_or_issue_a_decision() {
        let app = app(
            AppConfig::default(),
            Router::new(),
            Router::new(),
            Router::new(),
        );
        for (method, path) in [
            ("POST", "/api/v1/auth/integrations/identity-mappings"),
            ("PUT", "/api/v1/auth/integrations/identity-mappings/status"),
            ("POST", "/main/api/v1/org-authority-edges/attach"),
            ("GET", "/main/api/v1/org-unit-cards/7"),
            ("POST", "/main/api/v1/org-memberships"),
            ("POST", "/main/api/v1/permission-requests/org-scopes"),
            ("POST", "/main/api/v1/integrations/authorization-decisions"),
            ("GET", "/main/api/v1/permission-rules/check"),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .extension(ConnectInfo(std::net::SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    10003,
                ))))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(response.headers()["cache-control"], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 256)
                .await
                .unwrap();
            assert_eq!(&body[..], br#"{"code":"AUTHORIZATION_PENDING"}"#);
        }
    }

    #[tokio::test]
    async fn unified_gateway_strips_forged_headers_and_never_falls_back_to_legacy() {
        async fn signed_route(headers: HeaderMap) -> StatusCode {
            if headers.get("x-gateway-context-user-id").is_none()
                && headers.get("x-user-id").is_none()
                && headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer test")
            {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
        let mut config = AppConfig::default();
        config.cors.allowed_origins = vec!["https://example.test".into()];
        let router = app(
            config,
            Router::new(),
            Router::new().route("/api/v1/auth/sessions", post(signed_route)),
            Router::new(),
        );
        let peer = ConnectInfo(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            10000,
        )));
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/sessions")
            .header("authorization", "Bearer test")
            .header("x-user-id", "forged")
            .header("x-gateway-context-user-id", "forged")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(peer);
        assert_eq!(
            router.clone().oneshot(request).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
        let mut missing = Request::builder()
            .uri("/api/v1/auth/users/1/cards")
            .body(Body::empty())
            .unwrap();
        missing.extensions_mut().insert(peer);
        assert_eq!(
            router.oneshot(missing).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn explicit_sdk_routes_use_runtime_middleware_and_default_is_closed() {
        use astral_sdk_contracts::{
            UNIFIED_SDK_BUSINESS_RECOVERY_PATH, UNIFIED_SDK_READ_EXECUTION_PATH,
            UNIFIED_SDK_WRITE_EXECUTION_PATH,
        };
        async fn candidate(headers: HeaderMap) -> StatusCode {
            if headers.get("x-user-id").is_none()
                && headers.get("x-gateway-context-user-id").is_none()
                && headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer test")
            {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
        let config = AppConfig::default();
        let sdk = Router::new()
            .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(candidate))
            .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(candidate))
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(candidate));
        let enabled = app(config.clone(), sdk, Router::new(), Router::new());
        let disabled = app(config, Router::new(), Router::new(), Router::new());
        let peer = ConnectInfo(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            10001,
        )));
        for path in [
            UNIFIED_SDK_READ_EXECUTION_PATH,
            UNIFIED_SDK_WRITE_EXECUTION_PATH,
            UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
        ] {
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", "Bearer test")
                .header("x-user-id", "forged")
                .header("x-gateway-context-user-id", "forged")
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(peer);
            assert_eq!(
                enabled.clone().oneshot(request).await.unwrap().status(),
                StatusCode::NO_CONTENT
            );
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(peer);
            assert_eq!(
                disabled.clone().oneshot(request).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }

    #[tokio::test]
    async fn credential_and_sdk_routes_can_share_the_unified_runtime() {
        use astral_common::unified_login_transport::UNIFIED_CREDENTIAL_REVOCATION_PATH;
        use astral_sdk_contracts::UNIFIED_SDK_READ_EXECUTION_PATH;
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        )
        .into_bytes();
        let login = std::sync::Arc::new(
            crate::unified_login::UnifiedLoginGateway::new(secret, axum::Router::new()).unwrap(),
        );
        let sdk = Router::new().route(
            UNIFIED_SDK_READ_EXECUTION_PATH,
            post(|| async { StatusCode::NO_CONTENT }),
        );
        let app = app(
            AppConfig::default(),
            sdk,
            login.runtime_router(true),
            Router::new(),
        );
        let peer = ConnectInfo(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            10002,
        )));
        for (path, expected) in [
            (UNIFIED_SDK_READ_EXECUTION_PATH, StatusCode::NO_CONTENT),
            (UNIFIED_CREDENTIAL_REVOCATION_PATH, StatusCode::BAD_REQUEST),
        ] {
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(peer);
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                expected
            );
        }
    }
}
