//! AstralLight API Gateway
//!
//! 功能（对应 Java `GatewayApplication`）：
//! 1. 内部身份头清洗（防止客户端伪造）
//! 2. 分布式统一凭证校验或单机进程内会话绑定
//! 3. 路由转发到后端服务 + HMAC 签名注入
//! 4. 全局异常处理 + 请求追踪
//! 5. CORS + 限流
//!
//! 分布式节点由 astral-single-node 组合三个服务，仅 Gateway 监听外部请求。

use axum::routing::{any, post};
use axum::{middleware as axum_middleware, Router};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

use astral_common::config::AppConfig;
use astral_common::error::global_exception_handler;
use std::future::Future;

#[path = "middleware.rs"]
pub mod middleware;
#[path = "observability.rs"]
pub mod observability;
#[path = "proxy.rs"]
pub mod proxy;
#[path = "rate_limit.rs"]
pub mod rate_limit;
#[path = "unified_runtime.rs"]
mod unified_runtime;

use self::rate_limit::{owned_rate_limit_middleware, RateLimitState};
use crate::middleware::{memory_session_middleware, sanitize_internal_auth_headers};

// Only the two Identity operations registered by the memory-v1 service.
fn gateway_routes() -> Router<AppConfig> {
    Router::new()
        .route(
            "/api/v1/auth/sessions",
            post(proxy::forward_to_identity_sessions_root),
        )
        .route(
            "/api/v1/auth/sessions/logout",
            post(proxy::forward_to_identity_sessions_root),
        )
        .route("/main/api/v1/{*path}", any(proxy::forward_to_trustgraph))
}

fn configured_routes(
    config: &AppConfig,
    identity: Router,
    trustgraph: Router,
    sdk_enabled: bool,
) -> anyhow::Result<(Router, Router, Router)> {
    use crate::{
        unified_governance::UnifiedGovernanceGateway, unified_login::UnifiedLoginGateway,
        unified_self_read::UnifiedSelfReadGateway,
    };
    use astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH;
    use std::sync::Arc;

    astral_common::unified_runtime::require_unified_runtime()?;
    anyhow::ensure!(
        astral_common::unified_login_transport::unified_login_enabled_from_env()?
            && astral_common::unified_gateway::unified_identity_creation_enabled_from_env()?,
        "unified Gateway routes are incomplete"
    );
    let mapping = astral_common::unified_gateway::unified_sdk_mapping_enabled_from_env()?;
    let revoke =
        astral_common::unified_login_transport::unified_credential_revocation_enabled_from_env()?;
    let secret = std::env::var("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET")
        .map_err(|_| anyhow::anyhow!("unified Gateway key unavailable"))?;
    astral_common::config::validate_gateway_hmac_secret(&secret)?;
    anyhow::ensure!(
        secret != config.gateway.hmac_secret && secret != config.jwt.refresh.secret,
        "unified Gateway key must be independent"
    );
    let profile = &config.jwt.access;
    let key = secret.into_bytes();
    let self_reads = |target: Router| {
        UnifiedSelfReadGateway::new(
            profile,
            key.clone(),
            target,
            UNIFIED_SELF_CONTEXT_PATH.into(),
        )
        .map(Arc::new)
    };
    let governance = Arc::new(UnifiedGovernanceGateway::new(
        profile,
        key.clone(),
        trustgraph.clone(),
    )?);
    let mut reads = self_reads(trustgraph.clone())?
        .router()
        .merge(governance.clone().router());
    if mapping {
        reads = reads.merge(governance.sdk_mapping_router());
    }
    if sdk_enabled {
        let sdk = crate::CandidateUnifiedSdkBusinessGateway::new(profile, key.clone(), trustgraph)
            .map_err(anyhow::Error::msg)?;
        reads = reads.merge(sdk.router());
    }
    let identities = Arc::new(UnifiedGovernanceGateway::new_identity(
        profile,
        key.clone(),
        identity.clone(),
    )?)
    .identity_creation_router()
    .merge(self_reads(identity.clone())?.security_router());
    let login = Arc::new(UnifiedLoginGateway::new(key, identity)?).runtime_router(revoke);
    Ok((reads, login, identities))
}

/// Expose only the Gateway listener once both hosted authorities are ready.
pub async fn run_hosted(
    config: AppConfig,
    addr: &str,
    (identity, clock): (Router, astral_common::unified_runtime::AdmissionClock),
    trustgraph: Router,
    sdk_enabled: bool,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let (reads, sessions, identities) =
        configured_routes(&config, identity, trustgraph, sdk_enabled)?;
    anyhow::ensure!(
        clock().and_then(|w| w.project()).is_some(),
        "trusted time lost before Gateway admission"
    );
    unified_runtime::run(
        config,
        addr,
        shutdown,
        crate::hosted::on_clock(reads, clock.clone()),
        crate::hosted::on_clock(sessions, clock.clone()),
        crate::hosted::on_clock(identities, clock),
    )
    .await
}

#[path = "circuit_breaker.rs"]
mod circuit_breaker;

use astral_authorization_root::memory_v1_session_authority::MemoryV1SessionVerifier;

/// memory—v1: Construct a Gateway router for one supervised in-process composition.
///
/// The caller must validate configuration and retain the unique root owner.
/// This does not open a listener or establish readiness.
pub fn build_in_process_gateway_router(
    config: AppConfig,
    identity: Router,
    trustgraph: Router,
    root: astral_authorization_root::memory_v1_root::RootHandle,
) -> Router {
    build_in_process_gateway_router_with_session_verifier(
        config,
        identity,
        trustgraph,
        root,
        MemoryV1SessionVerifier::deny_all(),
    )
}

/// memory—v1: Build the in-process Gateway with the Identity-owned verifier.
pub fn build_in_process_gateway_router_with_session_verifier(
    config: AppConfig,
    identity: Router,
    trustgraph: Router,
    root: astral_authorization_root::memory_v1_root::RootHandle,
    session_verifier: MemoryV1SessionVerifier,
) -> Router {
    build_in_process_gateway_router_with_session_verifier_and_budget(
        config,
        identity,
        trustgraph,
        root,
        session_verifier,
        astral_authorization_root::memory_v1_request::RequestRootBudget::new(
            proxy::DEFAULT_MAX_ACTIVE_REQUEST_SCOPES,
        ),
    )
}

/// memory—v1: Build the in-process Gateway whose request scopes are admitted
/// through the composition-owned `scope_budget`.
///
/// The composition keeps a clone of the budget to observe live request scopes;
/// exhaustion is rejected per request (503) and never queued.
pub fn build_in_process_gateway_router_with_session_verifier_and_budget(
    config: AppConfig,
    identity: Router,
    trustgraph: Router,
    root: astral_authorization_root::memory_v1_root::RootHandle,
    session_verifier: MemoryV1SessionVerifier,
    scope_budget: astral_authorization_root::memory_v1_request::RequestRootBudget,
) -> Router {
    let (identity_issuer, identity_verifier) =
        astral_common::middleware::gateway_signature::in_process_gateway_source();
    let (trustgraph_issuer, trustgraph_verifier) =
        astral_common::middleware::gateway_signature::in_process_gateway_source();
    let identity = identity.layer(axum_middleware::from_fn_with_state(
        (config.clone(), identity_verifier),
        astral_common::middleware::gateway_signature::in_process_gateway_signature_middleware,
    ));
    let trustgraph = trustgraph.layer(axum_middleware::from_fn_with_state(
        (config.clone(), trustgraph_verifier),
        astral_common::middleware::gateway_signature::in_process_gateway_signature_middleware,
    ));
    let router = build_gateway_router(config).layer(axum::Extension(
        proxy::InProcessTargets::with_session_verifier_and_budget(
            identity,
            trustgraph,
            std::sync::Arc::new(identity_issuer),
            std::sync::Arc::new(trustgraph_issuer),
            root,
            session_verifier,
            scope_budget,
        ),
    ));
    astral_common::unified_runtime::scoped_requests(router)
}

// memory—v1: Assemble the Gateway middleware independently of listener ownership.
fn build_gateway_router(config: AppConfig) -> Router {
    // 配置 CORS。AppConfig 已在启动前拒绝 wildcard、缺失和不安全 origin，
    // 这里仅构造显式 allow-list，避免运行时镜像任意请求 Origin。
    let origins: Vec<_> = config
        .cors
        .allowed_origins
        .iter()
        .filter_map(|origin| origin.parse().ok())
        .collect();
    // 显式 origin 分支必须补 allow_methods/allow_headers：
    // tower-http 默认 Const(None)，预检响应不带
    // Access-Control-Allow-Methods/Headers → 浏览器预检必然失败。
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods(Any)
        .allow_headers(Any)
        .allow_credentials(config.cors.allow_credentials);

    gateway_routes()
        .route_layer(axum_middleware::from_fn(memory_session_middleware))
        .layer(axum_middleware::from_fn(sanitize_internal_auth_headers))
        .layer(axum_middleware::from_fn_with_state(
            std::sync::Arc::new(RateLimitState::new(&config)),
            owned_rate_limit_middleware,
        ))
        .layer(axum_middleware::from_fn(global_exception_handler))
        .layer(cors)
        .layer(
            tower_http::trace::TraceLayer::new_for_http().make_span_with(
                |request: &axum::http::Request<axum::body::Body>| {
                    tracing::info_span!(
                        "http_request",
                        method = %request.method(),
                        path = %request.uri().path(),
                    )
                },
            ),
        )
        // 最外层指标中间件：看到最终状态码（认证授权 401/403、限流 429、404）。
        .layer(axum_middleware::from_fn(observability::metrics_middleware))
        .with_state(config)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use axum::Router;
    use tower::ServiceExt;

    use super::axum_middleware;
    use astral_common::config::AppConfig;

    #[tokio::test]
    async fn retired_monitor_and_private_mfa_paths_never_reach_upstream() {
        let app = super::gateway_routes().with_state(AppConfig::default());
        for (method, path, expected) in [
            ("GET", "/api/v1/monitor/alert-rules", 404),
            ("POST", "/api/v1/monitor/alert-rules", 404),
            ("GET", "/api/v1/monitor/alert-rules/7", 404),
            ("PUT", "/api/v1/monitor/alert-rules/7", 404),
            ("DELETE", "/api/v1/monitor/alert-rules/7", 404),
            ("PUT", "/api/v1/monitor/alert-rules/7/toggle", 404),
            ("GET", "/api/v1/monitor/rules", 404),
            ("GET", "/api/v1/monitor/alerts/rules", 404),
            ("GET", "/api/v1/monitor/audit-logs", 404),
            ("GET", "/api/v1/monitor/channels", 404),
            ("PUT", "/api/v1/monitor/alerts/7/toggle", 404),
            ("POST", "/api/v1/monitor/notifications/%37/test", 404),
            ("POST", "/api/v1/auth/mfa/enable", 404),
            ("POST", "/api/v1/auth/mfa/disable", 404),
            ("POST", "/api/v1/auth/mfa/recovery-codes", 404),
            ("POST", "/api/v1/auth/mfa/status", 404),
            ("GET", "/api/v1/auth/mfa/verify", 404),
            ("GET", "/main/api/v1/permission-requests/7/approve", 400),
            ("POST", "/main/api/v1/delegations/7/other/revoke", 400),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn gateway_route_contract_excludes_service_direct_health_paths() {
        let app = super::gateway_routes().with_state(AppConfig::default());
        for path in [
            "/api/health",
            "/api/health/metrics",
            "/actuator/health",
            "/actuator/health/detailed",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                404,
                "service-direct health path must not be proxied by Gateway: {path}"
            );
        }

        for path in ["/api/v1/monitor/system-info", "/api/v1/monitor/metrics"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                404,
                "legacy gateway must not proxy protected Monitor routes: {path}"
            );
        }
    }

    #[tokio::test]
    async fn single_node_exposes_only_memory_session_methods() {
        let app = super::gateway_routes().with_state(AppConfig::default());
        for path in [
            "/users",
            "/me",
            "/profile",
            "/register",
            "/password/reset/token",
            "/sessions/refresh",
            "/sessions/switch-card",
            "/sessions/revoke",
            "/session-operations/7",
            "/integrations/identity-mappings",
        ] {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/auth{path}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                404,
                "{path}"
            );
        }
        for path in ["/api/v1/auth/sessions", "/api/v1/auth/sessions/logout"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(request).await.unwrap().status(), 405);
        }
    }

    #[tokio::test]
    async fn unknown_path_with_bearer_is_not_authenticated_before_404() {
        let app = Router::new()
            .route("/known", axum::routing::get(|| async { "ok" }))
            .route_layer(axum_middleware::from_fn(super::memory_session_middleware))
            .with_state(AppConfig::default());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/unknown")
                    .header("authorization", "Bearer definitely-invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
    }
}
