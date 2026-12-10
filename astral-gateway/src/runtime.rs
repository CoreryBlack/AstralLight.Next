//! AstralLight API Gateway
//!
//! 功能（对应 Java `GatewayApplication`）：
//! 1. 内部身份头清洗（防止客户端伪造）
//! 2. JWT 验证 + 公共路径放行 + 租户状态拦截
//! 3. 路由转发到后端服务 + HMAC 签名注入
//! 4. 全局异常处理 + 请求追踪
//! 5. CORS + 限流
//!
//! 启动：
//! ```bash
//! cargo run -p astral-gateway
//! # 或指定配置
//! LISTEN_ADDR=0.0.0.0:9001 cargo run -p astral-gateway
//! ```

use axum::routing::{any, post};
use axum::{middleware as axum_middleware, Router};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

use anyhow::Context;
use astral_common::config::{AppConfig, JwtValidationRole};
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
use crate::middleware::{jwt_auth_middleware, sanitize_internal_auth_headers};

type UnifiedGatewayRoutes = (Router, Router, bool, Router);

/// Explicit unified-distributed extensions. Defaults keep both paths closed.
#[derive(Clone, Copy, Default)]
pub struct UnifiedGatewayExtensions {
    /// `None` disables SDK routes; `Some(true)` additionally allows only a
    /// literal loopback HTTP upstream, otherwise HTTPS is required.
    pub sdk_allow_insecure_loopback: Option<bool>,
    pub credential_revocation: bool,
}

fn prepare_unified_routes(
    config: &AppConfig,
    unified_login_enabled: bool,
    unified_identity_creation_enabled: bool,
    unified_sdk_mapping_enabled: bool,
    sdk_business_loopback_http: Option<bool>,
    credential_revocation: bool,
) -> anyhow::Result<UnifiedGatewayRoutes> {
    if (unified_identity_creation_enabled
        || unified_sdk_mapping_enabled
        || sdk_business_loopback_http.is_some()
        || credential_revocation)
        && !unified_login_enabled
    {
        return Err(anyhow::anyhow!(
            "unified identity, SDK and credential routes require unified login"
        ));
    }
    match std::env::var("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET") {
        Ok(secret) => {
            astral_common::config::validate_gateway_hmac_secret(&secret)?;
            if secret == config.gateway.hmac_secret
                || (!config.jwt.refresh.secret.is_empty() && secret == config.jwt.refresh.secret)
            {
                return Err(anyhow::anyhow!("unified Gateway key must be independent"));
            }
            let gateway = crate::unified_self_read::UnifiedSelfReadGateway::new(
                &config.jwt.access,
                secret.as_bytes().to_vec(),
                &config.trust_graph_uri,
                astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH.into(),
            )?;
            let governance =
                std::sync::Arc::new(crate::unified_governance::UnifiedGovernanceGateway::new(
                    &config.jwt.access,
                    secret.as_bytes().to_vec(),
                    &config.trust_graph_uri,
                )?);
            let mut reads = std::sync::Arc::new(gateway)
                .router()
                .merge(governance.clone().router());
            if unified_sdk_mapping_enabled {
                reads = reads.merge(governance.sdk_mapping_router());
            }
            if let Some(allow_loopback_http) = sdk_business_loopback_http {
                let sdk = crate::CandidateUnifiedSdkBusinessGateway::new(
                    &config.jwt.access,
                    secret.as_bytes().to_vec(),
                    &config.trust_graph_uri,
                    allow_loopback_http,
                )
                .map_err(anyhow::Error::msg)?;
                reads = reads.merge(sdk.router());
            }
            let identity_creation = if unified_identity_creation_enabled {
                let gateway = crate::unified_governance::UnifiedGovernanceGateway::new_identity(
                    &config.jwt.access,
                    secret.as_bytes().to_vec(),
                    &config.identity_service_uri,
                )?;
                std::sync::Arc::new(gateway).identity_creation_router()
            } else {
                Router::new()
            };
            let login = if unified_login_enabled {
                let login = std::sync::Arc::new(crate::unified_login::UnifiedLoginGateway::new(
                    secret.into_bytes(),
                    &config.identity_service_uri,
                )?);
                login.runtime_router(credential_revocation)
            } else {
                Router::new()
            };
            Ok((reads, login, true, identity_creation))
        }
        Err(std::env::VarError::NotPresent) if !unified_login_enabled => {
            Ok((Router::new(), Router::new(), false, Router::new()))
        }
        Err(std::env::VarError::NotPresent) => {
            Err(anyhow::anyhow!("unified Gateway key unavailable"))
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(anyhow::anyhow!("invalid unified Gateway configuration"))
        }
    }
}

/// Identity 用户管理的 canonical 外部路由。
///
/// Identity 已注册同一组 `/api/v1/auth/users` handler；Gateway 必须逐路由暴露，
/// 不能用未约束的 wildcard 把 Identity 未注册的路径一并代理出去。
fn identity_user_routes() -> Router<AppConfig> {
    identity_user_routes_for_creation(false)
}

fn identity_user_routes_for_creation(unified: bool) -> Router<AppConfig> {
    let collection = if unified {
        axum::routing::get(proxy::forward_to_identity_static)
    } else {
        any(proxy::forward_to_identity_static)
    };
    Router::new()
        .route(
            "/api/v1/auth/integrations/identity-mappings",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/integrations/identity-mappings/status",
            any(proxy::forward_to_identity_static),
        )
        .route("/api/v1/auth/users", collection)
        .route(
            "/api/v1/auth/users/{id}",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/users/{id}/status",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/users/{id}/cards",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/users/{id}/password",
            any(proxy::forward_to_identity_static),
        )
}

/// Identity 当前用户查询的 canonical 外部路由。
///
/// `/me` handler 已在 Identity 注册；Gateway 只暴露同样的固定资源，避免
/// wildcard 将未注册的 Identity 路径误认为可用能力。
fn identity_me_routes() -> Router<AppConfig> {
    Router::new()
        .route("/api/v1/auth/me", any(proxy::forward_to_identity_static))
        .route(
            "/api/v1/auth/me/cards",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/me/identities",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/me/permissions",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/me/menus",
            any(proxy::forward_to_identity_static),
        )
}

/// Identity session handlers exposed by the canonical Rust contract.
///
/// Do not use a wildcard here: `session-operations/*` is not registered by
/// Identity and must remain an explicit unsupported/404 capability.
fn identity_session_routes() -> Router<AppConfig> {
    identity_session_routes_for_login(false)
}

fn identity_session_routes_for_login(unified: bool) -> Router<AppConfig> {
    let routes = Router::new().route(
        "/api/v1/auth/sessions/revoke",
        post(proxy::forward_to_identity_static),
    );
    if unified {
        routes
    } else {
        routes
            .route(
                "/api/v1/auth/sessions/switch-card",
                post(proxy::forward_to_identity_static),
            )
            .route(
                "/api/v1/auth/sessions",
                post(proxy::forward_to_identity_sessions_root),
            )
            .route(
                "/api/v1/auth/sessions/refresh",
                post(proxy::forward_to_identity_static),
            )
            .route(
                "/api/v1/auth/sessions/logout",
                post(proxy::forward_to_identity_static),
            )
    }
}

fn gateway_routes() -> Router<AppConfig> {
    gateway_routes_for_login(false)
}

fn gateway_routes_for_login(unified: bool) -> Router<AppConfig> {
    gateway_routes_for_profiles(unified, false)
}

fn gateway_routes_for_profiles(unified: bool, unified_rule_set_create: bool) -> Router<AppConfig> {
    gateway_routes_for_creation(unified, unified_rule_set_create, false)
}

fn gateway_routes_for_creation(
    unified: bool,
    unified_rule_set_create: bool,
    unified_identity_creation: bool,
) -> Router<AppConfig> {
    let routes = Router::new()
        .merge(identity_user_routes_for_creation(unified_identity_creation))
        .merge(identity_me_routes())
        .merge(identity_session_routes_for_login(unified))
        .route(
            "/api/v1/auth/register",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/profile",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/change-password",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/providers",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/password/forgot",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/password/reset/{token}",
            any(proxy::forward_to_identity_password_reset),
        )
        .route(
            "/api/v1/auth/verification/send",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/verification/verify",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/mfa/status",
            any(proxy::forward_to_identity_static),
        )
        .route(
            "/api/v1/auth/mfa/verify",
            any(proxy::forward_to_identity_static),
        )
        .route("/main/api/v1/{*path}", any(proxy::forward_to_trustgraph))
        .route("/api/v1/monitor/{*path}", any(proxy::forward_to_monitor));
    if unified_rule_set_create {
        routes
            .route(
                "/main/api/v1/rule-sets/templates",
                axum::routing::get(proxy::forward_rule_set_detail),
            )
            .route(
                astral_common::unified_gateway::UNIFIED_RULE_SET_DETAIL_ROUTE,
                axum::routing::put(proxy::forward_rule_set_detail)
                    .delete(proxy::forward_rule_set_detail),
            )
    } else {
        routes
    }
}

pub async fn run() -> anyhow::Result<()> {
    let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:9001".to_string());
    run_with_listen_addr(&addr).await
}

pub async fn run_with_listen_addr(addr: &str) -> anyhow::Result<()> {
    let signal_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal_failed_in_shutdown = signal_failed.clone();
    run_with_listen_addr_and_shutdown(addr, async move {
        if let Err(error) = tokio::signal::ctrl_c().await {
            signal_failed_in_shutdown.store(true, std::sync::atomic::Ordering::Release);
            tracing::error!(error = %error, "gateway ctrl-c handler failed; initiating graceful shutdown");
        }
    })
    .await?;
    anyhow::ensure!(
        !signal_failed.load(std::sync::atomic::Ordering::Acquire),
        "gateway Ctrl-C handler failed during shutdown"
    );
    Ok(())
}

/// Run Gateway with a caller-owned shutdown signal and wait for Axum's HTTP
/// connections to drain before returning. Callers own the shutdown deadline.
pub async fn run_with_listen_addr_and_shutdown<F>(addr: &str, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    run_with_listen_addr_and_shutdown_inner(addr, shutdown, UnifiedGatewayExtensions::default())
        .await
}

/// Explicitly mount the SDK business transport in the unified distributed
/// Gateway, using the same access profile and HMAC as its other routes.
pub async fn run_unified_with_sdk_and_shutdown<F>(
    addr: &str,
    shutdown: F,
    allow_insecure_loopback: bool,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    run_with_listen_addr_and_shutdown_inner(
        addr,
        shutdown,
        UnifiedGatewayExtensions {
            sdk_allow_insecure_loopback: Some(allow_insecure_loopback),
            credential_revocation: false,
        },
    )
    .await
}

/// Explicitly configure unified SDK and/or credential revocation routes.
pub async fn run_unified_with_extensions_and_shutdown<F>(
    addr: &str,
    shutdown: F,
    extensions: UnifiedGatewayExtensions,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    anyhow::ensure!(
        extensions.sdk_allow_insecure_loopback.is_some() || extensions.credential_revocation,
        "at least one unified Gateway extension is required"
    );
    run_with_listen_addr_and_shutdown_inner(addr, shutdown, extensions).await
}

async fn run_with_listen_addr_and_shutdown_inner<F>(
    addr: &str,
    shutdown: F,
    extensions: UnifiedGatewayExtensions,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // Prometheus 指标暴露：默认 loopback 抓取端口；
    // METRICS_LISTEN_ADDR 覆盖，置空显式禁用。观测失败不影响主服务。
    if let Some(metrics_addr) =
        astral_common::metrics_runtime::metrics_listen_addr("127.0.0.1:9100")
    {
        match astral_common::metrics_runtime::install_prometheus_recorder() {
            Ok(handle) => {
                astral_common::metrics_runtime::spawn_metrics_server(metrics_addr, handle);
            }
            Err(error) => {
                tracing::error!(error = %error, "prometheus recorder install failed; /metrics disabled")
            }
        }
    }

    let config = AppConfig::from_files_for("application", JwtValidationRole::Gateway)?;
    // This exact new route has its own unified-token verifier and must not
    // pass through the legacy i64 JWT adapter. Other routes retain their
    // existing middleware until their own migration is complete.
    let unified_login_enabled =
        astral_common::unified_login_transport::unified_login_enabled_from_env()?;
    let unified_identity_creation_enabled =
        astral_common::unified_gateway::unified_identity_creation_enabled_from_env()?;
    let unified_sdk_mapping_enabled =
        astral_common::unified_gateway::unified_sdk_mapping_enabled_from_env()?;
    let configured_revocation =
        astral_common::unified_login_transport::unified_credential_revocation_enabled_from_env()?;
    let credential_revocation = extensions.credential_revocation || configured_revocation;
    let distributed_runtime =
        astral_common::unified_runtime::unified_distributed_runtime_enabled()?;
    if (extensions.sdk_allow_insecure_loopback.is_some() || credential_revocation)
        && !distributed_runtime
    {
        return Err(anyhow::anyhow!(
            "Gateway extensions require the unified distributed runtime"
        ));
    }
    if unified_sdk_mapping_enabled && !distributed_runtime {
        return Err(anyhow::anyhow!(
            "SDK mapping requires the unified distributed runtime"
        ));
    }
    let (
        unified_self_routes,
        unified_login_routes,
        unified_rule_set_create,
        unified_identity_routes,
    ) = prepare_unified_routes(
        &config,
        unified_login_enabled,
        unified_identity_creation_enabled,
        unified_sdk_mapping_enabled,
        extensions.sdk_allow_insecure_loopback,
        credential_revocation,
    )?;
    if distributed_runtime {
        if !unified_login_enabled || !unified_identity_creation_enabled || !unified_rule_set_create
        {
            return Err(anyhow::anyhow!("unified Gateway routes are incomplete"));
        }
        return unified_runtime::run(
            config,
            addr,
            shutdown,
            unified_self_routes,
            unified_login_routes,
            unified_identity_routes,
        )
        .await;
    }
    let session_db = astral_db::connect_and_validate_schema(&config.database_url)
        .await
        .map_err(|error| anyhow::Error::msg(error.to_string()))?;
    astral_db::validate_projection_owned_schema(&session_db)
        .await
        .map_err(|error| anyhow::Error::msg(error.to_string()))?;
    // 镜像 positive 资格 = 组合进程强条件（观测事实，非 invented bool）：
    // LocalBus owners ready + 同进程已安装 hub 通道健康 + aux marker（装配
    // 资格，非运行期租约存活证明；实时门是 canonical verifier 的 hub 读取
    // 令牌/栅栏）。hub 健康非启动自然保证：组合 main 的 readiness 等待
    // （持租约、要求 hub healthy + projection owner alive）保证 spawn
    // gateway 时条件确定成立；为假只降级 warn + DenyOnly（逐请求
    // strict DB），绝不 fail startup。
    let (mirror, policy) = if config.session_grant_mirror_enabled
        && middleware::composite_positive_ready()
    {
        tracing::info!(
            "session grant mirror enabled (composite single-writer, verified-positive policy)"
        );
        (
            Some(astral_common::session_projection_store::SessionProjectionMirror::default()),
            astral_common::session_projection_store::MirrorPolicy::VerifiedPositive,
        )
    } else {
        if config.session_grant_mirror_enabled {
            tracing::warn!(
                "session grant mirror enabled but composite positive preconditions are absent; refusing mirror install (strict DB per request)"
            );
        }
        (
            None,
            astral_common::session_projection_store::MirrorPolicy::DenyOnly,
        )
    };
    middleware::install_gateway_session_auth(
        session_db,
        mirror,
        policy,
        config.session_grant_mirror_positive_disabled,
    )
    .map_err(anyhow::Error::msg)?;
    tracing::info!(
        transport = "mysql",
        "gateway session auth uses strict MySQL durable facts"
    );

    tracing::info!("gateway starting");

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

    let app = gateway_routes_for_creation(
        unified_login_enabled,
        unified_rule_set_create,
        unified_identity_creation_enabled,
    )
    // JWT 中间件（公共路径放行 + strict MySQL 会话判定（可选已证明镜像）+
    // 租户状态严格校验 + 身份头注入）
    .route_layer(axum_middleware::from_fn_with_state(
        config.clone(),
        jwt_auth_middleware,
    ))
    .with_state(config.clone())
    .merge(unified_self_routes)
    .merge(unified_login_routes)
    .merge(unified_identity_routes)
    // 内部身份头清洗（JWT 之前执行，剥离伪造头）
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
    // 最外层指标中间件：看到最终状态码（JWT 401/403、限流 429、404）。
    .layer(axum_middleware::from_fn(observability::metrics_middleware));

    tracing::info!(addr = %addr, "gateway listening");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("Gateway HTTP server failed before graceful shutdown completed")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::body::{to_bytes, Body};
    use axum::extract::Path;
    use axum::http::Request;
    use axum::Router;
    use tower::ServiceExt;

    use super::axum_middleware;
    use astral_common::config::AppConfig;

    #[tokio::test]
    async fn unified_session_routes_replace_their_legacy_handlers() {
        use astral_common::unified_login_transport::{
            UNIFIED_LOGIN_PATH, UNIFIED_LOGOUT_PATH, UNIFIED_REFRESH_PATH, UNIFIED_SWITCH_PATH,
        };
        let new_route = Router::new()
            .route(
                UNIFIED_LOGIN_PATH,
                axum::routing::post(|| async { "unified" }),
            )
            .route(
                UNIFIED_LOGOUT_PATH,
                axum::routing::post(|| async { "unified" }),
            )
            .route(
                UNIFIED_REFRESH_PATH,
                axum::routing::post(|| async { "unified" }),
            )
            .route(
                UNIFIED_SWITCH_PATH,
                axum::routing::post(|| async { "unified" }),
            );
        let app = super::gateway_routes_for_login(true)
            .with_state(AppConfig::default())
            .merge(new_route);
        for path in [
            UNIFIED_LOGIN_PATH,
            UNIFIED_LOGOUT_PATH,
            UNIFIED_REFRESH_PATH,
            UNIFIED_SWITCH_PATH,
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(to_bytes(response.into_body(), 64).await.unwrap(), "unified");
        }
    }

    #[tokio::test]
    async fn unified_self_context_route_coexists_with_legacy_wildcard() {
        let config = AppConfig::default();
        let new_route = Router::new().route(
            astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH,
            axum::routing::get(|| async { "unified" }),
        );
        let app = super::gateway_routes()
            .route_layer(axum_middleware::from_fn_with_state(
                config.clone(),
                super::jwt_auth_middleware,
            ))
            .with_state(config)
            .merge(new_route);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(to_bytes(response.into_body(), 64).await.unwrap(), "unified");
        let legacy = app
            .oneshot(
                Request::builder()
                    .uri("/main/api/v1/rules")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), 401);
    }

    #[tokio::test]
    async fn unified_rule_set_routes_preserve_other_legacy_auth_gates() {
        let path = astral_common::unified_gateway::UNIFIED_RULE_SET_CREATION_PATH;
        let detail_route = astral_common::unified_gateway::UNIFIED_RULE_SET_DETAIL_ROUTE;
        let detail_path = "/main/api/v1/rule-sets/00112233-4455-6677-8899-aabbccddeeff";
        let config = AppConfig::default();
        let app = super::gateway_routes_for_profiles(true, true)
            .route_layer(axum_middleware::from_fn_with_state(
                config.clone(),
                super::jwt_auth_middleware,
            ))
            .with_state(config)
            .merge(
                Router::new()
                    .route(
                        path,
                        axum::routing::get(|| async { "collection" }).post(|| async { "unified" }),
                    )
                    .route(detail_route, axum::routing::get(|| async { "detail" })),
            );
        let get = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(get.status(), 200);
        assert_eq!(to_bytes(get.into_body(), 64).await.unwrap(), "collection");
        let post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post.status(), 200);
        assert_eq!(to_bytes(post.into_body(), 64).await.unwrap(), "unified");
        let detail = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(detail_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail.status(), 200);
        assert_eq!(to_bytes(detail.into_body(), 64).await.unwrap(), "detail");
        for method in ["PUT", "DELETE"] {
            let legacy = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(detail_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(legacy.status(), 401);
        }
        let templates = app
            .oneshot(
                Request::builder()
                    .uri("/main/api/v1/rule-sets/templates")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(templates.status(), 401);
    }

    #[tokio::test]
    async fn unified_identity_creation_preserves_legacy_read_gate() {
        let path = astral_common::unified_gateway::UNIFIED_USER_CREATION_PATH;
        let config = AppConfig::default();
        let app = super::gateway_routes_for_creation(true, true, true)
            .route_layer(axum_middleware::from_fn_with_state(
                config.clone(),
                super::jwt_auth_middleware,
            ))
            .with_state(config)
            .merge(Router::new().route(path, axum::routing::post(|| async { "unified" })));
        let get = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(get.status(), 401);
        let post = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post.status(), 200);
        assert_eq!(to_bytes(post.into_body(), 64).await.unwrap(), "unified");
    }

    #[test]
    fn os_signal_failure_is_retained_after_runtime_cleanup() {
        let source = include_str!("runtime.rs");
        let wrapper = source
            .split("pub async fn run_with_listen_addr(addr: &str)")
            .nth(1)
            .unwrap()
            .split("pub async fn run_with_listen_addr_and_shutdown<F>")
            .next()
            .unwrap();
        assert!(wrapper.contains("signal_failed_in_shutdown.store(true"));
        let cleanup = wrapper.find(".await?;").unwrap();
        let check = wrapper.find("anyhow::ensure!(").unwrap();
        assert!(cleanup < check);
        assert!(wrapper.contains("gateway Ctrl-C handler failed during shutdown"));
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
            assert_ne!(
                response.status(),
                404,
                "protected monitor path must remain a Gateway proxy route: {path}"
            );
        }
    }

    #[tokio::test]
    async fn canonical_identity_user_routes_are_registered_without_bare_alias() {
        let app = super::identity_user_routes().with_state(AppConfig::default());
        let canonical_paths = [
            "/api/v1/auth/users",
            "/api/v1/auth/users/7",
            "/api/v1/auth/users/7/status",
            "/api/v1/auth/users/7/cards",
            "/api/v1/auth/users/7/password",
            "/api/v1/auth/integrations/identity-mappings",
            "/api/v1/auth/integrations/identity-mappings/status",
        ];

        for path in canonical_paths {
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
            // The default test config has no Identity upstream, so a matched proxy
            // returns a gateway dependency error; an unregistered route would be 404.
            assert_ne!(
                response.status(),
                404,
                "canonical route must be registered: {path}"
            );
        }

        for path in [
            "/api/v1/users",
            "/api/v1/users/7",
            "/api/v1/auth/users/7/unknown",
            "/integrations/identity-mappings",
            "/api/v1/auth/integrations/identity-mappings/unknown",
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
                "unregistered route must remain 404: {path}"
            );
        }
    }

    #[tokio::test]
    async fn canonical_identity_session_routes_exclude_session_operations() {
        let app = super::identity_session_routes().with_state(AppConfig::default());
        for path in [
            "/api/v1/auth/sessions",
            "/api/v1/auth/sessions/refresh",
            "/api/v1/auth/sessions/revoke",
            "/api/v1/auth/sessions/logout",
            "/api/v1/auth/sessions/switch-card",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(
                response.status(),
                404,
                "canonical session route must be registered: {path}"
            );
        }

        for path in [
            "/api/v1/auth/session-operations/operation/recover",
            "/api/v1/auth/session-operations/recover-by-key",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                404,
                "session operation route must remain unregistered: {path}"
            );
        }
    }

    #[tokio::test]
    async fn canonical_identity_session_routes_reject_non_post_methods() {
        let app = super::identity_session_routes().with_state(AppConfig::default());
        for path in [
            "/api/v1/auth/sessions",
            "/api/v1/auth/sessions/refresh",
            "/api/v1/auth/sessions/revoke",
            "/api/v1/auth/sessions/logout",
            "/api/v1/auth/sessions/switch-card",
        ] {
            for method in ["GET", "PUT", "PATCH", "DELETE"] {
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
                assert_eq!(
                    response.status(),
                    axum::http::StatusCode::METHOD_NOT_ALLOWED,
                    "session route must be POST-only: {method} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn canonical_identity_me_routes_are_registered_without_unbind_alias() {
        let app = super::identity_me_routes().with_state(AppConfig::default());
        for path in [
            "/api/v1/auth/me",
            "/api/v1/auth/me/cards",
            "/api/v1/auth/me/identities",
            "/api/v1/auth/me/permissions",
            "/api/v1/auth/me/menus",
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
            assert_ne!(
                response.status(),
                404,
                "canonical me route must be registered: {path}"
            );
        }

        for path in [
            "/api/v1/auth/me/identities/unbind",
            "/api/v1/auth/identities/unbind",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                404,
                "unsupported alias must remain 404: {path}"
            );
        }
    }

    #[tokio::test]
    async fn password_reset_route_accepts_one_token_segment_only() {
        let app = Router::new().route(
            "/api/v1/auth/password/reset/{token}",
            axum::routing::post(|Path(token): Path<String>| async move { token }),
        );

        let one_segment = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/password/reset/token?source=email")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(one_segment.status(), 200);
        assert_eq!(
            to_bytes(one_segment.into_body(), usize::MAX).await.unwrap(),
            "token"
        );

        let extra_segment = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/password/reset/token/extra")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(extra_segment.status(), 404);
    }

    #[tokio::test]
    async fn unknown_path_with_bearer_is_not_authenticated_before_404() {
        let app = Router::new()
            .route("/known", axum::routing::get(|| async { "ok" }))
            .route_layer(axum_middleware::from_fn_with_state(
                AppConfig::default(),
                super::jwt_auth_middleware,
            ))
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
