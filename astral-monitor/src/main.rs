//! AstralMonitor 启动入口

use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;

use astral_common::audit::{AuditDbWriter, AuditEntry};
use astral_common::config::{AppConfig, JwtValidationRole};
use astral_common::error::global_exception_handler;
use astral_common::middleware::gateway_signature::gateway_signature_middleware;
use astral_common::tracing::init_tracing;

use astral_monitor::{
    collector, endpoints, repository::SqlxMonitorRepository, service::MonitorService, AppState,
};

struct MonitorAuditDbWriter {
    pool: sqlx::MySqlPool,
}

#[async_trait::async_trait]
impl AuditDbWriter for MonitorAuditDbWriter {
    async fn insert_audit(&self, entry: &AuditEntry) -> Result<(), String> {
        astral_db::insert_audit_log(&self.pool, entry)
            .await
            .map_err(|e| e.to_string())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    astral_common::unified_runtime::require_unified_runtime()?;
    init_tracing();

    astral_common::middleware::monitor_routes::validate()?;

    // Prometheus 指标暴露：默认 loopback 抓取端口；
    // METRICS_LISTEN_ADDR 覆盖，置空显式禁用。观测失败不影响主服务。
    if let Some(metrics_addr) =
        astral_common::metrics_runtime::metrics_listen_addr("127.0.0.1:9101")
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

    let config = Arc::new(AppConfig::from_files_for(
        "application",
        JwtValidationRole::Gateway,
    )?);
    let url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL")?;
    let db = sqlx::MySqlPool::connect(&url).await?;
    astral_db::validate_monitor_schema_contract(&db).await?;
    astral_common::audit::register_audit_db_writer(Arc::new(MonitorAuditDbWriter {
        pool: db.clone(),
    }));
    let monitor_service = Arc::new(MonitorService::new(Arc::new(SqlxMonitorRepository::new(
        db.clone(),
    ))));

    let state = AppState {
        config,
        db,
        monitor_service,
    };

    // 启动定时采集（系统/服务指标、告警评估、每日清理）；持有所有权直到有界停机。
    let mut collector = collector::spawn_collector(state.clone())?;

    let app = build_router(state.clone());

    let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:9006".into());
    tracing::info!(addr = %addr, "monitor service starting");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let mut serve = std::pin::pin!(axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .into_future());
    let (serve_result, graceful_shutdown) = tokio::select! {
        result = &mut serve => (
            result.map_err(|error| anyhow::anyhow!("monitor HTTP serve failed: {error}")),
            false,
        ),
        signal = tokio::signal::ctrl_c() => {
            let signal_error = signal.err();
            if let Some(error) = &signal_error {
                tracing::error!(error = %error, "monitor Ctrl-C handler failed; initiating shutdown anyway");
            }
            let _ = shutdown_tx.send(());
            let drain_result = match tokio::time::timeout(Duration::from_secs(30), &mut serve).await {
                Ok(result) => result
                    .map_err(|error| anyhow::anyhow!("monitor HTTP serve failed: {error}")),
                Err(_) => Err(anyhow::anyhow!(
                    "monitor HTTP graceful drain timed out; in-flight request outcomes unknown"
                )),
            };
            let serve_result = match (signal_error, drain_result) {
                (Some(signal_error), Err(drain_error)) => Err(anyhow::anyhow!(
                    "monitor Ctrl-C handler failed ({signal_error}); HTTP drain also failed ({drain_error})"
                )),
                (Some(signal_error), Ok(())) => Err(anyhow::anyhow!(
                    "monitor Ctrl-C handler failed: {signal_error}"
                )),
                (None, drain_result) => drain_result,
            };
            (serve_result, true)
        }
        death = collector.wait_for_death() => {
            let _ = shutdown_tx.send(());
            let failure = match tokio::time::timeout(Duration::from_secs(30), &mut serve).await {
                Ok(Ok(())) => format!("required monitor collector exited: {death}"),
                Ok(Err(error)) => format!(
                    "required monitor collector exited: {death}; HTTP drain failed: {error}"
                ),
                Err(_) => format!(
                    "required monitor collector exited: {death}; HTTP drain timed out; request outcomes unknown"
                ),
            };
            (Err(anyhow::anyhow!(failure)), true)
        }
    };
    if !graceful_shutdown {
        collector.request_shutdown();
    }

    let collector_result = collector.shutdown(Duration::from_secs(10)).await;
    let audit_result = astral_common::audit::drain_owned_audit_tasks(Duration::from_secs(5)).await;
    let mut shutdown_errors = Vec::new();
    if let Err(error) = serve_result {
        tracing::error!(error = %error, "monitor HTTP server stopped with error");
        shutdown_errors.push(format!("HTTP server: {error:#}"));
    }
    if let Err(error) = collector_result {
        tracing::error!(error = %error, "monitor collector shutdown failed");
        shutdown_errors.push(format!("collector shutdown: {error}"));
    }
    if let Err(error) = audit_result {
        tracing::error!(error = %error, "owned audit drain failed");
        shutdown_errors.push(format!("owned audit drain: {error}"));
    }
    if shutdown_errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(shutdown_errors.join("; ")))
    }
}

fn build_router(state: AppState) -> Router {
    let direct_health_routes = Router::new()
        .nest("/api", endpoints::frontend_health_routes())
        .nest("/actuator", endpoints::actuator_health_routes());

    let protected_monitor_routes = Router::new()
        .nest("/actuator", endpoints::monitor_routes())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            gateway_signature_middleware,
        ));

    direct_health_routes
        .with_state(state.clone())
        .merge(astral_common::unified_runtime::scoped_requests(
            protected_monitor_routes.with_state(state),
        ))
        .layer(axum::middleware::from_fn(global_exception_handler))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

#[cfg(test)]
mod router_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn collector_has_no_business_authority() {
        for route in astral_common::middleware::monitor_routes::ROUTES {
            let path = format!("/api/v1/monitor{}", route.path.replace("{id}", "7"));
            assert_eq!(
                response_for(build_router(test_state()), route.operation.method(), &path).await,
                StatusCode::NOT_FOUND
            );
        }
    }

    fn test_state() -> AppState {
        let db = sqlx::MySqlPool::connect_lazy("mysql://localhost:1/astral_test").unwrap();
        AppState {
            config: Arc::new(AppConfig {
                gateway: astral_common::config::GatewayCfg {
                    hmac_secret: "test-gateway-secret-0123456789abcdef".into(),
                    timestamp_tolerance_secs: 30,
                    ..Default::default()
                },
                ..Default::default()
            }),
            db: db.clone(),
            monitor_service: Arc::new(MonitorService::new(Arc::new(SqlxMonitorRepository::new(
                db,
            )))),
        }
    }

    async fn response_for(app: Router, method: &str, path: &str) -> StatusCode {
        app.oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    #[tokio::test]
    async fn direct_health_routes_bypass_gateway_signature() {
        for path in ["/api/health", "/api/health/metrics", "/actuator/health"] {
            assert_eq!(
                response_for(build_router(test_state()), "OPTIONS", path).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "registered direct health route must bypass gateway signature: {path}"
            );
        }
    }

    #[tokio::test]
    async fn protected_monitor_routes_require_gateway_signature() {
        for path in [
            "/actuator/health/detailed",
            "/actuator/metrics",
            "/actuator/status",
        ] {
            assert_eq!(
                response_for(build_router(test_state()), "GET", path).await,
                StatusCode::FORBIDDEN,
                "protected monitor route must require gateway signature: {path}"
            );
        }
    }
}

#[cfg(test)]
mod shutdown_tests {
    #[test]
    fn collector_failure_drains_http_before_owned_audit() {
        let source = include_str!("main.rs");
        let branch = source
            .split("death = collector.wait_for_death() => {")
            .nth(1)
            .expect("collector death must remain observable")
            .split("let collector_result")
            .next()
            .unwrap();
        let stop = branch.find("shutdown_tx.send(())").unwrap();
        let drain = branch
            .find("timeout(Duration::from_secs(30), &mut serve)")
            .unwrap();
        assert!(stop < drain);
        assert!(branch.contains("request outcomes unknown"));
        assert!(branch.contains("Err(anyhow::anyhow!(failure))"));
    }
}
