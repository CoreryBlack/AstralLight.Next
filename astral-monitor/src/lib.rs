//! AstralMonitor — 监控与告警服务

use std::sync::Arc;

use axum::extract::FromRef;
use sqlx::MySqlPool;

use astral_common::config::AppConfig;

pub mod alerts;
pub mod collector;
pub mod dashboard;
pub mod dispatch;
pub mod endpoints;
pub mod notifications;
pub mod repository;
pub mod service;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: MySqlPool,
    pub monitor_service: Arc<service::MonitorService>,
}

impl FromRef<AppState> for MySqlPool {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

impl FromRef<AppState> for astral_common::config::AppConfig {
    fn from_ref(state: &AppState) -> Self {
        (*state.config).clone()
    }
}

mod sharing;

use astral_common::contract::ApiResponse;
use astral_types::unified_authorization::AuthorizationId;
use axum::{routing::get, Json, Router};

/// Installed by the TrustGraph transaction owner, never decoded from HTTP.
#[derive(Clone)]
pub struct MonitorRequest {
    monitor_service: Arc<service::MonitorService>,
}

impl MonitorRequest {
    pub fn new(
        tx: repository::MonitorTransaction,
        tenant: Option<AuthorizationId>,
    ) -> Result<Self, astral_types::AstralError> {
        let repository = repository::SqlxMonitorRepository::in_transaction(tx, tenant)?;
        Ok(Self {
            monitor_service: Arc::new(service::MonitorService::new(Arc::new(repository))),
        })
    }
}

/// Inner handlers require a transaction-bound service. Never expose directly.
pub fn business_routes() -> Router {
    Router::new()
        .merge(alerts::alert_routes())
        .merge(notifications::notification_routes())
        .merge(dashboard::dashboard_routes())
        .route("/metrics", get(metrics_summary))
        .route("/system-info", get(system_info))
        .route("/dashboard", get(dashboard_summary))
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemInfo {
    os: &'static str,
    arch: &'static str,
    version: &'static str,
    uptime_seconds: u64,
}

async fn metrics_summary(
    axum::Extension(state): axum::Extension<MonitorRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, astral_common::error::AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.recent_metrics_summary().await?,
    )))
}

async fn system_info(_: axum::Extension<MonitorRequest>) -> Json<ApiResponse<SystemInfo>> {
    Json(ApiResponse::success(SystemInfo {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: 0,
    }))
}

async fn dashboard_summary(
    axum::Extension(state): axum::Extension<MonitorRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, astral_common::error::AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.dashboard_summary().await?,
    )))
}
