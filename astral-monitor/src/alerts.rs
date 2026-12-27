//! 告警规则管理 — Java AlertRuleService 的 HTTP adapter。

use axum::extract::{Path, Query};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::MonitorRequest;
use astral_common::contract::{ApiResponse, EmptyResponse};
use astral_common::error::AppError;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRule {
    pub id: i64,
    pub name: String,
    pub metric: String,
    pub condition_op: String,
    pub threshold: f64,
    pub duration_seconds: i32,
    pub severity: String,
    pub enabled: i8,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CreateAlertReq {
    pub name: String,
    pub metric: String,
    pub condition_op: Option<String>,
    pub threshold: f64,
    pub duration_seconds: Option<i32>,
    pub severity: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleFilter {
    pub metric: Option<String>,
    pub enabled: Option<i8>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertHistory {
    pub id: i64,
    pub rule_id: i64,
    pub rule_name: Option<String>,
    pub metric_type: Option<String>,
    pub actual_value: Option<f64>,
    pub severity: String,
    pub status: String,
    pub triggered_at: time::OffsetDateTime,
    pub resolved_at: Option<time::OffsetDateTime>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AlertHistoryFilter {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityLog {
    pub id: i64,
    pub event_type: String,
    pub title: Option<String>,
    pub detail: Option<String>,
    pub level: String,
    pub source_service: Option<String>,
    pub occurred_at: time::OffsetDateTime,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ActivityLogFilter {
    pub event_type: Option<String>,
    pub level: Option<String>,
    pub source_service: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub limit: Option<i64>,
}

pub fn alert_routes() -> Router {
    Router::new()
        .route("/alerts", get(list_rules))
        .route("/alerts", post(create_rule))
        .route("/alerts/{id}", get(get_rule))
        .route("/alerts/{id}", put(update_rule))
        .route("/alerts/{id}", delete(delete_rule))
        .route("/alerts/{id}/toggle", post(toggle_rule))
        .route("/alert-history", get(list_alert_history))
        .route("/alert-history/{id}/ack", put(acknowledge_alert))
        .route("/activity-logs", get(list_activity_logs))
}

async fn list_rules(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Query(filter): Query<AlertRuleFilter>,
) -> Result<Json<ApiResponse<Vec<AlertRule>>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.list_rules(filter).await?,
    )))
}

async fn create_rule(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Json(request): Json<CreateAlertReq>,
) -> Result<Json<ApiResponse<AlertRule>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.create_rule(request).await?,
    )))
}

async fn get_rule(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Path(id): Path<i64>,
) -> Result<Json<ApiResponse<AlertRule>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.get_rule(id).await?,
    )))
}

async fn update_rule(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Path(id): Path<i64>,
    Json(request): Json<CreateAlertReq>,
) -> Result<Json<ApiResponse<EmptyResponse>>, AppError> {
    state.monitor_service.update_rule(id, request).await?;
    Ok(Json(ApiResponse::success(EmptyResponse)))
}

async fn delete_rule(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Path(id): Path<i64>,
) -> Result<Json<ApiResponse<EmptyResponse>>, AppError> {
    state.monitor_service.delete_rule(id).await?;
    Ok(Json(ApiResponse::success(EmptyResponse)))
}

async fn toggle_rule(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Path(id): Path<i64>,
) -> Result<Json<ApiResponse<AlertRule>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.toggle_rule(id).await?,
    )))
}

async fn list_alert_history(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Query(filter): Query<AlertHistoryFilter>,
) -> Result<Json<ApiResponse<Vec<AlertHistory>>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.list_alert_history(filter).await?,
    )))
}

async fn acknowledge_alert(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Path(id): Path<i64>,
) -> Result<Json<ApiResponse<EmptyResponse>>, AppError> {
    state.monitor_service.acknowledge_alert(id).await?;
    Ok(Json(ApiResponse::success(EmptyResponse)))
}

async fn list_activity_logs(
    axum::Extension(state): axum::Extension<MonitorRequest>,
    Query(filter): Query<ActivityLogFilter>,
) -> Result<Json<ApiResponse<Vec<ActivityLog>>>, AppError> {
    Ok(Json(ApiResponse::success(
        state.monitor_service.list_activity_logs(filter).await?,
    )))
}
