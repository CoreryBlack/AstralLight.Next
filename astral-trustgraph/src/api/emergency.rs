//! 应急调度响应 API — HTTP adapter（演示域）
//!
//! 对应前端 emergency-response / emergency-config 两屏。数据访问在
//! `repository::emergency_repository`；全部路由经 `permission_check_middleware`
//! 走 `PolicyEngine.evaluate()`（memory—v1 §3.1 业务服务无旁路），变更类动作
//! （review/publish/create）按 §4.14 变更类请求在同一事务内必留审计。

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use astral_common::contract::{ApiResponse, PageResponse, PaginationParams};
use astral_common::error::AppError;
use astral_types::AstralError;

use crate::repository::emergency_repository as repo;
use crate::AppState;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// x-user-id 由 Gateway 注入；缺失即拒绝，不回退客户端自报身份。
async fn require_user_id(state: &AppState, headers: &HeaderMap) -> Result<i64, AppError> {
    let user_id = headers
        .get("x-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| AppError(AstralError::Auth("emergency_identity_required".into())))?;
    let _ = state;
    Ok(user_id)
}

pub fn emergency_routes() -> Router<AppState> {
    Router::new()
        .route("/emergency/incidents/active", get(active_incident))
        .route("/emergency/incidents", post(create_incident))
        .route(
            "/emergency/incidents/{code}/level",
            post(update_incident_level),
        )
        .route(
            "/emergency/policies",
            get(list_policies).post(create_policy),
        )
        .route("/emergency/policies/{id}/review", post(review_policy))
        .route("/emergency/config", get(current_config))
        .route("/emergency/config/publish", post(publish_config))
        .route("/emergency/config/history", get(config_history))
}

// ---------- 事故 ----------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDto {
    pub id: i64,
    pub incident_code: String,
    pub title: String,
    pub incident_level: String,
    pub impact_label: String,
    pub started_at: i64,
    pub duration_label: String,
    pub affected_sessions: i64,
    pub response_level: String,
    pub agent_note: String,
}

impl From<repo::EmergencyIncidentRecord> for IncidentDto {
    fn from(r: repo::EmergencyIncidentRecord) -> Self {
        Self {
            id: r.id,
            incident_code: r.incident_code,
            title: r.title,
            incident_level: r.incident_level,
            impact_label: r.impact_label,
            started_at: r.started_at,
            duration_label: r.duration_label,
            affected_sessions: r.affected_sessions,
            response_level: r.response_level,
            agent_note: r.agent_note,
        }
    }
}

async fn active_incident(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Option<IncidentDto>>>, AppError> {
    let record = repo::load_active_incident(&state.db).await?;
    Ok(Json(ApiResponse::success(record.map(IncidentDto::from))))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIncidentRequest {
    pub incident_code: String,
    pub title: String,
    pub incident_level: String,
    #[serde(default)]
    pub impact_label: String,
    #[serde(default)]
    pub duration_label: String,
    #[serde(default)]
    pub affected_sessions: i64,
    pub response_level: String,
}

async fn create_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateIncidentRequest>,
) -> Result<Json<ApiResponse<IncidentDto>>, AppError> {
    let actor = require_user_id(&state, &headers).await?;
    let code = request.incident_code.trim();
    if code.is_empty() || code.len() > 32 || request.title.trim().is_empty() {
        return Err(AppError(AstralError::Validation(
            "incident_code/title invalid".into(),
        )));
    }
    let record = repo::EmergencyIncidentRecord {
        id: 0,
        incident_code: code.to_string(),
        title: request.title.trim().to_string(),
        incident_level: request.incident_level.trim().to_string(),
        impact_label: request.impact_label.trim().to_string(),
        started_at: now_unix(),
        duration_label: request.duration_label.trim().to_string(),
        affected_sessions: request.affected_sessions,
        response_level: request.response_level.trim().to_string(),
        agent_note: String::new(),
        status: "ACTIVE".to_string(),
    };
    let id = repo::insert_incident(&state.db, &record, now_unix()).await?;
    // 变更类必留审计；事故创建虽不进根，但属敏感业务变更（§4.14 变更类）。
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("incident audit tx: {e}"))))?;
    repo::insert_emergency_audit_in_tx(
        &mut tx,
        &repo::EmergencyAuditEntry {
            actor_id: actor,
            action: "incident-create",
            resource: "emergency_incident",
            decision: "CREATED",
            target_summary: code.to_string(),
            operation_id: format!("emergency-incident-{id}"),
        },
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("incident audit commit: {e}"))))?;
    Ok(Json(ApiResponse::success(IncidentDto::from(record))))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateLevelRequest {
    pub response_level: String,
    #[serde(default)]
    pub agent_note: String,
}

async fn update_incident_level(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(code): Path<String>,
    Json(request): Json<UpdateLevelRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let actor = require_user_id(&state, &headers).await?;
    let level = request.response_level.trim();
    if level.is_empty() || level.len() > 8 {
        return Err(AppError(AstralError::Validation(
            "response_level invalid".into(),
        )));
    }
    let updated = repo::update_incident_response_level(
        &state.db,
        &code,
        level,
        request.agent_note.trim(),
        now_unix(),
    )
    .await?;
    if updated == 0 {
        return Err(AppError(AstralError::NotFound(format!(
            "active incident {code} not found"
        ))));
    }
    let mut tx = state.db.begin().await.map_err(|e| {
        AppError(AstralError::Database(format!(
            "incident level audit tx: {e}"
        )))
    })?;
    repo::insert_emergency_audit_in_tx(
        &mut tx,
        &repo::EmergencyAuditEntry {
            actor_id: actor,
            action: "incident-level-update",
            resource: "emergency_incident",
            decision: level,
            target_summary: code.clone(),
            operation_id: format!("emergency-level-{code}-{level}"),
        },
    )
    .await?;
    tx.commit().await.map_err(|e| {
        AppError(AstralError::Database(format!(
            "incident level audit commit: {e}"
        )))
    })?;
    Ok(Json(ApiResponse::success(serde_json::json!({
        "incidentCode": code, "responseLevel": level,
    }))))
}

// ---------- 策略 ----------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDto {
    pub id: i64,
    pub name: String,
    pub policy_key: String,
    pub agent_action: String,
    pub target_level: String,
    pub trigger_basis: String,
    pub incident_code: Option<String>,
    pub review_status: String,
    pub reviewed_by: Option<i64>,
    pub reviewed_at: Option<i64>,
    pub review_note: String,
    pub changed_at: i64,
}

impl From<repo::EmergencyPolicyRecord> for PolicyDto {
    fn from(r: repo::EmergencyPolicyRecord) -> Self {
        Self {
            id: r.id,
            name: r.name,
            policy_key: r.policy_key,
            agent_action: r.agent_action,
            target_level: r.target_level,
            trigger_basis: r.trigger_basis,
            incident_code: r.incident_code,
            review_status: r.review_status,
            reviewed_by: r.reviewed_by,
            reviewed_at: r.reviewed_at,
            review_note: r.review_note,
            changed_at: r.changed_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyQuery {
    pub review_status: Option<String>,
}

async fn list_policies(
    State(state): State<AppState>,
    Query(query): Query<PolicyQuery>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<ApiResponse<PageResponse<PolicyDto>>>, AppError> {
    let size = page.effective_size().clamp(1, 200);
    let status = query
        .review_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(status) = status {
        if !matches!(status, "PENDING" | "EFFECTIVE" | "REJECTED") {
            return Err(AppError(AstralError::Validation(format!(
                "unknown review_status {status}"
            ))));
        }
    }
    let rows = repo::list_policies(&state.db, status, u32::try_from(size).unwrap_or(200)).await?;
    let total = rows.len() as i64;
    let page_rows = rows.into_iter().map(PolicyDto::from).collect();
    Ok(Json(ApiResponse::success(PageResponse::new(
        page_rows, total, 1, size,
    ))))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePolicyRequest {
    pub name: String,
    pub policy_key: String,
    pub agent_action: String,
    pub target_level: String,
    #[serde(default)]
    pub trigger_basis: String,
    #[serde(default)]
    pub incident_code: Option<String>,
}

async fn create_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreatePolicyRequest>,
) -> Result<Json<ApiResponse<PolicyDto>>, AppError> {
    let actor = require_user_id(&state, &headers).await?;
    let key = request.policy_key.trim().to_string();
    if key.is_empty() || key.len() > 128 || request.name.trim().is_empty() {
        return Err(AppError(AstralError::Validation(
            "policy_key/name invalid".into(),
        )));
    }
    if !matches!(request.agent_action.as_str(), "上升" | "下降") {
        return Err(AppError(AstralError::Validation(format!(
            "unknown agent_action {}",
            request.agent_action
        ))));
    }
    let record = repo::EmergencyPolicyRecord {
        id: 0,
        name: request.name.trim().to_string(),
        policy_key: key.clone(),
        agent_action: request.agent_action.trim().to_string(),
        target_level: request.target_level.trim().to_string(),
        trigger_basis: request.trigger_basis.trim().to_string(),
        incident_code: request.incident_code.clone(),
        review_status: "PENDING".to_string(),
        reviewed_by: None,
        reviewed_at: None,
        review_note: String::new(),
        changed_at: now_unix(),
    };
    let id = repo::insert_policy(&state.db, &record, now_unix()).await?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("policy audit tx: {e}"))))?;
    repo::insert_emergency_audit_in_tx(
        &mut tx,
        &repo::EmergencyAuditEntry {
            actor_id: actor,
            action: "policy-create",
            resource: "emergency_policy",
            decision: "PENDING",
            target_summary: key,
            operation_id: format!("emergency-policy-{id}"),
        },
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("policy audit commit: {e}"))))?;
    Ok(Json(ApiResponse::success(PolicyDto::from(
        repo::EmergencyPolicyRecord { id, ..record },
    ))))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewPolicyRequest {
    pub approved: bool,
    #[serde(default)]
    pub note: String,
}

/// 人工首次复核：T2 变更动作。复核更新与审计行同事务；
/// CAS 失败（已被他人复核）返回 Validation 冲突，不静默成功。
async fn review_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(policy_id): Path<i64>,
    Json(request): Json<ReviewPolicyRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let actor = require_user_id(&state, &headers).await?;
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("review tx: {e}"))))?;
    let applied = repo::review_policy(
        &mut tx,
        policy_id,
        request.approved,
        actor,
        request.note.trim(),
        now_unix(),
    )
    .await?;
    if applied {
        repo::insert_emergency_audit_in_tx(
            &mut tx,
            &repo::EmergencyAuditEntry {
                actor_id: actor,
                action: "policy-review",
                resource: "emergency_policy",
                decision: if request.approved {
                    "EFFECTIVE"
                } else {
                    "REJECTED"
                },
                target_summary: format!("policy:{policy_id}"),
                operation_id: format!("emergency-review-{policy_id}"),
            },
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("review commit: {e}"))))?;
    if !applied {
        return Err(AppError(AstralError::Validation(format!(
            "policy {policy_id} is no longer pending review"
        ))));
    }
    Ok(Json(ApiResponse::success(serde_json::json!({
        "policyId": policy_id,
        "reviewStatus": if request.approved { "EFFECTIVE" } else { "REJECTED" },
    }))))
}

// ---------- 调度配置 ----------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDto {
    pub config_version: u32,
    pub level_mapping: serde_json::Value,
    pub duration_threshold_min: u32,
    pub deny_rate_threshold_pct: u32,
    pub converge_threshold_pct: u32,
    pub cooldown_minutes: u32,
    pub review_first_rise: bool,
    pub review_double_confirm: bool,
    pub review_auto_demote: bool,
    pub review_timeout_action: String,
    pub published_by: Option<i64>,
    pub published_at: Option<i64>,
}

impl From<repo::EmergencyConfigRecord> for ConfigDto {
    fn from(r: repo::EmergencyConfigRecord) -> Self {
        Self {
            config_version: r.config_version,
            level_mapping: r.level_mapping,
            duration_threshold_min: r.duration_threshold_min,
            deny_rate_threshold_pct: r.deny_rate_threshold_pct,
            converge_threshold_pct: r.converge_threshold_pct,
            cooldown_minutes: r.cooldown_minutes,
            review_first_rise: r.review_first_rise,
            review_double_confirm: r.review_double_confirm,
            review_auto_demote: r.review_auto_demote,
            review_timeout_action: r.review_timeout_action,
            published_by: r.published_by,
            published_at: r.published_at,
        }
    }
}

async fn current_config(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Option<ConfigDto>>>, AppError> {
    let record = repo::load_current_config(&state.db).await?;
    Ok(Json(ApiResponse::success(record.map(ConfigDto::from))))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishConfigRequest {
    pub level_mapping: serde_json::Value,
    pub duration_threshold_min: u32,
    pub deny_rate_threshold_pct: u32,
    pub converge_threshold_pct: u32,
    pub cooldown_minutes: u32,
    #[serde(default = "default_true")]
    pub review_first_rise: bool,
    #[serde(default = "default_true")]
    pub review_double_confirm: bool,
    #[serde(default)]
    pub review_auto_demote: bool,
    #[serde(default = "default_timeout_action")]
    pub review_timeout_action: String,
}

fn default_true() -> bool {
    true
}

fn default_timeout_action() -> String {
    "KEEP_CURRENT".to_string()
}

async fn publish_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PublishConfigRequest>,
) -> Result<Json<ApiResponse<ConfigDto>>, AppError> {
    let actor = require_user_id(&state, &headers).await?;
    if !request.level_mapping.is_object() {
        return Err(AppError(AstralError::Validation(
            "level_mapping must be object".into(),
        )));
    }
    if request.duration_threshold_min == 0
        || request.deny_rate_threshold_pct > 100
        || request.converge_threshold_pct > 100
        || request.cooldown_minutes == 0
    {
        return Err(AppError(AstralError::Validation(
            "config thresholds out of range".into(),
        )));
    }
    if !matches!(
        request.review_timeout_action.as_str(),
        "KEEP_CURRENT" | "ROLLBACK" | "PAUSE_AGENT"
    ) {
        return Err(AppError(AstralError::Validation(format!(
            "unknown review_timeout_action {}",
            request.review_timeout_action
        ))));
    }
    let config = repo::EmergencyConfigRecord {
        config_version: 0,
        level_mapping: request.level_mapping,
        duration_threshold_min: request.duration_threshold_min,
        deny_rate_threshold_pct: request.deny_rate_threshold_pct,
        converge_threshold_pct: request.converge_threshold_pct,
        cooldown_minutes: request.cooldown_minutes,
        review_first_rise: request.review_first_rise,
        review_double_confirm: request.review_double_confirm,
        review_auto_demote: request.review_auto_demote,
        review_timeout_action: request.review_timeout_action.clone(),
        published_by: Some(actor),
        published_at: Some(now_unix()),
    };
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("publish tx: {e}"))))?;
    let version = repo::publish_config(&mut tx, &config, actor, now_unix()).await?;
    repo::insert_emergency_audit_in_tx(
        &mut tx,
        &repo::EmergencyAuditEntry {
            actor_id: actor,
            action: "config-publish",
            resource: "emergency_dispatch_config",
            decision: "PUBLISHED",
            target_summary: format!("config-version:{version}"),
            operation_id: format!("emergency-config-{version}"),
        },
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| AppError(AstralError::Database(format!("publish commit: {e}"))))?;
    Ok(Json(ApiResponse::success(ConfigDto::from(
        repo::EmergencyConfigRecord {
            config_version: version,
            ..config
        },
    ))))
}

async fn config_history(
    State(state): State<AppState>,
    Query(page): Query<PaginationParams>,
) -> Result<Json<ApiResponse<serde_json::Value>>, AppError> {
    let limit = u32::try_from(page.effective_size().clamp(1, 50)).unwrap_or(50);
    let rows = repo::list_config_history(&state.db, limit).await?;
    let entries: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(version, summary)| {
            serde_json::json!({ "version": format!("v{version}"), "summary": summary })
        })
        .collect();
    Ok(Json(ApiResponse::success(
        serde_json::json!({ "records": entries }),
    )))
}
