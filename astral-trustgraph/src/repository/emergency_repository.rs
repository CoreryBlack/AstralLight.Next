//! 应急调度响应 repository — MySQL 持久化适配
//!
//! 应急域业务事实（事故/策略/配置）按 memory—v1 §3.1 由业务服务持有，
//! 不进共享根候选 schema；全部 SQL 参数化绑定，不拼接用户输入（AGENTS §3.5）。
//! 时间统一 Unix 秒，与 memory—v1 两级时限的窗口判定单位一致（§4.4）。

use sqlx::{MySql, MySqlPool, Transaction};

use astral_common::error::AppError;
use astral_types::AstralError;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyIncidentRecord {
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
    pub status: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyPolicyRecord {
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

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyConfigRecord {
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

fn map_err(reason: sqlx::error::Error, context: &str) -> AppError {
    match &reason {
        sqlx::error::Error::RowNotFound => {
            AppError(AstralError::NotFound(format!("{context}: row not found")))
        }
        _ => AppError(AstralError::Database(format!("{context}: {reason}"))),
    }
}

/// 查询行元组别名（clippy type_complexity）：列顺序与 SELECT 语句一致。
type IncidentRow = (
    i64,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    String,
    String,
);
type PolicyRow = (
    i64,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);
type ConfigRow = (
    u32,
    serde_json::Value,
    u32,
    u32,
    u32,
    u32,
    i8,
    i8,
    i8,
    String,
    Option<i64>,
    Option<i64>,
);

/// 装载一条事故记录；缺行按 NotFound 处理，不构成放行依据。
pub async fn load_active_incident(
    db: &MySqlPool,
) -> Result<Option<EmergencyIncidentRecord>, AppError> {
    let row: Option<IncidentRow> = sqlx::query_as(
        "SELECT id, incident_code, title, incident_level, impact_label, started_at, \
             duration_label, affected_sessions, response_level, agent_note \
             FROM emergency_incident WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| map_err(e, "load_active_incident"))?;
    Ok(row.map(
        |(
            id,
            incident_code,
            title,
            incident_level,
            impact_label,
            started_at,
            duration_label,
            affected_sessions,
            response_level,
            agent_note,
        )| {
            EmergencyIncidentRecord {
                id,
                incident_code,
                title,
                incident_level,
                impact_label,
                started_at,
                duration_label,
                affected_sessions,
                response_level,
                agent_note,
                status: "ACTIVE".to_string(),
            }
        },
    ))
}

pub async fn insert_incident(
    db: &MySqlPool,
    incident: &EmergencyIncidentRecord,
    now: i64,
) -> Result<i64, AppError> {
    let result = sqlx::query(
        "INSERT INTO emergency_incident \
         (incident_code, title, incident_level, impact_label, started_at, duration_label, \
          affected_sessions, response_level, agent_note, status, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)",
    )
    .bind(&incident.incident_code)
    .bind(&incident.title)
    .bind(&incident.incident_level)
    .bind(&incident.impact_label)
    .bind(incident.started_at)
    .bind(&incident.duration_label)
    .bind(incident.affected_sessions)
    .bind(&incident.response_level)
    .bind(&incident.agent_note)
    .bind(now)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| map_err(e, "insert_incident"))?;
    Ok(result.last_insert_id() as i64)
}

/// 事故升降级：只允许明确的等级替换，不在这里推导授权语义。
pub async fn update_incident_response_level(
    db: &MySqlPool,
    incident_code: &str,
    response_level: &str,
    agent_note: &str,
    now: i64,
) -> Result<u64, AppError> {
    let result = sqlx::query(
        "UPDATE emergency_incident SET response_level = ?, agent_note = ?, updated_at = ? \
         WHERE incident_code = ? AND status = 'ACTIVE'",
    )
    .bind(response_level)
    .bind(agent_note)
    .bind(now)
    .bind(incident_code)
    .execute(db)
    .await
    .map_err(|e| map_err(e, "update_incident_response_level"))?;
    Ok(result.rows_affected())
}

pub async fn list_policies(
    db: &MySqlPool,
    review_status: Option<&str>,
    limit: u32,
) -> Result<Vec<EmergencyPolicyRecord>, AppError> {
    let rows: Vec<PolicyRow> = if let Some(status) = review_status {
        sqlx::query_as(
            "SELECT id, name, policy_key, agent_action, target_level, trigger_basis, incident_code, \
             review_status, reviewed_by, reviewed_at, review_note, changed_at \
             FROM emergency_policy WHERE review_status = ? ORDER BY changed_at DESC LIMIT ?",
        )
        .bind(status)
        .bind(limit)
        .fetch_all(db)
        .await
        .map_err(|e| map_err(e, "list_policies"))?
    } else {
        sqlx::query_as(
            "SELECT id, name, policy_key, agent_action, target_level, trigger_basis, incident_code, \
             review_status, reviewed_by, reviewed_at, review_note, changed_at \
             FROM emergency_policy ORDER BY changed_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(db)
        .await
        .map_err(|e| map_err(e, "list_policies"))?
    };
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                name,
                policy_key,
                agent_action,
                target_level,
                trigger_basis,
                incident_code,
                review_status,
                reviewed_by,
                reviewed_at,
                review_note,
                changed_at,
            )| {
                EmergencyPolicyRecord {
                    id,
                    name,
                    policy_key,
                    agent_action,
                    target_level,
                    trigger_basis,
                    incident_code,
                    review_status,
                    reviewed_by,
                    reviewed_at,
                    review_note,
                    changed_at,
                }
            },
        )
        .collect())
}

/// 新增策略行：复核状态固定 PENDING，先落行再等人工复核，不自动生效。
pub async fn insert_policy(
    db: &MySqlPool,
    policy: &EmergencyPolicyRecord,
    now: i64,
) -> Result<i64, AppError> {
    let result = sqlx::query(
        "INSERT INTO emergency_policy \
         (name, policy_key, agent_action, target_level, trigger_basis, incident_code, \
          review_status, review_note, changed_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, 'PENDING', '', ?, ?, ?)",
    )
    .bind(&policy.name)
    .bind(&policy.policy_key)
    .bind(&policy.agent_action)
    .bind(&policy.target_level)
    .bind(&policy.trigger_basis)
    .bind(&policy.incident_code)
    .bind(policy.changed_at)
    .bind(now)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| map_err(e, "insert_policy"))?;
    Ok(result.last_insert_id() as i64)
}

/// 人工首次复核：CAS 语义 — 只有仍处于 PENDING 的行被复核更新，
/// 并发双复核时后到者影响行数为 0，直接视为冲突失败。
pub async fn review_policy(
    tx: &mut Transaction<'static, MySql>,
    policy_id: i64,
    approved: bool,
    reviewer: i64,
    note: &str,
    now: i64,
) -> Result<bool, AppError> {
    let next_status = if approved { "EFFECTIVE" } else { "REJECTED" };
    let result = sqlx::query(
        "UPDATE emergency_policy SET review_status = ?, reviewed_by = ?, reviewed_at = ?, \
         review_note = ?, updated_at = ? WHERE id = ? AND review_status = 'PENDING'",
    )
    .bind(next_status)
    .bind(reviewer)
    .bind(now)
    .bind(note)
    .bind(now)
    .bind(policy_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_err(e, "review_policy"))?;
    Ok(result.rows_affected() == 1)
}

/// 装载当前生效配置（最大 config_version）；没有配置行返回 None，由 service 决定缺省。
pub async fn load_current_config(
    db: &MySqlPool,
) -> Result<Option<EmergencyConfigRecord>, AppError> {
    let row: Option<ConfigRow> = sqlx::query_as(
        "SELECT config_version, level_mapping, duration_threshold_min, deny_rate_threshold_pct, \
         converge_threshold_pct, cooldown_minutes, review_first_rise, review_double_confirm, \
         review_auto_demote, review_timeout_action, published_by, published_at \
         FROM emergency_dispatch_config ORDER BY config_version DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| map_err(e, "load_current_config"))?;
    Ok(row.map(
        |(
            config_version,
            level_mapping,
            duration_threshold_min,
            deny_rate_threshold_pct,
            converge_threshold_pct,
            cooldown_minutes,
            review_first_rise,
            review_double_confirm,
            review_auto_demote,
            review_timeout_action,
            published_by,
            published_at,
        )| {
            EmergencyConfigRecord {
                config_version,
                level_mapping,
                duration_threshold_min,
                deny_rate_threshold_pct,
                converge_threshold_pct,
                cooldown_minutes,
                review_first_rise: review_first_rise != 0,
                review_double_confirm: review_double_confirm != 0,
                review_auto_demote: review_auto_demote != 0,
                review_timeout_action,
                published_by,
                published_at,
            }
        },
    ))
}

/// 发布配置：版本单调递增（MAX+1），旧版本行保留作配置变更记录。
pub async fn publish_config(
    tx: &mut Transaction<'static, MySql>,
    config: &EmergencyConfigRecord,
    publisher: i64,
    now: i64,
) -> Result<u32, AppError> {
    let next_version: u32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(config_version), 0) + 1 FROM emergency_dispatch_config",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_err(e, "publish_config.next_version"))?;
    sqlx::query(
        "INSERT INTO emergency_dispatch_config \
         (config_version, level_mapping, duration_threshold_min, deny_rate_threshold_pct, \
          converge_threshold_pct, cooldown_minutes, review_first_rise, review_double_confirm, \
          review_auto_demote, review_timeout_action, published_by, published_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(next_version)
    .bind(&config.level_mapping)
    .bind(config.duration_threshold_min)
    .bind(config.deny_rate_threshold_pct)
    .bind(config.converge_threshold_pct)
    .bind(config.cooldown_minutes)
    .bind(i8::from(config.review_first_rise))
    .bind(i8::from(config.review_double_confirm))
    .bind(i8::from(config.review_auto_demote))
    .bind(&config.review_timeout_action)
    .bind(publisher)
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_err(e, "publish_config.insert"))?;
    Ok(next_version)
}

/// 配置变更记录：版本递减列出最近 N 次发布（append-only，不改写历史）。
pub async fn list_config_history(
    db: &MySqlPool,
    limit: u32,
) -> Result<Vec<(u32, String)>, AppError> {
    let rows: Vec<(u32, serde_json::Value)> = sqlx::query_as(
        "SELECT config_version, level_mapping FROM emergency_dispatch_config \
         ORDER BY config_version DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|e| map_err(e, "list_config_history"))?;
    Ok(rows
        .into_iter()
        .map(|(version, mapping)| {
            let summary = mapping
                .get("summary")
                .and_then(|value| value.as_str())
                .unwrap_or("初始化等级映射")
                .to_string();
            (version, summary)
        })
        .collect())
}

/// 应急域 T2 变更审计（memory—v1 §4.14）：变更类必留持久行、append-only，
/// 与业务写入同事务提交；detail JSON 序列化失败必须阻止事务提交。
pub struct EmergencyAuditEntry<'a> {
    pub actor_id: i64,
    pub action: &'a str,
    pub resource: &'a str,
    pub decision: &'a str,
    pub target_summary: String,
    pub operation_id: String,
}

impl EmergencyAuditEntry<'_> {
    fn detail_json(&self) -> Result<String, AppError> {
        serde_json::to_string(&serde_json::json!({
            "actorId": self.actor_id,
            "target": self.target_summary,
            "operationId": self.operation_id,
            "action": self.action,
            "domain": "emergency",
        }))
        .map_err(|error| {
            AppError(AstralError::Validation(format!(
                "Emergency audit detail serialization failed: {error}"
            )))
        })
    }
}

pub async fn insert_emergency_audit_in_tx(
    tx: &mut Transaction<'static, MySql>,
    entry: &EmergencyAuditEntry<'_>,
) -> Result<(), AppError> {
    let detail = entry.detail_json()?;
    sqlx::query(
        "INSERT INTO audit_log \
         (user_id, action, resource, decision, event_type, request_id, detail) \
         VALUES (?, ?, ?, ?, 'EMERGENCY_MUTATION', ?, ?)",
    )
    .bind(entry.actor_id)
    .bind(entry.action)
    .bind(entry.resource)
    .bind(entry.decision)
    .bind(&entry.operation_id)
    .bind(detail)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_err(e, "insert_emergency_audit"))?;
    Ok(())
}
