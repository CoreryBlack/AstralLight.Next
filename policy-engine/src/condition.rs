//! 条件评估器
//!
//! 策略规则可以附加条件（如时间范围、IP 范围、设备类型等），只有条件
//! 满足时规则才生效。`ConditionEvaluator` trait 定义了条件评估接口。

use astral_types::{PolicyContext, ResourceOwnershipScope};

/// 条件评估器 trait
#[async_trait::async_trait]
pub trait ConditionEvaluator: Send + Sync {
    /// 返回此评估器支持的条件类型名称
    fn condition_type(&self) -> &'static str;

    /// 评估条件是否满足
    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError>;
}

/// 条件定义
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "conditionType")]
    pub condition_type: String,
    /// 条件参数，例如 `{ "start": "08:00", "end": "18:00" }`
    pub params: serde_json::Value,
}

/// 条件错误
#[derive(Debug, thiserror::Error)]
pub enum ConditionError {
    #[error("Unknown condition type: {0}")]
    UnknownType(String),

    #[error("Invalid parameters: {0}")]
    InvalidParams(String),

    #[error("Evaluation failed: {0}")]
    Evaluation(String),
}

/// 条件组（布尔组合）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConditionGroup {
    AllOf(Vec<Condition>),
    AnyOf(Vec<Condition>),
    Not(Box<Condition>),
}

// ===== 内置条件实现 =====

/// 时间范围条件：只在指定时间段内生效
pub struct TimeRangeCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for TimeRangeCondition {
    fn condition_type(&self) -> &'static str {
        "TimeRangeCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        _ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        if condition.params.get("timeZone").is_some() {
            return Err(ConditionError::InvalidParams(
                "unsupported legacy parameter 'timeZone'; use 'timezone'".into(),
            ));
        }

        // 按 HH:mm 分钟精度比较，支持跨午夜（start > end 回绕）。
        let start = condition
            .params
            .get("start")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'start'".into()))?;
        let end = condition
            .params
            .get("end")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'end'".into()))?;
        let offset = condition
            .params
            .get("timezone")
            .map(parse_fixed_offset)
            .transpose()?;
        let now = time::OffsetDateTime::now_utc().to_offset(offset.unwrap_or(time::UtcOffset::UTC));
        let now_minutes = (now.hour() as i64) * 60 + now.minute() as i64;
        let parse_minutes = |value: &str| -> Result<i64, ConditionError> {
            let (h, m) = value
                .split_once(':')
                .ok_or_else(|| ConditionError::InvalidParams(format!("bad time '{value}'")))?;
            let hour: i64 = h
                .parse()
                .map_err(|_| ConditionError::InvalidParams(format!("bad hour in '{value}'")))?;
            let minute: i64 = m
                .parse()
                .map_err(|_| ConditionError::InvalidParams(format!("bad minute in '{value}'")))?;
            if !(0..24).contains(&hour) || !(0..60).contains(&minute) {
                return Err(ConditionError::InvalidParams(format!(
                    "out of range '{value}'"
                )));
            }
            Ok(hour * 60 + minute)
        };
        let start_minutes = parse_minutes(start)?;
        let end_minutes = parse_minutes(end)?;

        Ok(time_range_matches(now_minutes, start_minutes, end_minutes))
    }
}

/// 固定 UTC 偏移解析：仅支持 UTC、Z 和 `+/-HH:mm`/`+/-HHmm`。
/// 时区数据库名称需要外部 provider，当前 API 不具备该能力，故明确拒绝。
fn parse_fixed_offset(value: &serde_json::Value) -> Result<time::UtcOffset, ConditionError> {
    let value = value
        .as_str()
        .ok_or_else(|| ConditionError::InvalidParams("timezone must be a string".into()))?;
    if value.eq_ignore_ascii_case("UTC") || value == "Z" {
        return Ok(time::UtcOffset::UTC);
    }

    let (sign, digits) = match value.as_bytes().first() {
        Some(b'+') => (1, &value[1..]),
        Some(b'-') => (-1, &value[1..]),
        _ => {
            return Err(ConditionError::InvalidParams(format!(
                "unsupported timezone '{value}'; use UTC or a fixed offset"
            )))
        }
    };
    let (hours, minutes) = if let Some((hours, minutes)) = digits.split_once(':') {
        (hours, minutes)
    } else if digits.len() == 4 {
        (&digits[..2], &digits[2..])
    } else {
        return Err(ConditionError::InvalidParams(format!(
            "bad timezone offset '{value}'"
        )));
    };
    let hours: i8 = hours
        .parse()
        .map_err(|_| ConditionError::InvalidParams(format!("bad timezone offset '{value}'")))?;
    let minutes: i8 = minutes
        .parse()
        .map_err(|_| ConditionError::InvalidParams(format!("bad timezone offset '{value}'")))?;
    time::UtcOffset::from_hms(sign * hours, sign * minutes, 0).map_err(|_| {
        ConditionError::InvalidParams(format!("timezone offset out of range '{value}'"))
    })
}

fn time_range_matches(now_minutes: i64, start_minutes: i64, end_minutes: i64) -> bool {
    if start_minutes <= end_minutes {
        now_minutes >= start_minutes && now_minutes <= end_minutes
    } else {
        // 跨午夜：22:00-02:00 → now >= 22:00 || now <= 02:00
        now_minutes >= start_minutes || now_minutes <= end_minutes
    }
}

/// IP 范围条件
pub struct IpRangeCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for IpRangeCondition {
    fn condition_type(&self) -> &'static str {
        "IpRangeCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        let allowed_ranges = condition
            .params
            .get("ranges")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'ranges'".into()))?;

        let client_ip = ctx
            .ip
            .as_deref()
            .ok_or_else(|| ConditionError::InvalidParams("no client IP in context".into()))?;

        for range in allowed_ranges {
            if let Some(ip) = range.as_str() {
                if ip == client_ip {
                    return Ok(true);
                }
                // 支持 1.2.3.0/24 形式
                if let Some((prefix, prefix_len)) = ip.split_once('/') {
                    if let Ok(mask_bits) = prefix_len.parse::<u8>() {
                        if (1..=32).contains(&mask_bits)
                            && ip_matches_cidr(client_ip, prefix, mask_bits)
                        {
                            return Ok(true);
                        }
                    }
                }
            }
        }

        Ok(false)
    }
}

/// IPv4 CIDR 匹配；非法输入返回 false（fail-closed）
fn ip_matches_cidr(ip: &str, prefix: &str, mask_bits: u8) -> bool {
    let (Some(ip_long), Some(prefix_long)) = (ipv4_to_u32(ip), ipv4_to_u32(prefix)) else {
        return false;
    };
    let mask = if mask_bits == 0 {
        0u32
    } else {
        u32::MAX << (32 - mask_bits)
    };
    (ip_long & mask) == (prefix_long & mask)
}

fn ipv4_to_u32(ip: &str) -> Option<u32> {
    let octets: Vec<&str> = ip.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let mut result: u32 = 0;
    for octet in octets {
        let value: u32 = octet.parse().ok()?;
        if value > 255 {
            return None;
        }
        result = (result << 8) | value;
    }
    Some(result)
}

/// 速率限制条件：使用调用方提供的当前窗口计数校验规则阈值。
///
/// 参数示例：`{ "max_requests": 100, "window_seconds": 60 }`。调用方必须将
/// 服务端可信的当前窗口计数放入 context；缺少计数时 fail-closed。本评估器不
/// 创建计数器，也不把 Gateway 的全局限流视为规则窗口计数。
pub struct RateLimitCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for RateLimitCondition {
    fn condition_type(&self) -> &'static str {
        "RateLimitCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        let max_requests = condition
            .params
            .get("max_requests")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'max_requests'".into()))?;

        if max_requests == 0 {
            return Ok(false); // 阈值为 0 直接拒绝
        }

        // 条件求值必须拿到可信调用方提供的当前窗口计数；Gateway 的全局 IP
        // 限流并不等价于规则自己的 max_requests/window_seconds。未知计数不能 ALLOW。
        let current_count = ctx
            .request
            .as_ref()
            .and_then(|request| request.get("rateLimitCount"))
            .and_then(|value| value.as_u64())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'rateLimitCount'".into()))?;
        Ok(current_count < max_requests)
    }
}

/// 设备类型条件：检查请求来源设备类型
///
/// 参数示例：`{ "allowed_devices": ["mobile", "desktop"] }`
pub struct DeviceTypeCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for DeviceTypeCondition {
    fn condition_type(&self) -> &'static str {
        "DeviceTypeCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        let allowed = condition
            .params
            .get("allowed_devices")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'allowed_devices'".into()))?;

        let user_agent = ctx
            .user_agent
            .as_deref()
            .ok_or_else(|| ConditionError::InvalidParams("no user_agent in context".into()))?;

        let device_type = detect_device_type(user_agent).ok_or_else(|| {
            ConditionError::InvalidParams("unrecognized user_agent device type".into())
        })?;
        for device in allowed {
            if let Some(d) = device.as_str() {
                let normalized = d.trim().to_uppercase();
                if normalized == "*"
                    || normalized == device_type
                    || (normalized == "WEB" && device_type == "DESKTOP")
                {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }
}

/// 根据 user-agent 猜测设备类型
fn detect_device_type(user_agent: &str) -> Option<&'static str> {
    let ua = user_agent.to_lowercase();
    if ua.contains("mobile")
        || ua.contains("android")
        || ua.contains("iphone")
        || ua.contains("ipad")
    {
        Some("MOBILE")
    } else if ua.contains("windows nt")
        || ua.contains("macintosh")
        || ua.contains("x11")
        || ua.contains("cros")
        || ua.contains("linux x86_64")
    {
        Some("DESKTOP")
    } else {
        None
    }
}

/// 资源属性条件：检查资源的特定属性是否满足条件
///
/// 参数示例：`{ "attribute": "sensitivity", "operator": "lte", "value": 2 }`。
/// 多个原生属性谓词可放在 `conditions` 中，所有谓词都必须满足。
pub struct ResourcePropertyCondition;

impl ResourcePropertyCondition {
    fn evaluate_params(
        params: &serde_json::Value,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        if let Some(conditions) = params.get("conditions").and_then(|value| value.as_array()) {
            if conditions.is_empty() {
                return Err(ConditionError::InvalidParams(
                    "resourceProperty conditions must not be empty".into(),
                ));
            }
            for condition in conditions {
                if !Self::evaluate_single(condition, ctx)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Self::evaluate_single(params, ctx)
    }

    fn evaluate_single(
        params: &serde_json::Value,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        let attr = params
            .get("field")
            .or_else(|| params.get("attribute"))
            .and_then(|value| value.as_str())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'field'".into()))?;
        let operator = params
            .get("op")
            .or_else(|| params.get("operator"))
            .and_then(|value| value.as_str())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'op'".into()))?;
        let value = params
            .get("value")
            .ok_or_else(|| ConditionError::InvalidParams("missing 'value'".into()))?;

        match attr {
            "sensitivity" => {
                let sensitivity = ctx.sensitivity_level.ok_or_else(|| {
                    ConditionError::InvalidParams("missing resource sensitivity".into())
                })? as i64;
                let target = value.as_i64().ok_or_else(|| {
                    ConditionError::InvalidParams("sensitivity value must be integer".into())
                })?;
                Ok(match operator {
                    "eq" => sensitivity == target,
                    "lt" => sensitivity < target,
                    "lte" => sensitivity <= target,
                    "gt" => sensitivity > target,
                    "gte" => sensitivity >= target,
                    _ => {
                        return Err(ConditionError::InvalidParams(format!(
                            "unknown operator: {operator}"
                        )))
                    }
                })
            }
            _ => Err(ConditionError::UnknownType(format!(
                "unknown attribute: {attr}"
            ))),
        }
    }
}

#[async_trait::async_trait]
impl ConditionEvaluator for ResourcePropertyCondition {
    fn condition_type(&self) -> &'static str {
        "ResourcePropertyCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        Self::evaluate_params(&condition.params, ctx)
    }
}

/// 资源所有者条件：仅资源所属者允许访问
///
/// 参数：不需要额外参数（`{}`），通过 `ctx.user_id` 与资源关联判断
pub struct OwnerOnlyCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for OwnerOnlyCondition {
    fn condition_type(&self) -> &'static str {
        "OwnerOnlyCondition"
    }

    async fn evaluate(
        &self,
        _condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        let user_id = ctx
            .user_id
            .ok_or_else(|| ConditionError::InvalidParams("no user_id in context".into()))?;
        // OwnerOnly 只接受由授权目标资源派生的 owner fact；缺失即拒绝。
        let owner_id = ctx.resource_owner_id.ok_or_else(|| {
            ConditionError::InvalidParams("no authoritative resource owner in context".into())
        })?;
        Ok(owner_id == user_id)
    }
}

/// 租户归属条件：检查资源是否属于请求者的租户
///
/// 参数：服务端规则中可选的固定 `resource_tenant_id`，或由权威 resolver
/// 写入 `ctx.resource_tenant_id`。请求 body/header 绝不能成为资源租户事实。
///
/// 评估逻辑：
/// 1. 尝试从服务端规则参数 `condition.params.resource_tenant_id` 读取固定目标租户；
/// 2. 否则只接受 `TenantScoped` context 的权威 `ctx.resource_tenant_id`；
/// 3. 与 `ctx.tenant_id`（请求者所属租户）比较。
pub struct BelongsToTenantCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for BelongsToTenantCondition {
    fn condition_type(&self) -> &'static str {
        "BelongsToTenantCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        if condition.params.get("java_semantics").is_some() {
            return Err(ConditionError::InvalidParams(
                "unsupported legacy parameter 'java_semantics'".into(),
            ));
        }

        let user_tenant_id = ctx
            .tenant_id
            .ok_or_else(|| ConditionError::InvalidParams("no tenant_id in context".into()))?;

        // A rule-managed literal is trusted policy data. Otherwise the resource
        // tenant must be the server-side resolver's target fact; request body
        // values are deliberately never consulted.
        let resource_tenant_id = condition
            .params
            .get("resource_tenant_id")
            .and_then(|value| value.as_i64())
            .or_else(|| {
                matches!(
                    ctx.resource_ownership_scope,
                    ResourceOwnershipScope::TenantScoped
                )
                .then_some(ctx.resource_tenant_id)
                .flatten()
            })
            .ok_or_else(|| {
                ConditionError::InvalidParams(
                    "cannot determine authoritative resource tenant_id".into(),
                )
            })?;

        // 核心比较：用户租户 ID 必须等于资源租户 ID
        let belongs = user_tenant_id == resource_tenant_id;
        tracing::debug!(
            user_tenant_id,
            resource_tenant_id,
            belongs,
            "BelongsToTenantCondition evaluated"
        );
        Ok(belongs)
    }
}

/// 权限范围条件：OAuth 风格 scope 检查
///
/// 参数示例：`{ "required_scopes": ["learn:read", "learn:write"] }`
pub struct ScopeCondition;

#[async_trait::async_trait]
impl ConditionEvaluator for ScopeCondition {
    fn condition_type(&self) -> &'static str {
        "ScopeCondition"
    }

    async fn evaluate(
        &self,
        condition: &Condition,
        ctx: &PolicyContext,
    ) -> Result<bool, ConditionError> {
        if condition.params.get("java_scope").is_some() {
            return Err(ConditionError::InvalidParams(
                "unsupported legacy parameter 'java_scope'".into(),
            ));
        }

        let required = condition
            .params
            .get("required_scopes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ConditionError::InvalidParams("missing 'required_scopes'".into()))?;

        let granted = &ctx.action_codes;

        if granted.is_empty() {
            return Ok(false);
        }

        for scope in required {
            let scope_str = scope
                .as_str()
                .ok_or_else(|| ConditionError::InvalidParams("scope must be string".into()))?;
            // 通配符匹配：scope = "learn:*" 匹配 "learn:read", "learn:write" 等
            if let Some(prefix) = scope_str.strip_suffix(":*") {
                if !granted.iter().any(|g| g.starts_with(prefix)) {
                    return Ok(false);
                }
            } else if !granted.contains(&scope_str.to_string()) {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// 条件注册表：根据原生 PascalCase 条件类型创建评估器；未知类型 fail-closed。
pub fn evaluator_for(condition_type: &str) -> Result<Box<dyn ConditionEvaluator>, ConditionError> {
    match condition_type {
        "TimeRangeCondition" => Ok(Box::new(TimeRangeCondition)),
        "IpRangeCondition" => Ok(Box::new(IpRangeCondition)),
        "RateLimitCondition" => Ok(Box::new(RateLimitCondition)),
        "DeviceTypeCondition" => Ok(Box::new(DeviceTypeCondition)),
        "ResourcePropertyCondition" => Ok(Box::new(ResourcePropertyCondition)),
        "OwnerOnlyCondition" => Ok(Box::new(OwnerOnlyCondition)),
        "BelongsToTenantCondition" => Ok(Box::new(BelongsToTenantCondition)),
        "ScopeCondition" => Ok(Box::new(ScopeCondition)),
        _ => Err(ConditionError::UnknownType(condition_type.to_string())),
    }
}

fn is_canonical_condition(condition: &Condition) -> bool {
    if evaluator_for(&condition.condition_type).is_err() {
        return false;
    }
    let Some(params) = condition.params.as_object() else {
        return true;
    };
    let retired_parameter = match condition.condition_type.as_str() {
        "TimeRangeCondition" => params.contains_key("timeZone"),
        "ScopeCondition" => params.contains_key("java_scope"),
        "BelongsToTenantCondition" => params.contains_key("java_semantics"),
        _ => false,
    };
    !retired_parameter
}

/// Validate and normalize the canonical Rust condition JSON shape.
///
/// Accepts one `conditionType`/`params` condition or a one-key `allOf`, `anyOf`,
/// or `not` group. All aliases and legacy wrappers are rejected.
pub fn normalize_condition_json(json: &serde_json::Value) -> Option<ConditionGroup> {
    let object = json.as_object()?;

    let group = if object.contains_key("conditionType") {
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "conditionType" | "params"))
        {
            return None;
        }
        let condition = serde_json::from_value::<Condition>(json.clone()).ok()?;
        ConditionGroup::AllOf(vec![condition])
    } else {
        if object.len() != 1 {
            return None;
        }
        let operation = object.keys().next()?.as_str();
        if !matches!(operation, "allOf" | "anyOf" | "not") {
            return None;
        }
        if matches!(operation, "allOf" | "anyOf")
            && object
                .get(operation)
                .and_then(serde_json::Value::as_array)
                .is_some_and(Vec::is_empty)
        {
            return None;
        }
        serde_json::from_value::<ConditionGroup>(json.clone()).ok()?
    };

    let has_only_canonical_conditions = match &group {
        ConditionGroup::AllOf(conditions) | ConditionGroup::AnyOf(conditions) => {
            conditions.iter().all(is_canonical_condition)
        }
        ConditionGroup::Not(condition) => is_canonical_condition(condition),
    };
    has_only_canonical_conditions.then_some(group)
}

#[cfg(test)]
mod tests;
