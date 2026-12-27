use super::*;

fn fixture(json: &str) -> serde_json::Value {
    serde_json::from_str(json).expect("valid condition fixture")
}

fn read_context() -> PolicyContext {
    PolicyContext::builder().action("read".into()).build()
}

fn evaluate(
    evaluator: &dyn ConditionEvaluator,
    condition: &Condition,
    ctx: &PolicyContext,
) -> Result<bool, ConditionError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(evaluator.evaluate(condition, ctx))
}

#[test]
fn test_time_range() {
    let evaluator = TimeRangeCondition;
    let condition = Condition {
        condition_type: "TimeRangeCondition".into(),
        params: fixture(r#"{ "start": "00:00", "end": "23:59" }"#),
    };
    let ctx = read_context();
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_ip_range_match() {
    let evaluator = IpRangeCondition;
    let condition = Condition {
        condition_type: "IpRangeCondition".into(),
        params: fixture(r#"{ "ranges": ["192.168.1.1", "10.0.0.1"] }"#),
    };
    let ctx = PolicyContext {
        ip: Some("192.168.1.1".into()),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_ip_range_no_match() {
    let evaluator = IpRangeCondition;
    let condition = Condition {
        condition_type: "IpRangeCondition".into(),
        params: fixture(r#"{ "ranges": ["192.168.1.1"] }"#),
    };
    let ctx = PolicyContext {
        ip: Some("10.0.0.1".into()),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_rate_limit_zero_blocks() {
    let evaluator = RateLimitCondition;
    let condition = Condition {
        condition_type: "RateLimitCondition".into(),
        params: fixture(r#"{ "max_requests": 0 }"#),
    };
    let ctx = read_context();
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[tokio::test]
async fn test_rate_limit_passes_under_and_rejects_at_the_limit() {
    let evaluator = RateLimitCondition;
    let condition = Condition {
        condition_type: "RateLimitCondition".into(),
        params: fixture(r#"{ "max_requests": 5 }"#),
    };
    let ctx = |count: u64| PolicyContext {
        request: Some(serde_json::json!({ "rateLimitCount": count })),
        ..read_context()
    };
    // Under the window budget the condition refines the ALLOW.
    assert!(evaluator.evaluate(&condition, &ctx(4)).await.unwrap());
    // At and above the budget it rejects; unknown counts stay an error.
    assert!(!evaluator.evaluate(&condition, &ctx(5)).await.unwrap());
    assert!(!evaluator.evaluate(&condition, &ctx(6)).await.unwrap());
    let missing = evaluator.evaluate(&condition, &read_context()).await;
    assert!(missing.is_err());
    let no_budget = evaluator
        .evaluate(
            &Condition {
                condition_type: "RateLimitCondition".into(),
                params: fixture("{}"),
            },
            &ctx(1),
        )
        .await;
    assert!(no_budget.is_err());
}

#[test]
fn test_device_type_mobile() {
    let evaluator = DeviceTypeCondition;
    let condition = Condition {
        condition_type: "DeviceTypeCondition".into(),
        params: fixture(r#"{ "allowed_devices": ["mobile"] }"#),
    };
    let ctx = PolicyContext {
        user_agent: Some("Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36".into()),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_device_type_desktop_blocked() {
    let evaluator = DeviceTypeCondition;
    let condition = Condition {
        condition_type: "DeviceTypeCondition".into(),
        params: fixture(r#"{ "allowed_devices": ["mobile"] }"#),
    };
    let ctx = PolicyContext {
        user_agent: Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120".into()),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_resource_property_sensitivity() {
    let evaluator = ResourcePropertyCondition;
    let condition = Condition {
        condition_type: "ResourcePropertyCondition".into(),
        params: fixture(r#"{ "attribute": "sensitivity", "operator": "lte", "value": 2 }"#),
    };
    let ctx = PolicyContext {
        sensitivity_level: Some(1),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_resource_property_array_requires_all_items() {
    let evaluator = ResourcePropertyCondition;
    let condition = Condition {
        condition_type: "ResourcePropertyCondition".into(),
        params: serde_json::json!({
            "conditions": [
                {"field": "sensitivity", "op": "gte", "value": 1},
                {"field": "sensitivity", "op": "eq", "value": 2}
            ]
        }),
    };
    let ctx = PolicyContext {
        sensitivity_level: Some(1),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_owner_only_no_target_id() {
    let evaluator = OwnerOnlyCondition;
    let condition = Condition {
        condition_type: "OwnerOnlyCondition".into(),
        params: fixture("{}"),
    };
    let ctx = PolicyContext {
        user_id: Some(42),
        ..read_context()
    };
    let error = evaluate(&evaluator, &condition, &ctx).unwrap_err();
    assert!(matches!(
        error,
        ConditionError::InvalidParams(message)
            if message.contains("authoritative resource owner")
    ));
}

#[test]
fn test_owner_only_with_target_id() {
    let evaluator = OwnerOnlyCondition;
    let condition = Condition {
        condition_type: "OwnerOnlyCondition".into(),
        params: fixture("{}"),
    };
    // 目标资源属主与当前用户匹配时允许。
    let ctx = PolicyContext {
        user_id: Some(42),
        target_id: Some(100),
        resource_owner_id: Some(42),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_owner_only_owner_mismatch_is_denied() {
    let evaluator = OwnerOnlyCondition;
    let condition = Condition {
        condition_type: "OwnerOnlyCondition".into(),
        params: fixture("{}"),
    };
    // 属主与当前用户不一致 → deny（fail-closed，此前仅查 target_id 存在属越权）
    let ctx = PolicyContext {
        user_id: Some(42),
        target_id: Some(100),
        resource_owner_id: Some(43),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_scope_exact_match() {
    let evaluator = ScopeCondition;
    let condition = Condition {
        condition_type: "ScopeCondition".into(),
        params: fixture(r#"{ "required_scopes": ["learn:read"] }"#),
    };
    let ctx = PolicyContext {
        action_codes: vec!["learn:read".into(), "learn:write".into()],
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_scope_wildcard_match() {
    let evaluator = ScopeCondition;
    let condition = Condition {
        condition_type: "ScopeCondition".into(),
        params: fixture(r#"{ "required_scopes": ["learn:*"] }"#),
    };
    let ctx = PolicyContext {
        action_codes: vec!["learn:read".into()],
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_scope_no_match() {
    let evaluator = ScopeCondition;
    let condition = Condition {
        condition_type: "ScopeCondition".into(),
        params: fixture(r#"{ "required_scopes": ["admin:*"] }"#),
    };
    let ctx = PolicyContext {
        action_codes: vec!["learn:read".into()],
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_belongs_to_tenant_match() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture(r#"{ "resource_tenant_id": 42 }"#),
    };
    let ctx = PolicyContext {
        tenant_id: Some(42),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_belongs_to_tenant_mismatch() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture(r#"{ "resource_tenant_id": 99 }"#),
    };
    let ctx = PolicyContext {
        tenant_id: Some(42),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn test_belongs_to_tenant_no_tenant_in_ctx() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture(r#"{ "resource_tenant_id": 42 }"#),
    };
    let ctx = read_context();
    assert!(evaluate(&evaluator, &condition, &ctx).is_err());
}

#[test]
fn test_belongs_to_tenant_no_resource_tenant_id() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture("{}"),
    };
    let ctx = PolicyContext {
        tenant_id: Some(42),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).is_err());
}

#[test]
fn test_belongs_to_tenant_request_body_is_not_an_ownership_source() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture("{}"),
    };
    let ctx = PolicyContext {
        tenant_id: Some(7),
        request: Some(fixture(r#"{ "resource_tenant_id": 7 }"#)),
        ..read_context()
    };
    let error = evaluate(&evaluator, &condition, &ctx).unwrap_err();
    assert!(matches!(
        error,
        ConditionError::InvalidParams(message)
            if message.contains("authoritative resource tenant_id")
    ));
}

#[tokio::test]
async fn test_belongs_to_tenant_accepts_only_tenant_scoped_resolver_facts() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture("{}"),
    };
    let matching = PolicyContext {
        tenant_id: Some(7),
        resource_tenant_id: Some(7),
        resource_ownership_scope: astral_types::ResourceOwnershipScope::TenantScoped,
        request: Some(fixture(r#"{ "resource_tenant_id": 8 }"#)),
        ..read_context()
    };
    assert!(evaluator.evaluate(&condition, &matching).await.unwrap());

    let mismatching = PolicyContext {
        tenant_id: Some(7),
        resource_tenant_id: Some(8),
        resource_ownership_scope: astral_types::ResourceOwnershipScope::TenantScoped,
        request: Some(fixture(r#"{ "target_tenant_id": 7 }"#)),
        ..read_context()
    };
    assert!(!evaluator.evaluate(&condition, &mismatching).await.unwrap());
}

#[test]
fn test_belongs_to_tenant_ignores_target_tenant_request_field() {
    let evaluator = BelongsToTenantCondition;
    let condition = Condition {
        condition_type: "BelongsToTenantCondition".into(),
        params: fixture("{}"),
    };
    let ctx = PolicyContext {
        tenant_id: Some(5),
        request: Some(fixture(r#"{ "target_tenant_id": 5 }"#)),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).is_err());
}

#[test]
fn test_evaluator_registry() {
    assert!(evaluator_for("TimeRangeCondition").is_ok());
    assert!(evaluator_for("IpRangeCondition").is_ok());
    assert!(evaluator_for("RateLimitCondition").is_ok());
    assert!(evaluator_for("DeviceTypeCondition").is_ok());
    assert!(evaluator_for("ResourcePropertyCondition").is_ok());
    assert!(evaluator_for("OwnerOnlyCondition").is_ok());
    assert!(evaluator_for("BelongsToTenantCondition").is_ok());
    assert!(evaluator_for("ScopeCondition").is_ok());
    assert!(evaluator_for("UnknownCondition").is_err());
}

#[test]
fn evaluator_rejects_legacy_lowercase_aliases() {
    for legacy_name in [
        "timeRange",
        "ipRange",
        "rateLimit",
        "deviceType",
        "resourceProperty",
        "ownerOnly",
        "belongsToTenant",
        "scope",
        "TimeRangeCondition ",
        "timerangecondition",
    ] {
        assert!(
            evaluator_for(legacy_name).is_err(),
            "legacy_name={legacy_name}"
        );
    }
}

#[test]
fn normalize_native_single_condition_and_groups() {
    let condition = fixture(
        r#"{
        "conditionType": "TimeRangeCondition",
        "params": {"start": "09:00", "end": "18:00"}
    }"#,
    );
    let native_case_alias = fixture(
        r#"{
        "conditionType": "TimeRangeCondition",
        "params": {"start": "09:00", "end": "18:00", "timeZone": "+08:00"}
    }"#,
    );
    assert!(normalize_condition_json(&native_case_alias).is_none());

    match normalize_condition_json(&condition).expect("native condition must normalize") {
        ConditionGroup::AllOf(conditions) => {
            assert_eq!(conditions.len(), 1);
            assert_eq!(conditions[0].condition_type, "TimeRangeCondition");
            assert_eq!(conditions[0].params["start"], "09:00");
            assert_eq!(conditions[0].params["end"], "18:00");
        }
        _ => panic!("single condition must normalize to AllOf"),
    }

    let all_of = serde_json::json!({"allOf": [condition.clone(), condition.clone()]});
    assert!(matches!(
        normalize_condition_json(&all_of),
        Some(ConditionGroup::AllOf(conditions)) if conditions.len() == 2
    ));

    let any_of = serde_json::json!({"anyOf": [condition.clone(), condition.clone()]});
    assert!(matches!(
        normalize_condition_json(&any_of),
        Some(ConditionGroup::AnyOf(conditions)) if conditions.len() == 2
    ));

    let not = serde_json::json!({"not": condition});
    assert!(matches!(
        normalize_condition_json(&not),
        Some(ConditionGroup::Not(_))
    ));
}

#[test]
fn normalize_rejects_legacy_aliases_wrappers_and_mixed_forms() {
    for retired in [
        fixture(r#"{"condition_type": "OwnerOnlyCondition", "params": {}}"#),
        fixture(r#"{"conditionGroup": {"allOf": []}}"#),
        fixture(r#"{"ownerOnly": true}"#),
        fixture(r#"{"timeRange": {"start": "09:00", "end": "18:00"}}"#),
        fixture(r#"{"conditionType": "ownerOnly", "params": {}}"#),
        fixture(r#"{"conditionType": "UnknownCondition", "params": {}}"#),
        fixture(
            r#"{
            "conditionType": "TimeRangeCondition",
            "params": {"start": "09:00", "end": "18:00", "timeZone": "+08:00"}
        }"#,
        ),
        fixture(
            r#"{
            "conditionType": "OwnerOnlyCondition",
            "params": {},
            "ownerOnly": true
        }"#,
        ),
        fixture(
            r#"{
            "allOf": [{"conditionType": "OwnerOnlyCondition", "params": {}}],
            "anyOf": [{"conditionType": "OwnerOnlyCondition", "params": {}}]
        }"#,
        ),
    ] {
        assert!(
            normalize_condition_json(&retired).is_none(),
            "retired or mixed form accepted: {retired}"
        );
    }
}

#[test]
fn normalize_rejects_invalid_legacy_and_unknown_conditions_inside_not() {
    for invalid in [
        fixture(r#"{"not": {"ownerOnly": true}}"#),
        fixture(
            r#"{
            "not": {"condition_type": "OwnerOnlyCondition", "params": {}}
        }"#,
        ),
        fixture(r#"{"not": {"conditionType": "ownerOnly", "params": {}}}"#),
        fixture(r#"{"not": {"conditionType": "UnknownCondition", "params": {}}}"#),
        fixture(
            r#"{
            "not": {
                "conditionType": "OwnerOnlyCondition",
                "params": {},
                "ownerOnly": true
            }
        }"#,
        ),
        fixture(
            r#"{
            "not": {
                "conditionType": "BelongsToTenantCondition",
                "params": {"java_semantics": true}
            }
        }"#,
        ),
    ] {
        assert!(
            normalize_condition_json(&invalid).is_none(),
            "invalid negated condition accepted: {invalid}"
        );
    }
}

#[test]
fn normalize_rejects_unknown_condition_types_and_empty_groups() {
    assert!(normalize_condition_json(&fixture(
        r#"{
        "conditionType": "UnknownCondition",
        "params": {}
    }"#
    ))
    .is_none());
    assert!(normalize_condition_json(&fixture(r#"{"allOf": []}"#)).is_none());
    assert!(normalize_condition_json(&fixture(r#"{"anyOf": []}"#)).is_none());
}

#[test]
fn ip_wildcard_does_not_match() {
    let evaluator = IpRangeCondition;
    let condition = Condition {
        condition_type: "IpRangeCondition".into(),
        params: fixture(r#"{"ranges": ["*"]}"#),
    };
    let ctx = PolicyContext {
        ip: Some("192.0.2.1".into()),
        ..read_context()
    };
    assert!(!evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[test]
fn unknown_user_agent_does_not_default_to_desktop() {
    let evaluator = DeviceTypeCondition;
    let condition = Condition {
        condition_type: "DeviceTypeCondition".into(),
        params: fixture(r#"{"allowed_devices": ["desktop"]}"#),
    };
    let ctx = PolicyContext {
        user_agent: Some("SomeUnknownClient/1.0".into()),
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).is_err());
}

#[test]
fn cross_midnight_and_minute_boundaries_are_preserved() {
    assert!(time_range_matches(22 * 60, 22 * 60, 2 * 60));
    assert!(time_range_matches(2 * 60, 22 * 60, 2 * 60));
    assert!(!time_range_matches(2 * 60 + 1, 22 * 60, 2 * 60));
    assert!(time_range_matches(12 * 60, 12 * 60, 12 * 60));
    assert!(!time_range_matches(12 * 60 + 1, 12 * 60, 12 * 60));
}

#[test]
fn fixed_offset_timezone_is_supported_but_named_zone_is_not() {
    assert!(parse_fixed_offset(&serde_json::Value::from("+08:00")).is_ok());
    assert!(parse_fixed_offset(&serde_json::Value::from("Asia/Shanghai")).is_err());
}

#[test]
fn normalize_rust_format_passthrough() {
    let json = fixture(
        r#"{
        "conditionType": "TimeRangeCondition",
        "params": {"start": "00:00", "end": "23:59"}
    }"#,
    );
    let group = normalize_condition_json(&json).expect("Rust format must pass through");
    match group {
        ConditionGroup::AllOf(conds) => {
            assert_eq!(conds[0].condition_type, "TimeRangeCondition");
        }
        _ => panic!("expected AllOf"),
    }
}

#[test]
fn ip_cidr_matches() {
    assert!(ip_matches_cidr("10.1.2.3", "10.0.0.0", 8));
    assert!(ip_matches_cidr("192.168.1.100", "192.168.1.0", 24));
    assert!(!ip_matches_cidr("192.168.2.100", "192.168.1.0", 24));
    assert!(!ip_matches_cidr("not-an-ip", "10.0.0.0", 8));
}

// ===== Native scope / tenant semantics =====

#[test]
fn native_scope_uses_registered_action_codes() {
    let evaluator = ScopeCondition;
    let condition = Condition {
        condition_type: "ScopeCondition".into(),
        params: fixture(r#"{ "required_scopes": ["learn:read"] }"#),
    };
    let ctx = PolicyContext {
        user_id: Some(1),
        action_codes: vec!["learn:read".into()],
        ..read_context()
    };
    assert!(evaluate(&evaluator, &condition, &ctx).unwrap());
}

#[tokio::test]
async fn retired_parameters_do_not_bypass_native_checks() {
    let scope = ScopeCondition
        .evaluate(
            &Condition {
                condition_type: "ScopeCondition".into(),
                params: fixture(r#"{ "java_scope": "SELF" }"#),
            },
            &PolicyContext {
                user_id: Some(1),
                ..read_context()
            },
        )
        .await;
    assert!(scope.is_err());

    let tenant = BelongsToTenantCondition
        .evaluate(
            &Condition {
                condition_type: "BelongsToTenantCondition".into(),
                params: fixture(r#"{ "java_semantics": true }"#),
            },
            &PolicyContext {
                tenant_id: Some(9),
                ..read_context()
            },
        )
        .await;
    assert!(tenant.is_err());
}
