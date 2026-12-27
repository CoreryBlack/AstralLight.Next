use astral_types::unified_authorization::{Rule, RuleEffect, RuleSetContent};
use std::net::Ipv4Addr;

use astral_types::PolicyContext;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use policy_engine::{
    Condition, ConditionEvaluator, IpRangeCondition, ScopeCondition, TimeRangeCondition,
};
// Measure the DarkStar index alone. No candidate is a permission decision.
fn bench_rule_index(c: &mut Criterion) {
    for size in [8, 9, 128, 129, 512] {
        let rules = RuleSetContent::from_rules(
            (0..size)
                .map(|i| Rule {
                    rule_id: format!("rule_{i}"),
                    resource: format!("invoice_{i}"),
                    action: "read".into(),
                    effect: RuleEffect::Allow,
                    validity: None,
                    owner_scope: Default::default(),
                    tenant_scope: Default::default(),
                })
                .collect(),
        )
        .unwrap();
        let resource = format!("invoice_{}", size - 1);
        assert_eq!(rules.matching(&resource, "read").count(), 1);
        assert_eq!(rules.matching(&resource, "delete").count(), 0);
        c.bench_function(&format!("darkstar/rule_index_{size}"), |b| {
            b.iter(|| black_box(rules.matching(black_box(&resource), "read").count()));
        });
    }
}

fn bench_condition_components(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ip = Ipv4Addr::new(10, 0, 0, 1).to_string();
    let second_ip = Ipv4Addr::new(192, 168, 1, 1).to_string();
    let time_cond = Condition {
        condition_type: "TimeRangeCondition".into(),
        params: serde_json::json!({ "start": "00:00", "end": "23:59" }),
    };
    let ip_cond = Condition {
        condition_type: "IpRangeCondition".into(),
        params: serde_json::json!({ "ranges": [ip.clone(), second_ip] }),
    };
    let scope_cond = Condition {
        condition_type: "ScopeCondition".into(),
        params: serde_json::json!({ "required_scopes": ["learn:read", "learn:write"] }),
    };
    let ctx = PolicyContext::builder()
        .action("read".into())
        .ip(Some(ip))
        .action_codes(vec!["learn:read".into(), "learn:write".into()])
        .build();

    c.bench_function("condition/component_time_range", |b| {
        let evaluator = TimeRangeCondition;
        b.iter(|| {
            rt.block_on(async {
                let result = evaluator.evaluate(&time_cond, &ctx).await;
                assert!(black_box(result).is_ok());
            });
        });
    });

    c.bench_function("condition/component_ipv4_range", |b| {
        let evaluator = IpRangeCondition;
        b.iter(|| {
            rt.block_on(async {
                let result = evaluator.evaluate(&ip_cond, &ctx).await;
                assert!(black_box(result).is_ok());
            });
        });
    });

    c.bench_function("condition/component_scope", |b| {
        let evaluator = ScopeCondition;
        b.iter(|| {
            rt.block_on(async {
                let result = evaluator.evaluate(&scope_cond, &ctx).await;
                assert!(black_box(result).is_ok());
            });
        });
    });
}

criterion_group! {
    name = engine_benches;
    config = Criterion::default()
        .sample_size(1000)
        .confidence_level(0.95);
    targets = bench_rule_index
}

criterion_group! {
    name = condition_benches;
    config = Criterion::default()
        .sample_size(1000)
        .confidence_level(0.95);
    targets = bench_condition_components
}

criterion_main!(engine_benches, condition_benches);
