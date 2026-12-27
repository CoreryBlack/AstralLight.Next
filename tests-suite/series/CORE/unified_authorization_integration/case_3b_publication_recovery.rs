//! Recovery for the historical, SQL-only control. It does not have an
//! admitted generation book, so an APPLIED acknowledgement cannot release
//! the local hold. Exercise the real fail-closed and replacement paths.
use super::{
    id, lease_trace, metric_event_count, new_context, next_recovery_generation,
    recovery_claim_rows, source_witness_match, start_owned_recovered_node, wait_metric_count,
    wait_node_subscription, BaseEnv, FencePlan, LeaseMetrics, LeaseMode, LocalRequestFence,
    MySqlPool, NodeRuntime, NodeSubscriptionObservation, RecoveryNodeConfig, RecoveryReport,
    ServiceCtx,
};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) const REDELIVERY: &str = "astral_unified_governance_completed_redelivery_total";

pub(super) async fn restart(
    env: &BaseEnv,
    pool: &MySqlPool,
    start: Instant,
) -> (
    NodeRuntime,
    ServiceCtx,
    RecoveryReport,
    std::num::NonZeroU64,
    super::AuthorizationId,
) {
    let fence = Arc::new(LocalRequestFence::new_generation_bound(128, 128).unwrap());
    let ctx = new_context(env, pool, fence.clone());
    let generation = next_recovery_generation(pool, &env.membership, env.node_id).await;
    let incarnation = id();
    let (runtime, recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool,
        ctx: &ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation,
        generation,
        governance_pub: env.governance_pub,
        fence,
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    (runtime, ctx, recovery, generation, incarnation)
}

pub(super) async fn recover_applied(
    env: &BaseEnv,
    pool: &MySqlPool,
    runtime: NodeRuntime,
    plan: &FencePlan,
    metrics: &LeaseMetrics,
) -> (NodeRuntime, ServiceCtx) {
    assert!(
        wait_node_subscription(
            runtime.worker.as_ref().unwrap(),
            NodeSubscriptionObservation::Failed,
            Duration::from_secs(5),
        )
        .await
    );
    assert!(runtime.fence.is_isolated().unwrap());
    let op = plan.batch_id();
    let digest = *plan.batch_digest();
    assert_eq!(
        runtime.fence.operation_status(op, digest).unwrap(),
        policy_engine::unified_request_fence::LocalFenceOperation::Active
    );
    assert_eq!(metric_event_count(&metrics.events, REDELIVERY), 0);
    assert_eq!(
        source_witness_match(env, pool).await,
        (true, 2, "None".into())
    );
    env.witness
        .governance
        .require_confirmed(op, &digest)
        .await
        .unwrap();
    runtime.shutdown().await;

    let (replacement, ctx, recovery, generation, _) = restart(env, pool, metrics.start).await;
    assert_eq!(recovery.member_ready.0, "READY");
    assert!(recovery.witness_guard_checked);
    assert!(recovery.finished_completed.contains(&op.to_string()));
    assert!(!recovery_claim_rows(pool, op).await.is_empty());
    // The failed delivery was unacknowledged. Count its actual settlement
    // separately from each subsequent explicit R5 delivery.
    assert!(wait_metric_count(&metrics.events, REDELIVERY, 1, Duration::from_secs(8)).await);
    assert_eq!(metric_event_count(&metrics.events, REDELIVERY), 1);
    assert!(!replacement.fence.is_isolated().unwrap());
    assert_eq!(
        replacement.fence.operation_status(op, digest).unwrap(),
        policy_engine::unified_request_fence::LocalFenceOperation::Completed
    );
    lease_trace(
        "recovery",
        metrics.start,
        json!({
            "event": "applied_control_recovered", "generation": generation.get(),
            "recovered_redeliveries": 1, "original_isolated": true,
        }),
    );
    (replacement, ctx)
}
