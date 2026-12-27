//! Shared isolated distributed governance fixture for changing read to DENY.
use super::phase_probe::mark;
use super::*;
use astral_trustgraph::service::unified_bootstrap_authority::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority,
};
use astral_types::unified_authorization::{FenceMember, FenceMembership, FencePlan};
use ed25519_dalek::SigningKey;
use policy_engine::unified_request_fence::{
    LocalFenceBegin, LocalFenceLease, LocalGovernanceFencePlan, LocalRequestFence,
};
use serde_json::json;
use std::sync::Arc;

pub(crate) async fn member(
    pool: &MySqlPool,
    database: &PublicationReadAuthority,
) -> (FenceMembership, AuthorizationId) {
    let (membership, members) = members(pool, database, &[51]).await;
    (membership, members[0].1)
}

pub(super) async fn members(
    pool: &MySqlPool,
    database: &PublicationReadAuthority,
    seeds: &[u8],
) -> (FenceMembership, Vec<(FenceMember, AuthorizationId)>) {
    let entries: Vec<_> = seeds
        .iter()
        .map(|seed| {
            (
                FenceMember::new(
                    id(),
                    id(),
                    SigningKey::from_bytes(&[*seed; 32])
                        .verifying_key()
                        .to_bytes(),
                )
                .unwrap(),
                id(),
            )
        })
        .collect();
    let membership = FenceMembership::prepare(
        id(),
        database.fingerprint(),
        NonZeroU64::MIN,
        entries.iter().map(|(m, _)| *m),
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,?,0,1)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(database.fingerprint().as_slice())
            .bind(membership.digest().as_slice()).bind(entries.len() as u16).execute(&mut *tx).await.unwrap();
    for (member, incarnation) in &entries {
        sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
            .bind(member.verification_key().as_slice()).bind(incarnation.as_bytes().as_slice()).bind([53u8;32].as_slice())
            .execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    (membership, entries)
}

pub(super) fn restrictive_batch(
    fixture: &Fixture,
    current_hash: &[u8],
    _now: i64,
) -> (AuthorizationId, Vec<u8>) {
    let version = "v2";
    let content = r#"{"rules":[{"ruleId":"read","resource":"rule_set","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"rule-1","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"rule-2","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"}]}"#;
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": fixture.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": fixture.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(current_hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": fixture.rule_set,
                "version": version, "content": content,
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant"}}
        }]
    })).unwrap();
    (batch_id, body)
}

pub(super) async fn prepare(
    pool: &MySqlPool,
    database: PublicationReadAuthority,
    service: &UnifiedBootstrapSelfAuthority,
    trusted: &TrustedUnifiedGovernanceRequest,
    fence: &Arc<LocalRequestFence>,
    node: (FenceMembership, AuthorizationId),
) -> (FencePlan, LocalFenceLease) {
    use astral_mq::{
        unified_governance_fence::UnifiedGovernanceFenceNotice,
        unified_session_fence::SessionFenceContext,
    };
    use astral_trustgraph::service::unified_governance_fence_node::{
        GovernanceFenceNode, GovernanceFenceNodeConfig,
    };
    let (membership, incarnation) = node;
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("local".into(), "self-ruleset-test".into()).unwrap();
    mark("prepare");
    service
        .prepare_distributed_governance(trusted, &plan, &context)
        .await
        .unwrap();
    mark("local_fence");
    let local_plan = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    let LocalFenceBegin::Opened(lease) = fence
        .begin(
            local_plan.operation(),
            *local_plan.digest(),
            local_plan.scopes(),
        )
        .unwrap()
    else {
        panic!("expected fresh local fence")
    };
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database,
        membership: membership.clone(),
        node: membership.members()[0].node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [51; 32],
        governance_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
        fence: Arc::clone(fence),
    })
    .unwrap();
    mark("read_notice");
    let wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    mark("node_prepare");
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    mark("persist_ack");
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    (plan, lease)
}
