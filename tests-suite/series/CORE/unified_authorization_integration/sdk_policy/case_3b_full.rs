//! Case 3b full distributed-architecture experiments (test-only, fresh MySQL).
//!
//! The fixture uses the production membership pin, node FENCED/APPLIED
//! acknowledgements, atomic/witnessed fenced source commit, publication content
//! application and member transitions. Broker transport is replaced by reading
//! the canonical durable outbox bytes directly; that boundary is recorded in
//! the evidence README and residual list.
use super::*;
use astral_common::unified_gateway::{
    unified_gateway_body_digest, ObservedGatewayRequest, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_content_mirror::ContentMirrorLimits,
    unified_governance_fence::{
        reconcile_applied_ack, stage_applied_ack_in_transaction, GovernanceFenceVerifier,
        GovernanceFenceVerifiers, SignedFenceAckPair,
    },
    unified_governance_keys::{GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus},
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_witness::{
        completion_signature_message, genesis_signature_message, IndependentRollbackWitness,
        ReservedWitnessIntent, WitnessOperationObservation,
    },
    unified_sdk_business_operation::UnifiedSdkBusinessOperationStore,
    UnifiedDatabaseAuthority,
};
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_trustgraph::service::{
    unified_bootstrap_authority::{
        FenceContentBounds, TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityConfig,
        UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError, WitnessedFencedCommitOptions,
    },
    unified_governance_fence_node::{GovernanceFenceNode, GovernanceFenceNodeConfig},
};
use astral_types::unified_authorization::{
    witness_governance_mutation_digest, AuthorizationId, FenceAckMaterial, FenceAckPhase,
    FenceMember, FenceMembership, FencePlan, FenceScope, PublicationBootstrapAnchor,
    PublicationScope, PublicationScopeKind, RollbackCheckpoint, RollbackTransition, SignedFenceAck,
    SignedRollbackTransition,
};
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::unified_request_fence::{
    LocalFenceBegin, LocalFenceScope, LocalGovernanceFencePlan, LocalRequestFence,
};
use policy_engine::UnifiedMutationProbeDecision;
use serde_json::{json, Value};
use sqlx::mysql::MySqlPoolOptions;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;
use tokio::time::timeout;

pub(super) const PAY: &[u8] = br#"{"payee":"vendor7","currency":"EUR","amount_cents":175000}"#;

pub(super) struct Payment(pub(super) [u8; 32]);
impl UnifiedSdkLocalBusinessWriter for Payment {
    fn registration_digest(&self) -> [u8; 32] {
        self.0
    }
    fn stage<'a, 'db>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        local: &'a UnifiedSdkLocalWrite<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], UnifiedSdkLocalStageError>> + Send + 'a>>
    where
        'db: 'a,
    {
        Box::pin(async move {
            assert_eq!(local.context().action, "pay");
            assert_eq!(local.body(), PAY);
            assert_eq!(local.metadata(), b"if-match:7");
            let n = sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8,paid_cents=175000 WHERE target_id=7 AND generation=7 AND paid_cents IS NULL")
                .execute(&mut **tx)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(n, 1);
            let digest: [u8; 32] = Sha256::digest(PAY).into();
            sqlx::query("INSERT INTO unified_rehearsal_sdk_business_audit VALUES (?,?)")
                .bind(local.context().operation_id.as_bytes())
                .bind(digest.as_slice())
                .execute(&mut **tx)
                .await
                .unwrap();
            Ok(digest)
        })
    }
}

#[derive(Clone)]
struct ServiceCtx {
    service: Arc<UnifiedBootstrapSelfAuthority>,
    db: UnifiedDatabaseAuthority,
    anchors: Vec<PublicationBootstrapAnchor>,
}

fn clone_config(config: &UnifiedBootstrapAuthorityConfig) -> UnifiedBootstrapAuthorityConfig {
    UnifiedBootstrapAuthorityConfig {
        database: config.database.clone(),
        gateway_secret: config.gateway_secret.clone(),
        signing_seed: config.signing_seed,
        route: config.route.clone(),
        registry_generation: config.registry_generation,
        registry_hash: config.registry_hash,
        anchors: config.anchors.clone(),
        limits: config.limits,
        max_gateway_skew_ms: config.max_gateway_skew_ms,
    }
}

fn build_service(
    pool: &MySqlPool,
    config: UnifiedBootstrapAuthorityConfig,
    fence: Arc<LocalRequestFence>,
    membership: Option<&FenceMembership>,
    witness: Option<(&UnifiedDatabaseAuthority, [u8; 32])>,
) -> ServiceCtx {
    let db = config.database.clone();
    let anchors = config.anchors.clone();
    let mut service = UnifiedBootstrapSelfAuthority::new(pool.clone(), config).unwrap();
    if let Some(membership) = membership {
        service = service
            .with_governance_fence_verifier(Arc::new(
                GovernanceFenceVerifier::new(db.fingerprint(), membership.clone()).unwrap(),
            ))
            .unwrap();
    }
    if let Some((witness, root)) = witness {
        service = service.with_rollback_witness_pin(witness, root).unwrap();
    }
    ServiceCtx {
        service: Arc::new(service.with_local_request_fence(fence)),
        db,
        anchors,
    }
}

pub(super) async fn setup_payment_tables(pool: &MySqlPool) {
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED PRIMARY KEY,external_tenant VARBINARY(256) NOT NULL,generation BIGINT UNSIGNED NOT NULL,paid_cents BIGINT NULL) ENGINE=InnoDB")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES(7,'tenant-a',7,NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit(operation_id VARBINARY(64) PRIMARY KEY,result_digest BINARY(32) NOT NULL) ENGINE=InnoDB")
        .execute(pool)
        .await
        .unwrap();
}

async fn base_harness(pool: &MySqlPool) -> Harness {
    let h = harness_actions(
        pool,
        "ALLOW",
        "rule_set".into(),
        &["pay", "version-publish", "confirm-change"],
    )
    .await;
    setup_payment_tables(pool).await;
    h
}

async fn one_member(pool: &MySqlPool) -> (FenceMembership, AuthorizationId, AuthorizationId) {
    let db = authority();
    let (membership, incarnation) = crate::snapshot::ruleset_fixture::member(pool, &db).await;
    let node_id = membership.members()[0].node_id();
    (membership, node_id, incarnation)
}

async fn two_members(
    pool: &MySqlPool,
) -> (
    FenceMembership,
    (AuthorizationId, AuthorizationId),
    (AuthorizationId, AuthorizationId),
) {
    let db = authority();
    let first = FenceMember::new(
        id(),
        SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let second = FenceMember::new(
        id(),
        SigningKey::from_bytes(&[52; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let membership =
        FenceMembership::prepare(id(), db.fingerprint(), NonZeroU64::MIN, [first, second]).unwrap();
    let first_inc = id();
    let second_inc = id();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,2,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(db.fingerprint().as_slice())
        .bind(membership.digest().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    for member in membership.members().iter() {
        let incarnation = if member.node_id() == first.node_id() {
            first_inc
        } else {
            second_inc
        };
        sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .bind(member.node_id().as_bytes().as_slice())
            .bind(member.verification_key().as_slice())
            .bind(incarnation.as_bytes().as_slice())
            .bind([53u8; 32].as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    (
        membership,
        (first.node_id(), first_inc),
        (second.node_id(), second_inc),
    )
}

struct TestNodeConfig<'a> {
    pool: &'a MySqlPool,
    db: &'a UnifiedDatabaseAuthority,
    membership: &'a FenceMembership,
    node_id: AuthorizationId,
    incarnation: AuthorizationId,
    generation: NonZeroU64,
    seed: [u8; 32],
    governance_key: [u8; 32],
    fence: Arc<LocalRequestFence>,
}

fn make_node(config: TestNodeConfig<'_>) -> Arc<GovernanceFenceNode> {
    let TestNodeConfig {
        pool,
        db,
        membership,
        node_id,
        incarnation,
        generation,
        seed,
        governance_key,
        fence,
    } = config;

    Arc::new(
        GovernanceFenceNode::new(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: db.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation,
            generation,
            signing_seed: seed,
            governance_key,
            fence,
        })
        .unwrap(),
    )
}

fn governance_key(seed: [u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

struct GovBatch {
    batch: AuthorizationId,
    body: Vec<u8>,
    rule: AuthorizationId,
    v1_hash: Vec<u8>,
    v2_hash: [u8; 32],
}

async fn build_pay_deny_batch(pool: &MySqlPool, h: &Harness) -> GovBatch {
    let (rid, hash, content): (Vec<u8>, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT rule_set_id,hash_bytes,content_bytes FROM unified_auth_rule_set_version WHERE version_bytes='v1'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let rule = Uuid::from_slice(&rid).unwrap().to_string();
    let mut updated: Value = serde_json::from_slice(&content).unwrap();
    let mut found = false;
    for entry in updated["rules"].as_array_mut().unwrap() {
        if entry["action"] == "pay" {
            entry["effect"] = json!("DENY");
            found = true;
        }
    }
    assert!(found, "pay rule must exist");
    let content = updated.to_string();
    let v2 = rule_set_version_digest(b"v2", content.as_bytes(), b"200");
    let batch = id();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let body = serde_json::to_vec(&json!({
        "schemaVersion":1,"batchId":batch,"targetTenantId":h.context.identity.tenant_id,
        "changes":[{"operationId":id(),"messageId":id(),
        "expectedRuleSet":{"ruleSetId":rule,"generation":1,"currentVersion":"v1","currentHash":hex::encode(&hash)},
        "expectedBindingSet":null,
        "action":{"kind":"REPLACE_RULE_SET_VERSION","ruleSetId":rule,"version":"v2","content":content,"timestamp":"200","hash":hex::encode(v2),
        "confirmation":{"confirmationId":id(),"affectedScope":"tenant","confirmedAt":now.to_string()}}}]
    }))
    .unwrap();
    GovBatch {
        batch,
        body,
        rule: AuthorizationId::from_bytes(rid.try_into().unwrap()),
        v1_hash: hash,
        v2_hash: v2,
    }
}

fn bind_governance(
    service: &UnifiedBootstrapSelfAuthority,
    base: &UnifiedGatewayContext,
    secret: &[u8],
    batch: &GovBatch,
    reconcile: bool,
) -> (axum::http::HeaderMap, TrustedUnifiedGovernanceRequest) {
    let path = if reconcile {
        UNIFIED_GOVERNANCE_RECONCILE_PATH
    } else {
        UNIFIED_GOVERNANCE_BATCH_PATH
    };
    let mut ctx = base.clone();
    ctx.method = "POST".into();
    ctx.path_and_query = path.into();
    ctx.issued_at_ms = now_ms() as i64;
    ctx.operation_id = Some(batch.batch);
    ctx.body_digest = unified_gateway_body_digest(&batch.body);
    let headers = encode_unified_gateway_headers(secret, &ctx).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: path,
        body: &batch.body,
        operation_id: Some(batch.batch),
    };
    let trusted = if reconcile {
        service
            .bind_governance_reconcile(&headers, &observed)
            .unwrap()
    } else {
        service.bind_governance(&headers, &observed).unwrap()
    };
    (headers, trusted)
}

async fn prepare_fenced(
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &TrustedUnifiedGovernanceRequest,
    plan: &FencePlan,
    context: &SessionFenceContext,
    node: &GovernanceFenceNode,
    pool: &MySqlPool,
) {
    service
        .prepare_distributed_governance(trusted, plan, context)
        .await
        .unwrap();
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
}

async fn commit_atomic(
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &TrustedUnifiedGovernanceRequest,
    plan: &FencePlan,
    fence: &Arc<LocalRequestFence>,
) -> astral_trustgraph::service::unified_bootstrap_authority::AtomicFencedCommitReceipt {
    let permit = fence.evaluation_permit_for_plan(plan).unwrap();
    let intent = service.prepare_fenced_commit(trusted, plan).unwrap();
    service
        .commit_atomic_prepared_fenced_governance(&intent, trusted, plan, &permit, CAPTURE_DEADLINE)
        .await
        .unwrap()
}

async fn apply_published_and_release(
    ctx: &ServiceCtx,
    node: &GovernanceFenceNode,
    node_signer_seed: [u8; 32],
    fence: &Arc<LocalRequestFence>,
    pool: &MySqlPool,
    plan: &FencePlan,
    request_digest: [u8; 32],
) {
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    assert_eq!(
        notice.payload().phase,
        GovernanceFenceNoticePhase::Published
    );
    let notice_id = notice.message_id().to_string();
    let observed = node
        .observe_published_message(&wire, Some(&notice_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let _content = node
        .apply_recovered_published_content(
            ctx.service.as_ref(),
            observed,
            FenceContentBounds::new(limits),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();

    let verifier = ctx.service.governance_admission_verifier().unwrap();
    let mut anchors = Vec::new();
    for scope in plan.scopes().items().iter() {
        let anchor = ctx
            .anchors
            .iter()
            .find(|anchor| match scope {
                FenceScope::Card { tenant, card } => {
                    anchor.scope().kind == PublicationScopeKind::CardBindings
                        && anchor.scope().tenant_id == *tenant
                        && anchor.scope().aggregate_id == *card
                }
                FenceScope::SharedRuleSet { rule_set } => {
                    anchor.scope().kind == PublicationScopeKind::SharedRuleSet
                        && anchor.scope().aggregate_id == *rule_set
                }
            })
            .expect("fixture anchor for plan scope")
            .clone();
        anchors.push(anchor);
    }
    let mut tx = pool.begin().await.unwrap();
    let mut observations = Vec::new();
    for anchor in &anchors {
        observations.push(
            astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                &mut tx,
                &ctx.db,
                &verifier,
                anchor,
                64,
                64,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap(),
        );
    }
    tx.rollback().await.unwrap();
    observations.sort_by_key(|item| {
        let scope = item.scope();
        let kind = match scope.kind {
            PublicationScopeKind::CardBindings => 1u8,
            PublicationScopeKind::SharedRuleSet => 2u8,
        };
        (kind, scope.tenant_id, scope.aggregate_id)
    });
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-current-source-proof/1\0");
    hash.update(plan.membership().database_fingerprint());
    hash.update(plan.batch_id().as_bytes());
    hash.update(plan.batch_digest());
    hash.update(plan.digest());
    hash.update((observations.len() as u32).to_be_bytes());
    for item in &observations {
        let scope: PublicationScope = item.scope();
        let kind = match scope.kind {
            PublicationScopeKind::CardBindings => 1u8,
            PublicationScopeKind::SharedRuleSet => 2u8,
        };
        assert_eq!(item.batch_id(), Some(plan.batch_id()));
        hash.update([kind]);
        hash.update(scope.tenant_id.as_bytes());
        hash.update(scope.aggregate_id.as_bytes());
        hash.update([1]);
        hash.update(plan.batch_id().as_bytes());
        hash.update(item.publication_revision().to_be_bytes());
        hash.update(item.generation().to_be_bytes());
        hash.update(item.artifact_hash());
        hash.update(item.commitment_hash());
    }
    let content_commitment: [u8; 32] = hash.finalize().into();

    let node_id = plan.membership().members()[0].node_id();
    let row = sqlx::query(
        "SELECT incarnation_id,node_generation,fenced_evidence,fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let incarnation: Vec<u8> = row.try_get("incarnation_id").unwrap();
    let node_generation: u64 = row.try_get("node_generation").unwrap();
    let evidence_digest: Vec<u8> = row.try_get("fenced_evidence").unwrap();
    let signature: Vec<u8> = row.try_get("fenced_signature").unwrap();
    let fenced = SignedFenceAck {
        material: FenceAckMaterial {
            cluster_id: plan.membership().cluster_id(),
            database_fingerprint: ctx.db.fingerprint(),
            membership_generation: plan.membership().generation(),
            membership_digest: *plan.membership().digest(),
            node_id,
            incarnation_id: AuthorizationId::from_bytes(incarnation.try_into().unwrap()),
            node_generation: NonZeroU64::new(node_generation).unwrap(),
            batch_id: plan.batch_id(),
            batch_digest: *plan.batch_digest(),
            plan_digest: *plan.digest(),
            phase: FenceAckPhase::Fenced,
            evidence_digest: evidence_digest.try_into().unwrap(),
        },
        signature: signature.try_into().unwrap(),
    };
    let notice_digest: [u8; 32] = Sha256::digest(&wire).into();
    let mut eh = Sha256::new();
    eh.update(b"astrallight/unified-governance-published-applied-evidence/1\0");
    eh.update(fenced.material.evidence_digest);
    eh.update(notice_digest);
    eh.update(content_commitment);
    eh.update(plan.digest());
    let evidence: [u8; 32] = eh.finalize().into();
    let mut material = fenced.material.clone();
    material.phase = FenceAckPhase::Applied;
    material.evidence_digest = evidence;
    let message = material.signature_message(plan).unwrap();
    let applied = SignedFenceAck {
        signature: SigningKey::from_bytes(&node_signer_seed)
            .sign(&message)
            .to_bytes(),
        material,
    };
    let verifier =
        GovernanceFenceVerifier::new(ctx.db.fingerprint(), plan.membership().clone()).unwrap();
    verifier.verify(plan, &fenced).unwrap();
    verifier.verify(plan, &applied).unwrap();
    let governance = ctx.service.governance_admission_verifier().unwrap();
    let mut tx = pool.begin().await.unwrap();
    stage_applied_ack_in_transaction(
        &mut tx,
        &ctx.db,
        plan,
        &request_digest,
        SignedFenceAckPair::new(&fenced, &applied),
        GovernanceFenceVerifiers::new(&verifier, &governance),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    reconcile_applied_ack(
        pool,
        &ctx.db,
        plan,
        &request_digest,
        SignedFenceAckPair::new(&fenced, &applied),
        GovernanceFenceVerifiers::new(&verifier, &governance),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let all = {
        let mut tx = pool.begin().await.unwrap();
        let observed = ctx
            .service
            .lock_published_all_applied(&mut tx, plan, &request_digest, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let count = observed.node_count();
        tx.rollback().await.unwrap();
        count
    };
    assert_eq!(all, plan.membership().members().len());
    let drain = fence.drain_active_plan(plan).unwrap();
    fence
        .finish_drained_plan_after_external_reconciliation(plan, &drain)
        .unwrap();
}

struct PayOutcome {
    pending_barrier: bool,
    outcome: &'static str,
    audit: Option<AuthorizationId>,
    dispatched: bool,
    operation: String,
    app: String,
    request_digest: String,
    intent_digest: String,
    reason: String,
}

async fn run_payment(
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    h: &Harness,
    pool: &MySqlPool,
) -> PayOutcome {
    let db = authority();
    let ledger = UnifiedSdkBusinessOperationStore::open(pool, &db, Duration::from_secs(25))
        .await
        .unwrap();
    let write = h.admit_body(PAY).await;
    let req = &write.bundle().authorization.request;
    let owner = LocalSqlOwner {
        registration: h.admission.registration_digest(),
        resource: req.facts.resource_type.clone(),
    };
    let writer = Payment(owner.registration);
    let reader = LocalSqlPostcondition {
        app: req.app_id.clone(),
    };
    let context = UnifiedWriteContext {
        app_id: &req.app_id,
        subject: &req.subject,
        session_token_id: &req.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action: "pay",
        operation_id: &req.operation_id,
        facts: &req.facts,
    };
    let mut attempt = UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: service,
        admission: &h.admission,
        write: &write,
        context,
        body: PAY,
        metadata: b"if-match:7",
        target_owner: &owner,
        business_writer: &writer,
        postcondition_reader: &reader,
        ledger: &ledger,
        timeout: Duration::from_secs(25),
    })
    .unwrap();
    attempt.prepare_recovery_ticket().await.unwrap();
    let result = attempt.execute().await;
    let (outcome, audit, reason) = match result {
        Ok(_) => ("Applied", None, "applied".to_string()),
        Err(UnifiedSdkWriteAttemptError::Denied(decision)) => match *decision {
            UnifiedPolicyDecision::Deny {
                reason, audit_id, ..
            } => {
                let label = format!("{reason:?}");
                if label == "MatchingDeny" {
                    ("MatchingDeny", Some(audit_id), label)
                } else {
                    ("Deny", Some(audit_id), label)
                }
            }
            other => panic!("unexpected denial {other:?}"),
        },
        Err(UnifiedSdkWriteAttemptError::Unknown) => ("Unknown", None, "unknown".to_string()),
        other => panic!("unexpected payment result {other:?}"),
    };
    PayOutcome {
        pending_barrier: attempt.held_for_pending_barrier(),
        outcome,
        audit,
        dispatched: attempt.commit_dispatched(),
        operation: req.operation_id.clone(),
        app: req.app_id.clone(),
        request_digest: req.digest().unwrap(),
        intent_digest: write.bundle().write.intent.digest().unwrap(),
        reason,
    }
}

pub(super) async fn payment_state(pool: &MySqlPool) -> (u64, Option<i64>, i64, i64, i64) {
    sqlx::query_as(
        "SELECT t.generation,t.paid_cents,(SELECT COUNT(*) FROM unified_auth_sdk_business_operation),(SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit),(SELECT COUNT(*) FROM unified_auth_deny_audit) FROM unified_rehearsal_sdk_target t WHERE t.target_id=7",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn batch_metrics(
    pool: &MySqlPool,
    batch: AuthorizationId,
    rule: AuthorizationId,
) -> (i64, String, String, i64, i64) {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    let barrier: Option<String> = sqlx::query_scalar(
        "SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap()
    .map(|value: String| value.to_lowercase());
    let version: String = sqlx::query_scalar(
        "SELECT CAST(current_version AS CHAR) FROM unified_auth_rule_set WHERE rule_set_id=?",
    )
    .bind(rule.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let operations: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_operation WHERE batch_id=?")
            .bind(batch.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    let audited: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_operation o JOIN unified_auth_governance_audit a ON a.operation_id=o.operation_id WHERE o.batch_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    (
        count,
        barrier.unwrap_or_default(),
        version,
        operations,
        audited,
    )
}

fn probe_label(decision: &UnifiedMutationProbeDecision) -> String {
    match decision {
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Deny { reason, .. }) => {
            format!("Rejected(Deny:{reason:?})")
        }
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending {
            reason, ..
        }) => {
            format!("Rejected(Pending:{reason:?})")
        }
        UnifiedMutationProbeDecision::Candidate(_) => "Candidate".to_string(),
        other => format!("{other:?}"),
    }
}

fn emit(case: &str, variant: &str, state: Value) {
    println!(
        "CASE3B_FULL {}",
        json!({
            "case": case,
            "variant": variant,
            "experiment": "case-3b-full-2026-12-20",
            "run": std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
            "state": state,
        })
    );
}

// ---------------- Formal A/B/C/D/E/F/G/H ----------------

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_a_revoke_first() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    assert!(!fence.is_isolated().unwrap());
    let pay = run_payment(&ctx.service, &h, &pool).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(pay.outcome, "MatchingDeny");
    assert!(!pay.dispatched);
    let audit_id = pay.audit.expect("durable deny audit");
    let audit_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit_rows, 1);
    assert_eq!(state, (7, None, 0, 0, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "A",
        "revoke_first_full_fenced_publish",
        json!({
            "outcome": pay.outcome,
            "reason": pay.reason,
            "audit": audit_id.to_string(),
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
            "operations": metrics.3,
            "audited_operations": metrics.4,
            "fence_isolated": fence.is_isolated().unwrap(),
            "operation": pay.operation,
            "app": pay.app,
            "request_digest": pay.request_digest,
            "intent_digest": pay.intent_digest,
            "v1_hash": hex::encode(&batch.v1_hash),
            "v2_hash": hex::encode(batch.v2_hash),
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_b_pay_first() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let pay_first = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(pay_first.outcome, "Applied");
    assert!(pay_first.dispatched);
    let state_after_pay = payment_state(&pool).await;
    assert_eq!(state_after_pay, (8, Some(175000), 1, 1, 0));

    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let write_later = h.admit_body(PAY).await;
    let probe_later = ctx
        .service
        .probe_sdk_write(&h.admission, &write_later)
        .await
        .unwrap();
    let later_label = probe_label(probe_later.decision());
    assert!(
        later_label.starts_with("Rejected(Deny"),
        "later probe {later_label}"
    );
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(state, (8, Some(175000), 1, 1, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "B",
        "pay_first_then_revoke",
        json!({
            "first_payment": pay_first.outcome,
            "first_payment_ledger": state_after_pay.2,
            "later_payment_probe": later_label,
            "payments": state.2,
            "paid_cents": state.1,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
            "operations": metrics.3,
            "audited_operations": metrics.4,
            "operation": pay_first.operation,
            "app": pay_first.app,
            "request_digest": pay_first.request_digest,
            "intent_digest": pay_first.intent_digest,
            "v1_hash": hex::encode(&batch.v1_hash),
            "v2_hash": hex::encode(batch.v2_hash),
        }),
    );
}

async fn align_second(pool: &MySqlPool) {
    let micros: i64 = sqlx::query_scalar("SELECT CAST(MICROSECOND(NOW(6)) AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let wait = if micros < 1_050_000 {
        1_050_000u64.saturating_sub(micros as u64)
    } else {
        2_050_000u64.saturating_sub(micros as u64)
    };
    sleep(Duration::from_micros(wait)).await;
}

async fn db_second(pool: &MySqlPool) -> i64 {
    sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn pause_in_trigger(pool: &MySqlPool) {
    timeout(Duration::from_secs(3), async {
        loop {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB=DATABASE() AND STATE='User sleep'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if n > 0 {
                return;
            }
            sleep(Duration::from_millis(3)).await;
        }
    })
    .await
    .expect("trigger pause not observed");
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_c_concurrent_fence_order() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    sqlx::raw_sql("CREATE TRIGGER pause_gov BEFORE INSERT ON unified_auth_governance_batch FOR EACH ROW DO SLEEP(0.30)")
        .execute(&pool)
        .await
        .unwrap();
    let service = ctx.service.clone();
    let trusted_commit = bind_governance(&service, &h.context, &h.secret, &batch, false).1;
    let plan_commit = plan.clone();
    let fence_commit = fence.clone();
    let governor = tokio::spawn(async move {
        commit_atomic(&service, &trusted_commit, &plan_commit, &fence_commit).await
    });
    pause_in_trigger(&pool).await;
    let pay = run_payment(&ctx.service, &h, &pool).await;
    let receipt = governor.await.unwrap();
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    assert_eq!(pay.outcome, "Unknown");
    assert!(!pay.dispatched);
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let after = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(after.outcome, "MatchingDeny");
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(state, (7, None, 0, 0, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "C",
        "concurrent_fenced_commit_vs_payment",
        json!({
            "concurrent_payment": pay.outcome,
            "concurrent_dispatched": pay.dispatched,
            "governance_committed": true,
            "post_release_payment": after.outcome,
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
            "legal_order": "REVOKE_FENCED_THEN_BLOCKED_PAYMENT",
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_d_missing_order_evidence() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    ctx.service
        .prepare_distributed_governance(&trusted, &plan, &context)
        .await
        .unwrap();
    // Tied unsequenced events: a coarse second cannot order suspension and payment.
    align_second(&pool).await;
    let start = db_second(&pool).await;
    let ordering = order_b3b(start, start, None);
    assert_eq!(ordering, "NOT_EVALUABLE");
    let local_plan = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    let opened = fence
        .begin(
            local_plan.operation(),
            *local_plan.digest(),
            local_plan.scopes(),
        )
        .unwrap();
    assert!(matches!(opened, LocalFenceBegin::Opened(_)));
    let pay = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(pay.outcome, "Unknown");
    assert!(!pay.dispatched);
    let state_after_hold = payment_state(&pool).await;
    assert_eq!(state_after_hold, (7, None, 0, 0, 0));

    // Complete the same distributed governance batch after the hold.
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let end = db_second(&pool).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(state, (7, None, 0, 0, 0));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    assert!(
        start == end,
        "ordering observation crossed a second boundary"
    );
    emit(
        "D",
        "missing_order_evidence_receiver_hold",
        json!({
            "ordering": ordering,
            "same_second": start == end,
            "receiver": "HOLD",
            "payment": pay.outcome,
            "payment_dispatched": pay.dispatched,
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
        }),
    );
}

async fn governance_committed_at(pool: &MySqlPool, batch: AuthorizationId) -> i64 {
    sqlx::query_scalar("SELECT committed_at FROM unified_auth_governance_batch WHERE batch_id=?")
        .bind(batch.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn applied_ack_recorded_at(pool: &MySqlPool, batch: AuthorizationId) -> i64 {
    let rows: Vec<i64> = sqlx::query_scalar(
        "SELECT recorded_at FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED' ORDER BY node_generation, recorded_at",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "expected one APPLIED acknowledgement");
    rows[0]
}

async fn deny_decided_at(pool: &MySqlPool, audit: AuthorizationId) -> i64 {
    sqlx::query_scalar("SELECT decided_at FROM unified_auth_deny_audit WHERE audit_id=?")
        .bind(audit.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn business_operation_recorded_at(pool: &MySqlPool, operation: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT recorded_at FROM unified_auth_sdk_business_operation WHERE operation_id=?",
    )
    .bind(operation.as_bytes())
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Issue #22 #56, ordered-log branch: status and effect share one database second,
/// while the governance fence and its ordered source transaction established the
/// status-first order. The caller still receives an explicit denial and no effect.
#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_issue22_same_second_status_first() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context =
        SessionFenceContext::new("case3b-issue22".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    align_second(&pool).await;
    let start = db_second(&pool).await;
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let pay = run_payment(&ctx.service, &h, &pool).await;
    let audit = pay.audit.expect("durable deny audit");
    let committed_at = governance_committed_at(&pool, batch.batch).await;
    let applied_at = applied_ack_recorded_at(&pool, batch.batch).await;
    let decided_at = deny_decided_at(&pool, audit).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(pay.outcome, "MatchingDeny");
    assert!(!pay.dispatched);
    assert_eq!(state, (7, None, 0, 0, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    assert_eq!(
        start, committed_at,
        "status commit crossed the aligned second"
    );
    assert_eq!(
        committed_at, applied_at,
        "APPLIED acknowledgement crossed second"
    );
    assert_eq!(applied_at, decided_at, "effect decision crossed second");
    emit(
        "ISSUE22-3B",
        "same_second_status_first_ordered_log",
        json!({
            "same_second": true,
            "epoch_second": start,
            "governance_committed_at": committed_at,
            "published_applied_at": applied_at,
            "payment_decided_at": decided_at,
            "order_evidence": {
                "kind": "ordered_source_transaction_and_governance_fence",
                "fence_generation": 1,
                "rule_version": metrics.2,
                "ordered_log": "captured separately by runner binlog Xid positions",
            },
            "gate_decision": pay.outcome,
            "caller_outcome": pay.outcome,
            "business_effect": {
                "payments": state.2,
                "paid_cents": state.1,
                "ledger": state.2,
                "business_audits": state.3,
                "deny_audits": state.4,
            },
            "dispatch": pay.dispatched,
            "audit": audit.to_string(),
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
        }),
    );
}

/// Issue #22 #56, ordered-log branch: the effect committed before the status
/// change in the same database second. The applied effect is retained and a
/// later policy probe is denied.
#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_issue22_same_second_payment_first() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context =
        SessionFenceContext::new("case3b-issue22".into(), batch.batch.to_string()).unwrap();
    align_second(&pool).await;
    let start = db_second(&pool).await;
    let pay_first = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(pay_first.outcome, "Applied");
    assert!(pay_first.dispatched);
    let payment_recorded_at = business_operation_recorded_at(&pool, &pay_first.operation).await;
    assert_eq!(
        start, payment_recorded_at,
        "payment crossed the aligned second"
    );
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let committed_at = governance_committed_at(&pool, batch.batch).await;
    assert_eq!(
        payment_recorded_at, committed_at,
        "governance commit crossed the payment second"
    );
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let applied_at = applied_ack_recorded_at(&pool, batch.batch).await;
    let write_later = h.admit_body(PAY).await;
    let probe_later = ctx
        .service
        .probe_sdk_write(&h.admission, &write_later)
        .await
        .unwrap();
    let later_label = probe_label(probe_later.decision());
    assert!(
        later_label.starts_with("Rejected(Deny"),
        "later probe {later_label}"
    );
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(state, (8, Some(175000), 1, 1, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "ISSUE22-3B",
        "same_second_payment_first_ordered_log",
        json!({
            "same_second_source_records": true,
            "epoch_second": start,
            "payment_recorded_at": payment_recorded_at,
            "governance_committed_at": committed_at,
            "published_applied_at": applied_at,
            "same_second_applied": payment_recorded_at == applied_at,
            "order_evidence": {
                "kind": "ordered_source_transaction_and_governance_fence",
                "fence_generation": 1,
                "rule_version": metrics.2,
                "ordered_log": "captured separately by runner binlog Xid positions",
            },
            "gate_decision": "Allow/Applied",
            "caller_outcome": pay_first.outcome,
            "later_probe": later_label,
            "business_effect": {
                "payments": state.2,
                "paid_cents": state.1,
                "ledger": state.2,
                "business_audits": state.3,
                "deny_audits": state.4,
            },
            "dispatch": pay_first.dispatched,
            "operation": pay_first.operation,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
        }),
    );
}

/// Issue #22 #56, missing-order-evidence branch: status and effect are within
/// one database second and no ordering record is available to the receiver.
/// AL.Next's receiver-side test policy holds (no dispatch, no business effect)
/// instead of turning the timestamp tie into an allow or a denial.
#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_issue22_same_second_missing_order_evidence() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context =
        SessionFenceContext::new("case3b-issue22".into(), batch.batch.to_string()).unwrap();
    ctx.service
        .prepare_distributed_governance(&trusted, &plan, &context)
        .await
        .unwrap();
    align_second(&pool).await;
    let start = db_second(&pool).await;
    let ordering = order_b3b(start, start, None);
    assert_eq!(ordering, "NOT_EVALUABLE");
    // Deliberately leave PREPARE undelivered. Only the production write
    // transaction can observe the pending barrier at this point.
    let pay = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(pay.outcome, "Unknown");
    assert!(
        pay.pending_barrier,
        "unknown must be attributable to the writer barrier"
    );
    assert!(!pay.dispatched);
    let state_after_hold = payment_state(&pool).await;
    assert_eq!(state_after_hold, (7, None, 0, 0, 0));

    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let committed_at = governance_committed_at(&pool, batch.batch).await;
    let request_digest = trusted.request().gateway().context().body_digest;
    apply_published_and_release(&ctx, &node, [51; 32], &fence, &pool, &plan, request_digest).await;
    let applied_at = applied_ack_recorded_at(&pool, batch.batch).await;
    let end = db_second(&pool).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(start, end, "ordering observation crossed a second boundary");
    assert_eq!(
        start, committed_at,
        "status commit crossed the aligned second"
    );
    assert_eq!(state, (7, None, 0, 0, 0));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "ISSUE22-3B",
        "same_second_missing_order_evidence_receiver_hold",
        json!({
            "same_second": true,
            "epoch_second": start,
            "governance_committed_at": committed_at,
            "published_applied_at": applied_at,
            "payment_decided_at": null,
            "ordering_from_timestamps": ordering,
            "order_evidence": {
                "kind": "unavailable_before_hold",
                "sequence": null,
                "ordered_log": null,
                "note": "source status committed later in the same second; no timestamp-only order can be inferred at the hold point",
            },
            "pending_barrier": pay.pending_barrier,
            "receiver_behavior": "HOLD (automatic writer barrier check before PREPARE delivery)",
            "gate_decision": "Unknown/Pending",
            "caller_outcome": pay.outcome,
            "business_effect": {
                "payments": state.2,
                "paid_cents": state.1,
                "ledger": state.2,
                "business_audits": state.3,
                "deny_audits": state.4,
            },
            "dispatch": pay.dispatched,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_e_partitioned_member_blocks_commit() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, (node_a, inc_a), (node_b, _inc_b)) = two_members(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id: node_a,
        incarnation: inc_a,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let participant_b: Vec<u8> = sqlx::query_scalar(
        "SELECT participant_state FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .bind(node_b.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(participant_b, b"WAITING");
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = ctx.service.prepare_fenced_commit(&trusted, &plan).unwrap();
    let result = ctx
        .service
        .commit_atomic_prepared_fenced_governance(
            &intent,
            &trusted,
            &plan,
            &permit,
            CAPTURE_DEADLINE,
        )
        .await;
    assert!(result.is_err(), "missing member ack must block commit");
    let pay = run_payment(&ctx.service, &h, &pool).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(pay.outcome, "Unknown");
    assert!(!pay.dispatched);
    assert_eq!(state, (7, None, 0, 0, 0));
    assert_eq!(metrics, (0, "preparing".into(), "v1".into(), 0, 0));
    emit(
        "E",
        "partitioned_member_blocks_commit",
        json!({
            "participant_b": String::from_utf8_lossy(&participant_b),
            "commit_result": "BLOCKED",
            "payment": pay.outcome,
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "rule_version": metrics.2,
        }),
    );
}

fn order_b3b(status: i64, payment: i64, sequence: Option<(u64, u64)>) -> &'static str {
    use std::cmp::Ordering::*;
    match status
        .cmp(&payment)
        .then_with(|| sequence.map_or(Equal, |(a, b)| a.cmp(&b)))
    {
        Less => "STATUS_FIRST",
        Greater => "PAYMENT_FIRST",
        Equal => "NOT_EVALUABLE",
    }
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_f_double_read() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let config_t = clone_config(&config);
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    ctx.service
        .prepare_distributed_governance(&trusted, &plan, &context)
        .await
        .unwrap();

    let write = h.admit_body(PAY).await;
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let gate = Arc::new(DoubleReadGate {
        trigger: tokio::sync::Notify::new(),
        done: std::sync::Mutex::new(Some(done_rx)),
        done_tx: std::sync::Mutex::new(Some(done_tx)),
        fired: AtomicBool::new(false),
    });
    let recorder = DoubleReadRecorder(gate.clone());
    let guard = metrics::set_default_local_recorder(&recorder);
    let membership_t = membership.clone();
    let fence_t = fence.clone();
    let plan_t = plan.clone();
    let batch_id = batch.batch;
    let body_t = batch.body.clone();
    let base_ctx_t = h.context.clone();
    let secret_t = h.secret.clone();
    let gate_t = gate.clone();
    let coordinator = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            gate_t.trigger.notified().await;
            let url = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
            let pool_t = MySqlPoolOptions::new()
                .max_connections(8)
                .acquire_timeout(Duration::from_secs(25))
                .connect(&url)
                .await
                .unwrap();
            let seed_t = config_t.signing_seed;
            let ctx_t = build_service(&pool_t, config_t, fence_t.clone(), Some(&membership_t), None);
            let node_t = make_node(TestNodeConfig {
pool: &pool_t,
db: &ctx_t.db,
membership: &membership_t,
node_id,
incarnation,
generation: NonZeroU64::MIN,
seed: [51; 32],
governance_key: governance_key(seed_t),
fence: fence_t.clone()
});
            let gb = GovBatch {
                batch: batch_id,
                body: body_t,
                rule: batch_id,
                v1_hash: Vec::new(),
                v2_hash: [0; 32],
            };
            let (_h, trusted) = bind_governance(&ctx_t.service, &base_ctx_t, &secret_t, &gb, false);
            let wire: Vec<u8> = sqlx::query_scalar(
                "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
            )
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool_t)
            .await
            .unwrap();
            let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
            let prepared = node_t
                .prepare_message(&wire, Some(&notice.message_id().to_string()), CAPTURE_DEADLINE)
                .await
                .unwrap();
            node_t
                .persist_ack(&prepared, CAPTURE_DEADLINE)
                .await
                .unwrap();
            let permit = fence_t.evaluation_permit_for_plan(&plan_t).unwrap();
            let intent = ctx_t.service.prepare_fenced_commit(&trusted, &plan_t).unwrap();
            ctx_t
                .service
                .commit_atomic_prepared_fenced_governance(
                    &intent,
                    &trusted,
                    &plan_t,
                    &permit,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            let request_digest = trusted.request().gateway().context().body_digest;
            apply_published_and_release(
                &ctx_t,
                &node_t,
                [51; 32],
                &fence_t,
                &pool_t,
                &plan_t,
                request_digest,
            )
            .await;
            gate_t.finish();
        });
    });
    let probe = ctx
        .service
        .probe_sdk_write(&h.admission, &write)
        .await
        .unwrap();
    drop(guard);
    coordinator.join().unwrap();
    let decision = probe_label(probe.decision());
    assert!(
        decision.starts_with("Rejected(Pending"),
        "decision {decision}"
    );
    let post = ctx
        .service
        .probe_sdk_write(&h.admission, &write)
        .await
        .unwrap();
    let post_label = probe_label(post.decision());
    assert!(
        post_label.starts_with("Rejected(Deny"),
        "decision {post_label}"
    );
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(state, (7, None, 0, 0, 1));
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    emit(
        "F",
        "double_read_mid_request_version_change",
        json!({
            "in_flight_decision": decision,
            "post_commit_decision": post_label,
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
        }),
    );
}

struct DoubleReadGate {
    trigger: tokio::sync::Notify,
    done: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    done_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    fired: AtomicBool,
}

impl DoubleReadGate {
    fn finish(&self) {
        if let Some(tx) = self.done_tx.lock().unwrap().take() {
            let _ = tx.try_send(());
        }
    }
}

impl metrics::HistogramFn for DoubleReadGate {
    fn record(&self, _: f64) {
        if !self.fired.swap(true, Ordering::SeqCst) {
            let receiver = self.done.lock().unwrap().take().unwrap();
            self.trigger.notify_one();
            let _ = receiver.recv_timeout(Duration::from_secs(30));
        }
    }
}

struct DoubleReadRecorder(Arc<DoubleReadGate>);

impl metrics::Recorder for DoubleReadRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::noop()
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        if key.name() == "astral_unified_sdk_policy_phase_seconds"
            && key
                .labels()
                .any(|label| label.key() == "phase" && label.value() == "snapshot")
        {
            metrics::Histogram::from_arc(self.0.clone())
        } else {
            metrics::Histogram::noop()
        }
    }
}

struct LifecycleGate {
    fence: Arc<LocalRequestFence>,
    tenant: AuthorizationId,
    card: AuthorizationId,
    fired: AtomicBool,
}
impl metrics::HistogramFn for LifecycleGate {
    fn record(&self, _: f64) {
        if !self.fired.swap(true, Ordering::SeqCst) {
            self.fence
                .begin(
                    id(),
                    [89; 32],
                    &[LocalFenceScope::Card {
                        tenant: self.tenant,
                        card: self.card,
                    }],
                )
                .unwrap();
        }
    }
}
struct LifecycleRecorder(Arc<LifecycleGate>);
impl metrics::Recorder for LifecycleRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::noop()
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        if key.name() == "astral_unified_sdk_policy_phase_seconds"
            && key
                .labels()
                .any(|label| label.key() == "phase" && label.value() == "snapshot")
        {
            metrics::Histogram::from_arc(self.0.clone())
        } else {
            metrics::Histogram::noop()
        }
    }
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_f_lifecycle_fence_mid_request() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let _node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let write = h.admit_body(PAY).await;
    let gate = Arc::new(LifecycleGate {
        fence: fence.clone(),
        tenant: h.context.identity.tenant_id,
        card: h.context.identity.user_card_id,
        fired: AtomicBool::new(false),
    });
    let recorder = LifecycleRecorder(gate);
    let guard = metrics::set_default_local_recorder(&recorder);
    let probe = ctx
        .service
        .probe_sdk_write(&h.admission, &write)
        .await
        .unwrap();
    drop(guard);
    let label = probe_label(probe.decision());
    assert!(label.starts_with("Rejected(Pending"), "decision {label}");
    let state = payment_state(&pool).await;
    assert_eq!(state, (7, None, 0, 0, 0));
    emit(
        "F",
        "request_lifecycle_fence_mid_request",
        json!({
            "in_flight_decision": label,
            "fence_isolated": fence.is_isolated().unwrap(),
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_g_governance_lost_reply() {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(
        &pool,
        clone_config(&config),
        fence.clone(),
        Some(&membership),
        None,
    );
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
    let (address, observed, release, proxy) =
        crate::commit_fault_proxy::start_holding_commit_response(upstream)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fault_ctx = build_service(
        &proxy_pool,
        clone_config(&config),
        fence.clone(),
        Some(&membership),
        None,
    );
    let (_h2, fault_trusted) =
        bind_governance(&fault_ctx.service, &h.context, &h.secret, &batch, false);
    let intent = fault_ctx
        .service
        .prepare_fenced_commit(&fault_trusted, &plan)
        .unwrap();
    let task_plan = plan.clone();
    let task_permit = permit.clone();
    let service = fault_ctx.service.clone();
    let mut task = tokio::spawn(async move {
        service
            .commit_atomic_prepared_fenced_governance(
                &intent,
                &fault_trusted,
                &task_plan,
                &task_permit,
                CAPTURE_DEADLINE,
            )
            .await
    });
    tokio::select! {
        _ = &mut task => panic!("commit finished before COMMIT response"),
        _ = observed => {}
    }
    // Drop the response by aborting the proxy after COMMIT was seen.
    drop(release);
    proxy.abort();
    let result = tokio::time::timeout(CAPTURE_DEADLINE, task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(UnifiedGovernanceCommitError::Unknown)));
    assert!(fence.is_isolated().unwrap());
    let (_rheaders, reconcile) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, true);
    let receipt = ctx
        .service
        .reconcile_fenced_governance(&reconcile, &plan)
        .await
        .unwrap();
    assert_eq!(receipt.ledger().ledger().batch_id(), batch.batch);
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(
        (metrics.0, metrics.1.as_str(), metrics.2.as_str()),
        (1, "published", "v2")
    );
    let mut duplicate = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false).1;
    let _ = &mut duplicate;
    let duplicate_intent = ctx
        .service
        .prepare_fenced_commit(&duplicate, &plan)
        .unwrap();
    let duplicate_permit = fence.evaluation_permit_for_plan(&plan);
    if let Ok(permit) = duplicate_permit {
        let duplicate_result = ctx
            .service
            .commit_atomic_prepared_fenced_governance(
                &duplicate_intent,
                &duplicate,
                &plan,
                &permit,
                CAPTURE_DEADLINE,
            )
            .await;
        assert!(duplicate_result.is_err());
    }
    proxy_pool.close().await;
    emit(
        "G",
        "governance_commit_success_response_lost",
        json!({
            "initial": "Unknown",
            "reconcile": "Reconciled",
            "reconcile_batch": receipt.ledger().ledger().batch_id().to_string(),
            "duplicate_commit": "BLOCKED",
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
            "operations": metrics.3,
            "audited_operations": metrics.4,
            "fence_isolated": fence.is_isolated().unwrap(),
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_g_payment_lost_reply() {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let config = h.fault_config.take().unwrap();
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
    let (address, mut proxy) = crate::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let ctx = build_service(&proxy_pool, config, fence.clone(), None, None);
    let ledger_db = authority();
    let ledger = UnifiedSdkBusinessOperationStore::open(&pool, &ledger_db, Duration::from_secs(25))
        .await
        .unwrap();
    let write = h.admit_body(PAY).await;
    let req = &write.bundle().authorization.request;
    let owner = LocalSqlOwner {
        registration: h.admission.registration_digest(),
        resource: req.facts.resource_type.clone(),
    };
    let writer = Payment(owner.registration);
    let reader = LocalSqlPostcondition {
        app: req.app_id.clone(),
    };
    let context = UnifiedWriteContext {
        app_id: &req.app_id,
        subject: &req.subject,
        session_token_id: &req.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action: "pay",
        operation_id: &req.operation_id,
        facts: &req.facts,
    };
    let mut attempt = UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: &ctx.service,
        admission: &h.admission,
        write: &write,
        context,
        body: PAY,
        metadata: b"if-match:7",
        target_owner: &owner,
        business_writer: &writer,
        postcondition_reader: &reader,
        ledger: &ledger,
        timeout: Duration::from_secs(25),
    })
    .unwrap();
    attempt.prepare_recovery_ticket().await.unwrap();
    let ticket = attempt.recovery_ticket().to_bytes().unwrap();
    let result = attempt.execute().await;
    let committed = tokio::time::timeout(CAPTURE_DEADLINE, &mut proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(committed);
    assert!(matches!(result, Err(UnifiedSdkWriteAttemptError::Unknown)));
    assert!(attempt.commit_dispatched());
    assert!(fence.is_isolated().unwrap());
    let replay = attempt.execute().await;
    assert!(matches!(
        replay,
        Err(UnifiedSdkWriteAttemptError::AlreadyAttempted)
    ));
    let reconciled = attempt.reconcile().await.unwrap();
    let state = payment_state(&pool).await;
    assert_eq!(state, (8, Some(175000), 1, 1, 0));
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT ticket_bytes FROM unified_auth_sdk_recovery_ticket WHERE app_id=? AND operation_id=?",
    )
    .bind(&req.app_id)
    .bind(&req.operation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, ticket);
    proxy_pool.close().await;
    emit(
        "G",
        "payment_commit_success_response_lost",
        json!({
            "initial": "Unknown",
            "replay": "AlreadyAttempted",
            "reconcile": "Reconciled",
            "recorded_at": reconciled.recorded_at,
            "payments": state.2,
            "paid_cents": state.1,
            "ledger": state.2,
            "business_audits": state.3,
            "recovery_ticket": "persisted",
            "fence_isolated": fence.is_isolated().unwrap(),
        }),
    );
}

struct Witness {
    pool: MySqlPool,
    source: UnifiedDatabaseAuthority,
    authority: UnifiedDatabaseAuthority,
    observer: IndependentRollbackWitness,
    writer: RollbackSourceWriter,
    keys: GovernanceKeySet,
    root: SigningKey,
    genesis: RollbackCheckpoint,
}

async fn setup_witness(
    source_pool: &MySqlPool,
    source_db: &UnifiedDatabaseAuthority,
    governance_pub: [u8; 32],
) -> Witness {
    let (pool, db) = crate::rollback_witness::witness_pool().await;
    let root = SigningKey::from_bytes(&[74; 32]);
    let key = GovernanceKeyRecord::new(
        governance_pub,
        GovernanceKeyStatus::Active {
            first: NonZeroU64::MIN,
        },
    )
    .unwrap();
    let keys = GovernanceKeySet::prepare(source_db.fingerprint(), [key]).unwrap();
    let genesis = RollbackCheckpoint {
        generation: NonZeroU64::MIN,
        source_commitment: [76; 32],
        keyset_commitment: *keys.commitment(),
    };
    let signature = root
        .sign(&genesis_signature_message(&source_db.fingerprint(), &genesis).unwrap())
        .to_bytes();
    let writer = RollbackSourceWriter::new(
        source_db.clone(),
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    writer
        .stage_genesis(&mut tx, genesis, &signature)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let observer = IndependentRollbackWitness::new(
        pool.clone(),
        db.clone(),
        source_db,
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    observer
        .provision_genesis(genesis, &keys, signature)
        .await
        .unwrap();
    assert_eq!(observer.observe_head().await.unwrap().checkpoint, genesis);
    Witness {
        pool,
        source: source_db.clone(),
        authority: db,
        observer,
        writer,
        keys,
        root,
        genesis,
    }
}

async fn witness_reserve(
    witness: &Witness,
    batch: AuthorizationId,
    trusted: &TrustedUnifiedGovernanceRequest,
) -> (SignedRollbackTransition, Arc<ReservedWitnessIntent>) {
    let transition = RollbackTransition::prepare(
        witness.source.fingerprint(),
        batch,
        witness.genesis,
        witness_governance_mutation_digest(trusted.request().batch()),
        *witness.keys.commitment(),
    )
    .unwrap();
    let signed = SignedRollbackTransition {
        signature: witness
            .root
            .sign(&transition.signature_message())
            .to_bytes(),
        transition,
    };
    witness
        .observer
        .reserve(&signed, &witness.keys)
        .await
        .unwrap();
    let reservation = Arc::new(witness.observer.observe_reserved(batch).await.unwrap());
    (signed, reservation)
}

async fn witness_finalize(
    witness: &Witness,
    signed: &SignedRollbackTransition,
) -> RollbackCheckpoint {
    let proof = witness
        .root
        .sign(&completion_signature_message(&signed.transition))
        .to_bytes();
    witness.observer.finalize(signed, &proof).await.unwrap();
    assert_eq!(
        witness.observer.observe_operation(signed).await.unwrap(),
        WitnessOperationObservation::Current
    );
    let head = witness.observer.observe_head().await.unwrap();
    assert_eq!(head.checkpoint, *signed.transition.next());
    head.checkpoint
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_full_h_restart_stale_state() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let witness = setup_witness(&pool, &authority(), governance_key(seed)).await;
    let ctx = build_service(
        &pool,
        config,
        fence.clone(),
        Some(&membership),
        Some((&witness.authority, witness.root.verifying_key().to_bytes())),
    );
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let (signed, reservation) = witness_reserve(&witness, batch.batch, &trusted).await;
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = ctx.service.prepare_fenced_commit(&trusted, &plan).unwrap();
    let receipt = ctx
        .service
        .commit_witnessed_prepared_fenced_governance(
            &intent,
            &trusted,
            &plan,
            &permit,
            WitnessedFencedCommitOptions {
                source: &witness.writer,
                witness: &witness.observer,
                reservation: &reservation,
                timeout: CAPTURE_DEADLINE,
            },
        )
        .await
        .unwrap();
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    assert!(fence.is_isolated().unwrap());
    let next = witness_finalize(&witness, &signed).await;
    {
        let mut tx = pool.begin().await.unwrap();
        let observed = witness
            .writer
            .observe_in_transaction(&mut tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        compare_rollback_observations(&observed, &witness.observer.observe_head().await.unwrap())
            .unwrap();
        assert_eq!(observed.checkpoint, next);
    }
    // During isolation old payment cannot commit.
    let blocked = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(blocked.outcome, "Unknown");
    assert!(!blocked.dispatched);
    // Independently verify the durable batch and barrier before closing the
    // local operation; the application is proven by the committed scope/barrier
    // and the independent witness head.
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(
        (metrics.0, metrics.1.as_str(), metrics.2.as_str()),
        (1, "published", "v2")
    );
    fence
        .finish_after_external_reconciliation(plan.batch_id(), *plan.batch_digest())
        .unwrap();

    // Signed restart/recovery transitions: READY -> ISOLATED -> RECOVERING -> READY.
    let isolate = astral_types::unified_authorization::FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: *membership.database_fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: cluster_revision(&pool, &membership).await,
        expected_node_generation: 1,
        expected_incarnation: Some(incarnation),
        next_incarnation: incarnation,
        kind: astral_types::unified_authorization::FenceMemberTransitionKind::IsolateReady,
    };
    let prepared = node.prepare_member_transition(isolate).unwrap();
    let isolated = node
        .persist_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(isolated.generation(), 2);
    let new_incarnation = id();
    let restarted = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation: new_incarnation,
        generation: NonZeroU64::new(3).unwrap(),
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let recover = astral_types::unified_authorization::FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: *membership.database_fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: cluster_revision(&pool, &membership).await,
        expected_node_generation: 2,
        expected_incarnation: Some(incarnation),
        next_incarnation: new_incarnation,
        kind: astral_types::unified_authorization::FenceMemberTransitionKind::BeginRecovery,
    };
    let resumed = restarted.prepare_member_transition(recover).unwrap();
    let recovering = restarted
        .persist_member_transition(&resumed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(recovering.generation(), 3);
    assert!(fence.is_isolated().unwrap());
    // The old incarnation cannot reconcile its transition after the new one.
    assert!(node
        .reconcile_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .is_err());
    let state: String = sqlx::query_scalar(
        "SELECT CAST(node_state AS CHAR) FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
    )
    .bind(membership.cluster_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "RECOVERING");
    // Still isolated while recovering; no payment.
    let blocked_recovering = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(blocked_recovering.outcome, "Unknown");
    // Complete recovery transition and release the local fence.
    let recovery_checkpoint = fence.recovery_checkpoint().unwrap();
    let finish = astral_types::unified_authorization::FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: *membership.database_fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: cluster_revision(&pool, &membership).await,
        expected_node_generation: 3,
        expected_incarnation: Some(new_incarnation),
        next_incarnation: new_incarnation,
        kind: astral_types::unified_authorization::FenceMemberTransitionKind::FinishRecovery,
    };
    let finish_message = finish.signature_message(&membership).unwrap();
    let finish_signed = astral_types::unified_authorization::SignedFenceMemberTransition {
        material: finish,
        signature: SigningKey::from_bytes(&[51; 32])
            .sign(&finish_message)
            .to_bytes(),
    };
    let finish_digest = [88u8; 32];
    let verifier = GovernanceFenceVerifier::new(ctx.db.fingerprint(), membership.clone()).unwrap();
    let mut tx = pool.begin().await.unwrap();
    astral_db::unified_governance_fence::stage_member_transition_in_transaction(
        &mut tx,
        &ctx.db,
        &membership,
        &finish_signed,
        &verifier,
        Some(&finish_digest),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let finished = astral_db::unified_governance_fence::reconcile_member_transition(
        &pool,
        &ctx.db,
        &membership,
        &finish_signed,
        &verifier,
        Some(&finish_digest),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(finished.generation(), 4);
    let local_generation = recovery_checkpoint.next_local_generation().unwrap();
    let epoch = fence
        .record_recovery_completed(&recovery_checkpoint, local_generation, &finish_digest)
        .unwrap();
    assert!(!fence.is_isolated().unwrap());
    drop(epoch);
    let after = run_payment(&ctx.service, &h, &pool).await;
    assert_eq!(after.outcome, "MatchingDeny");
    let state = payment_state(&pool).await;
    assert_eq!(state, (7, None, 0, 0, 1));
    let witness_head = witness.observer.observe_head().await.unwrap();
    assert_eq!(witness_head.checkpoint, next);
    witness.pool.close().await;
    emit(
        "H",
        "restart_stale_state_recovery_and_rejoin",
        json!({
            "initial_payment_isolated": blocked.outcome,
            "recovering_payment_isolated": blocked_recovering.outcome,
            "recovery_state": state_str(&pool, membership.cluster_id(), node_id).await,
            "rejoined_payment": after.outcome,
            "payments": 0,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "barrier": metrics.1,
            "rule_version": metrics.2,
            "witness_generation": witness_head.checkpoint.generation.get(),
            "witness_matches_source": true,
        }),
    );
}

async fn cluster_revision(pool: &MySqlPool, membership: &FenceMembership) -> NonZeroU64 {
    let revision: u64 =
        sqlx::query_scalar("SELECT revision FROM unified_auth_gf_cluster WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    NonZeroU64::new(revision).unwrap()
}

async fn state_str(pool: &MySqlPool, cluster: AuthorizationId, node: AuthorizationId) -> String {
    sqlx::query_scalar(
        "SELECT CAST(node_state AS CHAR) FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
    )
    .bind(cluster.as_bytes().as_slice())
    .bind(node.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_ablation_no_shared_fence() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    ctx.service
        .prepare_distributed_governance(&trusted, &plan, &context)
        .await
        .unwrap();
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER pause_gov_ab BEFORE INSERT ON unified_auth_governance_batch FOR EACH ROW DO SLEEP(0.30)")
        .execute(&pool)
        .await
        .unwrap();
    let service = ctx.service.clone();
    let trusted_commit = bind_governance(&service, &h.context, &h.secret, &batch, false).1;
    let plan_commit = plan.clone();
    let fence_commit = fence.clone();
    let governor = tokio::spawn(async move {
        commit_atomic(&service, &trusted_commit, &plan_commit, &fence_commit).await
    });
    pause_in_trigger(&pool).await;
    // Unprotected payment path: a separate authority without the shared fence.
    let pay = run_payment(&h.authority, &h, &pool).await;
    let _ = governor.await.unwrap();
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(pay.outcome, "Applied");
    assert_eq!(state, (8, Some(175000), 1, 1, 0));
    emit(
        "ABL",
        "no_shared_fence_payment_path",
        json!({
            "ablation_exposed": true,
            "removed_mechanism": "shared local request fence on payment path",
            "payment": pay.outcome,
            "payments": state.2,
            "paid_cents": state.1,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
            "batch_committed": metrics.0,
            "rule_version": metrics.2,
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_ablation_no_ordering_hold() {
    let pool = isolated_pool().await;
    let h = base_harness(&pool).await;
    let start = db_second(&pool).await;
    let ordering = order_b3b(start, start, None);
    assert_eq!(ordering, "NOT_EVALUABLE");
    let pay = run_payment(&h.authority, &h, &pool).await;
    let state = payment_state(&pool).await;
    assert_eq!(pay.outcome, "Applied");
    assert_eq!(state, (8, Some(175000), 1, 1, 0));
    emit(
        "ABL",
        "no_ordering_receiver_hold",
        json!({
            "ablation_exposed": true,
            "removed_mechanism": "receiver order-evidence hold",
            "ordering": ordering,
            "payment": pay.outcome,
            "payments": state.2,
            "paid_cents": state.1,
            "ledger": state.2,
            "business_audits": state.3,
            "deny_audits": state.4,
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_ablation_no_member_confirmation() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, (node_a, inc_a), (node_b, _inc_b)) = two_members(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id: node_a,
        incarnation: inc_a,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    // Ablation: local-only commit path without the distributed verifier/all-fenced guard.
    let (_local_headers, trusted_local) =
        bind_governance(&h.authority, &h.context, &h.secret, &batch, false);
    let receipt = h.authority.commit_governance(&trusted_local).await.unwrap();
    assert_eq!(receipt.ledger().batch_id(), batch.batch);
    let participant_b: Vec<u8> = sqlx::query_scalar(
        "SELECT participant_state FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .bind(node_b.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(participant_b, b"WAITING");
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!(metrics.0, 1);
    assert_eq!(metrics.2, "v2");
    emit(
        "ABL",
        "no_member_confirmation_guard",
        json!({
            "ablation_exposed": true,
            "removed_mechanism": "distributed all-fenced member confirmation",
            "participant_b": String::from_utf8_lossy(&participant_b),
            "batch_committed": metrics.0,
            "rule_version": metrics.2,
            "barrier": metrics.1,
        }),
    );
}

#[tokio::test]
#[ignore = "fresh isolated MySQL and witness schema"]
async fn case_3b_ablation_no_witness() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let witness = setup_witness(&pool, &authority(), governance_key(seed)).await;
    // Ablation: no witness pin and atomic-only commit.
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let node = make_node(TestNodeConfig {
        pool: &pool,
        db: &ctx.db,
        membership: &membership,
        node_id,
        incarnation,
        generation: NonZeroU64::MIN,
        seed: [51; 32],
        governance_key: governance_key(seed),
        fence: fence.clone(),
    });
    let batch = build_pay_deny_batch(&pool, &h).await;
    let (_headers, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch, false);
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let receipt = commit_atomic(&ctx.service, &trusted, &plan, &fence).await;
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let head = witness.observer.observe_head().await.unwrap();
    assert_eq!(head.checkpoint.generation.get(), 1);
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    assert_eq!((metrics.0, metrics.2.as_str()), (1, "v2"));
    witness.pool.close().await;
    emit(
        "ABL",
        "no_independent_witness",
        json!({
            "ablation_exposed": true,
            "removed_mechanism": "independent rollback witness pin/reservation/finalization",
            "source_committed": true,
            "batch_committed": metrics.0,
            "rule_version": metrics.2,
            "witness_generation": head.checkpoint.generation.get(),
            "witness_advanced": false,
        }),
    );
}

#[test]
#[ignore = "offline evidence archive verification"]
fn case_3b_full_archive_verify() {
    use std::fs;
    use std::path::Path;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Docs/实验/case-3b-full-2026-12-20");
    let parse = |name: &str| -> Vec<Value> {
        fs::read_to_string(dir.join(name))
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let runs = parse("runs.jsonl");
    let events = parse("events.jsonl");
    assert_eq!(runs.len(), 42);
    assert_eq!(events.len(), 42);
    let labels = [
        "a_revoke_first",
        "b_pay_first",
        "c_concurrent_fence_order",
        "d_missing_order_evidence",
        "e_partitioned_member",
        "f_double_read",
        "f_lifecycle_fence",
        "g_governance_lost_reply",
        "g_payment_lost_reply",
        "h_restart_recovery",
        "abl_no_shared_fence",
        "abl_no_ordering_hold",
        "abl_no_member_confirmation",
        "abl_no_witness",
    ];
    let get = |v: &Value, key: &str| -> Value {
        v.get(key)
            .unwrap_or_else(|| panic!("missing {key} in {v}"))
            .clone()
    };
    let text = |v: &Value, key: &str| get(v, key).as_str().unwrap().to_string();
    let num = |v: &Value, key: &str| get(v, key).as_i64().unwrap();
    let flag = |v: &Value, key: &str| get(v, key).as_bool().unwrap();
    let mut verified = Vec::new();
    for round in 1..=3 {
        for label in labels {
            let run = runs
                .iter()
                .find(|run| num(run, "round") == round && text(run, "label") == label)
                .unwrap_or_else(|| panic!("missing run {round}/{label}"));
            assert_eq!(num(run, "exit_code"), 0, "{round}/{label}");
            let log_rel = text(run, "log");
            let log = fs::read_to_string(dir.join(&log_rel)).unwrap();
            assert!(!log.contains("mysql://"), "database URL leaked");
            assert!(!log.contains("password="), "password field leaked");
            assert!(!log.contains("MYSQL_PWD"), "secret env leaked");
            let raw_line = log
                .lines()
                .find_map(|line| line.split_once("CASE3B_FULL "))
                .unwrap_or_else(|| panic!("missing evidence line {round}/{label}"))
                .1;
            let raw: Value = serde_json::from_str(raw_line).unwrap();
            assert_eq!(raw, get(run, "evidence"), "raw log differs from runs.jsonl");
            let event = events
                .iter()
                .find(|event| num(event, "round") == round && text(event, "label") == label)
                .unwrap();
            assert_eq!(get(event, "evidence"), raw);
            let state = get(&raw, "state");
            let case = text(&raw, "case");
            let variant = text(&raw, "variant");
            let summary: String = match label {
                "a_revoke_first" => {
                    assert_eq!(case, "A");
                    assert_eq!(variant, "revoke_first_full_fenced_publish");
                    assert_eq!(text(&state, "outcome"), "MatchingDeny");
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "business_audits"), 0);
                    assert_eq!(num(&state, "deny_audits"), 1);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    assert_eq!(num(&state, "operations"), 1);
                    assert_eq!(num(&state, "audited_operations"), 1);
                    assert!(!flag(&state, "fence_isolated"));
                    assert_eq!(text(&state, "v1_hash").len(), 64);
                    assert_eq!(text(&state, "v2_hash").len(), 64);
                    "outcome=MatchingDeny payments=0 deny_audits=1 batch=1 rule=v2".into()
                }
                "b_pay_first" => {
                    assert_eq!(case, "B");
                    assert_eq!(variant, "pay_first_then_revoke");
                    assert_eq!(text(&state, "first_payment"), "Applied");
                    assert!(text(&state, "later_payment_probe")
                        .starts_with("Rejected(Deny:MatchingDeny"));
                    assert_eq!(num(&state, "payments"), 1);
                    assert_eq!(num(&state, "paid_cents"), 175000);
                    assert_eq!(num(&state, "ledger"), 1);
                    assert_eq!(num(&state, "business_audits"), 1);
                    assert_eq!(num(&state, "deny_audits"), 1);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    "first=Applied payments=1 later_probe=Deny batch=1 rule=v2".into()
                }
                "c_concurrent_fence_order" => {
                    assert_eq!(case, "C");
                    assert_eq!(variant, "concurrent_fenced_commit_vs_payment");
                    assert_eq!(text(&state, "concurrent_payment"), "Unknown");
                    assert!(!flag(&state, "concurrent_dispatched"));
                    assert!(flag(&state, "governance_committed"));
                    assert_eq!(text(&state, "post_release_payment"), "MatchingDeny");
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "deny_audits"), 1);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    "concurrent=Unknown payments=0 post=MatchingDeny batch=1".into()
                }
                "d_missing_order_evidence" => {
                    assert_eq!(case, "D");
                    assert_eq!(variant, "missing_order_evidence_receiver_hold");
                    assert_eq!(text(&state, "ordering"), "NOT_EVALUABLE");
                    assert!(flag(&state, "same_second"));
                    assert_eq!(text(&state, "receiver"), "HOLD");
                    assert_eq!(text(&state, "payment"), "Unknown");
                    assert!(!flag(&state, "payment_dispatched"));
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "business_audits"), 0);
                    assert_eq!(num(&state, "deny_audits"), 0);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    "ordering=NOT_EVALUABLE same_second=true receiver=HOLD payment=Unknown".into()
                }
                "e_partitioned_member" => {
                    assert_eq!(case, "E");
                    assert_eq!(variant, "partitioned_member_blocks_commit");
                    assert_eq!(text(&state, "participant_b"), "WAITING");
                    assert_eq!(text(&state, "commit_result"), "BLOCKED");
                    assert_eq!(text(&state, "payment"), "Unknown");
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "deny_audits"), 0);
                    assert_eq!(num(&state, "batch_committed"), 0);
                    assert_eq!(text(&state, "rule_version"), "v1");
                    "participant_b=WAITING commit=BLOCKED batch=0 rule=v1".into()
                }
                "f_double_read" => {
                    assert_eq!(case, "F");
                    assert_eq!(variant, "double_read_mid_request_version_change");
                    assert_eq!(
                        text(&state, "in_flight_decision"),
                        "Rejected(Pending:Changed)"
                    );
                    assert_eq!(
                        text(&state, "post_commit_decision"),
                        "Rejected(Deny:MatchingDeny)"
                    );
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "business_audits"), 0);
                    assert_eq!(num(&state, "deny_audits"), 1);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    "in_flight=Pending(Changed) post=Deny batch=1 rule=v2".into()
                }
                "f_lifecycle_fence" => {
                    assert_eq!(case, "F");
                    assert_eq!(variant, "request_lifecycle_fence_mid_request");
                    assert_eq!(
                        text(&state, "in_flight_decision"),
                        "Rejected(Pending:Changed)"
                    );
                    assert!(!flag(&state, "fence_isolated"));
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "deny_audits"), 0);
                    "in_flight=Pending(Changed) fence_active=true payments=0".into()
                }
                "g_governance_lost_reply" => {
                    assert_eq!(case, "G");
                    assert_eq!(variant, "governance_commit_success_response_lost");
                    assert_eq!(text(&state, "initial"), "Unknown");
                    assert_eq!(text(&state, "reconcile"), "Reconciled");
                    assert_eq!(text(&state, "duplicate_commit"), "BLOCKED");
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    assert_eq!(num(&state, "operations"), 1);
                    assert_eq!(num(&state, "audited_operations"), 1);
                    assert!(flag(&state, "fence_isolated"));
                    assert_eq!(text(&state, "reconcile_batch").len(), 36);
                    "initial=Unknown reconcile=Reconciled duplicate=BLOCKED batch=1".into()
                }
                "g_payment_lost_reply" => {
                    assert_eq!(case, "G");
                    assert_eq!(variant, "payment_commit_success_response_lost");
                    assert_eq!(text(&state, "initial"), "Unknown");
                    assert_eq!(text(&state, "replay"), "AlreadyAttempted");
                    assert_eq!(text(&state, "reconcile"), "Reconciled");
                    assert_eq!(num(&state, "payments"), 1);
                    assert_eq!(num(&state, "paid_cents"), 175000);
                    assert_eq!(num(&state, "ledger"), 1);
                    assert_eq!(num(&state, "business_audits"), 1);
                    assert_eq!(text(&state, "recovery_ticket"), "persisted");
                    assert!(flag(&state, "fence_isolated"));
                    "initial=Unknown replay=AlreadyAttempted payments=1 ledger=1".into()
                }
                "h_restart_recovery" => {
                    assert_eq!(case, "H");
                    assert_eq!(variant, "restart_stale_state_recovery_and_rejoin");
                    assert_eq!(text(&state, "initial_payment_isolated"), "Unknown");
                    assert_eq!(text(&state, "recovering_payment_isolated"), "Unknown");
                    assert_eq!(text(&state, "recovery_state"), "READY");
                    assert_eq!(text(&state, "rejoined_payment"), "MatchingDeny");
                    assert_eq!(num(&state, "payments"), 0);
                    assert_eq!(num(&state, "ledger"), 0);
                    assert_eq!(num(&state, "business_audits"), 0);
                    assert_eq!(num(&state, "deny_audits"), 1);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "barrier"), "published");
                    assert_eq!(text(&state, "rule_version"), "v2");
                    assert_eq!(num(&state, "witness_generation"), 2);
                    assert!(flag(&state, "witness_matches_source"));
                    "isolated=Unknown recovering=Unknown rejoin=MatchingDeny witness=2".into()
                }
                "abl_no_shared_fence" => {
                    assert_eq!(case, "ABL");
                    assert_eq!(variant, "no_shared_fence_payment_path");
                    assert!(flag(&state, "ablation_exposed"));
                    assert_eq!(text(&state, "payment"), "Applied");
                    assert_eq!(num(&state, "payments"), 1);
                    assert_eq!(num(&state, "paid_cents"), 175000);
                    assert_eq!(num(&state, "ledger"), 1);
                    assert_eq!(num(&state, "business_audits"), 1);
                    assert_eq!(num(&state, "deny_audits"), 0);
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "rule_version"), "v2");
                    "exposed=true payment=Applied despite rule=v2".into()
                }
                "abl_no_ordering_hold" => {
                    assert_eq!(case, "ABL");
                    assert_eq!(variant, "no_ordering_receiver_hold");
                    assert!(flag(&state, "ablation_exposed"));
                    assert_eq!(text(&state, "ordering"), "NOT_EVALUABLE");
                    assert_eq!(text(&state, "payment"), "Applied");
                    assert_eq!(num(&state, "payments"), 1);
                    assert_eq!(num(&state, "ledger"), 1);
                    assert_eq!(num(&state, "business_audits"), 1);
                    "exposed=true ordering=NOT_EVALUABLE payment=Applied".into()
                }
                "abl_no_member_confirmation" => {
                    assert_eq!(case, "ABL");
                    assert_eq!(variant, "no_member_confirmation_guard");
                    assert!(flag(&state, "ablation_exposed"));
                    assert_eq!(text(&state, "participant_b"), "WAITING");
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "rule_version"), "v2");
                    assert_eq!(text(&state, "barrier"), "preparing");
                    "exposed=true batch=1 with participant_b=WAITING".into()
                }
                "abl_no_witness" => {
                    assert_eq!(case, "ABL");
                    assert_eq!(variant, "no_independent_witness");
                    assert!(flag(&state, "ablation_exposed"));
                    assert!(flag(&state, "source_committed"));
                    assert_eq!(num(&state, "batch_committed"), 1);
                    assert_eq!(text(&state, "rule_version"), "v2");
                    assert_eq!(num(&state, "witness_generation"), 1);
                    assert!(!flag(&state, "witness_advanced"));
                    "exposed=true source_committed=true witness=1 unchanged".into()
                }
                other => panic!("unexpected label {other}"),
            };
            verified.push(format!(
                "VERIFIED round={round} label={label} case={case} variant={variant} {summary}"
            ));
        }
    }
    let mut out = String::new();
    out.push_str("CASE3B FULL DISTRIBUTED ARCHIVE VERIFICATION\n");
    out.push_str("{\"runs\":42,\"rounds\":3,\"formal\":30,\"ablation\":12,\"ablation_exposed\":12,\"exit_nonzero\":0,\"result\":\"PASS\"}\n");
    out.push_str(&verified.join("\n"));
    out.push('\n');
    assert_eq!(
        fs::read_to_string(dir.join("verification.txt")).unwrap(),
        out
    );
    println!("CASE3B_ARCHIVE_VERIFY {}", verified.len());
}
