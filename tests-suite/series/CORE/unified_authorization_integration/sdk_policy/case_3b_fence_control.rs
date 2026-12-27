//! SQL-only paired control. Compare admission while v1 is stable, then
//! independently prove the serial order of the real write against v2.
use super::*;
use policy_engine::unified_request_fence::{LocalFenceError, LocalGovernanceFencePlan};

fn ready_fence() -> Arc<LocalRequestFence> {
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    fence
}

// Record the read view on the SDK's own connection, including the target
// rechecks immediately following policy capture. Never consult a later head
// to infer the version the payment transaction could see.
#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Snapshot {
    connection: i64,
    generation: u64,
    version: String,
    hash: String,
}

struct ObservedTarget {
    owner: LocalSqlOwner,
    rule: AuthorizationId,
    snapshots: Mutex<Vec<Snapshot>>,
}

impl UnifiedSdkLocalTargetOwner for ObservedTarget {
    fn registration_digest(&self) -> [u8; 32] {
        self.owner.registration
    }

    fn lock_and_read<'a, 'db>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        selector: &'a UnifiedResourceFacts,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedResourceFacts, UnifiedSdkLocalTargetError>>
                + Send
                + 'a,
        >,
    >
    where
        'db: 'a,
    {
        Box::pin(async move {
            let facts = self.owner.lock_and_read(tx, selector).await?;
            let snapshot = sqlx::query_as(
                "SELECT CAST(CONNECTION_ID() AS SIGNED) AS connection, r.generation,
                        CAST(r.current_version_bytes AS CHAR) AS version, LOWER(HEX(a.artifact_hash)) AS hash
                 FROM memory_rule_set r JOIN unified_auth_atomic_scope_head a
                   ON a.aggregate_id=r.rule_set_id AND a.tenant_id=r.owner_tenant_id
                  AND a.source_generation=r.generation AND a.event_kind='RULE_SET_VERSION_CHANGED'
                 WHERE r.rule_set_id=?"
            ).bind(self.rule.as_bytes().as_slice()).fetch_one(&mut **tx).await.unwrap();
            self.snapshots.lock().unwrap().push(snapshot);
            Ok(facts)
        })
    }
}

// Hold exactly this batch at INSERT. The row is released only after MySQL
// reports a second edge from the SDK connection to this governance writer.
async fn hold_batch(
    pool: &MySqlPool,
    batch: AuthorizationId,
) -> (sqlx::Transaction<'static, sqlx::MySql>, i64) {
    sqlx::query("CREATE TABLE rehearsal_commit_gate (batch_id BINARY(16) PRIMARY KEY, arrived INT NOT NULL) ENGINE=InnoDB")
        .execute(pool).await.unwrap();
    sqlx::query("INSERT INTO rehearsal_commit_gate VALUES (?,0)")
        .bind(batch.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER gate_governance BEFORE INSERT ON unified_auth_governance_batch
                   FOR EACH ROW UPDATE rehearsal_commit_gate SET arrived=1 WHERE batch_id=NEW.batch_id")
        .execute(pool).await.unwrap();
    let mut gate = pool.begin().await.unwrap();
    let connection = sqlx::query_scalar("SELECT CAST(CONNECTION_ID() AS SIGNED) FROM rehearsal_commit_gate WHERE batch_id=? FOR UPDATE")
        .bind(batch.as_bytes().as_slice()).fetch_one(&mut *gate).await.unwrap();
    (gate, connection)
}

async fn wait_for_edge(pool: &MySqlPool, blocker: i64) -> (i64, String) {
    timeout(Duration::from_secs(8), async {
        loop {
            let edge = sqlx::query_as(
                "SELECT CAST(r.PROCESSLIST_ID AS SIGNED), l.OBJECT_NAME
                 FROM performance_schema.data_lock_waits w
                 JOIN performance_schema.data_locks l ON l.ENGINE=w.ENGINE
                   AND l.ENGINE_LOCK_ID=w.REQUESTING_ENGINE_LOCK_ID
                 JOIN performance_schema.threads r ON r.THREAD_ID=w.REQUESTING_THREAD_ID
                 JOIN performance_schema.threads b ON b.THREAD_ID=w.BLOCKING_THREAD_ID
                 WHERE l.OBJECT_SCHEMA=DATABASE() AND b.PROCESSLIST_ID=? LIMIT 1",
            )
            .bind(blocker)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(edge) = edge {
                return edge;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("unverified SQL order: missing wait edge for this blocker")
}

async fn verify_audit(
    pool: &MySqlPool,
    h: &Harness,
    write: &UnifiedSdkAdmittedWrite,
    id: AuthorizationId,
) {
    let (payload, digest, decided_at): (Vec<u8>, Vec<u8>, i64) = sqlx::query_as(
        "SELECT payload,payload_digest,decided_at FROM unified_auth_deny_audit
         WHERE audit_id=? AND tenant_id=? AND action_code='pay' AND resource_type='rule_set'",
    )
    .bind(id.as_bytes().as_slice())
    .bind(h.context.identity.tenant_id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let fields = policy_audit_fields(&payload, &digest);
    let actor = h.context.identity;
    assert_eq!(fields[0], id.as_bytes());
    assert_eq!(fields[1], actor.user_id.as_bytes());
    assert_eq!(fields[2], actor.identity_card_id.as_bytes());
    assert_eq!(fields[3], actor.user_card_id.as_bytes());
    assert_eq!(fields[4], actor.tenant_id.as_bytes());
    assert_eq!(fields[5], h.context.session_id.as_bytes());
    assert_eq!(fields[6], b"rule_set");
    assert_eq!(fields[7], b"pay");
    assert_eq!(fields[8], [1]); // MatchingDeny
    assert_eq!(fields[9], write.request().bound().digest());
    assert_eq!(fields[10].len(), 32);
    assert_ne!(fields[10], [0; 32]);
    assert_eq!(fields[11], decided_at.to_be_bytes());
}

pub(super) async fn verify() {
    let pool = isolated_pool().await;
    let mut h = base_harness(&pool).await;
    let (membership, node_id, incarnation) = one_member(&pool).await;
    let fence = ready_fence();
    let separate = ready_fence();
    let config = h.fault_config.take().unwrap();
    let seed = config.signing_seed;
    let peer = UnifiedBootstrapAuthorityConfig {
        database: config.database.clone(),
        gateway_secret: config.gateway_secret.clone(),
        route: config.route.clone(),
        anchors: config.anchors.clone(),
        ..config
    };
    let ctx = build_service(&pool, config, fence.clone(), Some(&membership), None);
    let control = build_service(&pool, peer, separate.clone(), Some(&membership), None);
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
    let (_, trusted) = bind_governance(&ctx.service, &h.context, &h.secret, &batch).await;
    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-full".into(), batch.batch.to_string()).unwrap();
    let write = h.admit_body(PAY).await;
    let req = &write.bundle().authorization.request;
    let before = payment_state(&pool).await;
    assert_eq!(before, (7, None, 0, 0, 0));

    // Both probes use one signed request and can only return a candidate,
    // never a commit permit. Drop every probe before advancing the fence.
    let probe = async |service: &UnifiedBootstrapSelfAuthority| {
        let result = service.probe_sdk_write(&h.admission, &write).await.unwrap();
        assert_eq!(
            result.request().request_digest(),
            write.request().bound().digest()
        );
        match result.decision() {
            UnifiedMutationProbeDecision::Candidate(_) => "Candidate",
            UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending {
                reason: policy_engine::UnifiedPendingReason::Changed,
            }) => "Pending:Changed",
            other => panic!("unexpected preflight: {other:?}"),
        }
    };
    let baseline = tokio::join!(probe(&ctx.service), probe(&control.service));
    assert_eq!(baseline, ("Candidate", "Candidate"));
    prepare_fenced(&ctx.service, &trusted, &plan, &context, &node, &pool).await;
    let local = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    assert!(matches!(
        fence.observe(local.scopes()),
        Err(LocalFenceError::Blocked)
    ));
    drop(separate.observe(local.scopes()).unwrap());
    let paired = tokio::join!(probe(&ctx.service), probe(&control.service));
    let cut = batch_metrics(&pool, batch.batch, batch.rule).await;
    println!("CASE3B_PAIRED before={baseline:?} fenced={paired:?} batch={cut:?}");
    assert_eq!(paired, ("Pending:Changed", "Candidate"));
    assert_eq!(cut, (0, "preparing".into(), "v1".into(), 0, 0));
    assert_eq!(payment_state(&pool).await, before);

    let target = ObservedTarget {
        owner: LocalSqlOwner {
            registration: h.admission.registration_digest(),
            resource: req.facts.resource_type.clone(),
        },
        rule: batch.rule,
        snapshots: Mutex::new(Vec::new()),
    };
    let (gate, controller) = hold_batch(&pool, batch.batch).await;
    let (receipt, (pay, edge)) = tokio::join!(
        commit_atomic(&ctx.service, &trusted, &plan, &fence),
        async {
            let (governor, table) = wait_for_edge(&pool, controller).await;
            assert_eq!(table, "rehearsal_commit_gate");
            tokio::join!(
                execute_payment(&control.service, &h, &pool, &write, &target),
                async {
                    let edge = wait_for_edge(&pool, governor).await;
                    gate.rollback().await.unwrap();
                    edge
                }
            )
        }
    );
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    let business: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?),
                (SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit WHERE operation_id=?)"
    ).bind(req.app_id.as_bytes()).bind(req.operation_id.as_bytes()).bind(req.operation_id.as_bytes())
        .fetch_one(&pool).await.unwrap();
    let snapshots = target.snapshots.into_inner().unwrap();
    println!("CASE3B_SQL edge={edge:?} views={snapshots:?} payment={} dispatched={} before={before:?} after={state:?} operation_rows={business:?} batch={metrics:?}", pay.outcome, pay.dispatched);
    let committed = receipt.atomic().plan();
    assert_eq!(committed.batch_id(), batch.batch);
    assert_eq!(committed.batch_digest(), plan.batch_digest());
    assert_eq!(committed.scopes().len(), 1);
    let change = committed.scopes()[0].change();
    assert_eq!(change.scope.aggregate_id, batch.rule);
    assert_eq!(change.before_generation.get(), 1);
    assert_eq!(change.after_generation.get(), 2);
    assert_eq!(change.scope.tenant_id, h.context.identity.tenant_id);
    assert_eq!(metrics, (1, "published".into(), "v2".into(), 1, 1));
    assert!(snapshots.len() >= 3, "missing policy capture recheck");
    for snapshot in &snapshots {
        assert_eq!(snapshot.connection, edge.0);
        assert_eq!(snapshot.generation, change.after_generation.get());
        assert_eq!(snapshot.version, "v2");
        assert_eq!(snapshot.hash, hex::encode(change.after_hash));
    }
    assert_eq!(pay.outcome, "MatchingDeny");
    assert!(!pay.dispatched);
    assert_eq!(business, (0, 0));
    assert_eq!(
        state,
        (before.0, before.1, before.2, before.3, before.4 + 1)
    );
    verify_audit(&pool, &h, &write, pay.deny_audit.unwrap()).await;
    emit(
        "ABL",
        "paired_fence_and_sql_order",
        json!({
            "baseline": baseline, "at_fence": paired, "precommit_version": cut.2,
            "sql_lock_wait": edge.1, "transaction_version": snapshots[0].version,
            "transaction_artifact_hash": snapshots[0].hash, "target_observations": snapshots.len(),
            "payment": pay.outcome, "commit_dispatched": pay.dispatched,
            "ledger": business.0, "business_audits": business.1, "deny_audits": state.4,
            "audit_bound_to_request": true, "batch_committed": metrics.0, "rule_version": metrics.2,
        }),
    );
}
