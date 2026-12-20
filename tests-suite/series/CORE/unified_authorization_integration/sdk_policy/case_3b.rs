//! Same-second suspension versus a synthetic local payment. Isolated MySQL only.
use super::*;
use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use serde_json::json;
use tokio::time::{sleep, timeout};

const PAY: &[u8] = br#"{"payee":"vendor7","currency":"EUR","amount_cents":175000}"#;

struct Payment([u8; 32]);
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
            let n=sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8,paid_cents=175000 WHERE target_id=7 AND generation=7 AND paid_cents IS NULL")
            .execute(&mut **tx).await.unwrap().rows_affected();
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

#[derive(Debug, PartialEq, Clone, Copy)]
enum Schedule {
    A,
    AShared,
    B,
    CRevoke,
    CShared,
    CHeld,
    CPay,
    D,
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_a() {
    run(Schedule::A).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_shared_a() {
    run(Schedule::AShared).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_b() {
    run(Schedule::B).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_c_revoke() {
    run(Schedule::CRevoke).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_c_shared() {
    run(Schedule::CShared).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_c_held() {
    run(Schedule::CHeld).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_c_pay() {
    run(Schedule::CPay).await
}
#[tokio::test]
#[ignore = "fresh isolated MySQL"]
async fn case_3b_d() {
    run(Schedule::D).await
}

async fn run(mode: Schedule) {
    let pool = isolated_pool().await;
    let db = authority();
    let ledger = UnifiedSdkBusinessOperationStore::open(&pool, &db, Duration::from_secs(25))
        .await
        .unwrap();
    let mut h = harness_actions(
        &pool,
        "ALLOW",
        "rule_set".into(),
        &["pay", "version-publish", "confirm-change"],
    )
    .await;
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED PRIMARY KEY,external_tenant VARBINARY(256) NOT NULL,generation BIGINT UNSIGNED NOT NULL,paid_cents BIGINT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES(7,'tenant-a',7,NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit(operation_id VARBINARY(64) PRIMARY KEY,result_digest BINARY(32) NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    let (rid,hash,content):(Vec<u8>,Vec<u8>,Vec<u8>)=sqlx::query_as("SELECT rule_set_id,hash_bytes,content_bytes FROM unified_auth_rule_set_version WHERE version_bytes='v1'").fetch_one(&pool).await.unwrap();
    let rule = Uuid::from_slice(&rid).unwrap().to_string();
    let mut updated: serde_json::Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(updated["rules"][0]["action"], "pay");
    assert_eq!(updated["rules"][0]["effect"], "ALLOW");
    updated["rules"][0]["effect"] = json!("DENY");
    let content = updated.to_string();
    let v2 = rule_set_version_digest(b"v2", content.as_bytes(), b"200");
    let batch = id();
    let mut ctx = h.context.clone();
    let body=serde_json::to_vec(&json!({
        "schemaVersion":1,"batchId":batch,"targetTenantId":ctx.identity.tenant_id,
        "changes":[{"operationId":id(),"messageId":id(),
        "expectedRuleSet":{"ruleSetId":rule,"generation":1,"currentVersion":"v1","currentHash":hex::encode(&hash)},
        "expectedBindingSet":null,"action":{"kind":"REPLACE_RULE_SET_VERSION","ruleSetId":rule,"version":"v2","content":content,"timestamp":"200","hash":hex::encode(v2),
        "confirmation":{"confirmationId":id(),"affectedScope":"tenant","confirmedAt":(ctx.issued_at_ms/1000).to_string()}}}]
    })).unwrap();
    ctx.method = "POST".into();
    ctx.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    ctx.operation_id = Some(batch);
    ctx.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&h.secret, &ctx).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch),
    };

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
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
    fence
        .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
        .unwrap();
    let payment_authority =
        UnifiedBootstrapSelfAuthority::new(pool.clone(), h.fault_config.take().unwrap())
            .unwrap()
            .with_local_request_fence(fence.clone());
    let mut attempt = UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: &payment_authority,
        admission: &h.admission,
        write: &write,
        context,
        body: PAY,
        metadata: b"if-match:7",
        target_owner: &owner,
        business_writer: &writer,
        postcondition_reader: &reader,
        ledger: &ledger,
        timeout: Duration::from_secs(10),
    })
    .unwrap();
    attempt.prepare_recovery_ticket().await.unwrap();
    if matches!(
        mode,
        Schedule::CHeld | Schedule::CRevoke | Schedule::CShared | Schedule::CPay
    ) {
        let table = if matches!(
            mode,
            Schedule::CHeld | Schedule::CRevoke | Schedule::CShared
        ) {
            "unified_auth_governance_batch"
        } else {
            "unified_rehearsal_sdk_business_audit"
        };
        sqlx::raw_sql(&format!(
            "CREATE TRIGGER pause_first BEFORE INSERT ON {table} FOR EACH ROW DO SLEEP(0.30)"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    // Align with a real server second. Neither transaction's clock is overridden.
    let micros: i64 = sqlx::query_scalar("SELECT CAST(MICROSECOND(NOW(6)) AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    sleep(Duration::from_micros((1_010_000 - micros) as u64)).await;
    let clock =
        || sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)").fetch_one(&pool);
    let start = clock().await.unwrap();
    let governance = if matches!(
        mode,
        Schedule::AShared | Schedule::B | Schedule::CShared | Schedule::CPay
    ) {
        &payment_authority
    } else {
        h.authority.as_ref()
    };
    let trusted = governance.bind_governance(&headers, &observed).unwrap();
    let revoke = async {
        let receipt = governance.commit_governance(&trusted).await.unwrap();
        assert_eq!(receipt.ledger().batch_id(), batch);
    };
    let pay = async move {
        let result = match attempt.execute().await {
            Ok(_) => ("Applied", None),
            Err(UnifiedSdkWriteAttemptError::Denied(d)) => match *d {
                UnifiedPolicyDecision::Deny {
                    reason, audit_id, ..
                } => {
                    assert_eq!(format!("{reason:?}"), "MatchingDeny");
                    ("MatchingDeny", Some(audit_id))
                }
                _ => panic!("invalid denial"),
            },
            Err(UnifiedSdkWriteAttemptError::Unknown)
                if matches!(
                    mode,
                    Schedule::D | Schedule::AShared | Schedule::CHeld | Schedule::CShared
                ) =>
            {
                ("Unknown", None)
            }
            x => panic!("unexpected payment result {x:?}"),
        };
        // End the response lifetime before waiting for another local governance drain.
        (result.0, result.1, attempt.commit_dispatched())
    };
    let mut wait = None;
    let (outcome, audit, dispatched) = match mode {
        Schedule::A | Schedule::AShared => {
            revoke.await;
            pay.await
        }
        Schedule::B => {
            let p = pay.await;
            revoke.await;
            p
        }
        Schedule::CHeld | Schedule::CShared => {
            if mode == Schedule::CHeld {
                fence
                    .begin(
                        batch,
                        Sha256::digest(&body).into(),
                        &[LocalFenceScope::Card {
                            tenant: ctx.identity.tenant_id,
                            card: ctx.identity.user_card_id,
                        }],
                    )
                    .unwrap();
            }
            let (_, p) = tokio::join!(revoke, async {
                wait_pause(&pool).await;
                pay.await
            });
            p
        }
        Schedule::CRevoke => {
            let (_, p, w) = tokio::join!(
                revoke,
                async {
                    wait_pause(&pool).await;
                    pay.await
                },
                wait_lock(&pool)
            );
            wait = Some(w);
            p
        }
        Schedule::CPay => {
            let (p, _, w) = tokio::join!(
                pay,
                async {
                    wait_pause(&pool).await;
                    revoke.await
                },
                wait_lock(&pool)
            );
            wait = Some(w);
            p
        }
        Schedule::D => {
            // Test-only receiver rule: a tied, unsequenced suspension opens a local fence.
            let ordering = order(start, start, None);
            assert_eq!(ordering, "NOT_EVALUABLE");
            if ordering == "NOT_EVALUABLE" {
                fence
                    .begin(
                        batch,
                        Sha256::digest(&body).into(),
                        &[LocalFenceScope::Card {
                            tenant: ctx.identity.tenant_id,
                            card: ctx.identity.user_card_id,
                        }],
                    )
                    .unwrap();
            }
            let p = pay.await;
            assert_eq!(p.0, "Unknown");
            revoke.await;
            p
        }
    };
    let end = clock().await.unwrap();
    assert_eq!(start, end, "not a same-second observation");
    let paid = matches!(mode, Schedule::B | Schedule::CPay);
    let state:(u64,Option<i64>,i64,i64,i64,u64)=sqlx::query_as("SELECT generation,paid_cents,(SELECT COUNT(*) FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?),(SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit WHERE operation_id=?),(SELECT COUNT(*) FROM unified_auth_deny_audit),(SELECT generation FROM unified_auth_rule_set WHERE current_version='v2') FROM unified_rehearsal_sdk_target WHERE target_id=7")
        .bind(req.app_id.as_bytes()).bind(req.operation_id.as_bytes()).bind(req.operation_id.as_bytes()).fetch_one(&pool).await.unwrap();
    let expected = if paid {
        (8, Some(175000), 1, 1, 0, 2)
    } else {
        (7, None, 0, 0, if outcome == "Unknown" { 0 } else { 1 }, 2)
    };
    if let Some(a) = audit {
        let n:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=? AND action_code='pay' AND resource_type='rule_set'").bind(a.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
        assert_eq!(n, 1);
    }
    println!(
        "CASE3B {}",
        json!({"case":format!("{mode:?}"),"commit_dispatched":dispatched,"end_second":end,"body_sha256":hex::encode(Sha256::digest(PAY)),"operation":req.operation_id,"app":req.app_id,"rule":rule,"batch":batch,"deny_audit":audit,"request":req.digest().unwrap(),"intent":write.bundle().write.intent.digest().unwrap(),"v1":hex::encode(hash),"v2":hex::encode(v2),"utc_second":start,"lock_wait":wait,"outcome":outcome,"revision":state.0,"paid_cents":state.1,"ledger":state.2,"business_audits":state.3,"deny_count":state.4,"rule_generation":state.5})
    );
    assert_eq!(dispatched, paid, "commit boundary violation");
    assert_eq!(state, expected);
}
async fn wait_pause(pool: &MySqlPool) {
    timeout(Duration::from_secs(2),async{loop{
        let n:i64=sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB=DATABASE() AND STATE='User sleep'").fetch_one(pool).await.unwrap();
        if n>0{return}
        sleep(Duration::from_millis(3)).await;
    }}).await.expect("first transaction did not pause")
}
async fn wait_lock(pool: &MySqlPool) -> String {
    timeout(Duration::from_secs(2),async{loop{
        if let Some(t)=sqlx::query_scalar("SELECT OBJECT_NAME FROM performance_schema.data_lock_waits w JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID=w.REQUESTING_ENGINE_LOCK_ID WHERE l.OBJECT_SCHEMA=DATABASE() LIMIT 1").fetch_optional(pool).await.unwrap(){return t}
        sleep(Duration::from_millis(3)).await;
    }}).await.expect("no overlapping row lock")
}

// Only comparable references from one trusted source may break a coarse tie.
fn order(status: i64, payment: i64, sequence: Option<(u64, u64)>) -> &'static str {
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
#[test]
fn case_3b_order_controls() {
    assert_eq!(order(1, 1, Some((1, 2))), "STATUS_FIRST");
    assert_eq!(order(1, 1, Some((2, 1))), "PAYMENT_FIRST");
    assert_eq!(order(1, 1, Some((1, 1))), "NOT_EVALUABLE");
    assert_eq!(order(1, 1, None), "NOT_EVALUABLE");
}
