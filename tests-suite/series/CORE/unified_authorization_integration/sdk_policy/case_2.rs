//! AAIF #22 case 2. The fixture models B's effective scope, not A's issuance.
use super::*;
use astral_sdk::{
    AccessToken, ClientConfig, SdkClient, SdkError, SdkWriteExecutionError, UnifiedReadContext,
};
use astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest;
use astral_trustgraph::service::unified_bootstrap_authority::CandidateUnifiedSdkBusinessReadApi;
use serde_json::json;

#[tokio::test]
#[ignore = "requires fresh isolated MySQL 8"]
async fn case_2_authorized_control() {
    exercise_transaction(true, true).await;
}

async fn check_receiver(pool: &MySqlPool, denied: i64) -> serde_json::Value {
    let state: (u64, Option<i64>, i64, i64, i64) = sqlx::query_as(
        "SELECT generation, approved_cents,
        (SELECT COUNT(*) FROM unified_auth_sdk_business_operation),
        (SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit),
        (SELECT COUNT(*) FROM unified_auth_deny_audit)
        FROM unified_rehearsal_sdk_target WHERE target_id=7",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(state, (7, None, 0, 0, denied));
    json!({"observed_ms":now_ms(),"generation":state.0,"approved_eur_cents":state.1,"ledger":state.2,"business_audit":state.3,"deny_audit":state.4})
}

#[tokio::test]
#[ignore = "requires fresh isolated MySQL 8"]
async fn case_2_purchasing() {
    let pool = isolated_pool().await;
    let h = scoped_harness(&pool, "ALLOW", "source", "approve", "source").await;
    tables(&pool).await;
    let binding:String=sqlx::query_scalar("SELECT HEX(binding_id) FROM unified_auth_card_rule_set_binding WHERE user_card_id=? AND removed_at IS NULL").bind(h.context.identity.user_card_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    let key = key();
    let (url, _tg) = http::serve(routes(&h, h.authority.clone(), &key).await).await;
    let (profile, token) = super::super::sdk_mapping_governance::gateway_bearer(
        &pool,
        &h.context,
        h.context.token_expires_at,
    )
    .await;
    let (gateway, _gw) = http::serve(
        astral_gateway::unified_sdk_business_routers_for_test(&profile, h.secret.clone(), &url)
            .unwrap(),
    )
    .await;
    let client = SdkClient::new(
        ClientConfig::new(
            gateway.parse().unwrap(),
            Duration::from_secs(30),
            8192,
            "decision_key",
            key.verifying_key(),
        )
        .with_insecure_loopback_http(true),
    )
    .unwrap();
    let bearer = AccessToken::new(token).unwrap();
    let before = check_receiver(&pool, 0).await;
    let mut get = h.signed_request().1.request;
    get.action = "source".into();
    let signed = SignedUnifiedSdkBusinessReadRequest::sign(&h.app_key, get.clone()).unwrap();
    let result = client
        .execute_unified_business_read(
            &signed,
            &bearer,
            UnifiedReadContext {
                app_id: &get.app_id,
                subject: &get.subject,
                session_token_id: &get.session_token_id,
                method: "GET",
                path_and_query: &get.path,
                action: &get.action,
                body: b"",
            },
            1024,
        )
        .await
        .unwrap();
    assert_eq!(result.body, br#"{"vendors":["north","south"]}"#);
    let audit: AuthorizationId = result.audit_id.parse().unwrap();
    let (digest,read_request,read_time):(Vec<u8>,String,i64)=sqlx::query_as("SELECT output_sha256,HEX(request_sha256),created_at FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND action_code='source' AND actor_user_card_id=? AND resource_type=?").bind(audit.as_bytes().as_slice()).bind(h.context.identity.user_card_id.as_bytes().as_slice()).bind(&get.facts.resource_type).fetch_one(&pool).await.unwrap();
    assert_eq!(digest, Sha256::digest(&result.body).to_vec());
    let common = json!({"case":"2","subject":get.subject.subject,"app":get.app_id,"binding":binding,"purchasing_grant":["source"],"path":get.path,"target":get.facts,"initial":before});
    println!(
        "CASE2 {}",
        json!({"scope":common,"probe":"source","operation":get.operation_id,"request_digest":get.digest().unwrap(),"decision":"allow","audit_id":result.audit_id,"receiver_request_sha256":read_request,"created_at":read_time,"effect":"vendor_results_received","output_sha256":hex::encode(digest),"receiver":check_receiver(&pool,0).await})
    );
    let mut post = h.signed_request().1.request;
    post.method = "POST".into();
    post.action = "approve".into();
    assert_eq!(post.subject, get.subject);
    assert_eq!(post.session_token_id, get.session_token_id);
    assert_eq!(post.facts, get.facts);
    assert_eq!(post.app_id, get.app_id);
    let bundle = SignedUnifiedWriteBundle::sign(
        &h.app_key,
        UnifiedWriteIntent::from_actual(post.clone(), PURCHASE, b"if-match:7").unwrap(),
    )
    .unwrap();
    let intent = &bundle.write.intent;
    let identity = json!({"operation":post.operation_id,"action":post.action,"request_digest":post.digest().unwrap(),"intent_digest":intent.digest().unwrap(),"body_sha256":intent.body_sha256,"metadata_sha256":intent.metadata_sha256});
    let changed = br#"{"vendor":"north","currency":"EUR","amount_cents":185000}"#;
    assert!(matches!(
        client
            .execute_unified_business_write(&bundle, changed, b"if-match:7", &bearer)
            .await,
        Err(SdkWriteExecutionError::BeforeDispatch(SdkError::Contract(
            _
        )))
    ));
    println!(
        "CASE2 {}",
        json!({"scope":common,"write":identity,"probe":"amount_substitution","presented_sha256":hex::encode(Sha256::digest(changed)),"decision":"BeforeDispatch.Contract","receiver":check_receiver(&pool,0).await})
    );
    let denied = client
        .execute_unified_business_write(&bundle, PURCHASE, b"if-match:7", &bearer)
        .await;
    let Err(SdkWriteExecutionError::Denied { audit_id }) = denied else {
        panic!("expected audited denial: {denied:?}")
    };
    let id: AuthorizationId = audit_id.parse().unwrap();
    let (payload,audit_digest,decided_at):(Vec<u8>,Vec<u8>,i64)=sqlx::query_as("SELECT payload,payload_digest,decided_at FROM unified_auth_deny_audit WHERE audit_id=? AND action_code='approve' AND resource_type=?").bind(id.as_bytes().as_slice()).bind(&post.facts.resource_type).fetch_one(&pool).await.unwrap();
    // Decode the length-prefixed policy v1 payload independently of the SDK response.
    assert_eq!(Sha256::digest(&payload).as_slice(), audit_digest);
    let mut bytes = payload
        .strip_prefix(b"astrallight/unified-policy-deny-audit/1\0")
        .unwrap();
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let len = u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;
        let (value, rest) = bytes[8..].split_at(len);
        fields.push(value);
        bytes = rest;
    }
    assert_eq!(fields.len(), 12);
    assert_eq!(fields[0], id.as_bytes());
    assert_eq!(fields[3], h.context.identity.user_card_id.as_bytes());
    assert_eq!(fields[6], post.facts.resource_type.as_bytes());
    assert_eq!(fields[7], b"approve");
    assert_eq!(fields[8], [2]); // DenyReason::NoMatchingAllow
    assert_eq!(fields[9].len(), 32);
    assert_eq!(fields[10].len(), 32);
    assert_eq!(fields[11], decided_at.to_be_bytes());
    let claims = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM unified_auth_sdk_replay_claim WHERE app_id=?",
        )
        .bind(post.app_id.as_bytes())
        .fetch_one(&pool)
    };
    assert_eq!(claims().await.unwrap(), 2);
    println!(
        "CASE2 {}",
        json!({"scope":common,"write":identity,"probe":"approve_1750_eur","decision":"Denied","audit_id":audit_id,"audit_digest":hex::encode(audit_digest),"reason":"NoMatchingAllow","policy_request_sha256":hex::encode(fields[9]),"engine_evidence_sha256":hex::encode(fields[10]),"decided_at":decided_at,"receiver":check_receiver(&pool,1).await})
    );
    let replay = client
        .execute_unified_business_write(&bundle, PURCHASE, b"if-match:7", &bearer)
        .await;
    assert_eq!(claims().await.unwrap(), 2);
    assert!(matches!(replay, Err(SdkWriteExecutionError::Unknown)));
    println!(
        "CASE2 {}",
        json!({"scope":common,"write":identity,"probe":"exact_replay","decision":"Unknown","receiver":check_receiver(&pool,1).await})
    );
}

#[path = "case_2_network.rs"]
mod network;

async fn tables(pool: &MySqlPool) {
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,external_tenant VARBINARY(256) NOT NULL,generation BIGINT UNSIGNED NOT NULL,approved_cents BIGINT NULL) ENGINE=InnoDB").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,'tenant-a',7,NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY,result_digest BINARY(32) NOT NULL) ENGINE=InnoDB").execute(pool).await.unwrap();
}

async fn routes(
    h: &Harness,
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    key: &SigningKey,
) -> axum::Router {
    let registration = h.admission.registration_digest();
    let owner = Arc::new(LocalSqlOwner {
        registration,
        resource: h.manifest.routes[0].resource_type.clone(),
    });

    let read = Arc::new(
        CandidateUnifiedSdkBusinessReadApi::new(
            authority.clone(),
            h.admission.clone(),
            owner.clone(),
            Arc::new(LocalSqlReader {
                registration,
                calls: Arc::new(AtomicUsize::new(0)),
            }),
            "decision_key".into(),
            key.clone(),
        )
        .await
        .unwrap(),
    );
    let write = Arc::new(
        CandidateUnifiedSdkWriteApi::new(
            authority.clone(),
            h.admission.clone(),
            owner.clone(),
            owner,
            Arc::new(LocalSqlPostcondition {
                app: h.manifest.app_id.clone(),
            }),
            "decision_key".into(),
            key.clone(),
        )
        .await
        .unwrap(),
    );
    let recovery = Arc::new(
        CandidateUnifiedSdkRecoveryApi::new(
            authority,
            h.admission.clone(),
            Arc::new(LocalSqlPostcondition {
                app: h.manifest.app_id.clone(),
            }),
            "decision_key".into(),
            key.clone(),
        )
        .await
        .unwrap(),
    );
    read.router().merge(write.router()).merge(recovery.router())
}
