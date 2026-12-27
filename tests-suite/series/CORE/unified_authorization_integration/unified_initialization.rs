//! Fresh-schema bootstrap, lost COMMIT response, login and real HTTP decision.

use std::sync::Arc;

use astral_common::unified_gateway::{
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
    UNIFIED_SELF_CONTEXT_PATH, UNIFIED_SELF_CONTEXT_RESOURCE, UNIFIED_USER_CARD_ISSUANCE_PATH,
    UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_initialization::{
        apply_unified_initialization, reconcile_unified_initialization, UnifiedInitialError,
        UnifiedInitialPlan, UnifiedInitialResource, UnifiedInitialSpec,
    },
    unified_snapshot::UnifiedSnapshotLimits,
    UnifiedDatabaseAuthority,
};
use astral_gateway::{
    unified_governance::UnifiedGovernanceGateway, unified_login::UnifiedLoginGateway,
    unified_self_read::UnifiedSelfReadGateway,
};
use astral_identity::{auth::unified::UnifiedLoginService, unified_login_http::UnifiedLoginHttp};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

use super::*;

#[path = "unified_initialization/session_node.rs"]
mod session_node;

#[cfg(unix)]
#[path = "unified_initialization/process_runtime.rs"]
mod process_runtime;

fn initial_spec(now: i64, password: &str) -> UnifiedInitialSpec {
    UnifiedInitialSpec {
        operation_id: id(), admin_user_id: id(), admin_identity_card_id: id(), admin_user_card_id: id(),
        tenant_id: id(), confirmer_user_id: id(), confirmer_identity_card_id: id(), credential_id: id(),
        login_name: format!("bootstrap-{}", Uuid::new_v4().simple()),
        password_hash: astral_identity::auth::hash_password(password).unwrap(),
        rule_set_id: id(), binding_id: id(), binding_confirmation_id: id(), change_confirmation_id: id(),
        rule_version: "v1".into(),
        rule_content: r#"{"rules":[{"ruleId":"profile","resource":"user_profile","action":"read","effect":"ALLOW","ownerScope":"all"},{"ruleId":"publish","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"},{"ruleId":"issue","resource":"user_card","action":"create","effect":"ALLOW","ownerScope":"all"},{"ruleId":"bind","resource":"binding","action":"create","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm-bind","resource":"binding","action":"confirm","effect":"ALLOW","ownerScope":"all"}]}"#.into(),
        binding_owner_scope: OwnerScope::AllUsers, binding_tenant_scope: TenantScope::SelfTenant,
        confirmed_at: now, evidence_reference: "isolated-review".into(),
        resources: vec![
            UnifiedInitialResource { resource: "user_profile".into(), actions: vec!["read".into()] },
            UnifiedInitialResource { resource: "binding".into(), actions: vec!["create".into(), "confirm".into(), "remove".into(), "revoke-confirmation".into(),"create-overlay-only".into()] },
            UnifiedInitialResource { resource: "rule_set".into(), actions: vec!["version-publish".into(), "retire".into(),"confirm-change".into(), "create".into(), "read".into()] },
            UnifiedInitialResource { resource: "user_card".into(), actions: vec!["create".into(), "read".into(),"enable".into(),"disable".into()] },
        ],
    }
}

fn token_profile(kid: &str, audience: &str, expiry_seconds: i64) -> JwtTokenProfile {
    JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: kid.into(),
        issuer: "identity".into(),
        audience: audience.into(),
        expiry_seconds,
        ..Default::default()
    }
}

/// Drive a real creation handler through a DB proxy that drops the successful
/// COMMIT response. The caller must independently reconcile the same operation.
async fn lose_creation_commit_response(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &UnifiedInitialPlan,
    access_profile: &JwtTokenProfile,
    access: &str,
    path: &'static str,
    body: &serde_json::Value,
) {
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (proxy_address, fault_proxy) = super::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(proxy_address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fault_policy = Arc::new(
        UnifiedBootstrapSelfAuthority::new(
            proxy_pool,
            UnifiedBootstrapAuthorityConfig {
                database: authority.clone(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    UNIFIED_SELF_CONTEXT_PATH.into(),
                    UNIFIED_SELF_CONTEXT_RESOURCE.into(),
                    "read".into(),
                )
                .unwrap(),
                registry_generation: NonZeroU64::MIN,
                registry_hash: plan.registry_hash(),
                anchors: plan.anchors().to_vec(),
                limits: UnifiedSnapshotLimits {
                    max_bindings: 8,
                    max_scopes: 8,
                    max_revisions: 8,
                    max_events: 8,
                    max_batches: 8,
                    max_batch_items: 16,
                    timeout: CAPTURE_DEADLINE,
                },
                max_gateway_skew_ms: 60_000,
            },
        )
        .unwrap(),
    );
    let fault_router = match path {
        UNIFIED_USER_CARD_ISSUANCE_PATH => fault_policy.card_issuance_router(),
        UNIFIED_RULE_SET_CREATION_PATH => fault_policy.rule_set_creation_router(),
        _ => panic!("unsupported creation path"),
    };
    let fault_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let fault_address = fault_listener.local_addr().unwrap();
    let (fault_stop, fault_stopped) = tokio::sync::oneshot::channel::<()>();
    let fault_task = tokio::spawn(async move {
        axum::serve(fault_listener, fault_router)
            .with_graceful_shutdown(async {
                let _ = fault_stopped.await;
            })
            .await
            .unwrap();
    });
    let gateway = Arc::new(
        UnifiedGovernanceGateway::new(
            access_profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{fault_address}"))
                .unwrap(),
        )
        .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (gateway_stop, gateway_stopped) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(listener, gateway.router())
            .with_graceful_shutdown(async {
                let _ = gateway_stopped.await;
            })
            .await
            .unwrap();
    });
    let unknown = reqwest::Client::new()
        .post(format!("http://{address}{path}"))
        .bearer_auth(access)
        .json(body)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        unknown.headers().get("x-operation-id").unwrap(),
        body["operationId"].as_str().unwrap()
    );
    assert!(tokio::time::timeout(CAPTURE_DEADLINE, fault_proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    gateway_stop.send(()).unwrap();
    gateway_task.await.unwrap();
    fault_stop.send(()).unwrap();
    fault_task.await.unwrap();
}

#[tokio::test]
#[ignore = "requires an explicitly guarded, empty, disposable MySQL 8 schema"]
async fn initial_plan_accepts_additional_empty_unified_tables() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let plan =
        UnifiedInitialPlan::prepare(authority, initial_spec(now, &Uuid::new_v4().to_string()))
            .unwrap();
    sqlx::query("CREATE TABLE unified_auth_rehearsal_extra (id INT PRIMARY KEY) ENGINE=InnoDB")
        .execute(&pool)
        .await
        .unwrap();

    let receipt =
        apply_unified_initialization(&pool, &plan, &plan.digest(), Duration::from_secs(100))
            .await
            .expect("an additional empty unified schema table is compatible");
    assert_eq!(receipt.plan_digest(), plan.digest());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_atomic_scope_head")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    let anchor = plan.anchors()[0].boundary();
    sqlx::query("UPDATE unified_auth_atomic_scope_head SET commitment_hash=? WHERE tenant_id=? AND aggregate_id=?")
        .bind([91u8; 32].as_slice())
        .bind(anchor.scope.tenant_id.as_bytes().as_slice())
        .bind(anchor.scope.aggregate_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    assert!(matches!(
        reconcile_unified_initialization(&pool, &plan, &plan.digest(), Duration::from_secs(100))
            .await,
        Err(UnifiedInitialError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires an explicitly guarded, empty, disposable MySQL 8 schema"]
async fn initial_plan_checks_empty_schema_rolls_back_and_serializes_races() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let spec = initial_spec(now, &Uuid::new_v4().to_string());
    let plan = UnifiedInitialPlan::prepare(authority.clone(), spec.clone()).unwrap();
    let timeout = Duration::from_secs(100);
    let digest = plan.digest();

    // A different writer or an authorization timestamp in the future cannot
    // initialize this database, even if the caller supplied the same facts.
    let wrong_authority =
        UnifiedDatabaseAuthority::new(id(), authority.database_name().into()).unwrap();
    let wrong_plan = UnifiedInitialPlan::prepare(wrong_authority, spec.clone()).unwrap();
    assert!(matches!(
        apply_unified_initialization(&pool, &wrong_plan, &wrong_plan.digest(), timeout).await,
        Err(UnifiedInitialError::Unknown)
    ));
    let mut future = spec.clone();
    future.confirmed_at += 300;
    let future_plan = UnifiedInitialPlan::prepare(authority.clone(), future).unwrap();
    assert!(matches!(
        apply_unified_initialization(&pool, &future_plan, &future_plan.digest(), timeout).await,
        Err(UnifiedInitialError::Conflict)
    ));

    // Existing unified tables with source rows must still block first-time
    // initialization, regardless of whether the schema contains new tables.
    let stray_user = id();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(stray_user.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        apply_unified_initialization(&pool, &plan, &digest, timeout).await,
        Err(UnifiedInitialError::Conflict)
    ));
    sqlx::query("DELETE FROM memory_user WHERE user_id=?")
        .bind(stray_user.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    // Inject a deterministic SQL failure after earlier source rows were
    // inserted. None of them, nor either publication anchor, may commit.
    sqlx::raw_sql("CREATE TRIGGER unified_auth_rehearsal_fail BEFORE INSERT ON memory_rule_set FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='rehearsal failure'")
        .execute(&pool).await.unwrap();
    assert!(matches!(
        apply_unified_initialization(&pool, &plan, &digest, timeout).await,
        Err(UnifiedInitialError::Unknown)
    ));
    sqlx::raw_sql("DROP TRIGGER unified_auth_rehearsal_fail")
        .execute(&pool)
        .await
        .unwrap();
    let counts: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user), (SELECT COUNT(*) FROM memory_user_card), (SELECT COUNT(*) FROM unified_auth_resource), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap), (SELECT COUNT(*) FROM unified_auth_atomic_scope_head)"
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (0, 0, 0, 0, 0));

    // Competing first-time calls serialize on the database-scoped advisory
    // lock and reconcile the same initialization, not replay source inserts.
    let (left, right) = tokio::join!(
        apply_unified_initialization(&pool, &plan, &digest, timeout),
        apply_unified_initialization(&pool, &plan, &digest, timeout),
    );
    assert_eq!(left.unwrap().plan_digest(), digest);
    assert_eq!(right.unwrap().plan_digest(), digest);
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap), (SELECT COUNT(*) FROM unified_auth_atomic_scope_head)"
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (2, 2, 2));

    // A changed source confirmation is not proof of the original plan.
    let original_scope: Vec<u8> = sqlx::query_scalar(
        "SELECT scope_bytes FROM memory_binding_confirmation WHERE confirmation_id=?",
    )
    .bind(spec.binding_confirmation_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE memory_binding_confirmation SET scope_bytes=? WHERE confirmation_id=?")
        .bind(b"different-scope".as_slice())
        .bind(spec.binding_confirmation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile_unified_initialization(&pool, &plan, &digest, timeout).await,
        Err(UnifiedInitialError::Unknown)
    ));
    sqlx::query("UPDATE memory_binding_confirmation SET scope_bytes=? WHERE confirmation_id=?")
        .bind(&original_scope)
        .bind(spec.binding_confirmation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        reconcile_unified_initialization(&pool, &plan, &digest, timeout)
            .await
            .unwrap()
            .plan_digest(),
        digest
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an explicitly guarded, empty, run-owned MySQL 8 schema"]
async fn initial_plan_recovers_lost_commit_and_authorizes_real_login() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut spec = initial_spec(now, &password);
    let mut initial_rules: serde_json::Value = serde_json::from_str(&spec.rule_content).unwrap();
    initial_rules["rules"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "ruleId": "create-rule-set", "resource": "rule_set", "action": "create",
            "effect": "ALLOW", "ownerScope": "all"
        }));
    initial_rules["rules"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "ruleId": "read-rule-set", "resource": "rule_set", "action": "read",
            "effect": "ALLOW", "ownerScope": "all"
        }));
    spec.rule_content = initial_rules.to_string();
    let plan = UnifiedInitialPlan::prepare(authority.clone(), spec.clone()).unwrap();
    let digest = plan.digest();
    let preview = serde_json::to_string(&plan.preview()).unwrap();
    assert!(!preview.contains(&spec.password_hash));
    assert!(matches!(
        apply_unified_initialization(&pool, &plan, &[17; 32], Duration::from_secs(100)).await,
        Err(UnifiedInitialError::Conflict)
    ));
    assert!(matches!(
        reconcile_unified_initialization(&pool, &plan, &digest, Duration::from_secs(100)).await,
        Err(UnifiedInitialError::Unknown)
    ));

    // The DB confirms COMMIT, but the client never receives that response.
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = super::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let result =
        apply_unified_initialization(&proxy_pool, &plan, &digest, Duration::from_secs(100)).await;
    let proxy_result = tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap();
    let label = match &result {
        Ok(_) => "unexpected success",
        Err(error) => match error {
            UnifiedInitialError::Invalid => "invalid",
            UnifiedInitialError::Conflict => "conflict",
            UnifiedInitialError::Unknown => "unknown",
        },
    };
    assert!(
        matches!(proxy_result, Ok(true)),
        "commit proxy={proxy_result:?}, initializer={label}"
    );
    assert!(matches!(result, Err(UnifiedInitialError::Unknown)));
    let receipt = reconcile_unified_initialization(&pool, &plan, &digest, Duration::from_secs(100))
        .await
        .unwrap();
    assert_eq!(receipt.operation_id(), spec.operation_id);
    assert_eq!(receipt.plan_digest(), digest);
    let (a, b) = tokio::join!(
        apply_unified_initialization(&pool, &plan, &digest, Duration::from_secs(100)),
        apply_unified_initialization(&pool, &plan, &digest, Duration::from_secs(100)),
    );
    assert_eq!(a.unwrap().plan_digest(), digest);
    assert_eq!(b.unwrap().plan_digest(), digest);
    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user), (SELECT COUNT(*) FROM memory_user_card), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap), (SELECT COUNT(*) FROM unified_auth_atomic_scope_head)"
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (2, 1, 2, 2));
    let mut changed = spec.clone();
    changed.evidence_reference = "different-review".into();
    let changed_plan = UnifiedInitialPlan::prepare(authority.clone(), changed).unwrap();
    assert!(matches!(
        apply_unified_initialization(
            &pool,
            &changed_plan,
            &changed_plan.digest(),
            Duration::from_secs(100)
        )
        .await,
        Err(UnifiedInitialError::Conflict)
    ));

    let access_profile = token_profile("bootstrap-access", "gateway", 1200);
    let LoginFixture {
        participant,
        login_gateway,
        identity_stop,
        identity_task,
    } = login_fixture(&pool, &authority, &plan, &access_profile).await;
    let policy = Arc::new(test_policy(&pool, &authority, &plan));
    let policy_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let policy_address = policy_listener.local_addr().unwrap();
    let (policy_stop, policy_stopped) = tokio::sync::oneshot::channel::<()>();
    let policy_router = policy
        .clone()
        .self_read_router()
        .merge(policy.clone().governance_router())
        .merge(policy.clone().card_issuance_router())
        .merge(policy.clone().rule_set_creation_router())
        .merge(policy.clone().rule_set_read_router());
    let policy_task = tokio::spawn(async move {
        axum::serve(policy_listener, policy_router)
            .with_graceful_shutdown(async {
                let _ = policy_stopped.await;
            })
            .await
            .unwrap();
    });
    let read_gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &access_profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{policy_address}"))
                .unwrap(),
            UNIFIED_SELF_CONTEXT_PATH.into(),
        )
        .unwrap(),
    );
    let governance_gateway = Arc::new(
        UnifiedGovernanceGateway::new(
            &access_profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{policy_address}"))
                .unwrap(),
        )
        .unwrap(),
    );
    let gateway_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let gateway_address = gateway_listener.local_addr().unwrap();
    let (gateway_stop, gateway_stopped) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            gateway_listener,
            login_gateway
                .router()
                .merge(read_gateway.router())
                .merge(governance_gateway.router()),
        )
        .with_graceful_shutdown(async {
            let _ = gateway_stopped.await;
        })
        .await
        .unwrap();
    });
    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{gateway_address}/api/v1/auth/sessions"))
        .json(
            &serde_json::json!({"operationId": id(), "loginName": spec.login_name,
            "password": password, "userCardId": spec.admin_user_card_id}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let issued: serde_json::Value = response.json().await.unwrap();
    let access = issued["accessToken"].as_str().unwrap();
    let response = client
        .get(format!(
            "http://{gateway_address}{UNIFIED_SELF_CONTEXT_PATH}"
        ))
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["userId"], spec.admin_user_id.to_string());
    assert_eq!(body["userCardId"], spec.admin_user_card_id.to_string());

    // Create a confirmed, unbound rule set through the exact canonical
    // Gateway path. Creation alone must not bind it to anyone.
    let created_set = id();
    let set_operation = id();
    let initial_rules = r#"{"rules":[{"ruleId":"initial","resource":"user_profile","action":"read","effect":"ALLOW","ownerScope":"all"}]}"#;
    let creation_confirmation = id();
    let set_body = serde_json::json!({"schemaVersion": 1, "operationId": set_operation,
        "ruleSetId": created_set,"version":"1","content":initial_rules,"changeConfirmationId":creation_confirmation,"affectedScope":"tenant"});
    let set_url = format!("http://{gateway_address}{UNIFIED_RULE_SET_CREATION_PATH}");
    let set_reconcile_url =
        format!("http://{gateway_address}{UNIFIED_RULE_SET_CREATION_RECONCILE_PATH}");
    assert_eq!(
        client
            .post(&set_reconcile_url)
            .bearer_auth(access)
            .json(&set_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let absent_set: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_rule_set WHERE rule_set_id=?), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?)"
    ).bind(created_set.as_bytes().as_slice()).bind(set_operation.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(absent_set, (0, 0));
    lose_creation_commit_response(
        &pool,
        &authority,
        &plan,
        &access_profile,
        access,
        UNIFIED_RULE_SET_CREATION_PATH,
        &set_body,
    )
    .await;
    let reconciled_set = client
        .post(&set_reconcile_url)
        .bearer_auth(access)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reconciled_set.status(), reqwest::StatusCode::OK);
    let reconciled_set_receipt: serde_json::Value = reconciled_set.json().await.unwrap();
    let altered_set = serde_json::to_string_pretty(&set_body).unwrap();
    assert_eq!(
        client
            .post(&set_reconcile_url)
            .bearer_auth(access)
            .header("content-type", "application/json")
            .body(altered_set)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let created = client
        .post(&set_url)
        .bearer_auth(access)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);
    let set_receipt: serde_json::Value = created.json().await.unwrap();
    assert_eq!(set_receipt, reconciled_set_receipt);
    assert_eq!(set_receipt["operationId"], set_operation.to_string());
    assert_eq!(set_receipt["ruleSetId"], created_set.to_string());
    assert_eq!(set_receipt["initialVersion"], "1");
    assert_eq!(set_receipt["initialState"], "CONFIRMED");
    let detail_url = format!("http://{gateway_address}/main/api/v1/rule-sets/{created_set}");
    assert_eq!(
        client.get(&detail_url).send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let detail = client
        .get(&detail_url)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(detail.status(), reqwest::StatusCode::OK);
    let detail: serde_json::Value = detail.json().await.unwrap();
    assert_eq!(detail["ruleSetId"], created_set.to_string());
    assert_eq!(detail["tenantId"], spec.tenant_id.to_string());
    assert_eq!(detail["generation"], 1);
    assert_eq!(detail["version"], "1");
    assert_eq!(detail["content"], initial_rules);
    assert_eq!(
        set_receipt["changeConfirmationId"],
        creation_confirmation.to_string()
    );
    assert_eq!(detail["hash"], set_receipt["initialHash"]);
    assert_eq!(
        client.get(&set_url).send().await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let collection = client
        .get(&set_url)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(collection.status(), reqwest::StatusCode::OK);
    let collection: serde_json::Value = collection.json().await.unwrap();
    let ids: std::collections::BTreeSet<_> = collection["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["ruleSetId"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        ids,
        [spec.rule_set_id.to_string(), created_set.to_string()]
            .into_iter()
            .collect()
    );
    assert!(collection["nextAfter"].is_null());
    let cursor = ids.first().unwrap();
    let next = client
        .get(format!("{set_url}?after={cursor}"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(next.status(), reqwest::StatusCode::OK);
    let next: serde_json::Value = next.json().await.unwrap();
    assert_eq!(next["items"].as_array().unwrap().len(), 1);
    assert_eq!(next["items"][0]["ruleSetId"], *ids.last().unwrap());
    assert!(next["nextAfter"].is_null());
    assert_eq!(
        client
            .get(format!("{set_url}?after={cursor}&tenant=other"))
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .get(format!("{detail_url}?extra=1"))
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    // A client cannot select a different tenant, even when an object with the
    // requested ID exists there. No unpublished or missing object is exposed.
    let other_tenant = id();
    let other_set = id();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(other_tenant.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(other_set.as_bytes().as_slice()).bind(other_tenant.as_bytes().as_slice())
        .bind(b"1".as_slice()).execute(&pool).await.unwrap();
    let collection = client
        .get(&set_url)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(collection.status(), reqwest::StatusCode::OK);
    let collection: serde_json::Value = collection.json().await.unwrap();
    assert_eq!(collection["items"].as_array().unwrap().len(), 2);
    assert!(collection["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["tenantId"] == spec.tenant_id.to_string()));
    let unpublished = id();
    sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(unpublished.as_bytes().as_slice()).bind(spec.tenant_id.as_bytes().as_slice())
        .bind(b"1".as_slice()).execute(&pool).await.unwrap();
    assert_eq!(
        client
            .get(&set_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("DELETE FROM memory_rule_set WHERE rule_set_id=?")
        .bind(unpublished.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    for other in [other_set, id()] {
        assert_eq!(
            client
                .get(format!(
                    "http://{gateway_address}/main/api/v1/rule-sets/{other}"
                ))
                .bearer_auth(access)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let (content, confirmations, bindings): (Vec<u8>, i64, i64) = sqlx::query_as(
        "SELECT v.content_bytes, (SELECT COUNT(*) FROM memory_rule_set_change_confirmation c WHERE c.rule_set_id=v.rule_set_id), (SELECT COUNT(*) FROM memory_card_rule_set_binding b WHERE b.rule_set_id=v.rule_set_id) FROM memory_rule_set_version v WHERE v.rule_set_id=? AND v.version_bytes=X'31'"
    ).bind(created_set.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(content, initial_rules.as_bytes());
    assert_eq!((confirmations, bindings), (1, 0));
    let replay = client
        .post(&set_url)
        .bearer_auth(access)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        replay.json::<serde_json::Value>().await.unwrap(),
        set_receipt
    );
    let changed_encoding = serde_json::to_string_pretty(&set_body).unwrap();
    assert_eq!(
        client
            .post(&set_url)
            .bearer_auth(access)
            .header("content-type", "application/json")
            .body(changed_encoding)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let invalid = serde_json::json!({"schemaVersion": 1, "operationId": id(),
        "ruleSetId": id(), "content": "unexpected"});
    assert_eq!(
        client
            .post(&set_url)
            .bearer_auth(access)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );

    // Issue a new, empty card through the actual Gateway and TrustGraph path.
    let issued_card = id();
    let issuance_operation = id();
    let issuance_body = serde_json::json!({
        "schemaVersion": 1, "operationId": issuance_operation,
        "beneficiaryUserId": spec.confirmer_user_id, "userCardId": issued_card,
    });
    let issuance_url = format!("http://{gateway_address}{UNIFIED_USER_CARD_ISSUANCE_PATH}");
    let issuance_reconcile_url =
        format!("http://{gateway_address}{UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH}");
    assert_eq!(
        client
            .post(&issuance_url)
            .json(&issuance_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    // A reconciliation request cannot create a card even with valid authority.
    assert_eq!(
        client
            .post(&issuance_reconcile_url)
            .bearer_auth(access)
            .json(&issuance_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let absent: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user_card WHERE user_card_id=?), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?)"
    ).bind(issued_card.as_bytes().as_slice()).bind(issuance_operation.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(absent, (0, 0));
    // A fresh service must reconcile the same committed operation.
    lose_creation_commit_response(
        &pool,
        &authority,
        &plan,
        &access_profile,
        access,
        UNIFIED_USER_CARD_ISSUANCE_PATH,
        &issuance_body,
    )
    .await;

    let reconciled = client
        .post(&issuance_reconcile_url)
        .bearer_auth(access)
        .json(&issuance_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reconciled.status(), reqwest::StatusCode::OK);
    let reconciled_receipt: serde_json::Value = reconciled.json().await.unwrap();
    assert_eq!(
        reconciled_receipt["operationId"],
        issuance_operation.to_string()
    );
    assert_eq!(reconciled_receipt["userCardId"], issued_card.to_string());
    let altered = serde_json::to_string_pretty(&issuance_body).unwrap();
    assert_eq!(
        client
            .post(&issuance_reconcile_url)
            .bearer_auth(access)
            .header("content-type", "application/json")
            .body(altered)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let response = client
        .post(&issuance_url)
        .bearer_auth(access)
        .json(&issuance_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let card_receipt: serde_json::Value = response.json().await.unwrap();
    assert_eq!(card_receipt, reconciled_receipt);
    assert_eq!(card_receipt["operationId"], issuance_operation.to_string());
    assert_eq!(card_receipt["userCardId"], issued_card.to_string());
    assert_eq!(card_receipt["initialState"], "UNBOUND");
    let another_card = id();
    let another_body = serde_json::json!({"schemaVersion": 1, "operationId": id(),
        "beneficiaryUserId": spec.confirmer_user_id, "userCardId": another_card});
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(access)
            .json(&another_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CREATED
    );
    let (card_count, binding_count, genesis_count): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user_card WHERE user_card_id=?), (SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE user_card_id=?), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?)"
    ).bind(issued_card.as_bytes().as_slice()).bind(issued_card.as_bytes().as_slice())
        .bind(issuance_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!((card_count, binding_count, genesis_count), (1, 0, 1));
    let replay = client
        .post(&issuance_url)
        .bearer_auth(access)
        .json(&issuance_body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        replay.json::<serde_json::Value>().await.unwrap(),
        card_receipt
    );
    let different_bytes = serde_json::to_string_pretty(&issuance_body).unwrap();
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(access)
            .header("content-type", "application/json")
            .body(different_bytes)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let conflicting_body = serde_json::json!({"schemaVersion": 1, "operationId": id(),
        "beneficiaryUserId": spec.confirmer_user_id, "userCardId": issued_card});
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(access)
            .json(&conflicting_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let missing_card = id();
    let missing_operation = id();
    let missing_body = serde_json::json!({"schemaVersion": 1, "operationId": missing_operation,
        "beneficiaryUserId": id(), "userCardId": missing_card});
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(access)
            .json(&missing_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let missing_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_user_card WHERE user_card_id=?")
            .bind(missing_card.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(missing_count, 0);

    // A failure after the source insert must roll back the card and bootstrap.
    let failed_card = id();
    let failed_operation = id();
    let failed_body = serde_json::json!({"schemaVersion": 1, "operationId": failed_operation,
        "beneficiaryUserId": spec.confirmer_user_id, "userCardId": failed_card});
    let failed_set = id();
    let failed_set_operation = id();
    let failed_set_body = serde_json::json!({"schemaVersion": 1, "operationId": failed_set_operation,
        "ruleSetId": failed_set,"version":"1","content":initial_rules,"changeConfirmationId":id(),"affectedScope":"tenant"});
    sqlx::raw_sql("CREATE TRIGGER unified_auth_rehearsal_card_failure BEFORE INSERT ON unified_auth_atomic_scope_head FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='rehearsal failure'")
        .execute(&pool).await.unwrap();
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(access)
            .json(&failed_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        client
            .post(&set_url)
            .bearer_auth(access)
            .json(&failed_set_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::raw_sql("DROP TRIGGER unified_auth_rehearsal_card_failure")
        .execute(&pool)
        .await
        .unwrap();
    let (failed_cards, failed_bootstraps): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_user_card WHERE user_card_id=?), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?)"
    ).bind(failed_card.as_bytes().as_slice()).bind(failed_operation.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!((failed_cards, failed_bootstraps), (0, 0));
    let (failed_sets, failed_versions, failed_set_bootstraps): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM memory_rule_set WHERE rule_set_id=?), (SELECT COUNT(*) FROM memory_rule_set_version WHERE rule_set_id=?), (SELECT COUNT(*) FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?)"
    ).bind(failed_set.as_bytes().as_slice()).bind(failed_set.as_bytes().as_slice())
        .bind(failed_set_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(
        (failed_sets, failed_versions, failed_set_bootstraps),
        (0, 0, 0)
    );

    // The new card has no implicit permissions. A test-only credential lets
    // the existing Identity login exercise the actual denial and audit path.
    let beneficiary_password = Uuid::new_v4().to_string();
    let beneficiary_login = format!("beneficiary-{}", Uuid::new_v4().simple());
    let verifier = astral_identity::auth::hash_password(&beneficiary_password).unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(id().as_bytes().as_slice()).bind(spec.confirmer_user_id.as_bytes().as_slice())
        .bind(beneficiary_login.as_bytes()).bind(verifier.as_bytes()).execute(&pool).await.unwrap();
    let response = client
        .post(format!("http://{gateway_address}/api/v1/auth/sessions"))
        .json(
            &serde_json::json!({"operationId": id(), "loginName": beneficiary_login,
            "password": beneficiary_password, "userCardId": issued_card}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let beneficiary_tokens: serde_json::Value = response.json().await.unwrap();
    let beneficiary_access = beneficiary_tokens["accessToken"].as_str().unwrap();
    assert_ne!(
        client
            .post(&set_reconcile_url)
            .bearer_auth(beneficiary_access)
            .json(&set_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_ne!(
        client
            .post(&issuance_reconcile_url)
            .bearer_auth(beneficiary_access)
            .json(&issuance_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let denied_issuance = serde_json::json!({"schemaVersion": 1, "operationId": id(),
        "beneficiaryUserId": spec.admin_user_id, "userCardId": id()});
    assert_eq!(
        client
            .post(&issuance_url)
            .bearer_auth(beneficiary_access)
            .json(&denied_issuance)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let denied_set = serde_json::json!({"schemaVersion": 1, "operationId": id(), "ruleSetId": id(),"version":"1","content":initial_rules,"changeConfirmationId":id(),"affectedScope":"tenant"});
    assert_eq!(
        client
            .post(&set_url)
            .bearer_auth(beneficiary_access)
            .json(&denied_set)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    // A denial cannot become 403 when its durable audit insert fails. The
    // 503 retains the audit identity for controlled reconciliation.
    sqlx::raw_sql("CREATE TRIGGER unified_auth_rehearsal_deny_failure BEFORE INSERT ON unified_auth_deny_audit FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='rehearsal audit failure'")
        .execute(&pool).await.unwrap();
    let unknown_audit = client
        .get(&detail_url)
        .bearer_auth(beneficiary_access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_audit.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(unknown_audit
        .headers()
        .get("x-authorization-audit-id")
        .is_some());
    let unknown_collection_audit = client
        .get(&set_url)
        .bearer_auth(beneficiary_access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        unknown_collection_audit.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(unknown_collection_audit
        .headers()
        .get("x-authorization-audit-id")
        .is_some());
    sqlx::raw_sql("DROP TRIGGER unified_auth_rehearsal_deny_failure")
        .execute(&pool)
        .await
        .unwrap();
    let denied_read = client
        .get(&detail_url)
        .bearer_auth(beneficiary_access)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_read.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(denied_read
        .headers()
        .get("x-authorization-audit-id")
        .is_some());
    let denied_collection = client
        .get(&set_url)
        .bearer_auth(beneficiary_access)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_collection.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(denied_collection
        .headers()
        .get("x-authorization-audit-id")
        .is_some());
    let deny_count_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    // Both historical receipt lookups and both new creations were denied,
    // followed by the detail and collection reads. Failed audit writes add no rows.
    assert_eq!(deny_count_before, 6);
    let denials: Vec<(String,String,i64)> = sqlx::query_as(
        "SELECT CAST(resource_type AS CHAR), CAST(action_code AS CHAR), CAST(COUNT(*) AS SIGNED) FROM unified_auth_deny_audit WHERE tenant_id=? GROUP BY resource_type,action_code ORDER BY resource_type,action_code"
    ).bind(spec.tenant_id.as_bytes().as_slice()).fetch_all(&pool).await.unwrap();
    assert_eq!(
        denials,
        vec![
            ("rule_set".into(), "create".into(), 2),
            ("rule_set".into(), "read".into(), 2),
            ("user_card".into(), "create".into(), 2)
        ]
    );

    // Publish a successor to the confirmed genesis before binding that version.
    let set_content = r#"{"rules":[{"ruleId":"profile","resource":"user_profile","action":"read","effect":"ALLOW","ownerScope":"all"},{"ruleId":"create-card","resource":"user_card","action":"create","effect":"ALLOW","ownerScope":"all"}]}"#;
    let version_body = serde_json::json!({
        "schemaVersion": 1, "batchId": id(), "targetTenantId": spec.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": created_set, "generation": 1,
                "currentVersion": "1", "currentHash": set_receipt["initialHash"]},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": created_set,
                "version": "2", "content": set_content,
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant"}}
        }]
    });
    assert_eq!(
        client
            .post(format!(
                "http://{gateway_address}{UNIFIED_GOVERNANCE_BATCH_PATH}"
            ))
            .bearer_auth(access)
            .json(&version_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::ACCEPTED
    );
    let reconcile_url = format!("http://{gateway_address}{UNIFIED_GOVERNANCE_RECONCILE_PATH}");
    assert_eq!(
        client
            .post(&reconcile_url)
            .bearer_auth(access)
            .json(&version_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .post(&set_url)
            .bearer_auth(access)
            .json(&set_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CREATED
    );
    assert_eq!(
        client
            .get(&detail_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='RULE_SET_VERSION_CHANGED' AND aggregate_id=?")
                .bind(spec.tenant_id.as_bytes().as_slice()).bind(created_set.as_bytes().as_slice())
                .fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);

    let publication = client
        .post(&reconcile_url)
        .bearer_auth(access)
        .json(&version_body)
        .send()
        .await
        .unwrap();
    assert_eq!(publication.status(), reqwest::StatusCode::OK);
    let publication: serde_json::Value = publication.json().await.unwrap();
    // This loopback router has no distributed membership. Its ledger
    // receipt must not claim application by any remote member.
    assert_eq!(publication["state"], "COMMITTED");
    assert_eq!(publication["batchId"], version_body["batchId"]);
    assert_ne!(
        client
            .post(&reconcile_url)
            .bearer_auth(beneficiary_access)
            .json(&version_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let mut replaced_event = version_body.clone();
    replaced_event["changes"][0]["messageId"] = serde_json::to_value(id()).unwrap();
    assert_ne!(
        client
            .post(&reconcile_url)
            .bearer_auth(access)
            .json(&replaced_event)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let detail = client
        .get(&detail_url)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(detail.status(), reqwest::StatusCode::OK);
    let detail: serde_json::Value = detail.json().await.unwrap();
    assert_eq!(detail["generation"], 2);
    assert_eq!(detail["version"], "2");
    assert_eq!(detail["content"], set_content);
    let set_hash = rule_set_version_digest(
        b"2",
        set_content.as_bytes(),
        detail["timestamp"].as_str().unwrap().as_bytes(),
    );
    assert_eq!(detail["hash"], hex::encode(set_hash));
    let replay = client
        .post(&set_url)
        .bearer_auth(access)
        .json(&set_body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        replay.json::<serde_json::Value>().await.unwrap(),
        set_receipt
    );

    // Bind the governed dynamic rule set to the actually issued card.
    let grant_batch = id();
    let grant_body = serde_json::json!({"schemaVersion": 1, "batchId": grant_batch,
    "targetTenantId": spec.tenant_id, "changes": [{"operationId": id(), "messageId": id(),
    "expectedRuleSet": {"ruleSetId": created_set, "generation": 2,
        "currentVersion": "2", "currentHash": hex::encode(set_hash)},
    "expectedBindingSet": {"userCardId": issued_card, "generation": 1},
    "action": {"kind": "BIND_RULE_SET", "beneficiaryUserId": spec.confirmer_user_id,
        "binding": {"bindingId": id(), "userCardId": issued_card, "ruleSetId": created_set,
            "layer": "BASE", "validity": null, "ownerScope": "all", "tenantScope": "self"},
        "confirmation": {"confirmationId": id(), "observedVersion": "2", "scope": "tenant"}}
    }]});
    let response = client
        .post(format!(
            "http://{gateway_address}{UNIFIED_GOVERNANCE_BATCH_PATH}"
        ))
        .bearer_auth(access)
        .json(&grant_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    let beneficiary_read_url = format!("http://{gateway_address}{UNIFIED_SELF_CONTEXT_PATH}");
    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(beneficiary_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
                .bind(spec.tenant_id.as_bytes().as_slice()).bind(issued_card.as_bytes().as_slice())
                .fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);

    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(beneficiary_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    // Switching to another real, unbound card must not carry the first card's
    // published permissions, and switching back must use a fresh token.
    let switch_url = format!("http://{gateway_address}/api/v1/auth/sessions/switch-card");
    let operation = id();
    let request = client.post(&switch_url).json(&serde_json::json!({
        "operationId": operation, "refreshToken": beneficiary_tokens["refreshToken"],
        "targetUserCardId": another_card, "targetTenantId": spec.tenant_id,
    }));
    let response = participant.switch(&pool, operation, request).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let unbound_tokens: serde_json::Value = response.json().await.unwrap();
    assert_eq!(unbound_tokens["userCardId"], another_card.to_string());
    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(unbound_tokens["accessToken"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let unbound_audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=? AND resource_type='user_profile' AND action_code='read' AND LOCATE(?,payload)>0",
    )
    .bind(spec.tenant_id.as_bytes().as_slice())
    .bind(another_card.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unbound_audits, 1);
    let stale = client
        .get(&beneficiary_read_url)
        .bearer_auth(beneficiary_access)
        .send()
        .await
        .unwrap()
        .status();
    assert!(matches!(
        stale,
        reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    ));
    let operation = id();
    let request = client.post(&switch_url).json(&serde_json::json!({
        "operationId": operation, "refreshToken": unbound_tokens["refreshToken"],
        "targetUserCardId": issued_card, "targetTenantId": spec.tenant_id,
    }));
    let response = participant.switch(&pool, operation, request).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let beneficiary_tokens: serde_json::Value = response.json().await.unwrap();
    let beneficiary_access = beneficiary_tokens["accessToken"].as_str().unwrap();
    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(beneficiary_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    // The beneficiary now acts with a dynamically created rule set, including
    // the same-transaction policy capture and recheck on the creation route.
    let delegated_card = id();
    let delegated_body = serde_json::json!({"schemaVersion": 1, "operationId": id(),
        "beneficiaryUserId": spec.admin_user_id, "userCardId": delegated_card});
    let delegated = client
        .post(&issuance_url)
        .bearer_auth(beneficiary_access)
        .json(&delegated_body)
        .send()
        .await
        .unwrap();
    assert_eq!(delegated.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        delegated.json::<serde_json::Value>().await.unwrap()["userCardId"],
        delegated_card.to_string()
    );
    let evidence: Vec<u8> = sqlx::query_scalar(
        "SELECT evidence_reference FROM unified_auth_publication_bootstrap WHERE bootstrap_id=?",
    )
    .bind(set_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut altered = evidence.clone();
    altered[20] ^= 1;
    sqlx::query(
        "UPDATE unified_auth_publication_bootstrap SET evidence_reference=? WHERE bootstrap_id=?",
    )
    .bind(&altered)
    .bind(set_operation.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        client
            .get(&detail_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(beneficiary_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query(
        "UPDATE unified_auth_publication_bootstrap SET evidence_reference=? WHERE bootstrap_id=?",
    )
    .bind(&evidence)
    .bind(set_operation.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        client
            .get(&detail_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .get(&beneficiary_read_url)
            .bearer_auth(beneficiary_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let after_grant = client
        .post(&issuance_url)
        .bearer_auth(access)
        .json(&issuance_body)
        .send()
        .await
        .unwrap();
    assert_eq!(after_grant.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        after_grant.json::<serde_json::Value>().await.unwrap(),
        card_receipt
    );

    // The explicitly granted initial administrator can use the real Gateway
    // and governed transaction to tighten its own rule set. Until publication
    // catches up the same read is PENDING; afterward the engine records DENY.
    let timestamp = now.to_string();
    let original_hash = rule_set_version_digest(
        spec.rule_version.as_bytes(),
        spec.rule_content.as_bytes(),
        timestamp.as_bytes(),
    );
    let new_content = r#"{"rules":[{"ruleId":"profile","resource":"user_profile","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"publish","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"},{"ruleId":"issue","resource":"user_card","action":"create","effect":"ALLOW","ownerScope":"all"},{"ruleId":"bind","resource":"binding","action":"create","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm-bind","resource":"binding","action":"confirm","effect":"ALLOW","ownerScope":"all"}]}"#;
    let new_version = "v2";
    let batch_id = id();
    let governance_body = serde_json::json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": spec.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": spec.rule_set_id, "generation": 1,
                "currentVersion": spec.rule_version, "currentHash": hex::encode(original_hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": spec.rule_set_id,
                "version": new_version, "content": new_content,
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant"}}
        }]
    });
    let response = client
        .post(format!(
            "http://{gateway_address}{UNIFIED_GOVERNANCE_BATCH_PATH}"
        ))
        .bearer_auth(access)
        .json(&governance_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    let accepted: serde_json::Value = response.json().await.unwrap();
    assert_eq!(accepted["batchId"], batch_id.to_string());
    assert_eq!(accepted["state"], "COMMITTED");
    let read_url = format!("http://{gateway_address}{UNIFIED_SELF_CONTEXT_PATH}");
    assert_eq!(
        client
            .get(&read_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='RULE_SET_VERSION_CHANGED' AND aggregate_id=?")
                .bind(spec.tenant_id.as_bytes().as_slice())
                .bind(spec.rule_set_id.as_bytes().as_slice())
                .fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);

    assert_eq!(
        client
            .get(&read_url)
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    // One unbound switch target and two distinct denied administrator reads.
    assert_eq!(audit_count, deny_count_before + 3);
    // This receipt checks the exact initial source and is intentionally not a
    // historical-success proof once an authorized later change has landed.
    assert!(matches!(
        reconcile_unified_initialization(&pool, &plan, &digest, Duration::from_secs(100)).await,
        Err(UnifiedInitialError::Unknown)
    ));
    gateway_stop.send(()).unwrap();
    gateway_task.await.unwrap();
    identity_stop.send(()).unwrap();
    identity_task.await.unwrap();
    policy_stop.send(()).unwrap();
    policy_task.await.unwrap();
}

fn test_policy(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &UnifiedInitialPlan,
) -> UnifiedBootstrapSelfAuthority {
    UnifiedBootstrapSelfAuthority::new(
        pool.clone(),
        UnifiedBootstrapAuthorityConfig {
            database: authority.clone(),
            gateway_secret: vec![42; 32],
            signing_seed: [43; 32],
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                UNIFIED_SELF_CONTEXT_PATH.into(),
                UNIFIED_SELF_CONTEXT_RESOURCE.into(),
                "read".into(),
            )
            .unwrap(),
            registry_generation: NonZeroU64::MIN,
            registry_hash: plan.registry_hash(),
            anchors: plan.anchors().to_vec(),
            limits: UnifiedSnapshotLimits {
                max_bindings: 8,
                max_scopes: 8,
                max_revisions: 8,
                max_events: 8,
                max_batches: 8,
                max_batch_items: 16,
                timeout: CAPTURE_DEADLINE,
            },
            max_gateway_skew_ms: 60_000,
        },
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires guarded fresh MySQL with session barrier state"]
async fn consecutive_card_switches_require_separate_node_receipts() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());

    let spec = initial_spec(now, &password);
    let plan = UnifiedInitialPlan::prepare(authority.clone(), spec.clone()).unwrap();
    apply_unified_initialization(&pool, &plan, &plan.digest(), Duration::from_secs(100))
        .await
        .unwrap();
    let other = id();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(other.as_bytes().as_slice()).bind(spec.admin_user_id.as_bytes().as_slice()).bind(spec.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    let access_profile = token_profile("bootstrap-access", "gateway", 1200);
    let LoginFixture {
        participant,
        login_gateway,
        identity_stop,
        identity_task,
    } = login_fixture(&pool, &authority, &plan, &access_profile).await;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let gateway =
        tokio::spawn(async move { axum::serve(listener, login_gateway.router()).await.unwrap() });
    let client = reqwest::Client::new();
    let base = format!("http://{address}/api/v1/auth/sessions");
    let mut tokens:serde_json::Value=client.post(&base).json(&serde_json::json!({"operationId":id(),"loginName":spec.login_name,"password":password,"userCardId":spec.admin_user_card_id})).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    for card in [other, spec.admin_user_card_id] {
        let operation = id();
        let request=client.post(format!("{base}/switch-card")).json(&serde_json::json!({"operationId":operation,"refreshToken":tokens["refreshToken"],"targetUserCardId":card,"targetTenantId":spec.tenant_id}));
        let fresh: serde_json::Value = participant
            .switch(&pool, operation, request)
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(fresh["userCardId"], card.to_string());
        assert_ne!(fresh["refreshToken"], tokens["refreshToken"]);
        tokens = fresh;
    }
    gateway.abort();
    identity_stop.send(()).unwrap();
    identity_task.await.unwrap();
}

struct LoginFixture {
    participant: session_node::Participant,
    login_gateway: Arc<UnifiedLoginGateway>,
    identity_stop: tokio::sync::oneshot::Sender<()>,
    identity_task: tokio::task::JoinHandle<()>,
}

async fn login_fixture(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &UnifiedInitialPlan,
    access_profile: &JwtTokenProfile,
) -> LoginFixture {
    let refresh_profile = token_profile("bootstrap-refresh", "session", 1800);
    let login_service = Arc::new(
        UnifiedLoginService::new(
            pool.clone(),
            authority.clone(),
            access_profile,
            &refresh_profile,
            CAPTURE_DEADLINE,
        )
        .unwrap(),
    );
    let (pins, participant) =
        session_node::setup(pool, authority, test_policy(pool, authority, plan)).await;
    let identity = Arc::new(
        UnifiedLoginHttp::new(
            login_service,
            vec![42; 32],
            "test-region".into(),
            Some(pins),
        )
        .unwrap(),
    );
    let identity_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let identity_address = identity_listener.local_addr().unwrap();
    let (identity_stop, identity_stopped) = tokio::sync::oneshot::channel::<()>();
    let identity_task = tokio::spawn(async move {
        axum::serve(identity_listener, identity.router())
            .with_graceful_shutdown(async {
                let _ = identity_stopped.await;
            })
            .await
            .unwrap();
    });
    let login_gateway = Arc::new(
        UnifiedLoginGateway::new(
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{identity_address}"))
                .unwrap(),
        )
        .unwrap(),
    );

    LoginFixture {
        participant,
        login_gateway,
        identity_stop,
        identity_task,
    }
}

#[tokio::test]
#[ignore = "two dedicated empty MySQL instances, including the independent witness"]
async fn distributed_replica_cold_roots_agree() {
    use astral_db::{
        memory_v1_candidate_loader::CaptureBudget as RootBudget,
        unified_rollback_request_guard::UnifiedRollbackRequestGuard,
        unified_rollback_roots::RootKeySchedule,
    };
    use ed25519_dalek::SigningKey;
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../../../../astral-db/fresh-schema/unified_authorization.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let spec = initial_spec(now, &Uuid::new_v4().to_string());
    let plan = UnifiedInitialPlan::prepare(authority.clone(), spec.clone()).unwrap();
    let deadline = Duration::from_secs(100);
    apply_unified_initialization(&pool, &plan, &plan.digest(), deadline)
        .await
        .unwrap();
    let (other, witness) = rollback_witness::witness_pool().await;
    let root = SigningKey::from_bytes(&[31; 32]);
    let roots = RootKeySchedule::single_root(
        authority.fingerprint(),
        witness.fingerprint(),
        root.verifying_key().to_bytes(),
    )
    .unwrap();
    rollback_witness::provision_process_witness(
        (other.clone(), witness.clone()),
        &pool,
        &authority,
        root,
        SigningKey::from_bytes(&[51; 32]),
        plan.digest(),
    )
    .await;
    let guard = UnifiedRollbackRequestGuard::new(
        pool.clone(),
        authority.clone(),
        other,
        witness,
        roots,
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let capture = || {
        guard.capture_replica(
            RootBudget {
                max_rows: 10000,
                max_bytes: 16 * 1024 * 1024,
            },
            || Some(256 * 1024 * 1024),
            deadline,
        )
    };
    let (a, b) = tokio::try_join!(capture(), capture()).unwrap();
    assert_eq!(a.head(), b.head());
    assert_eq!(a.digest(), b.digest());
    // Admission now compares the entire root at the Raft barrier.
    for replica in [&a, &b] {
        let subject = astral_types::unified_authorization::CandidateIdentity {
            user_id: spec.admin_user_id,
            identity_card_id: spec.admin_identity_card_id,
            user_card_id: spec.admin_user_card_id,
            tenant_id: spec.tenant_id,
        };
        let projection = replica
            .card_source(subject, now)
            .unwrap()
            .projection_candidate(now)
            .unwrap();
        assert_eq!(projection.shared_rule_sets.len(), 1);
        for anchor in plan.anchors() {
            let head = anchor.boundary();
            if head.scope.aggregate_id == subject.user_card_id {
                assert_eq!(head.artifact_hash, projection.relation_hash);
                assert_eq!(head.source_generation, projection.binding_set_generation);
            } else {
                let set = &projection.shared_rule_sets[0];
                assert_eq!(head.scope.aggregate_id, set.rule_set_id);
                assert_eq!(head.artifact_hash, set.facts_hash);
                assert_eq!(head.source_generation, set.version.generation);
            }
        }
        assert!(replica.active_subject(
            *spec.admin_user_id.as_bytes(),
            *spec.admin_identity_card_id.as_bytes(),
            *spec.tenant_id.as_bytes(),
            *spec.admin_user_card_id.as_bytes(),
            now
        ));
        assert!(!replica.active_subject(
            *spec.confirmer_user_id.as_bytes(),
            *spec.admin_identity_card_id.as_bytes(),
            *spec.tenant_id.as_bytes(),
            *spec.admin_user_card_id.as_bytes(),
            now
        ));
    }

    use astral_db::unified_rollback_request_guard::replica::{
        inventory::{record_creation, Creation},
        ReplicaError,
    };
    let mut tx = pool.begin().await.unwrap();
    record_creation(&mut tx, Creation::Card([9; 16]))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(
        guard.inventory_revision().await.unwrap(),
        a.inventory_revision()
    );
    let mut tx = pool.begin().await.unwrap();
    record_creation(&mut tx, Creation::Card([9; 16]))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        guard.inventory_revision().await.unwrap(),
        a.inventory_revision() + 1
    );
    assert!(matches!(
        // A phantom inventory update cannot seed a cold authority, and
        // does not advance the current immutable root.
        capture().await,
        Err(ReplicaError::Incomplete)
    ));
}
