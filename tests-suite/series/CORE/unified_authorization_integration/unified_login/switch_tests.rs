//! End-to-end switch coverage using a disposable writer and real HTTP adapters.

use super::*;
use astral_gateway::unified_login::UnifiedLoginGateway;
use astral_identity::unified_login_http::UnifiedLoginHttp;
use sqlx::mysql::MySqlPoolOptions;

#[path = "credential_reconcile_tests.rs"]
mod credential_reconcile_tests;
#[cfg(feature = "credential-fence-test-support")]
#[path = "credential_revocation_http_tests.rs"]
mod credential_revocation_http_tests;
#[path = "session_reconcile_tests.rs"]
mod session_reconcile_tests;

struct Http {
    base: String,
    gateway: tokio::task::JoinHandle<()>,
    identity: tokio::task::JoinHandle<()>,
}

impl Drop for Http {
    fn drop(&mut self) {
        self.gateway.abort();
        self.identity.abort();
    }
}

async fn http(service: Arc<UnifiedLoginService>) -> Http {
    let identity =
        Arc::new(UnifiedLoginHttp::new(service, vec![42; 32], "test-region".into(), None).unwrap());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let identity = tokio::spawn(async move {
        axum::serve(listener, identity.router()).await.unwrap();
    });
    let gateway = Arc::new(
        UnifiedLoginGateway::new(
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{address}")).unwrap(),
        )
        .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let gateway = tokio::spawn(async move {
        axum::serve(listener, gateway.router()).await.unwrap();
    });
    Http {
        base: format!("http://{address}"),
        gateway,
        identity,
    }
}

async fn login(client: &reqwest::Client, http: &Http, f: &Fixture) -> serde_json::Value {
    let response = client
        .post(format!("{}/api/v1/auth/sessions", http.base))
        .json(&serde_json::json!({
            "operationId": id(), "loginName": f.login, "password": f.password,
            "userCardId": f.identity.user_card_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.json().await.unwrap()
}

async fn insert_card(pool: &MySqlPool, card: CandidateIdentity) {
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(card.user_card_id.as_bytes().as_slice()).bind(card.user_id.as_bytes().as_slice())
        .bind(card.tenant_id.as_bytes().as_slice()).execute(pool).await.unwrap();
}

fn switch_body(
    operation: AuthorizationId,
    refresh: &str,
    target: CandidateIdentity,
) -> serde_json::Value {
    serde_json::json!({
        "operationId": operation, "refreshToken": refresh,
        "targetUserCardId": target.user_card_id, "targetTenantId": target.tenant_id,
    })
}

async fn assert_error_status(response: reqwest::Response, expected: reqwest::StatusCode) {
    let status = response.status();
    let error = if status.is_client_error() || status.is_server_error() {
        response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|value| value["error"].as_str().map(str::to_owned))
    } else {
        None
    };
    assert_eq!(status, expected, "error code: {error:?}");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn gateway_switch_recovers_lost_commit_and_fences_old_credentials() {
    let f = fixture().await;
    let target = CandidateIdentity {
        user_card_id: id(),
        ..f.identity
    };
    let alternate = CandidateIdentity {
        user_card_id: id(),
        ..f.identity
    };
    insert_card(&f.pool, target).await;
    insert_card(&f.pool, alternate).await;
    let server = http(f.service.clone()).await;
    let client = reqwest::Client::new();
    let issued = login(&client, &server, &f).await;
    let previous_refresh = issued["refreshToken"].as_str().unwrap();
    let old_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued["accessToken"].as_str().unwrap())
        .unwrap();
    let verified = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(previous_refresh)
        .unwrap();
    let mut probe = f.pool.begin().await.unwrap();
    match lock_session_switch_candidate(
        &mut probe,
        &verified,
        target,
        jsonwebtoken::get_current_timestamp() as i64,
        DEADLINE,
    )
    .await
    {
        Ok(_) => {}
        Err(error) => panic!("switch candidate probe failed: {error:?}"),
    }
    probe.rollback().await.unwrap();

    let options = (*f.pool.connect_options()).clone();
    let upstream =
        std::net::SocketAddr::new(options.get_host().parse().unwrap(), options.get_port());
    let (proxy, fault) = super::super::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let proxy_options = options.host("127.0.0.1").port(proxy.port());
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .connect_lazy_with(proxy_options);
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let fault_service = Arc::new(
        UnifiedLoginService::new(
            proxy_pool,
            authority,
            &f.access_profile,
            &f.refresh_profile,
            DEADLINE,
        )
        .unwrap(),
    );
    let fault_http = http(fault_service).await;
    let operation = id();
    let body = switch_body(operation, previous_refresh, target);
    let response = client
        .post(format!(
            "{}/api/v1/auth/sessions/switch-card",
            fault_http.base
        ))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_error_status(response, reqwest::StatusCode::SERVICE_UNAVAILABLE).await;
    assert!(fault.await.unwrap().unwrap());
    let committed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(committed, 1);

    let url = format!("{}/api/v1/auth/sessions/switch-card", server.base);
    let response = client.post(format!("{}/api/v1/auth/session-reconciliations",server.base))
        .json(&serde_json::json!({"kind":"SWITCH","operationId":operation,"refreshToken":previous_refresh,
            "targetUserCardId":target.user_card_id,"targetTenantId":target.tenant_id}))
        .send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let recovered: serde_json::Value = response.json().await.unwrap();
    assert_eq!(recovered["userCardId"], target.user_card_id.to_string());
    let response = client.post(&url).json(&body).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let repeated: serde_json::Value = response.json().await.unwrap();
    assert!(recovered["accessToken"] == repeated["accessToken"]);
    assert!(recovered["refreshToken"] == repeated["refreshToken"]);
    let current = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(recovered["accessToken"].as_str().unwrap())
        .unwrap();
    assert_eq!(current.candidate_identity(), target);
    let old = capture_session_candidate(
        &f.pool,
        f.identity,
        old_access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(old
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_err());
    let new = capture_session_candidate(
        &f.pool,
        target,
        current.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(new
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_ok());

    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(operation, previous_refresh, alternate))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/auth/sessions/refresh", server.base))
            .json(&serde_json::json!({"operationId": operation, "refreshToken": previous_refresh}))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(id(), previous_refresh, target))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    let original_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_sha256 FROM unified_auth_session_rotation_outbox WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind([77u8; 32].as_slice())
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert_error_status(
        client.post(&url).json(&body).send().await.unwrap(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind(original_digest)
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        client.post(&url).json(&body).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );

    let another_user = id();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(another_user.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let foreign = CandidateIdentity {
        user_id: another_user,
        user_card_id: id(),
        ..f.identity
    };
    insert_card(&f.pool, foreign).await;
    let fresh = login(&client, &server, &f).await;
    let fresh_refresh = fresh["refreshToken"].as_str().unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(id(), fresh_refresh, foreign))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    let switch_operation = id();
    let switch = client
        .post(&url)
        .json(&switch_body(switch_operation, fresh_refresh, target))
        .send();
    let refresh_url = format!("{}/api/v1/auth/sessions/refresh", server.base);
    let refresh_body = serde_json::json!({"operationId": id(), "refreshToken": fresh_refresh});
    let refresh = client.post(&refresh_url).json(&refresh_body).send();
    let (switch, refresh) = tokio::join!(switch, refresh);
    let statuses = [switch.unwrap().status(), refresh.unwrap().status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == reqwest::StatusCode::OK)
            .count(),
        1
    );
    assert!(statuses.iter().all(|status| matches!(
        *status,
        reqwest::StatusCode::OK
            | reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    )));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn gateway_switch_rolls_back_and_separates_refresh_operations() {
    let f = fixture().await;
    let target = CandidateIdentity {
        user_card_id: id(),
        ..f.identity
    };
    insert_card(&f.pool, target).await;
    let server = http(f.service.clone()).await;
    let client = reqwest::Client::new();
    let issued = login(&client, &server, &f).await;
    let old_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued["accessToken"].as_str().unwrap())
        .unwrap();
    let old_refresh = issued["refreshToken"].as_str().unwrap();
    let operation = id();
    let body = switch_body(operation, old_refresh, target);
    let url = format!("{}/api/v1/auth/sessions/switch-card", server.base);
    sqlx::raw_sql("CREATE TRIGGER unified_test_block_switch_outbox BEFORE INSERT ON unified_auth_session_rotation_outbox FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='isolated switch fault'")
        .execute(&f.pool).await.unwrap();
    assert_eq!(
        client.post(&url).json(&body).send().await.unwrap().status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);
    let old = capture_session_candidate(
        &f.pool,
        f.identity,
        old_access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(old
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_ok());
    sqlx::raw_sql("DROP TRIGGER unified_test_block_switch_outbox")
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        client.post(&url).json(&body).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );

    let fresh = login(&client, &server, &f).await;
    let refresh = fresh["refreshToken"].as_str().unwrap();
    let refresh_operation = id();
    assert_eq!(
        client
            .post(format!("{}/api/v1/auth/sessions/refresh", server.base))
            .json(&serde_json::json!({"operationId": refresh_operation, "refreshToken": refresh}))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(refresh_operation, refresh, target))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );

    let cross_tenant = id();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(cross_tenant.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let cross_target = CandidateIdentity {
        user_card_id: id(),
        tenant_id: cross_tenant,
        ..f.identity
    };
    insert_card(&f.pool, cross_target).await;
    let fresh = login(&client, &server, &f).await;
    let fresh_refresh = fresh["refreshToken"].as_str().unwrap();
    sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(id(), fresh_refresh, cross_target))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    sqlx::query("UPDATE memory_user_card SET status='ACTIVE' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE memory_tenant SET tenant_state='DISABLED' WHERE tenant_id=?")
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(id(), fresh_refresh, cross_target))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    sqlx::query("UPDATE memory_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?")
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&switch_body(id(), fresh_refresh, cross_target))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
}
