//! Real PolicyEngine admission and same-transaction SDK mapping governance.

use std::sync::Arc;

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, UNIFIED_SDK_MAPPING_CHANGE_PATH,
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
    UnifiedSdkMappingGovernance,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::*;

#[cfg(unix)]
#[path = "sdk_mapping_governance/process_deployment.rs"]
mod process_deployment;

#[path = "sdk_mapping_governance/expiry.rs"]
mod expiry;
#[path = "sdk_mapping_governance/reconcile_http.rs"]
mod reconcile_http;

struct PreflightFiles(std::path::PathBuf);

impl PreflightFiles {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("astral-sdk-preflight-{}", Uuid::new_v4().simple()));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        use std::io::Write;
        let path = self.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        file.write_all(bytes).unwrap();
        path
    }
}

impl Drop for PreflightFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run_preflight_command(mut command: tokio::process::Command) -> std::process::Output {
    command.kill_on_drop(true);
    tokio::time::timeout(std::time::Duration::from_secs(120), command.output())
        .await
        .expect("isolated preflight process timed out")
        .expect("isolated preflight process could not start")
}

pub(super) async fn gateway_bearer(
    pool: &MySqlPool,
    context: &UnifiedGatewayContext,
    expiry: i64,
) -> (astral_common::config::JwtTokenProfile, String) {
    use astral_common::{
        config::JwtTokenProfile,
        unified_gateway::{UnifiedAccessClaims, UnifiedAccessVerifier, UNIFIED_ACCESS_TYP},
    };
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "gateway-test".into(),
        issuer: "identity".into(),
        audience: "gateway".into(),
        expiry_seconds: 1200,
        ..Default::default()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: context.identity.user_id,
        token_id: context.token_id,
        session_id: context.session_id,
        family_id: context.family_id,
        identity_card_id: context.identity.identity_card_id,
        user_card_id: context.identity.user_card_id,
        user_card_tenant_id: context.identity.tenant_id,
        session_version: context.session_generation,
        session_epoch: context.session_epoch,
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now - 5,
        nbf: now - 5,
        exp: expiry.try_into().unwrap(),
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    let bearer = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    let token = UnifiedAccessVerifier::new(&profile)
        .unwrap()
        .verify(&bearer)
        .unwrap()
        .candidate_token_session();
    sqlx::query("UPDATE unified_auth_access_token SET token_digest=? WHERE token_id=?")
        .bind(token.token_digest.as_slice())
        .bind(context.token_id.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    (profile, bearer)
}

async fn owner(
    pool: &MySqlPool,
    f: &Fixture,
    now: i64,
    root: AuthorizationId,
) -> Arc<UnifiedSdkMappingGovernance> {
    owner_with_pools(pool, pool, f, now, root).await
}

async fn owner_with_pools(
    fixture_pool: &MySqlPool,
    owner_pool: &MySqlPool,
    f: &Fixture,
    now: i64,
    root: AuthorizationId,
) -> Arc<UnifiedSdkMappingGovernance> {
    let authority = owner_authority(fixture_pool, owner_pool, f, now).await;
    let owner = UnifiedSdkMappingGovernance::new_candidate_for_test(authority, root).await;
    Arc::new(owner.unwrap())
}

async fn owner_authority(
    fixture_pool: &MySqlPool,
    owner_pool: &MySqlPool,
    f: &Fixture,
    now: i64,
) -> Arc<UnifiedBootstrapSelfAuthority> {
    let captured = capture_card_candidates(
        fixture_pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    Arc::new(
        UnifiedBootstrapSelfAuthority::new(
            owner_pool.clone(),
            UnifiedBootstrapAuthorityConfig {
                database: authority(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    f.resource.clone(),
                    "create".into(),
                )
                .unwrap(),
                registry_generation: registry.generation(),
                registry_hash: *registry.content_hash(),
                anchors: f.anchors.clone(),
                limits: limits(),
                max_gateway_skew_ms: 60_000,
            },
        )
        .unwrap(),
    )
}

async fn send(
    pool: &MySqlPool,
    router: &Router,
    context: &UnifiedGatewayContext,
    operation: AuthorizationId,
    body: Value,
) -> (StatusCode, String) {
    let body = serde_json::to_vec(&body).unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut context = context.clone();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_MAPPING_CHANGE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    context.issued_at_ms = now * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn tenant_command(
    operation: AuthorizationId,
    expected: u64,
    valid_until: i64,
    state: &str,
    target: AuthorizationId,
) -> Value {
    json!({
        "schemaVersion": 1, "operationId": operation.to_string(), "expectedGeneration": expected,
        "appId": "mapping_app", "validUntil": valid_until, "state": state,
        "value": {"kind": "TENANT", "externalTenantId": "external-tenant", "tenantId": target.to_string()}
    })
}

fn subject_command(
    operation: AuthorizationId,
    valid_until: i64,
    identity: CandidateIdentity,
) -> Value {
    json!({
        "schemaVersion": 1, "operationId": operation.to_string(), "expectedGeneration": 0,
        "appId": "subject_app", "validUntil": valid_until, "state": "ACTIVE",
        "value": {"kind": "SUBJECT", "scopeTenantId": identity.tenant_id.to_string(),
            "issuer": "issuer.example", "subject": "external-user", "userId": identity.user_id.to_string(),
            "identityCardId": identity.identity_card_id.to_string()}
    })
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn governance_creation_denials_hold_fence_until_body_is_consumed() {
    use astral_common::unified_gateway::{
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_USER_CARD_ISSUANCE_PATH,
    };
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};

    let pool = isolated_pool().await;
    for (resource, path) in [
        ("sdk_subject_mapping", UNIFIED_SDK_MAPPING_CHANGE_PATH),
        ("user_card", UNIFIED_USER_CARD_ISSUANCE_PATH),
        ("rule_set", UNIFIED_RULE_SET_CREATION_PATH),
    ] {
        let fixture =
            fixture_with_rules(&pool, false, "DENY", resource.into(), &["create"], true).await;
        let (mut context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
        let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let authority = owner_authority(&pool, &pool, &fixture, context.issued_at_ms / 1_000).await;
        let authority = Arc::new(
            Arc::try_unwrap(authority)
                .ok()
                .unwrap()
                .with_local_request_fence(Arc::clone(&fence)),
        );
        let router = match resource {
            "sdk_subject_mapping" => Arc::new(
                UnifiedSdkMappingGovernance::new_candidate_for_test(
                    authority.clone(),
                    fixture.identity.tenant_id,
                )
                .await
                .unwrap(),
            )
            .router(),
            "user_card" => authority.clone().card_issuance_router(),
            _ => authority.clone().rule_set_creation_router(),
        };
        let operation = id();
        let target = id();
        let payload = match resource {
            "sdk_subject_mapping" => subject_command(operation, expiry - 5, fixture.identity),
            "user_card" => {
                json!({"schemaVersion":1,"operationId":operation,"beneficiaryUserId":fixture.identity.user_id,"userCardId":target})
            }
            _ => json!({"schemaVersion":1,"operationId":operation,"ruleSetId":target}),
        };
        let body = serde_json::to_vec(&payload).unwrap();
        context.method = "POST".into();
        context.path_and_query = path.into();
        context.operation_id = Some(operation);
        context.body_digest = unified_gateway_body_digest(&body);
        let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        request.headers_mut().extend(headers);
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{resource}");
        let audit = response
            .headers()
            .get("x-authorization-audit-id")
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<AuthorizationId>()
            .unwrap();
        let audits: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
                .bind(audit.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audits, 1);
        let fence_operation = id();
        let scope = LocalFenceScope::Card {
            tenant: fixture.identity.tenant_id,
            card: fixture.identity.user_card_id,
        };
        fence.begin(fence_operation, [90; 32], &[scope]).unwrap();
        assert_eq!(
            fence.operation_drained(fence_operation, [90; 32]),
            Ok(false)
        );
        let _ = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        assert_eq!(fence.operation_drained(fence_operation, [90; 32]), Ok(true));
        let changed: i64 = match resource {
            "sdk_subject_mapping" => sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
            )
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap(),
            "user_card" => sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_user_card WHERE user_card_id=?",
            )
            .bind(target.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap(),
            _ => {
                sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_rule_set WHERE rule_set_id=?")
                    .bind(target.as_bytes().as_slice())
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(changed, 0);
    }
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn creation_success_and_reconcile_hold_fence_until_body_is_consumed() {
    use astral_common::unified_gateway::{
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
        UNIFIED_USER_CARD_ISSUANCE_PATH, UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
    };
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let pool = isolated_pool().await;
    for (resource, create_path, reconcile_path) in [
        (
            "user_card",
            UNIFIED_USER_CARD_ISSUANCE_PATH,
            UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
        ),
        (
            "rule_set",
            UNIFIED_RULE_SET_CREATION_PATH,
            UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
        ),
    ] {
        let fixture =
            fixture_with_rules(&pool, false, "ALLOW", resource.into(), &["create"], true).await;
        let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
        let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let authority = owner_authority(&pool, &pool, &fixture, context.issued_at_ms / 1_000).await;
        let authority = Arc::new(
            Arc::try_unwrap(authority)
                .ok()
                .unwrap()
                .with_local_request_fence(Arc::clone(&fence)),
        );
        let router = if resource == "user_card" {
            authority.card_issuance_router()
        } else {
            authority.rule_set_creation_router()
        };
        let operation = id();
        let target = id();
        let payload = if resource == "user_card" {
            json!({"schemaVersion":1,"operationId":operation,"beneficiaryUserId":fixture.identity.user_id,"userCardId":target})
        } else {
            json!({"schemaVersion":1,"operationId":operation,"ruleSetId":target})
        };
        let body = serde_json::to_vec(&payload).unwrap();
        for (path, expected) in [
            (create_path, StatusCode::CREATED),
            (reconcile_path, StatusCode::OK),
        ] {
            context.method = "POST".into();
            context.path_and_query = path.into();
            context.operation_id = Some(operation);
            context.body_digest = unified_gateway_body_digest(&body);
            let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
            let mut request = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            request.headers_mut().extend(headers);
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected, "{resource} {path}");
            let fence_operation = id();
            let scope = LocalFenceScope::Card {
                tenant: fixture.identity.tenant_id,
                card: fixture.identity.user_card_id,
            };
            fence.begin(fence_operation, [91; 32], &[scope]).unwrap();
            assert_eq!(
                fence.operation_drained(fence_operation, [91; 32]),
                Ok(false)
            );
            let _ = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            assert_eq!(fence.operation_drained(fence_operation, [91; 32]), Ok(true));
            fence
                .finish_after_external_reconciliation(fence_operation, [91; 32])
                .unwrap();
        }
        let count: i64 = if resource == "user_card" {
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user_card WHERE user_card_id=?")
                .bind(target.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap()
        } else {
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_rule_set WHERE rule_set_id=?")
                .bind(target.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        assert_eq!(count, 1);
    }
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn creation_holds_fence_during_delayed_commit_reply() {
    use astral_common::unified_gateway::{
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_USER_CARD_ISSUANCE_PATH,
    };
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
    let pool = isolated_pool().await;
    for (resource, path) in [
        ("user_card", UNIFIED_USER_CARD_ISSUANCE_PATH),
        ("rule_set", UNIFIED_RULE_SET_CREATION_PATH),
    ] {
        let fixture =
            fixture_with_rules(&pool, false, "ALLOW", resource.into(), &["create"], true).await;
        let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
        let options = (*pool.connect_options()).clone();
        let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
        let (proxy_address, observed_commit, release, proxy) =
            super::super::commit_fault_proxy::start_holding_commit_response(upstream)
                .await
                .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(CAPTURE_DEADLINE)
            .connect_with(
                options
                    .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                    .port(proxy_address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let authority =
            owner_authority(&pool, &proxy_pool, &fixture, context.issued_at_ms / 1_000).await;
        let authority = Arc::new(
            Arc::try_unwrap(authority)
                .ok()
                .unwrap()
                .with_local_request_fence(Arc::clone(&fence)),
        );
        let router = if resource == "user_card" {
            authority.card_issuance_router()
        } else {
            authority.rule_set_creation_router()
        };
        let operation = id();
        let target = id();
        let payload = if resource == "user_card" {
            json!({"schemaVersion":1,"operationId":operation,"beneficiaryUserId":fixture.identity.user_id,"userCardId":target})
        } else {
            json!({"schemaVersion":1,"operationId":operation,"ruleSetId":target})
        };
        let body = serde_json::to_vec(&payload).unwrap();
        context.method = "POST".into();
        context.path_and_query = path.into();
        context.operation_id = Some(operation);
        context.body_digest = unified_gateway_body_digest(&body);
        let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        request.headers_mut().extend(headers);
        let request_task = tokio::spawn(async move { router.oneshot(request).await.unwrap() });
        tokio::time::timeout(CAPTURE_DEADLINE, observed_commit)
            .await
            .unwrap()
            .unwrap();
        let fence_operation = id();
        let scope = LocalFenceScope::Card {
            tenant: fixture.identity.tenant_id,
            card: fixture.identity.user_card_id,
        };
        fence.begin(fence_operation, [92; 32], &[scope]).unwrap();
        assert_eq!(
            fence.operation_drained(fence_operation, [92; 32]),
            Ok(false)
        );
        release.send(()).unwrap();
        let response = tokio::time::timeout(CAPTURE_DEADLINE, request_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );
        assert_eq!(fence.operation_drained(fence_operation, [92; 32]), Ok(true));
        let count: i64 = if resource == "user_card" {
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user_card WHERE user_card_id=?")
                .bind(target.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap()
        } else {
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_rule_set WHERE rule_set_id=?")
                .bind(target.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        assert_eq!(count, 1);
        proxy_pool.close().await;
        proxy.abort();
    }
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_change_holds_fence_until_response_is_consumed() {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let pool = isolated_pool().await;
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (mut context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
    let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority = owner_authority(&pool, &pool, &fixture, context.issued_at_ms / 1_000).await;
    let authority = Arc::new(
        Arc::try_unwrap(authority)
            .ok()
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    let router = Arc::new(
        UnifiedSdkMappingGovernance::new_candidate_for_test(authority, fixture.identity.tenant_id)
            .await
            .unwrap(),
    )
    .router();
    let operation = id();
    let body = serde_json::to_vec(&tenant_command(
        operation,
        0,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    ))
    .unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_MAPPING_CHANGE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let fence_operation = id();
    let scope = LocalFenceScope::Card {
        tenant: fixture.identity.tenant_id,
        card: fixture.identity.user_card_id,
    };
    fence.begin(fence_operation, [93; 32], &[scope]).unwrap();
    assert_eq!(
        fence.operation_drained(fence_operation, [93; 32]),
        Ok(false)
    );
    let _ = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    assert_eq!(fence.operation_drained(fence_operation, [93; 32]), Ok(true));
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_change_holds_fence_during_delayed_commit_reply() {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
    let pool = isolated_pool().await;
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (mut context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
    let options = (*pool.connect_options()).clone();
    let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
    let (proxy_address, observed_commit, release, proxy) =
        super::super::commit_fault_proxy::start_holding_commit_response(upstream)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(proxy_address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority =
        owner_authority(&pool, &proxy_pool, &fixture, context.issued_at_ms / 1_000).await;
    let authority = Arc::new(
        Arc::try_unwrap(authority)
            .ok()
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    let router = Arc::new(
        UnifiedSdkMappingGovernance::new_candidate_for_test(authority, fixture.identity.tenant_id)
            .await
            .unwrap(),
    )
    .router();
    let operation = id();
    let body = serde_json::to_vec(&tenant_command(
        operation,
        0,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    ))
    .unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_MAPPING_CHANGE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let request_task = tokio::spawn(async move { router.oneshot(request).await.unwrap() });
    tokio::time::timeout(CAPTURE_DEADLINE, observed_commit)
        .await
        .unwrap()
        .unwrap();
    let fence_operation = id();
    let scope = LocalFenceScope::Card {
        tenant: fixture.identity.tenant_id,
        card: fixture.identity.user_card_id,
    };
    fence.begin(fence_operation, [94; 32], &[scope]).unwrap();
    assert_eq!(
        fence.operation_drained(fence_operation, [94; 32]),
        Ok(false)
    );
    release.send(()).unwrap();
    let response = tokio::time::timeout(CAPTURE_DEADLINE, request_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers().get("x-operation-id").unwrap(),
        operation.to_string().as_str()
    );
    assert_eq!(fence.operation_drained(fence_operation, [94; 32]), Ok(true));
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    proxy_pool.close().await;
    proxy.abort();
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn lost_commit_reply_isolates_creation_and_mapping_nodes() {
    use astral_common::unified_gateway::{
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_USER_CARD_ISSUANCE_PATH,
    };
    use policy_engine::unified_request_fence::LocalRequestFence;
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
    let pool = isolated_pool().await;
    for (resource, path) in [
        ("user_card", UNIFIED_USER_CARD_ISSUANCE_PATH),
        ("rule_set", UNIFIED_RULE_SET_CREATION_PATH),
        ("sdk_tenant_mapping", UNIFIED_SDK_MAPPING_CHANGE_PATH),
    ] {
        let fixture =
            fixture_with_rules(&pool, false, "ALLOW", resource.into(), &["create"], true).await;
        let (mut context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
        let options = (*pool.connect_options()).clone();
        let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
        let (proxy_address, proxy) =
            super::super::commit_fault_proxy::start_skipping_closed_connections(
                upstream,
                false,
                usize::from(resource == "sdk_tenant_mapping"),
            )
            .await
            .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(CAPTURE_DEADLINE)
            .connect_with(
                options
                    .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                    .port(proxy_address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let authority =
            owner_authority(&pool, &proxy_pool, &fixture, context.issued_at_ms / 1_000).await;
        let authority = Arc::new(
            Arc::try_unwrap(authority)
                .ok()
                .unwrap()
                .with_local_request_fence(Arc::clone(&fence)),
        );
        let router = match resource {
            "user_card" => authority.card_issuance_router(),
            "rule_set" => authority.rule_set_creation_router(),
            _ => Arc::new(
                UnifiedSdkMappingGovernance::new_candidate_for_test(
                    authority,
                    fixture.identity.tenant_id,
                )
                .await
                .unwrap(),
            )
            .router(),
        };
        let operation = id();
        let target = id();
        let payload = match resource {
            "user_card" => {
                json!({"schemaVersion":1,"operationId":operation,"beneficiaryUserId":fixture.identity.user_id,"userCardId":target})
            }
            "rule_set" => json!({"schemaVersion":1,"operationId":operation,"ruleSetId":target}),
            _ => tenant_command(
                operation,
                0,
                expiry - 5,
                "ACTIVE",
                fixture.identity.tenant_id,
            ),
        };
        let body = serde_json::to_vec(&payload).unwrap();
        context.method = "POST".into();
        context.path_and_query = path.into();
        context.operation_id = Some(operation);
        context.body_digest = unified_gateway_body_digest(&body);
        let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        request.headers_mut().extend(headers);
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{resource}"
        );
        assert_eq!(
            response.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );
        assert!(tokio::time::timeout(CAPTURE_DEADLINE, proxy)
            .await
            .unwrap()
            .unwrap()
            .unwrap());
        assert_eq!(fence.is_isolated(), Ok(true));
        let count: i64 = match resource {
            "user_card" => sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_user_card WHERE user_card_id=?",
            )
            .bind(target.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap(),
            "rule_set" => {
                sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_rule_set WHERE rule_set_id=?")
                    .bind(target.as_bytes().as_slice())
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
            _ => sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
            )
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap(),
        };
        assert_eq!(count, 1);
        proxy_pool.close().await;
    }
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn cancelling_dispatched_creation_isolates_before_fence_release() {
    use astral_common::unified_gateway::UNIFIED_USER_CARD_ISSUANCE_PATH;
    use policy_engine::unified_request_fence::LocalRequestFence;
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
    let pool = isolated_pool().await;
    let fixture =
        fixture_with_rules(&pool, false, "ALLOW", "user_card".into(), &["create"], true).await;
    let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let options = (*pool.connect_options()).clone();
    let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
    let (proxy_address, observed_commit, _release, proxy) =
        super::super::commit_fault_proxy::start_holding_commit_response(upstream)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(proxy_address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fence = Arc::new(LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority =
        owner_authority(&pool, &proxy_pool, &fixture, context.issued_at_ms / 1_000).await;
    let authority = Arc::new(
        Arc::try_unwrap(authority)
            .ok()
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    let operation = id();
    let target = id();
    let body = serde_json::to_vec(&json!({"schemaVersion":1,"operationId":operation,"beneficiaryUserId":fixture.identity.user_id,"userCardId":target})).unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_USER_CARD_ISSUANCE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_USER_CARD_ISSUANCE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let request_task = tokio::spawn(async move {
        authority
            .card_issuance_router()
            .oneshot(request)
            .await
            .unwrap()
    });
    tokio::time::timeout(CAPTURE_DEADLINE, observed_commit)
        .await
        .unwrap()
        .unwrap();
    request_task.abort();
    assert!(request_task.await.unwrap_err().is_cancelled());
    assert_eq!(fence.is_isolated(), Ok(true));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user_card WHERE user_card_id=?")
            .bind(target.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    proxy.abort();
    proxy_pool.close().await;
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_commits_rechecks_and_rejects_replay() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        true,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create", "update", "delete"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let child = id();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,?,'ACTIVE')")
        .bind(child.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_tenant_tree_head SET generation=2 WHERE singleton_id=1")
        .execute(&pool)
        .await
        .unwrap();
    let governance = owner(
        &pool,
        &f,
        context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await;
    let router = governance.router();
    let create = id();
    let (status, body) = send(
        &pool,
        &router,
        &context,
        create,
        tenant_command(create, 0, expiry - 5, "ACTIVE", f.identity.tenant_id),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "create: {body}");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(create.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    let history: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_history WHERE operation_id=?",
    )
    .bind(create.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(history, 1);

    let bad = id();
    let (status, body) = send(
        &pool,
        &router,
        &context,
        bad,
        tenant_command(bad, 2, expiry - 5, "ACTIVE", child),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "stale generation: {body}");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(bad.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);

    let move_op = id();
    let (status, body) = send(
        &pool,
        &router,
        &context,
        move_op,
        tenant_command(move_op, 1, expiry - 5, "ACTIVE", child),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "cross-tenant move: {body}");
    let generation: u64 = sqlx::query_scalar("SELECT generation FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=?")
        .bind(b"mapping_app".as_slice()).bind(b"external-tenant".as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);
    let revoke = id();
    let command = tenant_command(revoke, 2, expiry - 5, "REVOKED", child);
    let (status, body) = send(&pool, &router, &context, revoke, command.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "revoke: {body}");
    let (status, body) = send(&pool, &router, &context, revoke, command).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "same operation must reconcile: {body}"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(revoke.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_security_denies_and_rolls_back_partial_stage() {
    let pool = isolated_pool().await;
    let denied = fixture_with_rules(
        &pool,
        false,
        "DENY",
        "sdk_subject_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (denied_context, denied_expiry) = database_clock::live_context(&pool, &denied, 600).await;
    let denied_owner = owner(
        &pool,
        &denied,
        denied_context.issued_at_ms / 1_000,
        denied.identity.tenant_id,
    )
    .await;
    let denied_op = id();
    let (status, body) = send(
        &pool,
        &denied_owner.router(),
        &denied_context,
        denied_op,
        subject_command(denied_op, denied_expiry - 5, denied.identity),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "denied subject: {body}");
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=? AND resource_type='sdk_subject_mapping' AND action_code='create'")
        .bind(denied.identity.tenant_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(audit, 1);
    let change: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(denied_op.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(change, 0);

    let allowed = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_subject_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &allowed, 600).await;
    let allowed_owner = owner(
        &pool,
        &allowed,
        context.issued_at_ms / 1_000,
        allowed.identity.tenant_id,
    )
    .await;
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_fail_mapping BEFORE INSERT ON unified_auth_sdk_mapping_subject FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='isolated stage fault'")
        .execute(&pool).await.unwrap();
    let operation = id();
    let (status, body) = send(
        &pool,
        &allowed_owner.router(),
        &context,
        operation,
        subject_command(operation, expiry - 5, allowed.identity),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "stage failure: {body}"
    );
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_fail_mapping")
        .execute(&pool)
        .await
        .unwrap();
    for query in [
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_history WHERE operation_id=?",
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_subject WHERE operation_id=?",
    ] {
        let count: i64 = sqlx::query_scalar(query)
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "partial row remained after rollback");
    }
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_application_root_and_subject_binding_are_explicit() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_application".into(),
        &["create"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let operation = id();
    let command = json!({
        "schemaVersion": 1, "operationId": operation.to_string(), "expectedGeneration": 0,
        "appId": "registered_app", "validUntil": expiry - 5, "state": "ACTIVE",
        "value": {"kind": "APPLICATION", "registrationDigest": hex::encode([41; 32])}
    });
    let wrong = owner(&pool, &f, context.issued_at_ms / 1_000, id()).await;
    let (status, body) = send(&pool, &wrong.router(), &context, operation, command.clone()).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "registration root mismatch: {body}"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    let correct = owner(
        &pool,
        &f,
        context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await;
    let (status, body) = send(&pool, &correct.router(), &context, operation, command).await;
    assert_eq!(status, StatusCode::CREATED, "root registration: {body}");

    let subject = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_subject_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (subject_context, subject_expiry) =
        database_clock::live_context(&pool, &subject, 600).await;
    let subject_owner = owner(
        &pool,
        &subject,
        subject_context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await;
    let subject_router = subject_owner.router();
    let subject_op = id();
    let (status, body) = send(
        &pool,
        &subject_router,
        &subject_context,
        subject_op,
        subject_command(subject_op, subject_expiry - 5, subject.identity),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "subject mapping: {body}");
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT user_id FROM unified_auth_sdk_mapping_subject WHERE operation_id=?",
    )
    .bind(subject_op.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, subject.identity.user_id.as_bytes());
    let invalid_op = id();
    let mut invalid = subject_command(invalid_op, subject_expiry - 5, subject.identity);
    invalid["value"]["subject"] = json!("another-subject");
    invalid["value"]["identityCardId"] = json!(id().to_string());
    let (status, body) = send(
        &pool,
        &subject_router,
        &subject_context,
        invalid_op,
        invalid,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "unmatched identity card: {body}"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(invalid_op.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_move_requires_permission_in_both_tenants() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create", "update"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let child = id();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,?,'ACTIVE')")
        .bind(child.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_tenant_tree_head SET generation=2 WHERE singleton_id=1")
        .execute(&pool)
        .await
        .unwrap();
    let governance = owner(
        &pool,
        &f,
        context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await;
    let router = governance.router();
    let create = id();
    let (status, body) = send(
        &pool,
        &router,
        &context,
        create,
        tenant_command(create, 0, expiry - 5, "ACTIVE", f.identity.tenant_id),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "initial mapping: {body}");
    let move_op = id();
    let (status, body) = send(
        &pool,
        &router,
        &context,
        move_op,
        tenant_command(move_op, 1, expiry - 5, "ACTIVE", child),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "unauthorized target tenant: {body}"
    );
    let generation: u64 = sqlx::query_scalar("SELECT generation FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=?")
        .bind(b"mapping_app".as_slice()).bind(b"external-tenant".as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 1);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(move_op.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_works_with_append_only_history_privileges() {
    use astral_db::unified_sdk_mapping::{
        inspect_sdk_mapping_trigger_absence, verify_sdk_mapping_writer_privileges,
        SdkMappingPrivilegeError, SdkMappingTriggerObservationError,
    };
    use ed25519_dalek::SigningKey;
    use sqlx::mysql::MySqlPoolOptions;

    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    #[cfg(unix)]
    process_deployment::migrate_runtime_dependencies(&pool).await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let database = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    assert!(
        database.starts_with("astral_rehearsal_")
            && database
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    );
    let suffix = Uuid::new_v4().simple().to_string();
    let user = format!("ut_{}", &suffix[..16]);
    let password = Uuid::new_v4().simple().to_string();
    assert!(user
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    assert!(password.bytes().all(|b| b.is_ascii_hexdigit()));
    // Identifiers and the ephemeral password are generated/whitelisted above;
    // all data-bearing application queries remain parameterized.
    sqlx::raw_sql(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{password}'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let names: Vec<String> = sqlx::query_scalar("SELECT CAST(TABLE_NAME AS CHAR) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE'")
        .fetch_all(&pool).await.unwrap();
    for table in names {
        assert!(table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        if [
            "unified_auth_sdk_mapping_history",
            "unified_auth_sdk_mapping_change",
            "unified_auth_deny_audit",
            "unified_auth_governance_audit",
            "unified_auth_identity_security_audit",
        ]
        .contains(&table.as_str())
        {
            sqlx::raw_sql(&format!(
                "GRANT SELECT,INSERT ON `{database}`.`{table}` TO '{user}'@'%'"
            ))
            .execute(&pool)
            .await
            .unwrap();
        } else if !table.ends_with("_run") {
            sqlx::raw_sql(&format!(
                "GRANT SELECT,INSERT,UPDATE ON `{database}`.`{table}` TO '{user}'@'%'"
            ))
            .execute(&pool)
            .await
            .unwrap();
        } else {
            sqlx::raw_sql(&format!(
                "GRANT SELECT ON `{database}`.`{table}` TO '{user}'@'%'"
            ))
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    let options = (*pool.connect_options())
        .clone()
        .username(&user)
        .password(&password);
    let restricted = MySqlPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(options)
        .await
        .unwrap();
    assert!(matches!(
        verify_sdk_mapping_writer_privileges(&pool, &authority(), CAPTURE_DEADLINE).await,
        Err(SdkMappingPrivilegeError::Mismatch)
    ));
    let writer = verify_sdk_mapping_writer_privileges(&restricted, &authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let observation =
        inspect_sdk_mapping_trigger_absence(&pool, &authority(), &writer, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert_eq!(
        observation.authority_fingerprint(),
        authority().fingerprint()
    );
    assert_eq!(observation.writer_fingerprint(), writer.fingerprint());
    assert!(observation.started_at() <= observation.observed_at());
    assert!(matches!(
        inspect_sdk_mapping_trigger_absence(&restricted, &authority(), &writer, CAPTURE_DEADLINE)
            .await,
        Err(SdkMappingTriggerObservationError::Mismatch)
    ));
    let temporary = PreflightFiles::new();
    let spec = json!({
        "runId": id(), "globalRegistrationTenant": f.identity.tenant_id,
        "validForSeconds": 600, "ddlFenceDigest": hex::encode([51; 32]),
        "writerTopologyFenceDigest": hex::encode([52; 32]), "reviewDigest": hex::encode([53; 32]),
    });
    let spec_path = temporary.write("inspection.json", &serde_json::to_vec(&spec).unwrap());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let binary = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .join("debug/astral-sdk-mapping-preflight");
    assert!(
        binary.is_file(),
        "build the SDK preflight binary before this test"
    );
    let inspector_url = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    let mut writer_url = reqwest::Url::parse(&inspector_url).unwrap();
    writer_url.set_username(&user).unwrap();
    writer_url.set_password(Some(&password)).unwrap();
    let mut inspect = tokio::process::Command::new(&binary);
    inspect
        .env_clear()
        .arg("--inspect")
        .arg(&spec_path)
        .env(
            "ASTRAL_UNIFIED_DATABASE_SERVER_ID",
            std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap(),
        )
        .env("ASTRAL_UNIFIED_DATABASE_NAME", &database)
        .env("ASTRAL_UNIFIED_DATABASE_URL", writer_url.as_str())
        .env("ASTRAL_UNIFIED_INSPECTOR_DATABASE_URL", &inspector_url);
    let inspected = run_preflight_command(inspect).await;
    assert!(
        inspected.status.success(),
        "preflight inspect failed: {}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    let reviewable: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(
        reviewable["plan"]["writerFingerprint"],
        hex::encode(writer.fingerprint())
    );
    let approved = reviewable["planSha256"].as_str().unwrap().to_owned();
    let reviewed_path = temporary.write("reviewed.json", &inspected.stdout);
    let key_path = temporary.write("deployment-key", hex::encode([54; 32]).as_bytes());
    let mut wrong_sign = tokio::process::Command::new(&binary);
    wrong_sign
        .env_clear()
        .arg("--sign")
        .arg(&reviewed_path)
        .env("ASTRAL_UNIFIED_SDK_PREFLIGHT_SIGNING_KEY_FILE", &key_path)
        .env(
            "ASTRAL_UNIFIED_SDK_PREFLIGHT_APPROVED_SHA256",
            hex::encode([55; 32]),
        );
    assert!(!run_preflight_command(wrong_sign).await.status.success());
    let mut sign = tokio::process::Command::new(&binary);
    sign.env_clear()
        .arg("--sign")
        .arg(&reviewed_path)
        .env("ASTRAL_UNIFIED_SDK_PREFLIGHT_SIGNING_KEY_FILE", &key_path)
        .env("ASTRAL_UNIFIED_SDK_PREFLIGHT_APPROVED_SHA256", approved);
    let signed = run_preflight_command(sign).await;
    assert!(
        signed.status.success(),
        "preflight sign failed: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let deployment_key = SigningKey::from_bytes(&[54; 32]);
    let deployment_public = deployment_key.verifying_key().to_bytes();
    let statement = signed.stdout;
    let role = format!("ur_{}", &suffix[..16]);
    assert!(role
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    sqlx::raw_sql(&format!("CREATE ROLE '{role}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("GRANT '{role}'@'%' TO '{user}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        verify_sdk_mapping_writer_privileges(&restricted, &authority(), CAPTURE_DEADLINE).await,
        Err(SdkMappingPrivilegeError::Mismatch)
    ));
    sqlx::raw_sql(&format!("REVOKE '{role}'@'%' FROM '{user}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("DROP ROLE '{role}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&format!("GRANT SELECT ON `{database}`.* TO '{user}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        verify_sdk_mapping_writer_privileges(&restricted, &authority(), CAPTURE_DEADLINE).await,
        Err(SdkMappingPrivilegeError::Mismatch)
    ));
    sqlx::raw_sql(&format!(
        "REVOKE SELECT ON `{database}`.* FROM '{user}'@'%'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(&format!(
        "GRANT UPDATE ON `{database}`.`unified_auth_sdk_mapping_history` TO '{user}'@'%'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        verify_sdk_mapping_writer_privileges(&restricted, &authority(), CAPTURE_DEADLINE).await,
        Err(SdkMappingPrivilegeError::Mismatch)
    ));
    sqlx::raw_sql(&format!(
        "REVOKE UPDATE ON `{database}`.`unified_auth_sdk_mapping_history` FROM '{user}'@'%'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    verify_sdk_mapping_writer_privileges(&restricted, &authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let bootstrap = owner_authority(&pool, &restricted, &f, context.issued_at_ms / 1_000).await;
    assert!(UnifiedSdkMappingGovernance::new_with_deployment(
        bootstrap.clone(),
        f.identity.tenant_id,
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
        &statement,
    )
    .await
    .is_err());
    assert!(UnifiedSdkMappingGovernance::new_with_deployment(
        bootstrap.clone(),
        id(),
        deployment_public,
        &statement,
    )
    .await
    .is_err());
    let governance = Arc::new(
        UnifiedSdkMappingGovernance::new_with_deployment(
            bootstrap,
            f.identity.tenant_id,
            deployment_public,
            &statement,
        )
        .await
        .unwrap(),
    );
    sqlx::raw_sql(&format!(
        "GRANT UPDATE ON `{database}`.`unified_auth_sdk_mapping_history` TO '{user}'@'%'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let denied_operation = id();
    let mut denied_command = tenant_command(
        denied_operation,
        0,
        expiry - 5,
        "ACTIVE",
        f.identity.tenant_id,
    );
    denied_command["appId"] = "drifted_grant_app".into();
    let (status, _) = send(
        &pool,
        &governance.clone().router(),
        &context,
        denied_operation,
        denied_command,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let denied_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(denied_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied_count, 0);
    sqlx::raw_sql(&format!(
        "REVOKE UPDATE ON `{database}`.`unified_auth_sdk_mapping_history` FROM '{user}'@'%'"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let operation = id();
    let (status, body) = send(
        &pool,
        &governance.clone().router(),
        &context,
        operation,
        tenant_command(operation, 0, expiry - 5, "ACTIVE", f.identity.tenant_id),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "restricted mapping writer: {body}"
    );
    for statement in [
        "UPDATE unified_auth_sdk_mapping_history SET generation=generation WHERE operation_id=?",
        "DELETE FROM unified_auth_sdk_mapping_history WHERE operation_id=?",
        "UPDATE unified_auth_sdk_mapping_change SET issued_at=issued_at WHERE operation_id=?",
    ] {
        assert!(sqlx::query(statement)
            .bind(operation.as_bytes().as_slice())
            .execute(&restricted)
            .await
            .is_err());
    }
    // A restricted account cannot see triggers without TRIGGER privilege.
    // Zero visible rows therefore cannot serve as a complete schema proof.
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_hidden_trigger BEFORE INSERT ON unified_auth_sdk_mapping_tenant FOR EACH ROW SET NEW.generation=NEW.generation")
        .execute(&pool).await.unwrap();
    let metadata = "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND TRIGGER_NAME='unified_rehearsal_hidden_trigger'";
    let visible_to_inspector: i64 = sqlx::query_scalar(metadata).fetch_one(&pool).await.unwrap();
    let visible_to_writer: i64 = sqlx::query_scalar(metadata)
        .fetch_one(&restricted)
        .await
        .unwrap();
    assert_eq!(visible_to_inspector, 1);
    assert_eq!(visible_to_writer, 0);
    assert!(matches!(
        inspect_sdk_mapping_trigger_absence(&pool, &authority(), &writer, CAPTURE_DEADLINE).await,
        Err(SdkMappingTriggerObservationError::Mismatch)
    ));
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_hidden_trigger")
        .execute(&pool)
        .await
        .unwrap();
    inspect_sdk_mapping_trigger_absence(&pool, &authority(), &writer, CAPTURE_DEADLINE)
        .await
        .unwrap();
    // Drive the candidate Gateway, a real HTTP boundary, PolicyEngine and the
    // least-privileged writer together. Runtime mounting is exercised below.
    use astral_gateway::unified_governance::UnifiedGovernanceGateway;
    let (profile, bearer) = gateway_bearer(&pool, &context, expiry).await;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, governance.router())
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    let gateway = Arc::new(
        UnifiedGovernanceGateway::new(&profile, vec![42; 32], &format!("http://{address}/"))
            .unwrap(),
    )
    .sdk_mapping_router();
    let gateway_operation = id();
    let mut gateway_command = tenant_command(
        gateway_operation,
        0,
        expiry - 5,
        "ACTIVE",
        f.identity.tenant_id,
    );
    gateway_command["appId"] = "gateway_mapping_app".into();
    let response = gateway
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {bearer}"))
                .header("x-user-id", "forged")
                .body(Body::from(serde_json::to_vec(&gateway_command).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let response_body = axum::body::to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "gateway mapping: {}",
        String::from_utf8_lossy(&response_body)
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND operation_id=?",
    )
    .bind("gateway_mapping_app")
    .bind(gateway_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    stop.send(()).unwrap();
    tokio::time::timeout(CAPTURE_DEADLINE, server)
        .await
        .unwrap()
        .unwrap();
    #[cfg(unix)]
    process_deployment::exercise(process_deployment::RuntimeCase {
        pool: &pool,
        fixture: &f,
        context: &context,
        database: &database,
        writer_url: writer_url.as_str(),
        statement: &statement,
        deployment_public,
        bearer: &bearer,
        profile: &profile,
        expires_at: expiry,
        temporary: &temporary,
    })
    .await;
    restricted.close().await;
    sqlx::raw_sql(&format!("DROP USER '{user}'@'%'"))
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_governance_lost_commit_reply_reconciles_original_operation() {
    use astral_db::unified_sdk_mapping::{
        reconcile_sdk_mapping, SdkMappingAdmissionVerifier, SdkMappingReconcileExpectation,
        SdkMappingRecord, SdkMappingState, SdkMappingValue,
    };
    use astral_gateway::unified_governance::UnifiedGovernanceGateway;
    use sqlx::mysql::MySqlPoolOptions;

    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let (profile, bearer) = gateway_bearer(&pool, &context, expiry).await;
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
    let (address, proxy) =
        super::super::commit_fault_proxy::start_skipping_closed_connections(upstream, false, 1)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(address.port()),
        )
        .await
        .unwrap();
    let governance = owner_with_pools(
        &pool,
        &proxy_pool,
        &f,
        context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await;
    let operation = id();
    let command = tenant_command(operation, 0, expiry - 5, "ACTIVE", f.identity.tenant_id);
    let body = serde_json::to_vec(&command).unwrap();
    let request_digest = unified_gateway_body_digest(&body);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, governance.router())
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    let gateway = Arc::new(
        UnifiedGovernanceGateway::new(&profile, vec![42; 32], &format!("http://{address}/"))
            .unwrap(),
    )
    .sdk_mapping_router();
    let response = gateway
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "lost commit response must remain unknown"
    );
    assert_eq!(
        response.headers().get("x-operation-id").unwrap(),
        operation.to_string().as_str()
    );
    stop.send(()).unwrap();
    tokio::time::timeout(CAPTURE_DEADLINE, server)
        .await
        .unwrap()
        .unwrap();
    let observed = tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(observed, "fault proxy did not observe a successful COMMIT");
    let verifier = SdkMappingAdmissionVerifier::new(
        authority(),
        ed25519_dalek::SigningKey::from_bytes(&[43; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let expected = SdkMappingReconcileExpectation {
        record: SdkMappingRecord {
            app_id: "mapping_app".into(),
            generation: NonZeroU64::new(1).unwrap(),
            state: SdkMappingState::Active,
            valid_until: expiry - 5,
            operation_id: operation,
            value: SdkMappingValue::Tenant {
                external_tenant_id: "external-tenant".into(),
                tenant_id: f.identity.tenant_id,
            },
        },
        actor: f.identity,
        request_digest,
    };
    let receipt =
        reconcile_sdk_mapping(&pool, &authority(), &verifier, &expected, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert_eq!(receipt.operation_id(), operation);
    assert_eq!(receipt.generation(), 1);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_history WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}
