//! A signed Gateway request, pinned bootstrap and real MySQL decisions.

use astral_common::unified_gateway::encode_unified_gateway_headers;
use astral_common::unified_gateway::{UnifiedAccessClaims, UNIFIED_ACCESS_TYP};
use astral_gateway::unified_self_read::UnifiedSelfReadGateway;
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use policy_engine::UnifiedDenyReason;
use sqlx::Row;
use std::sync::Arc;
use tower::ServiceExt;

use super::*;

fn observed() -> ObservedGatewayRequest<'static> {
    ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    }
}

async fn configured(pool: &MySqlPool, f: &Fixture, now: i64) -> UnifiedBootstrapSelfAuthority {
    configured_route(pool, f, now, "/main/api/v1/test").await
}

async fn configured_route(
    pool: &MySqlPool,
    f: &Fixture,
    now: i64,
    path: &str,
) -> UnifiedBootstrapSelfAuthority {
    configured_route_action(pool, f, now, path, "read").await
}

async fn configured_route_action(
    pool: &MySqlPool,
    f: &Fixture,
    now: i64,
    path: &str,
    action: &str,
) -> UnifiedBootstrapSelfAuthority {
    let captured = capture_card_candidates(
        pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    UnifiedBootstrapSelfAuthority::new(
        pool.clone(),
        UnifiedBootstrapAuthorityConfig {
            database: authority(),
            gateway_secret: vec![42; 32],
            signing_seed: [43; 32],
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                path.into(),
                f.resource.clone(),
                action.into(),
            )
            .unwrap(),
            registry_generation: registry.generation(),
            registry_hash: *registry.content_hash(),
            anchors: f.anchors.clone(),
            limits: limits(),
            max_gateway_skew_ms: 60_000,
        },
    )
    .unwrap()
}

fn signed_collection_request(
    original: &UnifiedGatewayContext,
    path: &str,
) -> axum::http::Request<axum::body::Body> {
    let mut context = original.clone();
    context.path_and_query = path.to_owned();
    context.issued_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = axum::http::Request::builder()
        .uri(path)
        .body(axum::body::Body::empty())
        .unwrap();
    *request.headers_mut() = headers;
    request
}

async fn response_fenced_authority(
    pool: &MySqlPool,
    f: &Fixture,
    observed_at: i64,
) -> (
    Arc<UnifiedBootstrapSelfAuthority>,
    Arc<policy_engine::unified_request_fence::LocalRequestFence>,
) {
    use astral_db::unified_governance_fence::GovernanceFenceVerifier;
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::LocalRequestFence;

    let database = authority();
    let key = SigningKey::from_bytes(&[61; 32]);
    let membership = FenceMembership::prepare(
        id(),
        database.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(), id(), key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority = configured(pool, f, observed_at)
        .await
        .with_local_request_fence(Arc::clone(&fence))
        .with_governance_fence_verifier(Arc::new(
            GovernanceFenceVerifier::new(database.fingerprint(), membership).unwrap(),
        ))
        .unwrap();
    (Arc::new(authority), fence)
}

#[path = "bootstrap_terminal.rs"]
mod terminal;
use terminal::{assert_denial_holds_fence, assert_http_response_holds_fence};

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn fenced_user_card_response_holds_registration_until_body_emission() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "ALLOW", "user_card".into(), &["read"], false).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let (authority, fence) =
        response_fenced_authority(&pool, &f, context.issued_at_ms / 1_000).await;
    let path = format!("/main/api/v1/user-cards/{}", f.identity.user_card_id);
    assert_http_response_holds_fence(
        authority.user_card_read_router(),
        &context,
        &path,
        &fence,
        f.identity,
    )
    .await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sensitive_read_audit WHERE actor_user_id=?",
    )
    .bind(f.identity.user_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn fenced_rule_set_responses_hold_registration_until_body_emission() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "ALLOW", "rule_set".into(), &["read"], true).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let (authority, fence) =
        response_fenced_authority(&pool, &f, context.issued_at_ms / 1_000).await;
    let router = authority.rule_set_read_router();
    for path in [
        "/main/api/v1/rule-sets".to_owned(),
        format!("/main/api/v1/rule-sets/{}", f.rule_set),
    ] {
        assert_http_response_holds_fence(router.clone(), &context, &path, &fence, f.identity).await;
    }
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn fenced_user_card_denial_holds_registration_until_body_emission() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "DENY", "user_card".into(), &["read"], false).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let (authority, fence) =
        response_fenced_authority(&pool, &f, context.issued_at_ms / 1_000).await;
    let path = format!("/main/api/v1/user-cards/{}", f.identity.user_card_id);
    assert_denial_holds_fence(
        &pool,
        authority.user_card_read_router(),
        &context,
        &path,
        &fence,
        f.identity,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn fenced_rule_set_denials_hold_registration_until_body_emission() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "DENY", "rule_set".into(), &["read"], true).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let (authority, fence) =
        response_fenced_authority(&pool, &f, context.issued_at_ms / 1_000).await;
    let router = authority.rule_set_read_router();
    for path in [
        "/main/api/v1/rule-sets".to_owned(),
        format!("/main/api/v1/rule-sets/{}", f.rule_set),
    ] {
        assert_denial_holds_fence(&pool, router.clone(), &context, &path, &fence, f.identity).await;
    }
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn fenced_self_denial_holds_registration_until_body_emission() {
    use policy_engine::unified_request_fence::LocalFenceScope;
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "DENY", "user_card".into(), &["read"], false).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let (authority, fence) =
        response_fenced_authority(&pool, &f, context.issued_at_ms / 1_000).await;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let direct = authority
        .policy_engine()
        .unwrap()
        .evaluate(&request, &bound)
        .await;
    let UnifiedPolicyDecision::Deny { ref validity, .. } = direct else {
        panic!("expected direct audited denial")
    };
    assert!(validity.has_local_request_fence());
    let direct_op = id();
    let scope = LocalFenceScope::Card {
        tenant: f.identity.tenant_id,
        card: f.identity.user_card_id,
    };
    fence.begin(direct_op, [84; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(direct_op, [84; 32]), Ok(false));
    drop(direct);
    assert_eq!(fence.operation_drained(direct_op, [84; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(direct_op, [84; 32])
        .unwrap();
    assert_denial_holds_fence(
        &pool,
        authority.self_read_router(),
        &context,
        "/main/api/v1/test",
        &fence,
        f.identity,
    )
    .await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=?")
            .bind(f.identity.tenant_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn response_expires_at_original_deadline_even_after_admission() {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let pool = isolated_pool().await;
    let fixture = fixture(&pool).await;
    let (context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let fence = Arc::new(LocalRequestFence::new_generation_bound(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let observed_at = std::time::Instant::now();
    let original_deadline = observed_at + Duration::from_secs(3);
    fence
        .install_recovery_window(&checkpoint, observed_at, Duration::from_secs(3))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    // Install the live owner before admitting the response. Renewing that
    // owner's horizon later cannot extend an already admitted request.
    let extended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let horizon = extended.clone();
    let _owner = fence
        .bind_generation(Arc::new(move || {
            let extra = if horizon.load(std::sync::atomic::Ordering::Acquire) {
                5
            } else {
                0
            };
            Some(original_deadline + Duration::from_secs(extra))
        }))
        .unwrap();
    let authority = Arc::new(
        configured(&pool, &fixture, context.issued_at_ms / 1_000)
            .await
            .with_local_request_fence(Arc::clone(&fence)),
    );
    let response = authority
        .self_read_router()
        .oneshot(signed_collection_request(&context, "/main/api/v1/test"))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    extended.store(true, std::sync::atomic::Ordering::Release);
    let operation = id();
    let scope = LocalFenceScope::Card {
        tenant: fixture.identity.tenant_id,
        card: fixture.identity.user_card_id,
    };
    fence.begin(operation, [95; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [95; 32]), Ok(false));
    tokio::time::sleep_until((original_deadline + Duration::from_millis(100)).into()).await;
    assert_eq!(fence.operation_drained(operation, [95; 32]), Ok(true));
    assert!(axum::body::to_bytes(response.into_body(), 4096)
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires a fresh, empty run-owned MySQL 8 schema before any audited reads"]
async fn audit_schema_rejects_regrouped_sensitive_read_ids() {
    let pool = isolated_pool().await;
    // MySQL validates existing rows when adding an enforced CHECK. The
    // deliberately malformed expression coerces binary IDs to numbers.
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_sensitive_read_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "run this DDL fixture on a fresh schema");
    astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
        &pool,
        &authority(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    // Identical tokens with different grouping do not mean the same CHECK.
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit DROP CHECK ck_unified_sensitive_read_ids",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_audit ADD CONSTRAINT ck_unified_sensitive_read_ids CHECK (audit_id <> (0x00000000000000000000000000000000 AND tenant_id <> 0x00000000000000000000000000000000) AND actor_user_id <> 0x00000000000000000000000000000000 AND actor_identity_card_id <> 0x00000000000000000000000000000000 AND actor_user_card_id <> 0x00000000000000000000000000000000 AND session_id <> 0x00000000000000000000000000000000 AND target_id <> 0x00000000000000000000000000000000)")
        .execute(&pool).await.unwrap();
    assert_eq!(
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &pool,
            &authority(),
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_sensitive_read_audit::SensitiveReadAuditError::Conflict)
    );
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit DROP CHECK ck_unified_sensitive_read_ids",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_audit ADD CONSTRAINT ck_unified_sensitive_read_ids CHECK (audit_id <> 0x00000000000000000000000000000000 AND tenant_id <> 0x00000000000000000000000000000000 AND actor_user_id <> 0x00000000000000000000000000000000 AND actor_identity_card_id <> 0x00000000000000000000000000000000 AND actor_user_card_id <> 0x00000000000000000000000000000000 AND session_id <> 0x00000000000000000000000000000000 AND target_id <> 0x00000000000000000000000000000000)")
        .execute(&pool).await.unwrap();
    astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
        &pool,
        &authority(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn user_card_read_checks_owner_tenant_session_and_durable_deny() {
    let pool = isolated_pool().await;
    astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
        &pool,
        &authority(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit ADD COLUMN unexpected VARBINARY(1) NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &pool,
            &authority(),
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_sensitive_read_audit::SensitiveReadAuditError::Conflict)
    );
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_audit DROP COLUMN unexpected")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit DROP CHECK ck_unified_sensitive_read_time",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_audit ADD CONSTRAINT ck_unified_sensitive_read_time CHECK (created_at >= 0)")
        .execute(&pool).await.unwrap();
    assert_eq!(
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &pool,
            &authority(),
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_sensitive_read_audit::SensitiveReadAuditError::Conflict)
    );
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit DROP CHECK ck_unified_sensitive_read_time",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_audit ADD CONSTRAINT ck_unified_sensitive_read_time CHECK (created_at > 0)")
        .execute(&pool).await.unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit ALTER COLUMN created_at SET DEFAULT 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &pool,
            &authority(),
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_sensitive_read_audit::SensitiveReadAuditError::Conflict)
    );
    sqlx::query(
        "ALTER TABLE unified_auth_sensitive_read_audit ALTER COLUMN created_at DROP DEFAULT",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_sensitive_read_test_trigger BEFORE INSERT ON unified_auth_sensitive_read_audit FOR EACH ROW SET NEW.resource_type=NEW.resource_type")
        .execute(&pool).await.unwrap();
    assert_eq!(
        astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
            &pool,
            &authority(),
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_sensitive_read_audit::SensitiveReadAuditError::Conflict)
    );
    sqlx::raw_sql("DROP TRIGGER unified_sensitive_read_test_trigger")
        .execute(&pool)
        .await
        .unwrap();
    astral_db::unified_sensitive_read_audit::verify_sensitive_read_schema(
        &pool,
        &authority(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let f = fixture_with_rules(&pool, false, "ALLOW", "user_card".into(), &["read"], false).await;
    let (mut context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let service = Arc::new(configured(&pool, &f, context.issued_at_ms / 1_000).await);
    let router = service.clone().user_card_read_router();
    let path = format!("/main/api/v1/user-cards/{}", f.identity.user_card_id);
    let missing = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(&path)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), axum::http::StatusCode::UNAUTHORIZED);
    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, &path))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let audit_id: AuthorizationId = response.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    let stored_output: Vec<u8> = sqlx::query_scalar("SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND actor_user_id=? AND tenant_id=? AND target_id=?")
        .bind(audit_id.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(stored_output.as_slice(), Sha256::digest(&body).as_slice());
    let row = sqlx::query(
        "SELECT request_sha256,created_at FROM unified_auth_sensitive_read_audit WHERE audit_id=?",
    )
    .bind(audit_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let request_digest: Vec<u8> = row.try_get("request_sha256").unwrap();
    let intent = astral_db::unified_sensitive_read_audit::SensitiveReadAuditIntent {
        input: astral_db::unified_sensitive_read_audit::SensitiveReadAuditInput {
            audit_id,
            actor: f.identity,
            session_id: context.session_id,
            target_id: f.identity.user_card_id,
            resource: "user_card".into(),
            action: "read".into(),
            request_digest: request_digest.try_into().unwrap(),
            output_digest: stored_output.try_into().unwrap(),
        },
        created_at: row.try_get("created_at").unwrap(),
    };
    use astral_db::unified_sensitive_read_audit::{
        reconcile_sensitive_read_audit, stage_sensitive_read_audit, SensitiveReadAuditError,
    };
    reconcile_sensitive_read_audit(&pool, &authority(), &intent, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut tampered_intent = intent.clone();
    tampered_intent.input.output_digest[0] ^= 1;
    assert_eq!(
        reconcile_sensitive_read_audit(&pool, &authority(), &tampered_intent, CAPTURE_DEADLINE)
            .await,
        Err(SensitiveReadAuditError::Conflict)
    );
    let mut missing_intent = intent.clone();
    missing_intent.input.audit_id = id();
    assert_eq!(
        reconcile_sensitive_read_audit(&pool, &authority(), &missing_intent, CAPTURE_DEADLINE)
            .await,
        Err(SensitiveReadAuditError::Unknown)
    );
    let mut duplicate_tx = pool.begin().await.unwrap();
    assert_eq!(
        stage_sensitive_read_audit(
            &mut duplicate_tx,
            &authority(),
            intent.input.clone(),
            CAPTURE_DEADLINE
        )
        .await,
        Err(SensitiveReadAuditError::Unknown)
    );
    duplicate_tx.rollback().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["userCardId"], f.identity.user_card_id.to_string());
    assert_eq!(body["userId"], f.identity.user_id.to_string());
    assert_eq!(body["tenantId"], f.identity.tenant_id.to_string());
    assert_eq!(body["state"], "ACTIVE");

    let other_card = id();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(other_card.as_bytes().as_slice())
        .bind(f.confirmer.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let other_path = format!("/main/api/v1/user-cards/{other_card}");
    let mut tampered = signed_collection_request(&context, &path);
    *tampered.uri_mut() = other_path.parse().unwrap();
    assert_eq!(
        router.clone().oneshot(tampered).await.unwrap().status(),
        axum::http::StatusCode::UNAUTHORIZED
    );
    let denied = router
        .clone()
        .oneshot(signed_collection_request(&context, &other_path))
        .await
        .unwrap();
    assert_eq!(denied.status(), axum::http::StatusCode::FORBIDDEN);
    assert!(denied.headers().contains_key("x-authorization-audit-id"));

    let foreign_tenant = id();
    let foreign_card = id();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(foreign_tenant.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(foreign_card.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .bind(foreign_tenant.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let foreign_path = format!("/main/api/v1/user-cards/{foreign_card}");
    assert_eq!(
        router
            .clone()
            .oneshot(signed_collection_request(&context, &foreign_path))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );

    let another_own_card = id();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(another_own_card.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let another_path = format!("/main/api/v1/user-cards/{another_own_card}");
    sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
        .bind(another_own_card.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, &another_path))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["state"], "DISABLED");

    // Exercise the actual unified Gateway against the real TrustGraph route.
    // The Gateway authenticates a JWT, discards the forged identity header,
    // and signs the exact target path before the transaction above runs.
    let profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4(), Uuid::new_v4()),
        kid: "card-read-test".into(),
        issuer: "identity-test".into(),
        audience: "gateway-test".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: f.identity.user_id,
        token_id: context.token_id,
        session_id: context.session_id,
        family_id: context.family_id,
        identity_card_id: f.identity.identity_card_id,
        user_card_id: f.identity.user_card_id,
        user_card_tenant_id: f.identity.tenant_id,
        session_version: context.session_generation,
        session_epoch: context.session_epoch,
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: expiry.try_into().unwrap(),
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    let token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    context.token_digest = Sha256::digest(token.as_bytes()).into();
    sqlx::query("UPDATE unified_auth_access_token SET token_digest=? WHERE token_id=?")
        .bind(context.token_digest.as_slice())
        .bind(context.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let upstream_router = service.clone().user_card_read_router();
    let upstream =
        tokio::spawn(async move { axum::serve(listener, upstream_router).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{address}")).unwrap(),
            astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH.into(),
        )
        .unwrap(),
    )
    .router();
    let gateway_request = |target: &str| {
        axum::http::Request::builder()
            .uri(target)
            .header("authorization", format!("Bearer {token}"))
            .header("x-gateway-context-user-id", id().to_string())
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let gateway_allowed = gateway
        .clone()
        .oneshot(gateway_request(&path))
        .await
        .unwrap();
    assert_eq!(gateway_allowed.status(), axum::http::StatusCode::OK);
    let gateway_audit: AuthorizationId = gateway_allowed.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let gateway_body = axum::body::to_bytes(gateway_allowed.into_body(), 16 * 1024)
        .await
        .unwrap();
    let stored_output: Vec<u8> = sqlx::query_scalar("SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND target_id=?")
        .bind(gateway_audit.as_bytes().as_slice()).bind(f.identity.user_card_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(
        stored_output.as_slice(),
        Sha256::digest(&gateway_body).as_slice()
    );
    assert_eq!(
        gateway
            .clone()
            .oneshot(gateway_request(&other_path))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::FORBIDDEN
    );
    assert_eq!(
        gateway
            .clone()
            .oneshot(gateway_request(&format!("{path}?x=1")))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::BAD_REQUEST
    );

    // Missing audit storage cannot be converted into an allowed sensitive read.
    sqlx::query("RENAME TABLE unified_auth_sensitive_read_audit TO unified_auth_sensitive_read_audit_isolated")
        .execute(&pool).await.unwrap();
    let unavailable = gateway
        .clone()
        .oneshot(gateway_request(&path))
        .await
        .unwrap();
    sqlx::query("RENAME TABLE unified_auth_sensitive_read_audit_isolated TO unified_auth_sensitive_read_audit")
        .execute(&pool).await.unwrap();
    assert_eq!(
        unavailable.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(unavailable
        .headers()
        .contains_key("x-authorization-audit-id"));

    sqlx::query("UPDATE unified_auth_session SET session_state='REVOKED' WHERE session_id=?")
        .bind(context.session_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        router
            .oneshot(signed_collection_request(&context, &path))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        gateway
            .oneshot(gateway_request(&path))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    upstream.abort();
    let _ = upstream.await;

    let denied_fixture =
        fixture_with_rules(&pool, false, "DENY", "user_card".into(), &["read"], false).await;
    let (denied_context, _) = database_clock::live_context(&pool, &denied_fixture, 600).await;
    let denied_service =
        Arc::new(configured(&pool, &denied_fixture, denied_context.issued_at_ms / 1_000).await);
    let denied_path = format!(
        "/main/api/v1/user-cards/{}",
        denied_fixture.identity.user_card_id
    );
    let denied = denied_service
        .user_card_read_router()
        .oneshot(signed_collection_request(&denied_context, &denied_path))
        .await
        .unwrap();
    assert_eq!(denied.status(), axum::http::StatusCode::FORBIDDEN);
    let audit_id: AuthorizationId = denied.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires guarded MySQL 8 with the current unified schema"]
async fn user_card_read_lost_audit_commit_response_remains_unknown_and_reconciles() {
    use astral_db::unified_sensitive_read_audit::{
        reconcile_sensitive_read_audit, SensitiveReadAuditInput, SensitiveReadAuditIntent,
    };
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedCard {
        user_card_id: AuthorizationId,
        user_id: AuthorizationId,
        tenant_id: AuthorizationId,
        state: astral_types::unified_authorization::UserCardState,
        binding_set_generation: u64,
        validity: Option<astral_types::unified_authorization::ValidityWindow>,
    }

    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "ALLOW", "user_card".into(), &["read"], false).await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        context.issued_at_ms / 1_000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let path = format!("/main/api/v1/user-cards/{}", f.identity.user_card_id);
    context.path_and_query = path.clone();
    context.issued_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: &path,
        body: b"",
        operation_id: None,
    };
    let verified = astral_common::unified_gateway::verify_unified_gateway_headers(
        &[42; 32],
        &headers,
        &observed,
        context.issued_at_ms,
        30_000,
        1,
    )
    .unwrap();
    let bound = prepare_unified_authorization_request(
        &verified,
        "user_card",
        "read",
        UnifiedTargetCandidate::Object {
            object_key: f.identity.user_card_id.as_bytes().to_vec(),
            owner: f.identity.user_id,
            tenant: f.identity.tenant_id,
            relation: policy_engine::unified_rules::TenantRelation::Unknown,
            revision: NonZeroU64::new(1).unwrap(),
            valid_until: None,
        },
    )
    .unwrap();
    let output = serde_json::to_vec(&ExpectedCard {
        user_card_id: f.identity.user_card_id,
        user_id: f.identity.user_id,
        tenant_id: f.identity.tenant_id,
        state: astral_types::unified_authorization::UserCardState::Active,
        binding_set_generation: 1,
        validity: None,
    })
    .unwrap();
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
    let (proxy_address, proxy) =
        super::super::commit_fault_proxy::lose_sensitive_audit_reply(upstream)
            .await
            .unwrap();
    let loopback = std::net::Ipv4Addr::LOCALHOST.to_string();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host(&loopback)
                .port(proxy_address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let service = Arc::new(
        UnifiedBootstrapSelfAuthority::new(
            proxy_pool,
            UnifiedBootstrapAuthorityConfig {
                database: authority(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    f.resource.clone(),
                    "read".into(),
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
    );
    let mut request = axum::http::Request::builder()
        .uri(&path)
        .body(axum::body::Body::empty())
        .unwrap();
    *request.headers_mut() = headers;
    let response = service
        .user_card_read_router()
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let audit_id: AuthorizationId = response.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap());

    let row = sqlx::query("SELECT request_sha256,output_sha256,created_at FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND actor_user_id=? AND tenant_id=? AND target_id=?")
        .bind(audit_id.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    let request_digest: Vec<u8> = row.try_get("request_sha256").unwrap();
    let output_digest: Vec<u8> = row.try_get("output_sha256").unwrap();
    assert_eq!(request_digest.as_slice(), bound.digest());
    assert_eq!(output_digest.as_slice(), Sha256::digest(&output).as_slice());
    let intent = SensitiveReadAuditIntent {
        input: SensitiveReadAuditInput {
            audit_id,
            actor: f.identity,
            session_id: context.session_id,
            target_id: f.identity.user_card_id,
            resource: "user_card".into(),
            action: "read".into(),
            request_digest: *bound.digest(),
            output_digest: Sha256::digest(&output).into(),
        },
        created_at: row.try_get("created_at").unwrap(),
    };
    reconcile_sensitive_read_audit(&pool, &authority(), &intent, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sensitive_read_audit WHERE audit_id=?",
    )
    .bind(audit_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn rule_set_collection_checks_scope_publication_and_bounded_pagination() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(&pool, false, "ALLOW", "rule_set".into(), &["read"], true).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let service = Arc::new(configured(&pool, &f, context.issued_at_ms / 1_000).await);
    let router = service.rule_set_read_router();
    let path = "/main/api/v1/rule-sets";
    let missing = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), axum::http::StatusCode::UNAUTHORIZED);
    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, path))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["ruleSetId"], f.rule_set.to_string());
    assert!(body["nextAfter"].is_null());

    let after = format!("{path}?after={}", f.rule_set);
    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, &after))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(body["items"].as_array().unwrap().is_empty());
    let mut tampered = signed_collection_request(&context, path);
    *tampered.uri_mut() = after.parse().unwrap();
    assert_eq!(
        router.clone().oneshot(tampered).await.unwrap().status(),
        axum::http::StatusCode::UNAUTHORIZED
    );

    // A source row without a published version must not be skipped as if the
    // page were complete. These rows exist only in the disposable test DB.
    let mut extra = Vec::new();
    for _ in 0..7 {
        let set = id();
        sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(set.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
            .bind(b"1".as_slice()).execute(&pool).await.unwrap();
        extra.push(set);
    }
    assert_eq!(
        router
            .clone()
            .oneshot(signed_collection_request(&context, path))
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );

    // The candidate page is bounded and its continuation names a returned
    // item. It still requires the engine and publication checks above.
    let mut page_context = context.clone();
    page_context.path_and_query = path.into();
    page_context.issued_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: path,
        body: b"",
        operation_id: None,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &page_context).unwrap();
    let gateway = verify_unified_gateway_context(
        &[42; 32],
        page_context.clone(),
        &signature,
        &actual,
        page_context.issued_at_ms,
        30_000,
        1,
    )
    .unwrap();
    let owner = authority();
    let mut tx = pool.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            &gateway,
            page_context.issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor
            .lock_rule_set_collection(&owner, &gateway, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let page = scope.page();
        assert_eq!(page.ids().len(), 8);
        assert_eq!(page.next_after(), page.ids().last().copied());
        assert!(matches!(
            page.lock_item(&owner, id(), CAPTURE_DEADLINE).await,
            Err(GovernanceBindingLockError::InvalidRequest)
        ));
    }
    tx.rollback().await.unwrap();
    for set in extra {
        sqlx::query("DELETE FROM memory_rule_set WHERE rule_set_id=?")
            .bind(set.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    let denied = fixture_with_rules(&pool, false, "DENY", "rule_set".into(), &["read"], true).await;
    let (denied_context, _) = database_clock::live_context(&pool, &denied, 600).await;
    let denied_service =
        Arc::new(configured(&pool, &denied, denied_context.issued_at_ms / 1_000).await);
    let denied_response = denied_service
        .rule_set_read_router()
        .oneshot(signed_collection_request(&denied_context, path))
        .await
        .unwrap();
    assert_eq!(denied_response.status(), axum::http::StatusCode::FORBIDDEN);
    assert!(denied_response
        .headers()
        .get("x-authorization-audit-id")
        .is_some());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn approved_self_read_allows_and_revoked_session_fails_closed() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = configured(&pool, &f, context.issued_at_ms / 1_000).await;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    assert_eq!(bound.identity(), f.identity);
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let engine = authority.policy_engine().unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Allow { .. }),
        "{decision:?}"
    );

    let mut tampered = headers.clone();
    tampered.insert(
        "x-gateway-context-user-id",
        id().to_string().parse().unwrap(),
    );
    assert!(authority.bind(&tampered, &observed()).is_err());
    let wrong_path = ObservedGatewayRequest {
        path_and_query: "/main/api/v1/other",
        ..observed()
    };
    assert!(authority.bind(&headers, &wrong_path).is_err());

    sqlx::query("UPDATE unified_auth_credential SET credential_state='DISABLED' WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
    sqlx::query("UPDATE unified_auth_credential SET credential_state='ACTIVE', generation=2 WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
    // Disposable fixture reset isolates the independent session-revocation
    // assertion; production credential generations must never move backward.
    sqlx::query("UPDATE unified_auth_credential SET generation=1 WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_credential SET mfa_required=1 WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
    sqlx::query("UPDATE unified_auth_credential SET mfa_required=0 WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("UPDATE unified_auth_session SET session_state='REVOKED' WHERE session_id=?")
        .bind(context.session_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn self_request_cannot_be_reused_after_gateway_deadline() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = configured(&pool, &f, context.issued_at_ms / 1_000).await;
    let now_ms: i64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    context.issued_at_ms = now_ms - 57_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    assert!(bound.policy_request(id(), CAPTURE_DEADLINE).is_ok());
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert!(bound.policy_request(id(), CAPTURE_DEADLINE).is_err());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn locked_governance_probe_and_recheck_use_the_same_authoritative_transaction() {
    use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
    use astral_db::unified_governance_fence::GovernanceFenceVerifier;
    use astral_db::unified_policy_snapshot::{
        capture_pinned_policy_evidence_in_transaction, unified_policy_scope_key,
        UnifiedPolicySnapshotPins,
    };
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use astral_types::unified_authorization::{PublicationScope, PublicationScopeKind};
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::LocalRequestFence;
    use policy_engine::{
        UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
        UnifiedMutationRecheckDecision,
    };

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    context.operation_id = Some(id());
    context.body_digest = unified_gateway_body_digest(b"{}");
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: b"{}",
        operation_id: context.operation_id,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let gateway = verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &actual,
        context.issued_at_ms,
        30_000,
        1024,
    )
    .unwrap();
    let bound = prepare_unified_authorization_request(
        &gateway,
        &f.resource,
        "read",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap();
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let owner = authority();
    let fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    // Synthetic ready state in this isolated fixture only.
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let node = SigningKey::from_bytes(&[61; 32]);
    let membership = FenceMembership::prepare(
        id(),
        owner.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(), id(), node.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let verifier = GovernanceFenceVerifier::new(owner.fingerprint(), membership).unwrap();
    let service_authority = configured(&pool, &f, context.issued_at_ms / 1_000)
        .await
        .with_local_request_fence(fence)
        .with_governance_fence_verifier(Arc::new(verifier))
        .unwrap();
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        context.issued_at_ms / 1_000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let anchors = f
        .anchors
        .iter()
        .cloned()
        .map(|anchor| (unified_policy_scope_key(anchor.scope()), anchor))
        .collect();
    let engine = service_authority.policy_engine().unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            &gateway,
            context.issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut scope = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let repository = service_authority
            .transaction_policy_repository(&mut scope, &bound)
            .unwrap();
        let probe = UnifiedMutationProbe::new(&request).unwrap();
        let UnifiedMutationProbeDecision::Candidate(candidate) =
            engine.evaluate(&probe, &repository).await
        else {
            panic!("locked, signed bootstrap state must yield a candidate");
        };
        let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
        assert_eq!(
            engine.evaluate(&recheck, &repository).await,
            UnifiedMutationRecheckDecision::Unchanged
        );
        assert!(matches!(
            engine.evaluate(&request, &repository).await,
            UnifiedPolicyDecision::Pending {
                reason: UnifiedPendingReason::CommitGuardUnavailable,
                ..
            }
        ));
        drop(repository);

        let card_scope = PublicationScope {
            tenant_id: f.identity.tenant_id,
            aggregate_id: f.identity.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let rule_scopes: Vec<_> = scope
            .rule_sets()
            .iter()
            .map(|rule_set| PublicationScope {
                tenant_id: f.identity.tenant_id,
                aggregate_id: *rule_set,
                kind: PublicationScopeKind::SharedRuleSet,
            })
            .collect();
        let mut pins = UnifiedPolicySnapshotPins {
            database: &owner,
            governance_public_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
            registry_generation: registry.generation(),
            registry_hash: *registry.content_hash(),
            anchors: &anchors,
            limits: limits(),
            max_gateway_skew_ms: 60_000,
        };
        let mut wrong_card = card_scope;
        wrong_card.tenant_id = id();
        assert!(capture_pinned_policy_evidence_in_transaction(
            scope.transaction(),
            &pins,
            &bound,
            &request,
            wrong_card,
            &rule_scopes,
            [71; 32],
        )
        .await
        .is_err());
        assert!(capture_pinned_policy_evidence_in_transaction(
            scope.transaction(),
            &pins,
            &bound,
            &request,
            card_scope,
            &[],
            [71; 32],
        )
        .await
        .is_err());
        pins.registry_hash[0] ^= 1;
        assert!(capture_pinned_policy_evidence_in_transaction(
            scope.transaction(),
            &pins,
            &bound,
            &request,
            card_scope,
            &rule_scopes,
            [71; 32],
        )
        .await
        .is_err());
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn locked_governance_action_resolves_owner_and_impact_before_engine_probe() {
    exercise_locked_governance_action(false, false).await;
}

#[tokio::test]
#[ignore = "requires a fresh run-owned MySQL 8 schema with atomic candidate tables"]
async fn atomic_governance_commits_source_audit_outbox_and_version_together() {
    exercise_locked_governance_action(true, false).await;
}

#[tokio::test]
#[ignore = "requires two distinct guarded MySQL instances with fresh schemas"]
async fn witnessed_atomic_governance_survives_key_rotation_and_quarantines_compromise() {
    exercise_locked_governance_action(true, true).await;
}

async fn exercise_locked_governance_action(commit_atomic: bool, with_witness: bool) {
    use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
    use astral_db::unified_rollback_source::RollbackSourceWriter;
    use astral_db::unified_rollback_witness::genesis_signature_message;
    use ed25519_dalek::Signer;
    use policy_engine::{
        UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
        UnifiedMutationRecheckDecision,
    };
    use serde_json::json;

    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "remove").await;
    let (mut context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let now = context.issued_at_ms / 1_000;
    let profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: "isolated-access-key-for-tests-0123456789".into(),
        kid: "isolated-unified".into(),
        issuer: "isolated-identity".into(),
        audience: "isolated-gateway".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let timestamp = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: f.identity.user_id,
        token_id: context.token_id,
        session_id: context.session_id,
        family_id: context.family_id,
        identity_card_id: f.identity.identity_card_id,
        user_card_id: f.identity.user_card_id,
        user_card_tenant_id: f.identity.tenant_id,
        session_version: context.session_generation,
        session_epoch: context.session_epoch,
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: timestamp,
        nbf: timestamp,
        exp: expiry.try_into().unwrap(),
    };
    let mut token_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    token_header.typ = Some(UNIFIED_ACCESS_TYP.into());
    token_header.kid = Some(profile.kid.clone());
    let token = jsonwebtoken::encode(
        &token_header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    context.token_digest = Sha256::digest(token.as_bytes()).into();
    sqlx::query("UPDATE unified_auth_access_token SET token_digest=? WHERE token_id=?")
        .bind(context.token_digest.as_slice())
        .bind(context.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let binding = &captured.bindings[0];
    let set = captured.rules.rule_sets.get(&f.rule_set).unwrap();
    let current = set.current_version.as_ref().unwrap();
    let confirmation_digest = binding_confirmation_set_digest(
        binding.binding_id,
        f.rule_set,
        captured
            .rules
            .binding_confirmations
            .get(&binding.binding_id)
            .unwrap(),
    )
    .unwrap();
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": f.identity.tenant_id,
        "changes": [{
            "operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": f.rule_set, "generation": set.generation.unwrap(),
                "currentVersion": std::str::from_utf8(&current.version).unwrap(),
                "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": {"userCardId": f.identity.user_card_id,
                "generation": captured.generations.binding_set.unwrap()},
            "action": {"kind": "UNBIND_RULE_SET", "beneficiaryUserId": f.identity.user_id,
                "bindingBefore": {"bindingId": binding.binding_id, "userCardId": binding.user_card_id,
                    "ruleSetId": binding.rule_set_id, "layer": binding.layer,
                    "validity": binding.validity, "ownerScope": binding.owner_scope,
                    "tenantScope": binding.tenant_scope},
                "confirmationSetDigest": hex::encode(confirmation_digest),
                "affectedScope": "scope"}
        }]
    })).unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    context.operation_id = Some(batch_id);
    context.body_digest = unified_gateway_body_digest(&body);
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    let service_authority = Arc::new(configured(&pool, &f, now).await);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bad_headers = encode_unified_gateway_headers(&[44; 32], &context).unwrap();
    assert!(service_authority
        .bind_governance(&bad_headers, &actual)
        .is_err());
    let changed = ObservedGatewayRequest {
        body: b"{}",
        ..actual
    };
    assert!(service_authority
        .bind_governance(&headers, &changed)
        .is_err());
    let trusted = service_authority
        .bind_governance(&headers, &actual)
        .unwrap();
    let other_authority = configured(&pool, &f, now).await;
    let other_trusted = other_authority.bind_governance(&headers, &actual).unwrap();
    let owner = authority();
    let root = ed25519_dalek::SigningKey::from_bytes(&[74; 32]);
    let governance_signer = ed25519_dalek::SigningKey::from_bytes(&[43; 32]);
    let governance_key = astral_db::unified_governance_keys::GovernanceKeyRecord::new(
        governance_signer.verifying_key().to_bytes(),
        astral_db::unified_governance_keys::GovernanceKeyStatus::Active {
            first: NonZeroU64::MIN,
        },
    )
    .unwrap();
    let keyset = astral_db::unified_governance_keys::GovernanceKeySet::prepare(
        owner.fingerprint(),
        [governance_key],
    )
    .unwrap();
    let rollback_source = RollbackSourceWriter::new(
        owner.clone(),
        root.verifying_key().to_bytes(),
        CAPTURE_DEADLINE,
    )
    .unwrap();
    let rollback_initial = astral_types::unified_authorization::RollbackCheckpoint {
        generation: NonZeroU64::MIN,
        source_commitment: [76; 32],
        keyset_commitment: *keyset.commitment(),
    };
    let genesis_signature = root
        .sign(&genesis_signature_message(&owner.fingerprint(), &rollback_initial).unwrap())
        .to_bytes();
    let transition = astral_types::unified_authorization::RollbackTransition::prepare(
        owner.fingerprint(),
        batch_id,
        rollback_initial,
        astral_types::unified_authorization::witness_governance_mutation_digest(
            trusted.request().batch(),
        ),
        *keyset.commitment(),
    )
    .unwrap();
    let transition_signature = root.sign(&transition.signature_message()).to_bytes();
    let rollback_intent = astral_types::unified_authorization::SignedRollbackTransition {
        transition,
        signature: transition_signature,
    };
    let mut init_tx = pool.begin().await.unwrap();
    rollback_source
        .stage_genesis(&mut init_tx, rollback_initial, &genesis_signature)
        .await
        .unwrap();
    init_tx.commit().await.unwrap();
    let witness = if with_witness {
        let (witness_pool, witness_authority) = crate::rollback_witness::witness_pool().await;
        let witness = astral_db::unified_rollback_witness::IndependentRollbackWitness::new(
            witness_pool,
            witness_authority,
            &owner,
            root.verifying_key().to_bytes(),
            CAPTURE_DEADLINE,
        )
        .unwrap();
        witness
            .provision_genesis(rollback_initial, &keyset, genesis_signature)
            .await
            .unwrap();
        witness.reserve(&rollback_intent, &keyset).await.unwrap();
        Some(witness)
    } else {
        None
    };
    let engine = service_authority.policy_engine().unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let (preflight, signed) = {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            trusted.request().gateway(),
            now,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor_scope = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor_scope
            .lock_governance_scope(&owner, trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(
            scope
                .delegation_candidate(trusted.request(), CAPTURE_DEADLINE)
                .await
                .unwrap()
                .outcome(),
            DelegationCoverageCandidate::NoExpansion
        );
        let plan = trusted.request().requirements();
        assert_eq!(plan.requirements().len(), 1);
        let requirement = &plan.requirements()[0];
        let action = scope.action(trusted.request(), requirement).unwrap();
        let policy = action
            .request()
            .policy_request(id(), CAPTURE_DEADLINE)
            .unwrap();
        assert!(matches!(policy.target(), CandidateTarget::Object {
            owner: Some(owner), tenant: Some(tenant), ..
        } if owner == f.identity.user_id && tenant == f.identity.tenant_id));
        let repository = service_authority
            .governance_policy_repository(&mut scope, &trusted, vec![(requirement, &action)])
            .unwrap();
        let probe = UnifiedMutationProbe::new(&policy).unwrap();
        let UnifiedMutationProbeDecision::Candidate(candidate) =
            engine.evaluate(&probe, &repository).await
        else {
            panic!("locked governance target must yield an engine candidate");
        };
        let recheck = UnifiedMutationRecheck::new(&policy, &candidate).unwrap();
        assert_eq!(
            engine.evaluate(&recheck, &repository).await,
            UnifiedMutationRecheckDecision::Unchanged
        );
        assert!(matches!(
            engine.evaluate(&policy, &repository).await,
            UnifiedPolicyDecision::Pending {
                reason: UnifiedPendingReason::CommitGuardUnavailable,
                ..
            }
        ));
        drop(repository);
        assert!(service_authority
            .preflight_governance(&mut scope, &other_trusted)
            .await
            .is_err());
        let preflight = service_authority
            .preflight_governance(&mut scope, &trusted)
            .await
            .unwrap();
        assert_eq!(preflight.action_count(), 1);
        assert!(preflight.valid_until().is_some_and(|until| until > now));
        service_authority
            .recheck_governance_preflight(&mut scope, &trusted, &preflight)
            .await
            .unwrap();
        let signed = service_authority
            .sign_governance_admission(&mut scope, &trusted, &preflight)
            .await
            .unwrap();
        let verifier = service_authority.governance_admission_verifier().unwrap();
        verifier
            .verify_locked(&mut scope, trusted.request(), &signed, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut altered = signed.clone();
        altered.material.scope_digest[0] ^= 1;
        assert!(verifier.verify_signature(&altered).is_err());
        // Exercise the atomic source/version write in a savepoint.
        // The fixture's pinned anchor supplies the independently chosen initial
        // head; staging must not create a missing head by itself.
        let anchor = f
            .anchors
            .iter()
            .find(|anchor| {
                let s = anchor.scope();
                s.kind == PublicationScopeKind::CardBindings
                    && s.aggregate_id == f.identity.user_card_id
            })
            .unwrap();
        let initial = anchor.boundary();
        sqlx::raw_sql("SAVEPOINT atomic_candidate")
            .execute(&mut **scope.transaction())
            .await
            .unwrap();
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
        assert!(astral_db::unified_atomic_commit::stage_atomic_governance(
            &mut scope,
            &owner,
            &verifier,
            trusted.request(),
            &signed,
            &astral_db::unified_atomic_commit::AtomicGovernanceWriteOptions::new(
                &wrong_key,
                64,
                CAPTURE_DEADLINE,
            ),
        )
        .await
        .is_err());
        let wrong_transition = astral_types::unified_authorization::RollbackTransition::prepare(
            owner.fingerprint(),
            batch_id,
            rollback_initial,
            [78; 32],
            *keyset.commitment(),
        )
        .unwrap();
        let wrong_intent = astral_types::unified_authorization::SignedRollbackTransition {
            signature: root.sign(&wrong_transition.signature_message()).to_bytes(),
            transition: wrong_transition,
        };
        assert!(
            astral_db::unified_atomic_commit::stage_witnessed_atomic_governance(
                &mut scope,
                &owner,
                &verifier,
                trusted.request(),
                &signed,
                &astral_db::unified_atomic_commit::WitnessedAtomicWriteOptions {
                    atomic: astral_db::unified_atomic_commit::AtomicGovernanceWriteOptions::new(
                        &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
                        64,
                        CAPTURE_DEADLINE,
                    ),
                    source: &rollback_source,
                    transition: &wrong_intent,
                    keyset: &keyset,
                },
            )
            .await
            .is_err()
        );
        let atomic = astral_db::unified_atomic_commit::stage_witnessed_atomic_governance(
            &mut scope,
            &owner,
            &verifier,
            trusted.request(),
            &signed,
            &astral_db::unified_atomic_commit::WitnessedAtomicWriteOptions {
                atomic: astral_db::unified_atomic_commit::AtomicGovernanceWriteOptions::new(
                    &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
                    64,
                    CAPTURE_DEADLINE,
                ),
                source: &rollback_source,
                transition: &rollback_intent,
                keyset: &keyset,
            },
        )
        .await
        .unwrap();
        assert_eq!(atomic.plan().batch_id(), batch_id);
        assert_eq!(atomic.plan().scopes().len(), 1);
        let marker = rollback_source
            .observe_in_transaction(scope.transaction())
            .await
            .unwrap();
        assert_eq!(marker.checkpoint, *rollback_intent.transition.next());
        assert_eq!(marker.operation_id, Some(batch_id));
        let committed_scope = &atomic.plan().scopes()[0];
        assert_eq!(committed_scope.change().before_generation.get(), 1);
        assert_eq!(committed_scope.change().after_generation.get(), 2);
        let staged_head: (u64, Vec<u8>) = sqlx::query_as("SELECT source_generation,commitment_hash FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
            .bind(initial.scope.tenant_id.as_bytes().as_slice())
            .bind(initial.scope.aggregate_id.as_bytes().as_slice())
            .fetch_one(&mut **scope.transaction()).await.unwrap();
        assert_eq!(staged_head.0, 2);
        assert_eq!(staged_head.1, committed_scope.digest().as_slice());
        let atomic_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_atomic_scope_commit WHERE batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&mut **scope.transaction())
        .await
        .unwrap();
        assert_eq!(atomic_count, 1);
        if commit_atomic {
            let expected_digest = *committed_scope.digest();
            drop(scope);
            drop(actor_scope);
            tx.commit().await.unwrap();
            drop(connection);
            if let Some(witness) = &witness {
                crate::rollback_witness::assert_governance_rotation(
                    crate::rollback_witness::GovernanceRotationFixture {
                        pool: &pool,
                        authority: &owner,
                        source: &rollback_source,
                        witness,
                        root: &root,
                        signer: &governance_signer,
                        initial_intent: &rollback_intent,
                    },
                )
                .await;
            }
            // Read independently after COMMIT; this is still not evidence of
            // distributed fencing or node application.
            let row: (u64, Vec<u8>, i64) = sqlx::query_as(
                "SELECT h.source_generation,h.commitment_hash,CAST(COUNT(*) AS SIGNED) FROM unified_auth_atomic_scope_head h JOIN unified_auth_atomic_scope_commit c ON c.tenant_id=h.tenant_id AND c.event_kind=h.event_kind AND c.aggregate_id=h.aggregate_id AND c.source_generation=h.source_generation AND c.commitment_hash=h.commitment_hash JOIN unified_auth_operation o ON o.batch_id=c.batch_id JOIN unified_auth_governance_audit a ON a.operation_id=o.operation_id JOIN unified_auth_mutation_outbox x ON x.operation_id=o.operation_id WHERE c.batch_id=? GROUP BY h.source_generation,h.commitment_hash",
            )
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(row.0, 2);
            assert_eq!(row.1, expected_digest.as_slice());
            assert_eq!(row.2, 1);
            let source_generation: u64 = sqlx::query_scalar(
                "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
            )
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(source_generation, 2);
            let mut observation_tx = pool.begin().await.unwrap();
            let observed =
                astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    batch_id,
                    trusted.request().batch().digest(),
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            assert_eq!(observed.plan().scopes()[0].digest(), &expected_digest);
            assert!(observed.observed_at() > 0);
            let history =
                astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    anchor,
                    8,
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            assert_eq!(history.generation(), 2);
            assert_eq!(history.scope(), initial.scope);
            assert_eq!(history.batch_id(), Some(batch_id));
            assert_eq!(history.commitment_hash(), &expected_digest);
            sqlx::raw_sql("SAVEPOINT missing_atomic_history")
                .execute(&mut *observation_tx)
                .await
                .unwrap();
            sqlx::query("DELETE FROM unified_auth_atomic_scope_commit WHERE batch_id=?")
                .bind(batch_id.as_bytes().as_slice())
                .execute(&mut *observation_tx)
                .await
                .unwrap();
            assert!(
                astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    anchor,
                    8,
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err()
            );
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT missing_atomic_history")
                .execute(&mut *observation_tx)
                .await
                .unwrap();
            let wrong_anchor = PublicationBootstrapAnchor::prepare(
                initial.scope,
                anchor.bootstrap_id(),
                initial.artifact_hash,
                [88; 32],
                anchor.evidence_reference().to_vec(),
                anchor.created_at(),
            )
            .unwrap();
            assert!(
                astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    &wrong_anchor,
                    8,
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err()
            );
            sqlx::raw_sql("SAVEPOINT invalid_atomic_signature")
                .execute(&mut *observation_tx)
                .await
                .unwrap();
            sqlx::query("UPDATE unified_auth_atomic_scope_commit SET commitment_signature=? WHERE batch_id=?")
                .bind([0u8; 64].as_slice()).bind(batch_id.as_bytes().as_slice())
                .execute(&mut *observation_tx).await.unwrap();
            assert!(
                astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    anchor,
                    8,
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err()
            );
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT invalid_atomic_signature")
                .execute(&mut *observation_tx)
                .await
                .unwrap();
            sqlx::query("UPDATE unified_auth_atomic_scope_commit SET previous_commitment_hash=? WHERE batch_id=?")
                .bind([91u8; 32].as_slice()).bind(batch_id.as_bytes().as_slice())
                .execute(&mut *observation_tx).await.unwrap();
            assert!(
                astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    batch_id,
                    trusted.request().batch().digest(),
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err()
            );
            assert!(
                astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                    &mut observation_tx,
                    &owner,
                    &verifier,
                    anchor,
                    8,
                    64,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err()
            );
            observation_tx.rollback().await.unwrap();
            return;
        }
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT atomic_candidate")
            .execute(&mut **scope.transaction())
            .await
            .unwrap();
        let rolled_back: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_atomic_scope_commit WHERE batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&mut **scope.transaction())
        .await
        .unwrap();
        assert_eq!(rolled_back, 0);
        let marker = rollback_source
            .observe_in_transaction(scope.transaction())
            .await
            .unwrap();
        assert_eq!(marker.checkpoint, rollback_initial);
        let restored: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
            .bind(initial.scope.tenant_id.as_bytes().as_slice())
            .bind(initial.scope.aggregate_id.as_bytes().as_slice())
            .fetch_one(&mut **scope.transaction()).await.unwrap();
        assert_eq!(restored, 1);
        let staged = astral_db::unified_atomic_commit::stage_atomic_governance(
            &mut scope,
            &owner,
            &verifier,
            trusted.request(),
            &signed,
            &astral_db::unified_atomic_commit::AtomicGovernanceWriteOptions::new(
                &governance_signer,
                8,
                CAPTURE_DEADLINE,
            ),
        )
        .await
        .unwrap();
        assert_eq!(staged.plan().batch_id(), batch_id);
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT admission_signature FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&mut **scope.transaction())
        .await
        .unwrap();
        assert_eq!(stored.as_slice(), signed.signature.as_slice());
        let operation_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_operation op JOIN unified_auth_governance_audit a ON a.operation_id=op.operation_id JOIN unified_auth_mutation_outbox o ON o.operation_id=op.operation_id WHERE op.batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&mut **scope.transaction())
        .await
        .unwrap();
        assert_eq!(operation_count, 1);
        (preflight, signed)
    };
    tx.rollback().await.unwrap();
    let persisted: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(persisted, 0);
    let mut next_tx = connection.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut next_tx,
            &owner,
            trusted.request().gateway(),
            now,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor_scope = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor_scope
            .lock_governance_scope(&owner, trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(service_authority
            .recheck_governance_preflight(&mut scope, &trusted, &preflight)
            .await
            .is_err());
        assert!(service_authority
            .governance_admission_verifier()
            .unwrap()
            .verify_locked(&mut scope, trusted.request(), &signed, CAPTURE_DEADLINE)
            .await
            .is_err());
    }
    next_tx.rollback().await.unwrap();

    // A fresh signed transport can commit the same batch after the isolated
    // staging transaction rolled back. Publication remains a separate step.
    let fresh_now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    context.issued_at_ms = fresh_now * 1_000;
    let fresh_headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let fresh = service_authority
        .bind_governance(&fresh_headers, &actual)
        .unwrap();
    let policy_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let policy_addr = policy_listener.local_addr().unwrap();
    let (policy_shutdown, policy_done) = tokio::sync::oneshot::channel::<()>();
    let policy_owner = service_authority.clone();
    let policy_task = tokio::spawn(async move {
        axum::serve(policy_listener, policy_owner.governance_router())
            .with_graceful_shutdown(async {
                let _ = policy_done.await;
            })
            .await
            .unwrap();
    });
    let gateway = Arc::new(
        astral_gateway::unified_governance::UnifiedGovernanceGateway::new(
            &profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{policy_addr}"))
                .unwrap(),
        )
        .unwrap(),
    );
    let gateway_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let gateway_addr = gateway_listener.local_addr().unwrap();
    let (gateway_shutdown, gateway_done) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(gateway_listener, gateway.router())
            .with_graceful_shutdown(async {
                let _ = gateway_done.await;
            })
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();
    let url = format!("http://{gateway_addr}{UNIFIED_GOVERNANCE_BATCH_PATH}");
    let missing = client
        .post(&url)
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
    let response = client
        .post(&url)
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .header("x-gateway-context-user-id", id().to_string())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    let accepted: serde_json::Value = response.json().await.unwrap();
    assert_eq!(accepted["batchId"], batch_id.to_string());
    assert_eq!(accepted["state"], "COMMITTED");
    let verifier = service_authority.governance_admission_verifier().unwrap();
    let committed = astral_db::unified_governance_reconcile::reconcile_signed_governance(
        &pool,
        &owner,
        &verifier,
        fresh.request().batch(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(committed.ledger().batch_id(), batch_id);
    assert_eq!(committed.ledger().operation_count(), 1);
    assert_eq!(committed.admission().material.batch_id, batch_id);
    let generations: (u64, u64) = sqlx::query_as(
        "SELECT c.binding_set_generation,p.source_generation FROM memory_user_card c JOIN unified_auth_atomic_scope_head p ON p.aggregate_id=c.user_card_id AND p.tenant_id=c.tenant_id AND p.event_kind='CARD_BINDING_CHANGED' WHERE c.user_card_id=?",
    )
    .bind(f.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(generations, (2, 2));

    let read_authority =
        configured_route_action(&pool, &f, fresh_now, "/main/api/v1/test", "remove").await;
    let read_engine = read_authority.policy_engine().unwrap();
    let mut get_context = context.clone();
    get_context.method = "GET".into();
    get_context.path_and_query = "/main/api/v1/test".into();
    get_context.body_digest = unified_gateway_body_digest(b"");
    get_context.operation_id = None;
    get_context.issued_at_ms =
        sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap()
            * 1_000;
    let published_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_atomic_scope_commit WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2",
    )
    .bind(f.identity.tenant_id.as_bytes().as_slice())
    .bind(f.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(published_count, 1);

    get_context.issued_at_ms =
        sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap()
            * 1_000;
    let get_headers = encode_unified_gateway_headers(&[42; 32], &get_context).unwrap();
    let after_publish = read_authority.bind(&get_headers, &observed()).unwrap();
    let check = after_publish
        .policy_request(id(), CAPTURE_DEADLINE)
        .unwrap();
    assert!(matches!(
        read_engine.evaluate(&check, &after_publish).await,
        UnifiedPolicyDecision::Deny {
            reason: UnifiedDenyReason::NoMatchingAllow,
            ..
        }
    ));

    sqlx::query("UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?")
        .bind([0u8; 64].as_slice())
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    get_context.issued_at_ms =
        sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap()
            * 1_000;
    let get_headers = encode_unified_gateway_headers(&[42; 32], &get_context).unwrap();
    let tampered = read_authority.bind(&get_headers, &observed()).unwrap();
    let check = tampered.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        read_engine.evaluate(&check, &tampered).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let _ = gateway_shutdown.send(());
    let _ = policy_shutdown.send(());
    gateway_task.await.unwrap();
    policy_task.await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn inactive_identity_and_tenant_never_authorize() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = configured(&pool, &f, context.issued_at_ms / 1_000).await;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let engine = authority.policy_engine().unwrap();
    for (table, column, key, value) in [
        ("memory_user", "user_state", f.identity.user_id, "DISABLED"),
        (
            "memory_identity_card",
            "identity_state",
            f.identity.identity_card_id,
            "DISABLED",
        ),
        (
            "memory_tenant",
            "tenant_state",
            f.identity.tenant_id,
            "DISABLED",
        ),
        (
            "memory_user_card",
            "status",
            f.identity.user_card_id,
            "REVOKED",
        ),
    ] {
        // The SQL strings are fixed test cases, never composed from a request.
        let (disable, restore) = match (table, column) {
            ("memory_user", "user_state") => (
                "UPDATE memory_user SET user_state=? WHERE user_id=?",
                "UPDATE memory_user SET user_state='ACTIVE' WHERE user_id=?",
            ),
            ("memory_identity_card", "identity_state") => (
                "UPDATE memory_identity_card SET identity_state=? WHERE identity_card_id=?",
                "UPDATE memory_identity_card SET identity_state='ACTIVE' WHERE identity_card_id=?",
            ),
            ("memory_tenant", "tenant_state") => (
                "UPDATE memory_tenant SET tenant_state=? WHERE tenant_id=?",
                "UPDATE memory_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?",
            ),
            ("memory_user_card", "status") => (
                "UPDATE memory_user_card SET status=? WHERE user_card_id=?",
                "UPDATE memory_user_card SET status='ACTIVE' WHERE user_card_id=?",
            ),
            _ => unreachable!(),
        };
        sqlx::query(disable)
            .bind(value)
            .bind(key.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let decision = engine.evaluate(&request, &bound).await;
        assert!(
            matches!(decision, UnifiedPolicyDecision::Pending { .. }),
            "{table}: {decision:?}"
        );
        sqlx::query(restore)
            .bind(key.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE memory_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(context.issued_at_ms / 1_000 - 1)
        .bind(f.identity.identity_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn approved_deny_is_durable_and_source_tampering_fails_closed() {
    let pool = isolated_pool().await;
    let f = fixture_with_effect(&pool, false, "DENY").await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = configured(&pool, &f, context.issued_at_ms / 1_000).await;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    let audit_id = id();
    let request = bound.policy_request(audit_id, CAPTURE_DEADLINE).unwrap();
    let engine = authority.policy_engine().unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(matches!(
        decision,
        UnifiedPolicyDecision::Deny {
            reason: UnifiedDenyReason::MatchingDeny,
            audit_id: actual_audit_id,
            validity,
        } if actual_audit_id == audit_id && validity.remaining().is_some()
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let decision = engine.evaluate(&request, &bound).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn audited_deny_becomes_pending_when_its_response_validity_expires() {
    let pool = isolated_pool().await;
    let f = fixture_with_effect(&pool, false, "DENY").await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    sqlx::query("UPDATE memory_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(context.issued_at_ms / 1_000 + 45)
        .bind(f.identity.identity_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let authority = configured(&pool, &f, context.issued_at_ms / 1_000).await;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    let audit_id = id();
    let request = bound.policy_request(audit_id, CAPTURE_DEADLINE).unwrap();
    let decision = authority
        .policy_engine()
        .unwrap()
        .evaluate(&request, &bound)
        .await;
    let remaining = match &decision {
        UnifiedPolicyDecision::Deny { validity, .. } => validity.remaining().expect("fresh denial"),
        other => panic!("expected durable denial, got {other:?}"),
    };
    let deadline = std::time::Instant::now() + remaining + Duration::from_secs(5);
    let first = astral_common::unified_gateway::guarded_response::hold_denial_response(
        decision.clone(),
        deadline,
    )
    .unwrap();
    assert_eq!(first.status(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(
        first.headers()["x-authorization-audit-id"],
        audit_id.to_string()
    );
    tokio::time::sleep(remaining + Duration::from_millis(25)).await;
    let expired =
        astral_common::unified_gateway::guarded_response::hold_denial_response(decision, deadline)
            .unwrap();
    assert_eq!(
        expired.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        expired.headers()["x-authorization-audit-id"],
        audit_id.to_string()
    );
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn http_deny_audit_failure_returns_reconciliation_id_and_never_403() {
    let pool = isolated_pool().await;
    let f = fixture_with_effect(&pool, false, "DENY").await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = Arc::new(configured(&pool, &f, context.issued_at_ms / 1_000).await);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let request = || {
        let mut request = axum::http::Request::builder()
            .uri("/main/api/v1/test")
            .body(axum::body::Body::empty())
            .unwrap();
        *request.headers_mut() = headers.clone();
        request
    };
    let service = authority.self_read_router();
    let denied = service.clone().oneshot(request()).await.unwrap();
    assert_eq!(denied.status(), axum::http::StatusCode::FORBIDDEN);
    let durable: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=?")
            .bind(f.identity.tenant_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(durable, 1);
    sqlx::query("RENAME TABLE unified_auth_deny_audit TO unified_auth_deny_audit_isolated")
        .execute(&pool)
        .await
        .unwrap();
    let response = service.oneshot(request()).await.unwrap();
    sqlx::query("RENAME TABLE unified_auth_deny_audit_isolated TO unified_auth_deny_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let audit_id: AuthorizationId = response.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[cfg(feature = "sdk-mapping-test-support")]
#[path = "read_lifecycle.rs"]
mod read_lifecycle;

async fn self_read_fixture() -> (
    MySqlPool,
    Fixture,
    UnifiedGatewayContext,
    astral_common::config::JwtTokenProfile,
    String,
) {
    let pool = isolated_pool().await;
    let f = fixture_with_resource_and_effect(
        &pool,
        false,
        "ALLOW",
        astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_RESOURCE.into(),
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: "isolated-access-key-for-tests-0123456789".into(),
        kid: "isolated-unified".into(),
        issuer: "isolated-identity".into(),
        audience: "isolated-gateway".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: f.identity.user_id,
        token_id: context.token_id,
        session_id: context.session_id,
        family_id: context.family_id,
        identity_card_id: f.identity.identity_card_id,
        user_card_id: f.identity.user_card_id,
        user_card_tenant_id: f.identity.tenant_id,
        session_version: context.session_generation,
        session_epoch: context.session_epoch,
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: expiry.try_into().unwrap(),
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    let token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    let token_digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    sqlx::query("UPDATE unified_auth_access_token SET token_digest=? WHERE token_id=?")
        .bind(token_digest.as_slice())
        .bind(context.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    (pool, f, context, profile, token)
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn http_gateway_and_service_use_current_authority_end_to_end() {
    let (pool, f, context, profile, token) = self_read_fixture().await;
    let path = astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH;
    let authority = Arc::new(configured_route(&pool, &f, context.issued_at_ms / 1_000, path).await);
    let upstream_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (upstream_shutdown, upstream_done) = tokio::sync::oneshot::channel::<()>();
    let upstream = tokio::spawn(async move {
        axum::serve(upstream_listener, authority.self_read_router())
            .with_graceful_shutdown(async {
                let _ = upstream_done.await;
            })
            .await
            .unwrap();
    });
    let gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{upstream_addr}"))
                .unwrap(),
            path.into(),
        )
        .unwrap(),
    );
    let gateway_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let gateway_addr = gateway_listener.local_addr().unwrap();
    let (gateway_shutdown, gateway_done) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(gateway_listener, gateway.router())
            .with_graceful_shutdown(async {
                let _ = gateway_done.await;
            })
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();
    let url = format!("http://{gateway_addr}{path}");
    let direct = client
        .get(format!("http://{upstream_addr}{path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(direct.status(), reqwest::StatusCode::UNAUTHORIZED);
    let missing = client.get(&url).send().await.unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
    let allowed = client
        .get(&url)
        .bearer_auth(&token)
        .header("x-gateway-context-user-id", id().to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);
    assert_eq!(allowed.headers()["cache-control"], "no-store");
    let body: serde_json::Value = allowed.json().await.unwrap();
    assert_eq!(body["userId"], f.identity.user_id.to_string());
    assert_eq!(body["userCardId"], f.identity.user_card_id.to_string());
    let extra_query = client
        .get(format!("{url}?userId={}", id()))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(extra_query.status(), reqwest::StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE unified_auth_session SET session_state='REVOKED' WHERE session_id=?")
        .bind(context.session_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let revoked = client.get(&url).bearer_auth(&token).send().await.unwrap();
    assert_eq!(revoked.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    gateway_shutdown.send(()).unwrap();
    gateway_task.await.unwrap();
    upstream_shutdown.send(()).unwrap();
    upstream.await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn real_login_gateway_and_policy_engine_form_one_authorization_chain() {
    use astral_gateway::unified_login::UnifiedLoginGateway;
    use astral_identity::{
        auth::unified::UnifiedLoginService, unified_login_http::UnifiedLoginHttp,
    };

    let pool = isolated_pool().await;
    // A unique synthetic resource keeps this test independent of other fixture rows.
    let resource = format!("login{}", Uuid::new_v4().simple());
    let f = fixture_with_resource_and_effect(&pool, false, "ALLOW", resource).await;
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let login_name = format!("login-{}", Uuid::new_v4().simple());
    let password_hash = astral_identity::auth::hash_password(&password).unwrap();
    sqlx::query("UPDATE unified_auth_credential SET login_name=?,password_hash=? WHERE user_id=?")
        .bind(login_name.as_bytes())
        .bind(password_hash.as_bytes())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "login-chain-access".into(),
        issuer: "identity".into(),
        audience: "gateway".into(),
        expiry_seconds: 600,
        ..Default::default()
    };
    let refresh_profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "login-chain-refresh".into(),
        issuer: "identity".into(),
        audience: "session".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let identity_service = Arc::new(
        UnifiedLoginService::new(
            pool.clone(),
            authority(),
            &profile,
            &refresh_profile,
            CAPTURE_DEADLINE,
        )
        .unwrap(),
    );
    let identity = Arc::new(
        UnifiedLoginHttp::new(identity_service, vec![42; 32], "test-region".into(), None).unwrap(),
    );
    let identity_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let identity_addr = identity_listener.local_addr().unwrap();
    let (identity_stop, identity_stopped) = tokio::sync::oneshot::channel::<()>();
    let identity_task = tokio::spawn(async move {
        axum::serve(identity_listener, identity.router())
            .with_graceful_shutdown(async {
                let _ = identity_stopped.await;
            })
            .await
            .unwrap();
    });

    let now = jsonwebtoken::get_current_timestamp() as i64;
    let path = astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH;
    let policy = Arc::new(configured_route(&pool, &f, now, path).await);
    let policy_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let policy_addr = policy_listener.local_addr().unwrap();
    let (policy_stop, policy_stopped) = tokio::sync::oneshot::channel::<()>();
    let policy_task = tokio::spawn(async move {
        axum::serve(policy_listener, policy.self_read_router())
            .with_graceful_shutdown(async {
                let _ = policy_stopped.await;
            })
            .await
            .unwrap();
    });
    let login_gateway = Arc::new(
        UnifiedLoginGateway::new(
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{identity_addr}"))
                .unwrap(),
        )
        .unwrap(),
    );
    let read_gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            vec![42; 32],
            astral_gateway::GatewayTarget::loopback_fixture(&format!("http://{policy_addr}"))
                .unwrap(),
            path.into(),
        )
        .unwrap(),
    );
    let gateway_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let gateway_addr = gateway_listener.local_addr().unwrap();
    let (gateway_stop, gateway_stopped) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            gateway_listener,
            login_gateway.router().merge(read_gateway.router()),
        )
        .with_graceful_shutdown(async {
            let _ = gateway_stopped.await;
        })
        .await
        .unwrap();
    });

    let operation = id();
    let body = serde_json::json!({
        "operationId": operation, "loginName": login_name, "password": password,
        "userCardId": f.identity.user_card_id,
    });
    let client = reqwest::Client::new();
    let login_path = astral_common::unified_login_transport::UNIFIED_LOGIN_PATH;
    let direct = client
        .post(format!("http://{identity_addr}{login_path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(direct.status(), reqwest::StatusCode::UNAUTHORIZED);
    let login_url = format!("http://{gateway_addr}{login_path}");
    let wrong = client
        .post(&login_url)
        .json(&serde_json::json!({
            "operationId": id(), "loginName": login_name, "password": "wrong",
            "userCardId": f.identity.user_card_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);
    let first = client
        .post(&login_url)
        .header("x-gateway-login-signature", "forged")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    assert_eq!(first.headers()["cache-control"], "no-store");
    let first: serde_json::Value = first.json().await.unwrap();
    let token = first["accessToken"].as_str().unwrap();
    assert_eq!(first["userId"], f.identity.user_id.to_string());
    let replay: serde_json::Value = client
        .post(&login_url)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["accessToken"], replay["accessToken"]);
    assert_eq!(first["refreshToken"], replay["refreshToken"]);

    let read_url = format!("http://{gateway_addr}{path}");
    let allowed = client
        .get(&read_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);
    let actual: serde_json::Value = allowed.json().await.unwrap();
    assert_eq!(actual["userId"], f.identity.user_id.to_string());
    assert_eq!(actual["userCardId"], f.identity.user_card_id.to_string());
    let refresh_body = serde_json::json!({
        "operationId": id(), "refreshToken": first["refreshToken"].as_str().unwrap(),
    });
    let refresh_path = astral_common::unified_login_transport::UNIFIED_REFRESH_PATH;
    let refresh_url = format!("http://{gateway_addr}{refresh_path}");
    let direct_refresh = client
        .post(format!("http://{identity_addr}{refresh_path}"))
        .json(&refresh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(direct_refresh.status(), reqwest::StatusCode::UNAUTHORIZED);
    let rotated = client
        .post(&refresh_url)
        .json(&refresh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(rotated.status(), reqwest::StatusCode::OK);
    let rotated: serde_json::Value = rotated.json().await.unwrap();
    let retry: serde_json::Value = client
        .post(&refresh_url)
        .json(&refresh_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rotated["accessToken"], retry["accessToken"]);
    assert_eq!(rotated["refreshToken"], retry["refreshToken"]);
    let old_access = client
        .get(&read_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        old_access.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let token = rotated["accessToken"].as_str().unwrap();
    let allowed_rotated = client
        .get(&read_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_rotated.status(), reqwest::StatusCode::OK);
    let logout_operation = id();
    let logout_body = serde_json::json!({
        "operationId": logout_operation, "refreshToken": rotated["refreshToken"].as_str().unwrap(),
    });
    let logout_path = astral_common::unified_login_transport::UNIFIED_LOGOUT_PATH;
    let logout_url = format!("http://{gateway_addr}{logout_path}");
    let direct_logout = client
        .post(format!("http://{identity_addr}{logout_path}"))
        .json(&logout_body)
        .send()
        .await
        .unwrap();
    assert_eq!(direct_logout.status(), reqwest::StatusCode::UNAUTHORIZED);
    let logged_out = client
        .post(&logout_url)
        .json(&logout_body)
        .send()
        .await
        .unwrap();
    // This standalone HTTP fixture has no session barrier. The process
    // suite verifies successful logout and reconciliation with both nodes.
    assert_eq!(
        logged_out.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(logged_out.headers()["cache-control"], "no-store");
    let recorded: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_operation_key WHERE operation_id=?",
    )
    .bind(logout_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        recorded, 0,
        "the missing barrier must prevent source writes"
    );
    let after_unavailable = client
        .get(&read_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_unavailable.status(), reqwest::StatusCode::OK);

    let mut second_body = body.clone();
    second_body["operationId"] = serde_json::json!(id());
    let second = client
        .post(&login_url)
        .json(&second_body)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), reqwest::StatusCode::OK);
    let second: serde_json::Value = second.json().await.unwrap();
    let second_token = second["accessToken"].as_str().unwrap();
    let allowed_again = client
        .get(&read_url)
        .bearer_auth(second_token)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_again.status(), reqwest::StatusCode::OK);
    sqlx::query("UPDATE unified_auth_credential SET generation=generation+1 WHERE user_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let revoked = client
        .get(&read_url)
        .bearer_auth(second_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    gateway_stop.send(()).unwrap();
    gateway_task.await.unwrap();
    policy_stop.send(()).unwrap();
    policy_task.await.unwrap();
    identity_stop.send(()).unwrap();
    identity_task.await.unwrap();
}

#[cfg(feature = "sdk-mapping-test-support")]
#[tokio::test]
#[ignore = "requires an explicitly guarded, run-owned fresh MySQL 8 schema"]
async fn self_read_uses_only_memory_after_loading_and_stops_on_isolation() {
    use policy_engine::unified_request_fence::LocalRequestFence;
    let pool = crate::fresh_test_pool().await;
    let f = fixture(&pool).await;
    complete_replica_fixture(&pool, &f).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let fence = Arc::new(LocalRequestFence::new_generation_bound(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let started = std::time::Instant::now();
    let ttl = policy_engine::unified_request_fence::MAX_RECOVERY_WINDOW;
    fence
        .install_recovery_window(&checkpoint, started, ttl)
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority = Arc::new(
        configured(&pool, &f, context.issued_at_ms / 1000)
            .await
            .with_local_request_fence(fence.clone()),
    );
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let app = authority
        .memory_self_router_for_test(&headers, &observed(), started + ttl)
        .await
        .unwrap();
    pool.close().await;
    assert!(pool.is_closed());
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(signed_collection_request(
                &context,
                observed().path_and_query,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["userCardId"], f.identity.user_card_id.to_string());
    }
    // A valid Gateway signature cannot substitute another identity or session
    // for the facts installed in this node's replica.
    let mut wrong_user = context.clone();
    wrong_user.identity.user_id = id();
    let mut wrong_session = context.clone();
    wrong_session.session_id = id();
    for wrong in [&wrong_user, &wrong_session] {
        let response = app
            .clone()
            .oneshot(signed_collection_request(wrong, observed().path_and_query))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let response = app
        .clone()
        .oneshot(signed_collection_request(
            &context,
            observed().path_and_query,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let _ = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let buffered = app
        .clone()
        .oneshot(signed_collection_request(
            &context,
            observed().path_and_query,
        ))
        .await
        .unwrap();
    assert_eq!(buffered.status(), axum::http::StatusCode::OK);
    fence.isolate().unwrap();
    assert!(axum::body::to_bytes(buffered.into_body(), 4096)
        .await
        .is_err());
    let response = app
        .oneshot(signed_collection_request(
            &context,
            observed().path_and_query,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
#[ignore = "requires run-owned unified MySQL with Monitor tables"]
async fn monitor_transaction_rechecks_and_rolls_back_duplicate_operation() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;
    let pool = isolated_pool().await;
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "monitor".into(),
        &["read", "create", "update", "delete"],
        true,
    )
    .await;
    let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let authority = Arc::new(configured(&pool, &fixture, context.issued_at_ms / 1000).await);
    let app = authority.monitor_router().await.unwrap();
    let body = br#"{"name":"latency test","metric":"latency","threshold":100}"#;
    let operation = id();
    context.path_and_query = "/api/v1/monitor/alerts".into();
    context.operation_id = Some(operation);
    context.method = "POST".into();
    context.body_digest = unified_gateway_body_digest(body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    for (bytes, expected) in [
        (b"{}".as_slice(), 401),
        (body.as_slice(), 200),
        (body.as_slice(), 409),
    ] {
        let mut req = Request::post(&context.path_and_query)
            .body(Body::from(bytes))
            .unwrap();
        *req.headers_mut() = headers.clone();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), expected);
        if expected == 200 {
            assert_eq!(
                resp.headers()["x-authorization-audit-id"],
                operation.to_string()
            );
            let data = to_bytes(resp.into_body(), 4096).await.unwrap();
            assert!(
                serde_json::from_slice::<serde_json::Value>(&data).unwrap()["success"]
                    .as_bool()
                    .unwrap()
            );
        }
    }
    context.method = "GET".into();
    context.operation_id = None;
    context.body_digest = unified_gateway_body_digest(b"");
    let mut req = Request::get(&context.path_and_query)
        .body(Body::empty())
        .unwrap();
    *req.headers_mut() = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let data = to_bytes(resp.into_body(), 4096).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&data).unwrap()["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM monitor_operation WHERE tenant_id=? AND actor_card_id=?",
    )
    .bind(context.identity.tenant_id.as_bytes().as_slice())
    .bind(context.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO monitor_separation (tenant_id,resource_a,action_a,resource_b,action_b) VALUES (?,'monitor','create','monitor','read')")
        .bind(context.identity.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    let mut req = Request::get(&context.path_and_query)
        .body(Body::empty())
        .unwrap();
    *req.headers_mut() = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let denied = app.oneshot(req).await.unwrap();
    assert_eq!(denied.status().as_u16(), 403);
    assert!(denied.headers().contains_key("x-authorization-audit-id"));
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn personal_security_requires_actor_and_consumes_recovery_once() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "personal_security".into(),
        &["read", "verify"],
        false,
    )
    .await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    let app = configured_identity(&pool, &f, &context)
        .await
        .security_router();
    context.audience = "identity".into();
    context.path_and_query = "/api/v1/auth/mfa/status".into();
    context.method = "GET".into();
    context.operation_id = None;
    context.body_digest = unified_gateway_body_digest(b"");
    let mut req = Request::get(&context.path_and_query)
        .body(Body::empty())
        .unwrap();
    *req.headers_mut() = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["enabled"],
        false
    );
    let code = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query("INSERT INTO unified_auth_user_mfa(user_id,generation,recovery_hashes) VALUES (?,1,JSON_ARRAY(?))")
       .bind(context.identity.user_id.as_bytes().as_slice()).bind(format!("{:x}",Sha256::digest(code.as_bytes()))).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_mfa_attempt(operation_id,user_id,credential_id,credential_generation,factor_generation,family_id,outcome,attempted_at) SELECT ?,user_id,credential_id,credential_generation,1,family_id,'TOTP',UNIX_TIMESTAMP() FROM unified_auth_session WHERE session_id=?")
       .bind(id().as_bytes().as_slice()).bind(context.session_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    context.path_and_query = "/api/v1/auth/mfa/verify".into();
    context.method = "POST".into();
    for (input, status, ok) in [
        (serde_json::json!({"code":code,"userId":id()}), 400, false),
        (serde_json::json!({"code":code}), 200, true),
        (serde_json::json!({"code":code}), 200, false),
    ] {
        let body = serde_json::to_vec(&input).unwrap();
        context.operation_id = Some(id());
        context.body_digest = unified_gateway_body_digest(&body);
        let mut req = Request::post(&context.path_and_query)
            .body(Body::from(body))
            .unwrap();
        *req.headers_mut() = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), status);
        if status == 200 {
            let bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["verified"],
                ok
            );
        }
    }
}
use astral_db::unified_bootstrap_manifest::UnifiedBootstrapManifest;
use astral_identity::unified_identity_authority::{
    UnifiedIdentityAuthority, UnifiedIdentityAuthorityConfig,
};
use ed25519_dalek::SigningKey;
async fn configured_identity(
    pool: &MySqlPool,
    f: &Fixture,
    context: &UnifiedGatewayContext,
) -> Arc<UnifiedIdentityAuthority> {
    let captured = capture_card_candidates(
        pool,
        f.identity,
        context.issued_at_ms / 1000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    Arc::new(
        UnifiedIdentityAuthority::new(
            pool.clone(),
            UnifiedIdentityAuthorityConfig {
                manifest: UnifiedBootstrapManifest {
                    database: authority(),
                    registry_generation: registry.generation(),
                    registry_hash: *registry.content_hash(),
                    anchors: f.anchors.clone(),
                },
                governance_public_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
                gateway_secret: vec![42; 32],
                limits: limits(),
                max_gateway_skew_ms: 60_000,
            },
        )
        .unwrap(),
    )
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn personal_security_enrollment_drains_and_revokes_every_credential() {
    use astral_common::{config::JwtTokenProfile, unified_gateway::UnifiedAccessVerifier};
    use astral_db::{
        unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
        unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
    };
    use astral_identity::auth::unified::{
        SessionBarrierAuthorityPins, SessionBarrierRelayAuthorities, UnifiedLoginService,
        UnifiedSessionFenceSigner,
    };
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use std::num::NonZeroU64;
    use uuid::Uuid;
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "personal_security".into(),
        &["enable", "read"],
        false,
    )
    .await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    let owner = configured_identity(&pool, &f, &context).await;
    let user = f.identity.user_id.as_bytes().as_slice();
    let login = Uuid::new_v4().to_string();
    let password = Uuid::new_v4().to_string();
    let hash = astral_identity::auth::hash_password(&password).unwrap();
    sqlx::query("UPDATE unified_auth_credential SET login_name=?,password_hash=? WHERE user_id=?")
        .bind(&login)
        .bind(&hash)
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    let other = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO unified_auth_credential(credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)").bind(id().as_bytes().as_slice()).bind(user).bind(&other).bind(&hash).execute(&pool).await.unwrap();
    let access_profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "login-access".into(),
        issuer: "identity".into(),
        audience: "api".into(),
        expiry_seconds: 600,
        ..Default::default()
    };
    let refresh_profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "login-refresh".into(),
        issuer: "identity".into(),
        audience: "session".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let service = Arc::new(
        UnifiedLoginService::new(
            pool.clone(),
            authority(),
            &access_profile,
            &refresh_profile,
            CAPTURE_DEADLINE,
        )
        .unwrap(),
    );

    let issued = service
        .issue(id(), &login, password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let second = service
        .issue(id(), &other, password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let verified = UnifiedAccessVerifier::new(&access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let claims = verified.claims();
    let token = verified.candidate_token_session();
    context.session_id = claims.session_id;
    context.family_id = claims.family_id;
    context.session_generation = claims.session_version;
    context.session_epoch = claims.session_epoch;
    context.token_id = claims.token_id;
    context.token_digest = token.token_digest;
    context.token_expires_at = token.token_expires_at;
    context.audience = "identity".into();
    context.method = "POST".into();
    context.path_and_query = "/api/v1/auth/mfa/enable".into();
    let authority = authority();
    let node_key = SigningKey::from_bytes(&[61; 32]);
    let governance_key = SigningKey::from_bytes(&[62; 32]);
    let signer = UnifiedSessionFenceSigner::new([63; 32]).unwrap();
    let member = FenceMember::new(id(), id(), node_key.verifying_key().to_bytes()).unwrap();
    let membership =
        FenceMembership::prepare(id(), authority.fingerprint(), NonZeroU64::MIN, [member]).unwrap();
    let node_verifier =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let governance_verifier = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        governance_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let session_verifier = SessionFenceVerifier::new(
        authority.fingerprint(),
        membership.clone(),
        signer.verification_key(),
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,NULL,0,1,'ISOLATED',NULL)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .bind(member.verification_key().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let incarnation = id();
    sqlx::query("UPDATE unified_auth_gf_member SET incarnation_id=?,node_generation=1,node_state='READY',reconciled_digest=? WHERE cluster_id=? AND node_id=?")
        .bind(incarnation.as_bytes().as_slice()).bind([64_u8; 32].as_slice())
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_cluster SET revision=2 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let fence = std::sync::Arc::new(
        policy_engine::unified_request_fence::LocalRequestFence::new(32, 16).unwrap(),
    );
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let node = astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode::new(
        astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: member.node_id(),
            incarnation,
            generation: NonZeroU64::MIN,
            signing_seed: [61; 32],
            governance_key: governance_key.verifying_key().to_bytes(),
            fence: std::sync::Arc::clone(&fence),
        },
    )
    .unwrap();

    let session_verifier = Arc::new(session_verifier);
    let pins = SessionBarrierAuthorityPins {
        relay_enabled: true,
        authorities: Some(Arc::new(SessionBarrierRelayAuthorities {
            membership,
            governance_fence: Arc::new(node_verifier),
            governance_admission: Arc::new(governance_verifier),
            session_fence: session_verifier.clone(),
        })),
        signer: Some(Arc::new(signer)),
    };
    let app = Arc::new(Arc::try_unwrap(owner).ok().unwrap().with_security_writer(
        service.clone(),
        pins,
        "local".into(),
    ))
    .security_router();
    let request = |op, body: serde_json::Value| {
        let mut context = context.clone();
        let body = serde_json::to_vec(&body).unwrap();
        context.operation_id = Some(op);
        context.body_digest = unified_gateway_body_digest(&body);
        let mut req = Request::post(&context.path_and_query)
            .body(Body::from(body))
            .unwrap();
        *req.headers_mut() = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        req
    };
    let enrollment = id();
    let prepared = app
        .clone()
        .oneshot(request(
            enrollment,
            serde_json::json!({"method":"RECOVERY","password":password,"loginName":login}),
        ))
        .await
        .unwrap();
    assert_eq!(prepared.status().as_u16(), 200);
    let data: serde_json::Value =
        serde_json::from_slice(&to_bytes(prepared.into_body(), 4096).await.unwrap()).unwrap();
    let op = id();
    let req = request(
        op,
        serde_json::json!({"enrollmentId":enrollment,"newCode":data["recoveryCodes"][0],"password":password,"loginName":login,"refreshToken":issued.refresh_token()}),
    );
    let task = tokio::spawn(async move { app.oneshot(req).await.unwrap() });
    let wire=tokio::time::timeout(Duration::from_secs(10),async{
        loop{
            if let Some(row)=sqlx::query("SELECT wire_bytes FROM unified_auth_sf_outbox WHERE operation_id=? AND notice_kind='PREPARE'").bind(op.as_bytes().as_slice()).fetch_optional(&pool).await.unwrap(){
                break row.get::<Vec<u8>,_>("wire_bytes");
            }
            if task.is_finished(){break vec![];}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    if wire.is_empty() {
        panic!("missing prepare: {}", task.await.unwrap().status());
    }
    let broker_id = astral_mq::unified_session_barrier::UnifiedSessionBarrierNotice::decode(&wire)
        .unwrap()
        .message_id()
        .to_string();
    let prepared = node
        .prepare_session_message(&session_verifier, &wire, Some(&broker_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    node.persist_session_ack(&prepared, &session_verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(task.await.unwrap().status().as_u16(), 200);
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session WHERE user_id=? AND session_state='ACTIVE'",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active, 0);
    let marked:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_credential WHERE user_id=? AND credential_state='ACTIVE' AND mfa_required=1 AND generation=2").bind(user).fetch_one(&pool).await.unwrap();
    assert_eq!(marked, 2);
    let rejected = id();
    let ctx = astral_mq::unified_session_fence::SessionFenceContext::new(
        "local".into(),
        rejected.to_string(),
    )
    .unwrap();
    assert!(service
        .refresh_session(rejected, second.refresh_token(), &ctx)
        .await
        .is_err());
    astral_db::unified_identity_security_schema::verify_identity_security_schema(
        &pool,
        &authority,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(service
        .issue_with_factor(
            id(),
            &other,
            password,
            f.identity.user_card_id,
            Some(data["recoveryCodes"][1].as_str().unwrap().to_owned())
        )
        .await
        .is_ok());
}

#[cfg(feature = "sdk-mapping-test-support")]
async fn complete_replica_fixture(pool: &MySqlPool, f: &Fixture) {
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(id().as_bytes().as_slice()).bind(f.confirmer.as_bytes().as_slice()).execute(pool).await.unwrap();
}
