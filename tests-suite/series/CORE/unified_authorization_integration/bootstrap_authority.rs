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
    use astral_db::unified_content_mirror::{
        capture_content_snapshot_with_signed_dynamic_publications, ContentMirror,
        ContentMirrorLimits, ContentPublicationBudget,
    };
    use astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;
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
        [FenceMember::new(id(), key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let mirror = Arc::new(ContentMirror::new());
    let authority = configured(pool, f, observed_at)
        .await
        .with_local_request_fence(Arc::clone(&fence))
        .with_governance_fence_verifier(Arc::new(
            GovernanceFenceVerifier::new(database.fingerprint(), membership).unwrap(),
        ))
        .unwrap()
        .with_candidate_content_mirror(Arc::clone(&mirror))
        .unwrap();
    let verifier = UnifiedGovernanceAdmissionVerifier::new(
        database.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
        pool,
        &database,
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap(),
        CAPTURE_DEADLINE,
        &f.anchors,
        &verifier,
        ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap(),
    )
    .await
    .unwrap();
    mirror
        .publish(
            &mirror.observe(),
            snapshot.into_snapshot().into_image().unwrap(),
        )
        .unwrap();
    (Arc::new(authority), fence)
}

async fn assert_http_response_holds_fence(
    router: axum::Router,
    context: &UnifiedGatewayContext,
    path: &str,
    fence: &policy_engine::unified_request_fence::LocalRequestFence,
    identity: CandidateIdentity,
) {
    use policy_engine::unified_request_fence::LocalFenceScope;
    let response = router
        .oneshot(signed_collection_request(context, path))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let operation = id();
    let scope = LocalFenceScope::Card {
        tenant: identity.tenant_id,
        card: identity.user_card_id,
    };
    fence.begin(operation, [81; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [81; 32]), Ok(false));
    assert!(!axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(fence.operation_drained(operation, [81; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(operation, [81; 32])
        .unwrap();
}

#[tokio::test]
#[ignore = "requires isolated MySQL with sensitive audit and governance migrations"]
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
#[ignore = "requires isolated MySQL with governance migrations"]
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

async fn assert_denial_holds_fence(
    pool: &MySqlPool,
    router: axum::Router,
    context: &UnifiedGatewayContext,
    path: &str,
    fence: &policy_engine::unified_request_fence::LocalRequestFence,
    identity: CandidateIdentity,
) {
    use policy_engine::unified_request_fence::LocalFenceScope;
    let response = router
        .oneshot(signed_collection_request(context, path))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    let audit: AuthorizationId = response.headers()["x-authorization-audit-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=? AND tenant_id=?",
    )
    .bind(audit.as_bytes().as_slice())
    .bind(identity.tenant_id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(stored, 1);
    let operation = id();
    let scope = LocalFenceScope::Card {
        tenant: identity.tenant_id,
        card: identity.user_card_id,
    };
    fence.begin(operation, [86; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [86; 32]), Ok(false));
    let _ = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(fence.operation_drained(operation, [86; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(operation, [86; 32])
        .unwrap();
}

#[tokio::test]
#[ignore = "requires isolated MySQL with governance migrations"]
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
#[ignore = "requires isolated MySQL with governance migrations"]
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
#[ignore = "requires isolated MySQL with governance migrations"]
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
    let response = authority
        .self_read_router()
        .oneshot(signed_collection_request(&context, "/main/api/v1/test"))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    let operation = id();
    fence
        .begin(
            operation,
            [83; 32],
            &[LocalFenceScope::Card {
                tenant: f.identity.tenant_id,
                card: f.identity.user_card_id,
            }],
        )
        .unwrap();
    assert_eq!(fence.operation_drained(operation, [83; 32]), Ok(false));
    let _ = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    assert_eq!(fence.operation_drained(operation, [83; 32]), Ok(true));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=?")
            .bind(f.identity.tenant_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
#[ignore = "requires isolated MySQL with governance migrations"]
async fn response_expires_at_original_service_lease_even_after_renewal() {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let pool = isolated_pool().await;
    let fixture = fixture(&pool).await;
    let (context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let observed_at = std::time::Instant::now();
    let original_deadline = observed_at + Duration::from_secs(3);
    fence
        .install_recovery_service_lease(&checkpoint, observed_at, Duration::from_secs(3))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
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
    let epoch = fence.service_lease_epoch().unwrap();
    fence
        .renew_service_lease_for_plans(
            &epoch,
            std::time::Instant::now(),
            Duration::from_secs(5),
            &[],
        )
        .unwrap();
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
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_run MODIFY COLUMN run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL")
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
    sqlx::query("ALTER TABLE unified_auth_sensitive_read_run MODIFY COLUMN run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL")
        .execute(&pool).await.unwrap();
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
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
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
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(foreign_tenant.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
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
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(another_own_card.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let another_path = format!("/main/api/v1/user-cards/{another_own_card}");
    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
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
            &format!("http://{address}"),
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
#[ignore = "requires guarded MySQL 8 with sensitive-read audit migration"]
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
    let (proxy_address, proxy) = super::super::commit_fault_proxy::start(upstream, false)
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
        sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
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
        assert_eq!(scope.ids().len(), 8);
        assert_eq!(scope.next_after(), scope.ids().last().copied());
        assert!(matches!(
            scope.lock_item(&owner, id(), CAPTURE_DEADLINE).await,
            Err(GovernanceBindingLockError::InvalidRequest)
        ));
    }
    tx.rollback().await.unwrap();
    for set in extra {
        sqlx::query("DELETE FROM unified_auth_rule_set WHERE rule_set_id=?")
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
    use astral_db::unified_policy_snapshot::{
        capture_pinned_policy_evidence_in_transaction, unified_policy_scope_key,
        UnifiedPolicySnapshotPins,
    };
    use astral_db::{
        unified_content_mirror::{
            capture_content_snapshot_with_signed_dynamic_publications, ContentMirror,
            ContentMirrorLimits, ContentPublicationBudget,
        },
        unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
        unified_governance_fence::GovernanceFenceVerifier,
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
    let mirror = Arc::new(ContentMirror::new());
    let node = SigningKey::from_bytes(&[61; 32]);
    let membership = FenceMembership::prepare(
        id(),
        owner.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(), node.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let verifier = GovernanceFenceVerifier::new(owner.fingerprint(), membership).unwrap();
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        owner.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let content_limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let publication_budget = ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap();
    let seed = capture_content_snapshot_with_signed_dynamic_publications(
        &pool,
        &owner,
        content_limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &governance,
        publication_budget,
    )
    .await
    .unwrap()
    .into_snapshot()
    .into_image()
    .unwrap();
    let service_authority = configured(&pool, &f, context.issued_at_ms / 1_000)
        .await
        .with_local_request_fence(fence)
        .with_governance_fence_verifier(Arc::new(verifier))
        .unwrap()
        .with_candidate_content_mirror(Arc::clone(&mirror))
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
        assert!(matches!(
            engine.evaluate(&probe, &repository).await,
            UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending { .. })
        ));
        mirror.publish(&mirror.observe(), seed).unwrap();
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
    use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
    use astral_db::unified_governance_write::stage_verified_governance;
    use astral_db::{
        unified_publication::{
            commit_unified_publication, prepare_authorized_unified_publication,
            PublicationReadBudget, PublicationWriteBudget, PublicationWriteError,
        },
        unified_publication_lease::{
            claim_publication_lease, release_publication_lease, PublicationLeaseRequest,
        },
    };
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
                "affectedScope": "scope", "removedAt": now}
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
                .unwrap(),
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
            .governance_policy_repository(&mut scope, &trusted, requirement, &action)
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
        let staged = stage_verified_governance(
            &mut scope,
            &owner,
            &verifier,
            trusted.request(),
            &signed,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(staged.batch_id(), batch_id);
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
            &format!("http://{policy_addr}"),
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
    assert_eq!(accepted["state"], "PENDING_PUBLICATION");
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
        "SELECT c.binding_set_generation,p.source_generation FROM unified_auth_user_card c JOIN unified_auth_publication_head p ON p.aggregate_id=c.user_card_id AND p.tenant_id=c.tenant_id AND p.event_kind='CARD_BINDING_CHANGED' WHERE c.user_card_id=?",
    )
    .bind(f.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(generations, (2, 1));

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
    let get_headers = encode_unified_gateway_headers(&[42; 32], &get_context).unwrap();
    let before_publish = read_authority.bind(&get_headers, &observed()).unwrap();
    let check = before_publish
        .policy_request(id(), CAPTURE_DEADLINE)
        .unwrap();
    assert!(matches!(
        read_engine.evaluate(&check, &before_publish).await,
        UnifiedPolicyDecision::Pending { .. }
    ));

    let anchor = &f.anchors[0];
    let read_budget = PublicationReadBudget::new(8, 8, 8, 16, CAPTURE_DEADLINE).unwrap();
    let write_budget = PublicationWriteBudget::new(read_budget, 8, CAPTURE_DEADLINE).unwrap();
    sqlx::query("UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?")
        .bind([0u8; 64].as_slice())
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        prepare_authorized_unified_publication(&pool, &owner, anchor, write_budget, &verifier)
            .await,
        Err(PublicationWriteError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?")
        .bind(committed.admission().signature.as_slice())
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let prepared =
        prepare_authorized_unified_publication(&pool, &owner, anchor, write_budget, &verifier)
            .await
            .unwrap();
    let lease_request = PublicationLeaseRequest::new(
        anchor.scope(),
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        b"isolated-publisher".to_vec(),
        id(),
        Duration::from_secs(60),
    )
    .unwrap();
    let lease = claim_publication_lease(&pool, &lease_request, CAPTURE_DEADLINE)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?")
        .bind([0u8; 64].as_slice())
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        commit_unified_publication(&pool, &lease, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?")
        .bind(committed.admission().signature.as_slice())
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    release_publication_lease(&pool, &lease, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let worker =
        astral_trustgraph::service::unified_bootstrap_authority::UnifiedPublicationWorker::start(
            service_authority.clone(),
        );
    let worker_two =
        astral_trustgraph::service::unified_bootstrap_authority::UnifiedPublicationWorker::start(
            service_authority.clone(),
        );
    tokio::time::timeout(Duration::from_secs(55), async {
        loop {
            let generation: u64 = sqlx::query_scalar(
                "SELECT source_generation FROM unified_auth_publication_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?",
            )
            .bind(f.identity.tenant_id.as_bytes().as_slice())
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            if generation == 2 && worker.is_ready() && worker_two.is_ready() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.unwrap();
    worker.shutdown(Duration::from_secs(35)).await.unwrap();
    worker_two.shutdown(Duration::from_secs(35)).await.unwrap();
    let published_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_publication_record WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2",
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
        (
            "unified_auth_user",
            "user_state",
            f.identity.user_id,
            "DISABLED",
        ),
        (
            "unified_auth_identity_card",
            "identity_state",
            f.identity.identity_card_id,
            "DISABLED",
        ),
        (
            "unified_auth_tenant",
            "tenant_state",
            f.identity.tenant_id,
            "DISABLED",
        ),
        (
            "unified_auth_user_card",
            "card_state",
            f.identity.user_card_id,
            "REVOKED",
        ),
    ] {
        // The SQL strings are fixed test cases, never composed from a request.
        let (disable, restore) = match (table, column) {
            ("unified_auth_user", "user_state") => (
                "UPDATE unified_auth_user SET user_state=? WHERE user_id=?",
                "UPDATE unified_auth_user SET user_state='ACTIVE' WHERE user_id=?",
            ),
            ("unified_auth_identity_card", "identity_state") => (
                "UPDATE unified_auth_identity_card SET identity_state=? WHERE identity_card_id=?",
                "UPDATE unified_auth_identity_card SET identity_state='ACTIVE' WHERE identity_card_id=?",
            ),
            ("unified_auth_tenant", "tenant_state") => (
                "UPDATE unified_auth_tenant SET tenant_state=? WHERE tenant_id=?",
                "UPDATE unified_auth_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?",
            ),
            ("unified_auth_user_card", "card_state") => (
                "UPDATE unified_auth_user_card SET card_state=? WHERE user_card_id=?",
                "UPDATE unified_auth_user_card SET card_state='ACTIVE' WHERE user_card_id=?",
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
    sqlx::query("UPDATE unified_auth_identity_card SET valid_until=? WHERE identity_card_id=?")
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

    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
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
    sqlx::query("UPDATE unified_auth_identity_card SET valid_until=? WHERE identity_card_id=?")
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
    let first = astral_common::unified_gateway::unified_policy_denial_response(&decision);
    assert_eq!(first.status(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(
        first.headers()["x-authorization-audit-id"],
        audit_id.to_string()
    );
    tokio::time::sleep(remaining + Duration::from_millis(25)).await;
    let expired = astral_common::unified_gateway::unified_policy_denial_response(&decision);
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

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn http_gateway_and_service_use_current_authority_end_to_end() {
    let pool = isolated_pool().await;
    let f = fixture_with_resource_and_effect(
        &pool,
        false,
        "ALLOW",
        astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_RESOURCE.into(),
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let path = astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH;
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
            &format!("http://{upstream_addr}"),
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
        UnifiedLoginGateway::new(vec![42; 32], &format!("http://{identity_addr}")).unwrap(),
    );
    let read_gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            vec![42; 32],
            &format!("http://{policy_addr}"),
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
    let logout_body = serde_json::json!({
        "operationId": id(), "refreshToken": rotated["refreshToken"].as_str().unwrap(),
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
    assert_eq!(logged_out.status(), reqwest::StatusCode::OK);
    assert_eq!(logged_out.headers()["cache-control"], "no-store");
    let retry = client
        .post(&logout_url)
        .json(&logout_body)
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), reqwest::StatusCode::OK);
    let after_logout = client
        .get(&read_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        after_logout.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );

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

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn configured_candidate_mirror_blocks_missing_and_mismatched_identity() {
    use astral_db::{
        unified_content_mirror::{
            capture_content_snapshot_with_signed_dynamic_publications, ContentMirror,
            ContentMirrorLimits, ContentPublicationBudget,
        },
        unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
        unified_governance_fence::GovernanceFenceVerifier,
    };
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::LocalRequestFence;

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let database = authority();
    let node = SigningKey::from_bytes(&[61; 32]);
    let membership = FenceMembership::prepare(
        id(),
        database.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(), node.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    // Test setup only; this is not a production recovery proof.
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let mirror = Arc::new(ContentMirror::new());
    let authority = Arc::new(
        configured(&pool, &f, context.issued_at_ms / 1_000)
            .await
            .with_local_request_fence(Arc::clone(&fence))
            .with_governance_fence_verifier(Arc::new(
                GovernanceFenceVerifier::new(database.fingerprint(), membership).unwrap(),
            ))
            .unwrap()
            .with_candidate_content_mirror(Arc::clone(&mirror))
            .unwrap(),
    );
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let bound = authority.bind(&headers, &observed()).unwrap();
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let engine = authority.policy_engine().unwrap();
    assert!(matches!(
        engine.evaluate(&request, &bound).await,
        UnifiedPolicyDecision::Pending { .. }
    ));

    let verifier = UnifiedGovernanceAdmissionVerifier::new(
        database.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let budget = ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap();
    let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &verifier,
        budget,
    )
    .await
    .unwrap();
    mirror
        .publish(
            &mirror.observe(),
            snapshot.into_snapshot().into_image().unwrap(),
        )
        .unwrap();
    let token = policy_engine::unified_rules::CandidateTokenSession {
        binding: policy_engine::unified_rules::CandidateSessionBinding {
            session_id: context.session_id,
            token_id: context.token_id,
            family_id: context.family_id,
            generation: context.session_generation,
            epoch: context.session_epoch,
        },
        token_expires_at: context.token_expires_at,
        token_digest: context.token_digest,
    };
    let mut session = astral_db::unified_session_candidate::capture_session_candidate(
        &pool,
        f.identity,
        token,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap()
    .dependency_candidate(context.issued_at_ms / 1_000)
    .unwrap();
    let local = mirror.observe();
    let image = local.image().unwrap();
    let session_deadline = std::time::Instant::now() + Duration::from_secs(30);
    let (local_identity, identity_stamp) = mirror
        .observe_identity_scope(local.clone(), f.identity, session_deadline)
        .unwrap();
    let database_identity = capture_card_candidates(
        &pool,
        f.identity,
        context.issued_at_ms / 1_000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(database_identity.user.as_ref(), Some(&local_identity.user));
    assert_eq!(
        database_identity.identity_card.as_ref(),
        Some(&local_identity.identity_card)
    );
    assert_eq!(
        database_identity.user_card.as_ref(),
        Some(&local_identity.user_card)
    );
    assert_eq!(
        database_identity.tenant.as_ref(),
        Some(&local_identity.tenant)
    );
    assert_eq!(
        database_identity.generations.identity,
        Some(local_identity.identity_generation)
    );
    assert_eq!(
        database_identity.generations.binding_set,
        Some(local_identity.binding_set_generation)
    );
    assert_eq!(local_identity.coverage, CaptureCoverage::Unknown);
    assert!(mirror.scoped_content_is_current(&identity_stamp));
    let expected_registry = database_identity.registry.as_ref().unwrap();
    let (local_registry, registry_stamp) = mirror
        .observe_registry_scope(
            local.clone(),
            expected_registry.generation(),
            *expected_registry.content_hash(),
            false,
            session_deadline,
        )
        .unwrap();
    assert_eq!(local_registry.registry.as_ref(), expected_registry);
    assert_eq!(local_registry.tenant_tree_generation, None);
    assert_eq!(local_registry.coverage, CaptureCoverage::Unknown);
    let (local_tree, tree_stamp) = mirror
        .observe_registry_scope(
            local.clone(),
            expected_registry.generation(),
            *expected_registry.content_hash(),
            true,
            session_deadline,
        )
        .unwrap();
    assert_eq!(
        local_tree.tenant_tree_generation,
        database_identity.generations.tenant_tree
    );
    let mut wrong_registry_hash = *expected_registry.content_hash();
    wrong_registry_hash[0] ^= 1;
    assert!(mirror
        .observe_registry_scope(
            local.clone(),
            expected_registry.generation(),
            wrong_registry_hash,
            false,
            session_deadline,
        )
        .is_err());
    let (local_bindings, binding_stamp) = mirror
        .observe_binding_scope(
            local.clone(),
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            8,
            session_deadline,
        )
        .unwrap();
    assert_eq!(local_bindings.bindings, database_identity.bindings);
    assert_eq!(local_bindings.coverage, CaptureCoverage::Unknown);
    assert!(mirror.scoped_content_is_current(&binding_stamp));
    let rule_limits =
        astral_db::unified_content_mirror::LocalRulesReadLimits::new(8, 8, 1024 * 1024).unwrap();
    let (local_rules, rules_stamp) = mirror
        .observe_rules_scope(
            local.clone(),
            f.identity.tenant_id,
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            rule_limits,
            session_deadline,
        )
        .unwrap();
    assert_eq!(local_rules.bindings, database_identity.bindings);
    assert_eq!(local_rules.coverage, CaptureCoverage::Unknown);
    assert_eq!(
        local_rules.rules.binding_confirmations,
        database_identity.rules.binding_confirmations
    );
    assert_eq!(
        local_rules.rules.rule_sets.len(),
        database_identity.rules.rule_sets.len()
    );
    for (id, actual) in &local_rules.rules.rule_sets {
        let expected = database_identity.rules.rule_sets.get(id).unwrap();
        assert_eq!(actual.rule_set, expected.rule_set);
        assert_eq!(actual.generation, expected.generation);
        assert_eq!(actual.current_version, expected.current_version);
        assert_eq!(actual.change_confirmations, expected.change_confirmations);
    }
    assert!(mirror.scoped_content_is_current(&rules_stamp));
    assert!(!mirror.scoped_contents_are_current(&[]));
    assert!(!ContentMirror::new().scoped_contents_are_current(&[&identity_stamp]));
    let target_tenant = match request.target() {
        CandidateTarget::Object {
            tenant: Some(tenant),
            ..
        }
        | CandidateTarget::TenantObject {
            tenant: Some(tenant),
            ..
        } => tenant,
        _ => panic!("this fixture requires an object target with a tenant"),
    };
    let policy_source = mirror
        .observe_policy_source(astral_db::unified_content_mirror::LocalPolicySourceInput {
            identity: f.identity,
            token,
            observed_at: context.issued_at_ms / 1_000,
            registry_generation: expected_registry.generation(),
            registry_hash: *expected_registry.content_hash(),
            target_tenant: Some(target_tenant),
            rules: rule_limits,
            deadline: session_deadline,
        })
        .unwrap();
    assert!(policy_source.is_current());
    let tenant_relation = astral_db::unified_tenant_tree::capture_unified_tenant_relation(
        &pool,
        &database,
        f.identity.tenant_id,
        target_tenant,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(
        Some(tenant_relation.tree_generation()),
        database_identity.generations.tenant_tree
    );
    assert_eq!(policy_source.tenant_relation(), Some(&tenant_relation));
    let verified = astral_common::unified_gateway::verify_unified_gateway_headers(
        &[42; 32],
        &headers,
        &observed(),
        context.issued_at_ms,
        30_000,
        1,
    )
    .unwrap();
    let candidate_bound = prepare_unified_authorization_request(
        &verified,
        request.resource(),
        request.action(),
        UnifiedTargetCandidate::Object {
            object_key: f.identity.user_id.as_bytes().to_vec(),
            owner: f.identity.user_id,
            tenant: f.identity.tenant_id,
            relation: policy_engine::unified_rules::TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    )
    .unwrap();
    assert_eq!(candidate_bound.digest(), request.request_digest());
    let wrong_target = prepare_unified_authorization_request(
        &verified,
        request.resource(),
        request.action(),
        UnifiedTargetCandidate::Object {
            object_key: f.identity.user_id.as_bytes().to_vec(),
            owner: f.identity.user_id,
            tenant: id(),
            relation: policy_engine::unified_rules::TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    )
    .unwrap();
    let wrong_request = wrong_target.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(policy_source
        .unverified_policy_evidence(&wrong_target, &request, [0; 32])
        .is_err());
    assert!(policy_source
        .unverified_policy_evidence(&wrong_target, &wrong_request, [0; 32])
        .is_err());
    let evidence = policy_source
        .unverified_policy_evidence(&candidate_bound, &request, [0; 32])
        .unwrap();
    assert!(matches!(
        evidence.coverage(),
        policy_engine::UnifiedEvidenceCoverage::Unknown
    ));
    struct LocalCandidateRepository<'a> {
        source: &'a astral_db::unified_content_mirror::LocalPolicySourceObservation,
        bound: &'a astral_common::unified_gateway::BoundUnifiedRequest,
    }
    #[async_trait::async_trait]
    impl policy_engine::UnifiedPolicyRepository for LocalCandidateRepository<'_> {
        async fn capture(
            &self,
            request: &policy_engine::UnifiedPolicyRequest,
            _: policy_engine::UnifiedCaptureNonce,
        ) -> Result<policy_engine::UnifiedPolicyEvidence, policy_engine::UnifiedPolicyRepositoryError>
        {
            self.source
                .unverified_policy_evidence(self.bound, request, [0; 32])
        }
        async fn persist_deny(
            &self,
            _: &policy_engine::UnifiedDenyAuditIntent,
        ) -> Result<
            policy_engine::UnifiedDenyAuditReceipt,
            policy_engine::UnifiedPolicyRepositoryError,
        > {
            Err(policy_engine::UnifiedPolicyRepositoryError)
        }
    }
    let local_repository = LocalCandidateRepository {
        source: &policy_source,
        bound: &candidate_bound,
    };
    assert!(matches!(
        engine.evaluate(&request, &local_repository).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let database_snapshot =
        astral_db::unified_snapshot::capture_bound_unified_snapshot_at_database_time(
            &pool,
            &database,
            &candidate_bound,
            &f.anchors,
            super::limits(),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_source.publication_heads().len(),
        database_snapshot.publications().len()
    );
    for chain in database_snapshot.publications() {
        assert!(policy_source.publication_heads().contains(chain.head()));
    }
    let mut wrong_publication_scope = policy_source.publication_heads()[0].scope;
    wrong_publication_scope.tenant_id = id();
    assert!(mirror
        .observe_publication_scopes(local.clone(), &[wrong_publication_scope], session_deadline)
        .is_err());
    let tenant_path_hash = Some(*tenant_relation.path_hash());
    let expected_dependency = database_identity
        .dependency_candidate(
            *request.request_digest(),
            &session,
            request.target_dependency().clone(),
            tenant_path_hash,
            context.issued_at_ms / 1_000,
        )
        .unwrap();
    let local_dependency = policy_source
        .source()
        .dependency_candidate(
            *request.request_digest(),
            policy_source.session(),
            request.target_dependency().clone(),
            Some(*policy_source.tenant_relation().unwrap().path_hash()),
            context.issued_at_ms / 1_000,
        )
        .unwrap();
    assert_eq!(local_dependency.snapshot, expected_dependency.snapshot);
    assert_eq!(local_dependency.coverage, CaptureCoverage::Unknown);
    assert!(mirror
        .observe_rules_scope(
            local.clone(),
            id(),
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            rule_limits,
            session_deadline,
        )
        .is_err());
    let too_small = astral_db::unified_content_mirror::LocalRulesReadLimits::new(8, 8, 1).unwrap();
    assert!(mirror
        .observe_rules_scope(
            local.clone(),
            f.identity.tenant_id,
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            too_small,
            session_deadline,
        )
        .is_err());
    assert!(mirror
        .observe_binding_scope(
            local.clone(),
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            0,
            session_deadline,
        )
        .is_err());
    let (local_session, session_stamp) = mirror
        .observe_session_scope(
            local.clone(),
            f.identity,
            token,
            context.issued_at_ms / 1_000,
            session_deadline,
        )
        .unwrap();
    assert!(mirror.scoped_content_is_current(&session_stamp));
    assert!(mirror.scoped_contents_are_current(&[
        &identity_stamp,
        &session_stamp,
        &registry_stamp,
        &rules_stamp,
    ]));
    assert_eq!(local_session.identity, session.identity);
    assert_eq!(local_session.dependency, session.dependency);
    assert_eq!(
        local_session.coverage,
        astral_db::unified_candidate::CaptureCoverage::Unknown
    );
    assert!(mirror
        .observe_session_scope(
            local.clone(),
            f.identity,
            token,
            local_session.dependency.valid_until,
            session_deadline,
        )
        .is_err());
    let mut wrong_identity = f.identity;
    wrong_identity.tenant_id = id();
    assert!(mirror
        .observe_identity_scope(local.clone(), wrong_identity, session_deadline)
        .is_err());
    assert!(mirror
        .observe_session_scope(
            local.clone(),
            wrong_identity,
            token,
            context.issued_at_ms / 1_000,
            session_deadline,
        )
        .is_err());
    let mut wrong_token = token;
    wrong_token.token_digest[0] ^= 1;
    assert!(mirror
        .observe_session_scope(
            local.clone(),
            f.identity,
            wrong_token,
            context.issued_at_ms / 1_000,
            session_deadline,
        )
        .is_err());
    astral_db::unified_content_mirror::compare_policy_session(
        image,
        &session,
        context.issued_at_ms / 1_000,
    )
    .unwrap();
    session.dependency.source_facts_hash[0] ^= 1;
    assert!(astral_db::unified_content_mirror::compare_policy_session(
        image,
        &session,
        context.issued_at_ms / 1_000
    )
    .is_err());
    session.dependency.source_facts_hash[0] ^= 1;
    session.dependency.token.token_digest[0] ^= 1;
    assert!(astral_db::unified_content_mirror::compare_policy_session(
        image,
        &session,
        context.issued_at_ms / 1_000
    )
    .is_err());
    assert!(matches!(
        engine.evaluate(&request, &bound).await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    // A buffered HTTP body owns the same local request registration after the
    // handler returns, until emission, cancellation, or its bounded deadline.
    use policy_engine::unified_request_fence::LocalFenceScope;
    let scope = LocalFenceScope::Card {
        tenant: f.identity.tenant_id,
        card: f.identity.user_card_id,
    };
    let router = Arc::clone(&authority).self_read_router();
    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, "/main/api/v1/test"))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let operation = id();
    fence.begin(operation, [71; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [71; 32]), Ok(false));
    assert!(!axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(fence.operation_drained(operation, [71; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(operation, [71; 32])
        .unwrap();

    let response = router
        .clone()
        .oneshot(signed_collection_request(&context, "/main/api/v1/test"))
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let operation = id();
    fence.begin(operation, [72; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [72; 32]), Ok(false));
    drop(response);
    assert_eq!(fence.operation_drained(operation, [72; 32]), Ok(true));
    fence
        .finish_after_external_reconciliation(operation, [72; 32])
        .unwrap();

    let mut expiring = context.clone();
    expiring.issued_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        - 58_000;
    let mut expiring_request = axum::http::Request::builder()
        .uri("/main/api/v1/test")
        .body(axum::body::Body::empty())
        .unwrap();
    *expiring_request.headers_mut() = encode_unified_gateway_headers(&[42; 32], &expiring).unwrap();
    let response = router.oneshot(expiring_request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let operation = id();
    fence.begin(operation, [73; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [73; 32]), Ok(false));
    tokio::time::timeout(Duration::from_secs(5), async {
        while fence.operation_drained(operation, [73; 32]) != Ok(true) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(axum::body::to_bytes(response.into_body(), 4096)
        .await
        .is_err());
    fence
        .finish_after_external_reconciliation(operation, [73; 32])
        .unwrap();
    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        engine.evaluate(&request, &bound).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let disabled_publication = capture_content_snapshot_with_signed_dynamic_publications(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &verifier,
        budget,
    )
    .await;
    // A direct source change is not an authorized publication. Use a raw
    // candidate only to exercise local revision invalidation below.
    assert!(disabled_publication.is_err());
    let disabled = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(mirror.scoped_content_is_current(&identity_stamp));
    mirror
        .publish(&mirror.observe(), disabled.into_image().unwrap())
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&identity_stamp));
    assert!(!policy_source.is_current());
    assert!(policy_source
        .unverified_policy_evidence(&candidate_bound, &request, [0; 32])
        .is_err());
    assert!(!mirror.scoped_contents_are_current(&[&identity_stamp, &session_stamp]));
    assert!(mirror.scoped_content_is_current(&session_stamp));
    assert!(mirror.scoped_content_is_current(&binding_stamp));
    assert!(mirror.scoped_content_is_current(&rules_stamp));
    let (disabled_identity, _) = mirror
        .observe_identity_scope(mirror.observe(), f.identity, session_deadline)
        .unwrap();
    assert_eq!(
        disabled_identity.user_card.state,
        astral_types::unified_authorization::UserCardState::Disabled
    );
    sqlx::query("UPDATE unified_auth_user_card SET card_state='ACTIVE' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
        .bind(context.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let revoked = capture_content_snapshot_with_signed_dynamic_publications(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &verifier,
        budget,
    )
    .await
    .unwrap();
    assert!(mirror.scoped_content_is_current(&session_stamp));
    mirror
        .publish(
            &mirror.observe(),
            revoked.into_snapshot().into_image().unwrap(),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&session_stamp));
    assert!(mirror.scoped_content_is_current(&binding_stamp));
    assert!(mirror
        .observe_session_scope(
            mirror.observe(),
            f.identity,
            token,
            context.issued_at_ms / 1_000,
            std::time::Instant::now() + CAPTURE_DEADLINE,
        )
        .is_err());
    sqlx::query(
        "UPDATE unified_auth_card_rule_set_binding SET owner_scope='all' WHERE binding_id=?",
    )
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let changed_bindings = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(mirror.scoped_content_is_current(&binding_stamp));
    mirror
        .publish(&mirror.observe(), changed_bindings.into_image().unwrap())
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&binding_stamp));
    assert!(!mirror.scoped_content_is_current(&rules_stamp));
    let (changed, _) = mirror
        .observe_binding_scope(
            mirror.observe(),
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            8,
            session_deadline,
        )
        .unwrap();
    assert_eq!(changed.bindings[0].owner_scope, OwnerScope::AllUsers);
    let (_, current_rules_stamp) = mirror
        .observe_rules_scope(
            mirror.observe(),
            f.identity.tenant_id,
            f.identity.user_card_id,
            context.issued_at_ms / 1_000,
            rule_limits,
            session_deadline,
        )
        .unwrap();
    let changed = sqlx::query("UPDATE unified_auth_rule_set_change_confirmation SET affected_scope_bytes=? WHERE rule_set_id=?")
        .bind(b"changed-scope".as_slice())
        .bind(f.rule_set.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(changed.rows_affected() > 0);
    let changed_confirmation = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(mirror.scoped_content_is_current(&current_rules_stamp));
    mirror
        .publish(
            &mirror.observe(),
            changed_confirmation.into_image().unwrap(),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&current_rules_stamp));
    assert!(mirror.scoped_content_is_current(&registry_stamp));
    assert!(mirror.scoped_content_is_current(&tree_stamp));
    sqlx::query(
        "INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES (?,?)",
    )
    .bind(&f.resource)
    .bind("codex-test-action")
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_registry_head SET generation=generation+1 WHERE singleton_id=1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let changed_registry = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    mirror
        .publish(&mirror.observe(), changed_registry.into_image().unwrap())
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&registry_stamp));
    assert!(!mirror.scoped_content_is_current(&tree_stamp));
    assert!(mirror
        .observe_registry_scope(
            mirror.observe(),
            expected_registry.generation(),
            *expected_registry.content_hash(),
            false,
            session_deadline,
        )
        .is_err());
    let tenant_deadline = std::time::Instant::now() + Duration::from_secs(30);
    let (_, old_tenant_stamp) = mirror
        .observe_tenant_relation_scope(
            mirror.observe(),
            f.identity.tenant_id,
            f.identity.tenant_id,
            tenant_deadline,
        )
        .unwrap();
    let child = id();
    let other = id();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,?,'ACTIVE'),(?,NULL,'ACTIVE')")
        .bind(child.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(other.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE unified_auth_tenant_tree_head SET generation=generation+1 WHERE singleton_id=1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let changed_tree = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    mirror
        .publish(&mirror.observe(), changed_tree.into_image().unwrap())
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&old_tenant_stamp));
    for (target, expected) in [
        (
            f.identity.tenant_id,
            astral_db::unified_tenant_tree::UnifiedTenantRelationship::Same,
        ),
        (
            child,
            astral_db::unified_tenant_tree::UnifiedTenantRelationship::Descendant,
        ),
        (
            other,
            astral_db::unified_tenant_tree::UnifiedTenantRelationship::Unrelated,
        ),
    ] {
        let (local_relation, _) = mirror
            .observe_tenant_relation_scope(
                mirror.observe(),
                f.identity.tenant_id,
                target,
                tenant_deadline,
            )
            .unwrap();
        let database_relation = astral_db::unified_tenant_tree::capture_unified_tenant_relation(
            &pool,
            &database,
            f.identity.tenant_id,
            target,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(local_relation, database_relation);
        assert_eq!(local_relation.relationship(), expected);
    }
    let (_, child_stamp) = mirror
        .observe_tenant_relation_scope(
            mirror.observe(),
            f.identity.tenant_id,
            child,
            tenant_deadline,
        )
        .unwrap();
    sqlx::query("UPDATE unified_auth_tenant SET tenant_state='DISABLED' WHERE tenant_id=?")
        .bind(child.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let disabled_tree = astral_db::unified_content_mirror::capture_content_snapshot(
        &pool,
        &database,
        limits,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    mirror
        .publish(&mirror.observe(), disabled_tree.into_image().unwrap())
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&child_stamp));
    assert!(mirror
        .observe_tenant_relation_scope(
            mirror.observe(),
            f.identity.tenant_id,
            child,
            tenant_deadline
        )
        .is_err());
    assert!(matches!(
        astral_db::unified_tenant_tree::capture_unified_tenant_relation(
            &pool,
            &database,
            f.identity.tenant_id,
            child,
            CAPTURE_DEADLINE,
        )
        .await,
        Err(astral_db::unified_tenant_tree::UnifiedTenantRelationError::Incomplete)
    ));
}
