//! Incremental Identity DDL is exercised only in the guarded disposable schema.

use super::*;
use sha2::{Digest, Sha256};
use sqlx::Row;

const IDENTITY_MIGRATION: &str = include_str!(
    "../../../../astral-db/unified-migrations/20261208000002_unified_identity_creation.sql"
);

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn identity_migration_checks_order_and_preserves_atomic_receipt_constraints() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = isolated_pool().await;
    let database = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let server = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let run = std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let base_sha = std::env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let identity_sha = hex::encode(Sha256::digest(IDENTITY_MIGRATION.as_bytes()));

    let preflight = IDENTITY_MIGRATION
        .split_once("SELECT IF(COALESCE(DATABASE() IS NOT NULL")
        .unwrap()
        .1
        .split_once("AS target_preflight;")
        .unwrap()
        .0;
    let preflight =
        format!("SELECT IF(COALESCE(DATABASE() IS NOT NULL{preflight}AS target_preflight");
    // DELIMITER is a mysql-client directive; send the exact routine body as
    // one statement over the test's already verified disposable connection.
    let routine = IDENTITY_MIGRATION
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    let routine = format!("{routine}END");
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
        .bind("astral_rehearsal_wrong_target")
        .bind(&server)
        .bind(&run)
        .bind(&identity_sha)
        .bind("00".repeat(32))
        .bind("isolated-rehearsal")
        .bind("disposable-empty")
        .bind("discard-container")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::query(&preflight)
        .fetch_one(&mut *connection)
        .await
        .is_err());
    sqlx::query("SET @unified_expected_database=?")
        .bind(&database)
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query(&preflight)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(&routine)
        .execute(&mut *connection)
        .await
        .unwrap();
    let call = "CALL unified_identity_migrate_20261208000002()";
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    sqlx::query("SET @unified_base_artifact_sha256=?")
        .bind(&base_sha)
        .execute(&mut *connection)
        .await
        .unwrap();
    // Even a correct baseline is insufficient until initialization exists.
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_schema_run','unified_auth_identity_creation')")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(before, 0);

    let f = fixture(&pool).await;
    sqlx::raw_sql(call).execute(&mut *connection).await.unwrap();
    let marker = sqlx::query("SELECT run_id, artifact_sha256, base_artifact_sha256, run_state FROM unified_auth_identity_schema_run")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(
        marker.try_get::<Vec<u8>, _>("run_id").unwrap(),
        run.as_bytes()
    );
    assert_eq!(
        hex::encode(marker.try_get::<Vec<u8>, _>("artifact_sha256").unwrap()),
        identity_sha
    );
    assert_eq!(
        hex::encode(
            marker
                .try_get::<Vec<u8>, _>("base_artifact_sha256")
                .unwrap()
        ),
        base_sha
    );
    assert_eq!(
        marker.try_get::<Vec<u8>, _>("run_state").unwrap(),
        b"APPLIED"
    );
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let baseline_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_schema_run")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(baseline_count, 1);
    let owner = authority();
    let result = astral_db::unified_identity_creation_schema::verify_identity_creation_schema(
        &pool,
        &owner,
        CAPTURE_DEADLINE,
    )
    .await;
    if result.is_err() {
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT CAST(t.CONSTRAINT_NAME AS CHAR),CAST(c.CHECK_CLAUSE AS CHAR) FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_identity_schema_run','unified_auth_identity_creation') AND t.CONSTRAINT_TYPE='CHECK' ORDER BY 1")
            .fetch_all(&pool).await.unwrap();
        eprintln!("isolated schema check clauses: {rows:?}");
    }
    assert_eq!(result, Ok(()));
    sqlx::query("UPDATE unified_auth_identity_schema_run SET artifact_sha256=?")
        .bind([0u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        astral_db::unified_identity_creation_schema::verify_identity_creation_schema(
            &pool,
            &owner,
            CAPTURE_DEADLINE
        )
        .await
        .is_err()
    );
    sqlx::query("UPDATE unified_auth_identity_schema_run SET artifact_sha256=UNHEX(?)")
        .bind(&identity_sha)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(
        "ALTER TABLE unified_auth_identity_creation DROP CHECK ck_unified_identity_create_time",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        astral_db::unified_identity_creation_schema::verify_identity_creation_schema(
            &pool,
            &owner,
            CAPTURE_DEADLINE
        )
        .await
        .is_err()
    );
    sqlx::raw_sql("ALTER TABLE unified_auth_identity_creation ADD CONSTRAINT ck_unified_identity_create_time CHECK (created_at > 0)")
        .execute(&pool).await.unwrap();
    assert_eq!(
        astral_db::unified_identity_creation_schema::verify_identity_creation_schema(
            &pool,
            &owner,
            CAPTURE_DEADLINE
        )
        .await,
        Ok(())
    );

    let user = id();
    let identity = id();
    let credential = id();
    let operation = id();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(user.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(identity.as_bytes().as_slice()).bind(user.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(credential.as_bytes().as_slice()).bind(user.as_bytes().as_slice())
        .bind(credential.as_bytes().as_slice()).bind(b"isolated-verifier".as_slice())
        .execute(&mut *tx).await.unwrap();
    let insert = "INSERT INTO unified_auth_identity_creation (operation_id,tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_session_id,created_user_id,created_identity_card_id,created_credential_id,request_digest,decision_digest,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)";
    async fn insert_receipt(
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
        query: &str,
        f: &Fixture,
        operation: AuthorizationId,
        created: (AuthorizationId, AuthorizationId, AuthorizationId),
        digest: [u8; 32],
    ) -> Result<(), sqlx::Error> {
        sqlx::query(query)
            .bind(operation.as_bytes().as_slice())
            .bind(f.identity.tenant_id.as_bytes().as_slice())
            .bind(f.identity.user_id.as_bytes().as_slice())
            .bind(f.identity.identity_card_id.as_bytes().as_slice())
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .bind(f.gateway.context().session_id.as_bytes().as_slice())
            .bind(created.0.as_bytes().as_slice())
            .bind(created.1.as_bytes().as_slice())
            .bind(created.2.as_bytes().as_slice())
            .bind(digest.as_slice())
            .bind([2u8; 32].as_slice())
            .bind(100i64)
            .execute(&mut **tx)
            .await
            .map(|_| ())
    }
    assert!(insert_receipt(
        &mut tx,
        insert,
        &f,
        operation,
        (user, identity, credential),
        [0; 32]
    )
    .await
    .is_err());
    insert_receipt(
        &mut tx,
        insert,
        &f,
        operation,
        (user, identity, credential),
        [1; 32],
    )
    .await
    .unwrap();
    assert!(insert_receipt(
        &mut tx,
        insert,
        &f,
        operation,
        (user, identity, credential),
        [1; 32]
    )
    .await
    .is_err());
    tx.rollback().await.unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_identity_creation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP PROCEDURE unified_identity_migrate_20261208000002")
        .execute(&mut *connection)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires identity migration in an explicitly guarded, run-owned MySQL 8 schema"]
async fn identity_creation_candidate_binds_actor_tenant_and_recovery_request() {
    use astral_common::unified_gateway::UNIFIED_USER_CREATION_PATH;
    use astral_db::unified_bootstrap_manifest::UnifiedBootstrapManifest;
    use astral_db::unified_candidate::{GovernanceBindingLockError, IdentityCreationTarget};
    use astral_db::{
        unified_content_mirror::{
            capture_content_snapshot_with_signed_dynamic_publications, ContentMirror,
            ContentMirrorLimits, ContentPublicationBudget,
        },
        unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
        unified_governance_fence::GovernanceFenceVerifier,
    };
    use astral_identity::unified_identity_authority::{
        UnifiedIdentityAuthority, UnifiedIdentityAuthorityConfig,
    };
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::LocalRequestFence;
    use policy_engine::{
        UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
        UnifiedMutationRecheckDecision,
    };
    use std::sync::Arc;

    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "identity_users".into(),
        &["create"],
        true,
    )
    .await;
    let owner = authority();
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    context.audience = "identity".into();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_USER_CREATION_PATH.into();
    context.operation_id = Some(id());
    let body = b"isolated-identity-creation";
    context.body_digest = unified_gateway_body_digest(body);
    fn verified(context: UnifiedGatewayContext, body: &[u8]) -> VerifiedUnifiedGatewayContext {
        let observed = ObservedGatewayRequest {
            audience: "identity",
            method: "POST",
            path_and_query: UNIFIED_USER_CREATION_PATH,
            body,
            operation_id: context.operation_id,
        };
        let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
        let now = context.issued_at_ms;
        verify_unified_gateway_context(&[42; 32], context, &signature, &observed, now, 60_000, 4096)
            .unwrap()
    }
    let capture = capture_card_candidates(
        &pool,
        f.identity,
        context.issued_at_ms / 1_000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = capture.registry.as_ref().unwrap();
    let local_fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = local_fence.recovery_checkpoint().unwrap();
    // Isolated fixture only; no production recovery proof is implied.
    local_fence
        .record_externally_reconciled(&checkpoint)
        .unwrap();
    let mirror = Arc::new(ContentMirror::new());
    let key = SigningKey::from_bytes(&[61; 32]);
    let membership = FenceMembership::prepare(
        id(),
        owner.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(), key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let fence_verifier = GovernanceFenceVerifier::new(owner.fingerprint(), membership).unwrap();
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        owner.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let limits_for_mirror =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let budget = ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap();
    let seed = capture_content_snapshot_with_signed_dynamic_publications(
        &pool,
        &owner,
        limits_for_mirror,
        CAPTURE_DEADLINE,
        &f.anchors,
        &governance,
        budget,
    )
    .await
    .unwrap()
    .into_snapshot()
    .into_image()
    .unwrap();
    let identity_authority = UnifiedIdentityAuthority::new(
        pool.clone(),
        UnifiedIdentityAuthorityConfig {
            manifest: UnifiedBootstrapManifest {
                database: owner.clone(),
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
    .unwrap()
    .with_distributed_candidate_fence(local_fence, Arc::clone(&mirror), &fence_verifier)
    .unwrap();
    let headers =
        astral_common::unified_gateway::encode_unified_gateway_headers(&[42; 32], &context)
            .unwrap();
    let observed = ObservedGatewayRequest {
        audience: "identity",
        method: "POST",
        path_and_query: UNIFIED_USER_CREATION_PATH,
        body,
        operation_id: context.operation_id,
    };
    let gateway = identity_authority
        .bind_gateway(&headers, &observed)
        .unwrap();
    let wrong_observed = ObservedGatewayRequest {
        body: b"tampered",
        ..observed
    };
    assert!(identity_authority
        .bind_gateway(&headers, &wrong_observed)
        .is_err());
    let user = id();
    let identity = id();
    let credential = id();
    let login = format!("isolated-{}", Uuid::new_v4().simple());
    let target = || IdentityCreationTarget {
        user_id: user,
        identity_card_id: identity,
        credential_id: credential,
        login_name: &login,
    };
    let mut tx = pool.begin().await.unwrap();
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
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor
            .lock_identity_creation(&owner, &gateway, target(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(!scope.existing());
        assert_eq!(scope.actor(), f.identity);
        assert!(
            matches!(scope.target(), UnifiedTargetCandidate::TenantObject { tenant, object_key, .. }
            if tenant == f.identity.tenant_id && object_key.as_slice() == context.operation_id.unwrap().as_bytes().as_slice())
        );
        let bound = prepare_unified_authorization_request(
            &gateway,
            "identity_users",
            "create",
            scope.target(),
        )
        .unwrap();
        let wrong_bound = prepare_unified_authorization_request(
            &gateway,
            "identity_users",
            "read",
            scope.target(),
        )
        .unwrap();
        assert!(identity_authority
            .creation_repository(&mut scope, &gateway, &wrong_bound)
            .is_err());
        let supplied_time_gateway = verified(context.clone(), body);
        assert!(identity_authority
            .creation_repository(&mut scope, &supplied_time_gateway, &bound)
            .is_err());
        let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
        let engine = identity_authority.policy_engine().unwrap();
        let repository = identity_authority
            .creation_repository(&mut scope, &gateway, &bound)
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
            panic!("published identity-creation policy must produce a candidate");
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

        // Synthetic receipt insertion checks only the lock/recovery contract;
        // the eventual service must also bind its exact receipt and commit.
        let tx = scope.transaction();
        sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
            .bind(user.as_bytes().as_slice())
            .execute(&mut **tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
            .bind(identity.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
            .bind(credential.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).bind(login.as_bytes()).bind(b"isolated-verifier".as_slice()).execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_identity_creation (operation_id,tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_session_id,created_user_id,created_identity_card_id,created_credential_id,request_digest,decision_digest,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(context.operation_id.unwrap().as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
            .bind(f.identity.user_id.as_bytes().as_slice()).bind(f.identity.identity_card_id.as_bytes().as_slice())
            .bind(f.identity.user_card_id.as_bytes().as_slice()).bind(context.session_id.as_bytes().as_slice())
            .bind(user.as_bytes().as_slice()).bind(identity.as_bytes().as_slice()).bind(credential.as_bytes().as_slice())
            .bind(context.body_digest.as_slice()).bind([2u8;32].as_slice()).bind(context.issued_at_ms / 1_000)
            .execute(&mut **tx).await.unwrap();
    }
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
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
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let scope = actor
            .lock_identity_creation(&owner, &gateway, target(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(scope.existing());
    }
    tx.rollback().await.unwrap();

    let other_body = b"different-identity-creation";
    let mut changed = context.clone();
    changed.body_digest = unified_gateway_body_digest(other_body);
    let changed_gateway = verified(changed, other_body);
    let mut tx = pool.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            &changed_gateway,
            context.issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(matches!(
            actor
                .lock_identity_creation(&owner, &changed_gateway, target(), CAPTURE_DEADLINE)
                .await,
            Err(GovernanceBindingLockError::Conflict)
        ));
    }
    tx.rollback().await.unwrap();

    let mut changed = context.clone();
    changed.operation_id = Some(id());
    let changed_gateway = verified(changed, body);
    let mut tx = pool.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            &changed_gateway,
            context.issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let collision = IdentityCreationTarget {
            user_id: id(),
            identity_card_id: id(),
            credential_id: id(),
            login_name: &login,
        };
        assert!(matches!(
            actor
                .lock_identity_creation(&owner, &changed_gateway, collision, CAPTURE_DEADLINE)
                .await,
            Err(GovernanceBindingLockError::Conflict)
        ));
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires identity migration in an explicitly guarded, run-owned MySQL 8 schema"]
async fn identity_creation_http_requires_policy_and_recovers_exact_operation() {
    use astral_common::unified_gateway::{
        encode_unified_gateway_headers, UNIFIED_USER_CREATION_PATH,
        UNIFIED_USER_CREATION_RECONCILE_PATH,
    };
    use astral_db::unified_bootstrap_manifest::UnifiedBootstrapManifest;
    use astral_identity::unified_identity_authority::{
        UnifiedIdentityAuthority, UnifiedIdentityAuthorityConfig,
    };
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ed25519_dalek::SigningKey;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn signed(
        context: UnifiedGatewayContext,
        body: Vec<u8>,
        operation: AuthorizationId,
    ) -> Request<Body> {
        signed_path(context, body, operation, UNIFIED_USER_CREATION_PATH)
    }
    fn signed_path(
        context: UnifiedGatewayContext,
        body: Vec<u8>,
        operation: AuthorizationId,
        path: &'static str,
    ) -> Request<Body> {
        signed_path_aged(context, body, operation, path, 0)
    }
    fn signed_path_aged(
        mut context: UnifiedGatewayContext,
        body: Vec<u8>,
        operation: AuthorizationId,
        path: &'static str,
        age_ms: i64,
    ) -> Request<Body> {
        context.audience = "identity".into();
        context.method = "POST".into();
        context.path_and_query = path.into();
        context.operation_id = Some(operation);
        context.body_digest = unified_gateway_body_digest(&body);
        context.issued_at_ms = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
            - age_ms;
        let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .body(Body::from(body))
            .unwrap();
        *request.headers_mut() = headers;
        request
            .headers_mut()
            .insert("content-type", "application/json".parse().unwrap());
        request
    }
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
                    governance_public_key: SigningKey::from_bytes(&[43; 32])
                        .verifying_key()
                        .to_bytes(),
                    gateway_secret: vec![42; 32],
                    limits: limits(),
                    max_gateway_skew_ms: 60_000,
                },
            )
            .unwrap(),
        )
    }
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "identity_users".into(),
        &["create"],
        true,
    )
    .await;
    let (context, _) = database_clock::live_context(&pool, &f, 600).await;
    let authority = configured_identity(&pool, &f, &context).await;
    let operation = id();
    let user = id();
    let identity = id();
    let credential = id();
    let login = format!("new-{}", Uuid::new_v4().simple());
    let verifier = astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1, "operationId": operation, "userId": user,
        "identityCardId": identity, "credentialId": credential,
        "loginName": login, "passwordHash": verifier,
    }))
    .unwrap();
    let router = authority.clone().identity_creation_router();
    let missing = router
        .clone()
        .oneshot(signed_path(
            context.clone(),
            body.clone(),
            operation,
            UNIFIED_USER_CREATION_RECONCILE_PATH,
        ))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::SERVICE_UNAVAILABLE);
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user WHERE user_id=?")
        .bind(user.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, 0);
    let response = router
        .clone()
        .oneshot(signed(context.clone(), body.clone(), operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let receipt: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["scopeTenantId"], f.identity.tenant_id.to_string());
    assert!(receipt.get("tenantId").is_none());
    let cards: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user_card WHERE user_id=?")
            .bind(user.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(cards, 0);
    let records: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_identity_creation WHERE operation_id=? AND created_user_id=?")
        .bind(operation.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(records, 1);
    let reconciled = router
        .clone()
        .oneshot(signed_path(
            context.clone(),
            body.clone(),
            operation,
            UNIFIED_USER_CREATION_RECONCILE_PATH,
        ))
        .await
        .unwrap();
    assert_eq!(reconciled.status(), StatusCode::OK);
    let recovered: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(reconciled.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(recovered, receipt);
    let response = router
        .clone()
        .oneshot(signed(context.clone(), body.clone(), operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let mut changed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    changed["userId"] = serde_json::to_value(id()).unwrap();
    let changed = serde_json::to_vec(&changed).unwrap();
    let changed_recovery = router
        .clone()
        .oneshot(signed_path(
            context.clone(),
            changed.clone(),
            operation,
            UNIFIED_USER_CREATION_RECONCILE_PATH,
        ))
        .await
        .unwrap();
    assert_ne!(changed_recovery.status(), StatusCode::OK);
    let response = router
        .clone()
        .oneshot(signed(context.clone(), changed.clone(), operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let mut request = signed(context.clone(), body.clone(), operation);
    *request.body_mut() = Body::from(changed);
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A distinct actor with an explicit DENY must not create any source row.
    let denied = fixture_with_rules(
        &pool,
        false,
        "DENY",
        "identity_users".into(),
        &["create"],
        true,
    )
    .await;
    let (denied_context, _) = database_clock::live_context(&pool, &denied, 600).await;
    let denied_authority = configured_identity(&pool, &denied, &denied_context).await;
    let other_actor = denied_authority
        .clone()
        .identity_creation_router()
        .oneshot(signed_path(
            denied_context.clone(),
            body.clone(),
            operation,
            UNIFIED_USER_CREATION_RECONCILE_PATH,
        ))
        .await
        .unwrap();
    assert_ne!(other_actor.status(), StatusCode::OK);
    let denied_operation = id();
    let denied_user = id();
    let denied_body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1, "operationId": denied_operation, "userId": denied_user,
        "identityCardId": id(), "credentialId": id(),
        "loginName": format!("denied-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap(),
    }))
    .unwrap();
    let response = denied_authority
        .identity_creation_router()
        .oneshot(signed(denied_context, denied_body, denied_operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().contains_key("x-authorization-audit-id"));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user WHERE user_id=?")
        .bind(denied_user.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    // A late failure after source inserts must roll back the entire creation.
    sqlx::raw_sql("CREATE TRIGGER unified_identity_test_reject BEFORE INSERT ON unified_auth_identity_creation FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='isolated identity failure'")
        .execute(&pool).await.unwrap();
    let rollback_operation = id();
    let rollback_user = id();
    let rollback_body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1, "operationId": rollback_operation, "userId": rollback_user,
        "identityCardId": id(), "credentialId": id(),
        "loginName": format!("rollback-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap(),
    }))
    .unwrap();
    let response = authority
        .clone()
        .identity_creation_router()
        .oneshot(signed(context.clone(), rollback_body, rollback_operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user WHERE user_id=?")
        .bind(rollback_user.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP TRIGGER unified_identity_test_reject")
        .execute(&pool)
        .await
        .unwrap();

    // Expiring Gateway transport evidence while the transaction is staged
    // must roll back identity, credential and receipt together.
    sqlx::raw_sql("CREATE TRIGGER unified_identity_test_delay BEFORE INSERT ON unified_auth_identity_creation FOR EACH ROW DO SLEEP(17)")
        .execute(&pool).await.unwrap();
    let delayed_operation = id();
    let delayed_user = id();
    let delayed_body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1, "operationId": delayed_operation, "userId": delayed_user,
        "identityCardId": id(), "credentialId": id(),
        "loginName": format!("delayed-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap(),
    }))
    .unwrap();
    let request = signed_path_aged(
        context.clone(),
        delayed_body,
        delayed_operation,
        UNIFIED_USER_CREATION_PATH,
        45_000,
    );
    let task = tokio::spawn({
        let router = authority.clone().identity_creation_router();
        async move { router.oneshot(request).await.unwrap() }
    });
    let wait_until = std::time::Instant::now() + Duration::from_secs(14);
    loop {
        let sleeping: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE STATE='User sleep'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if sleeping > 0 {
            break;
        }
        assert!(
            !task.is_finished() && std::time::Instant::now() < wait_until,
            "identity creation did not reach the injected delay"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        task.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let remaining: (i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM unified_auth_user WHERE user_id=?), (SELECT COUNT(*) FROM unified_auth_identity_creation WHERE operation_id=?)")
        .bind(delayed_user.as_bytes().as_slice()).bind(delayed_operation.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(remaining, (0, 0));
    sqlx::raw_sql("DROP TRIGGER unified_identity_test_delay")
        .execute(&pool)
        .await
        .unwrap();

    // MySQL commits but its response is lost. Retry the exact operation only
    // after an independent read confirms that this writer committed it.
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        context.issued_at_ms / 1000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = super::super::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let proxy_pool = sqlx::mysql::MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(sqlx::mysql::MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fault_authority = Arc::new(
        UnifiedIdentityAuthority::new(
            proxy_pool,
            UnifiedIdentityAuthorityConfig {
                manifest: UnifiedBootstrapManifest {
                    database: super::authority(),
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
    );
    let fault_operation = id();
    let fault_user = id();
    let fault_body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 1, "operationId": fault_operation, "userId": fault_user,
        "identityCardId": id(), "credentialId": id(),
        "loginName": format!("unknown-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap(),
    }))
    .unwrap();
    let response = fault_authority
        .identity_creation_router()
        .oneshot(signed(context.clone(), fault_body.clone(), fault_operation))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get("x-operation-id")
            .unwrap()
            .to_str()
            .unwrap(),
        fault_operation.to_string()
    );
    assert!(tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_identity_creation WHERE operation_id=? AND created_user_id=?")
        .bind(fault_operation.as_bytes().as_slice()).bind(fault_user.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
    let response = authority
        .clone()
        .identity_creation_router()
        .oneshot(signed_path(
            context.clone(),
            fault_body,
            fault_operation,
            UNIFIED_USER_CREATION_RECONCILE_PATH,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Traverse actual loopback Gateway and Identity listeners with a unified
    // access JWT. Client-supplied internal identity headers are not forwarded.
    let profile = astral_common::config::JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: "isolated-access-key-for-tests-0123456789".into(),
        kid: "isolated-unified".into(),
        issuer: "isolated-identity".into(),
        audience: "isolated-gateway".into(),
        expiry_seconds: 600,
        ..Default::default()
    };
    let now = jsonwebtoken::get_current_timestamp();
    let claims = astral_common::unified_gateway::UnifiedAccessClaims {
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
        exp: context.token_expires_at.try_into().unwrap(),
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.typ = Some(astral_common::unified_gateway::UNIFIED_ACCESS_TYP.into());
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
    let identity_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let identity_address = identity_listener.local_addr().unwrap();
    let (identity_stop, identity_stopped) = tokio::sync::oneshot::channel::<()>();
    let identity_task = tokio::spawn(async move {
        axum::serve(identity_listener, authority.identity_creation_router())
            .with_graceful_shutdown(async {
                let _ = identity_stopped.await;
            })
            .await
            .unwrap();
    });
    let gateway = astral_gateway::unified_governance::UnifiedGovernanceGateway::new_identity(
        &profile,
        vec![42; 32],
        &format!("http://{identity_address}"),
    )
    .unwrap();
    let gateway_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let gateway_address = gateway_listener.local_addr().unwrap();
    let (gateway_stop, gateway_stopped) = tokio::sync::oneshot::channel::<()>();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            gateway_listener,
            Arc::new(gateway).identity_creation_router(),
        )
        .with_graceful_shutdown(async {
            let _ = gateway_stopped.await;
        })
        .await
        .unwrap();
    });
    let gateway_user = id();
    let gateway_body = serde_json::json!({
        "schemaVersion": 1, "operationId": id(), "userId": gateway_user,
        "identityCardId": id(), "credentialId": id(),
        "loginName": format!("gateway-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&Uuid::new_v4().to_string()).unwrap(),
    });
    let response = reqwest::Client::new()
        .post(format!(
            "http://{gateway_address}{UNIFIED_USER_CREATION_PATH}"
        ))
        .bearer_auth(&token)
        .header("x-gateway-context-user-id", id().to_string())
        .json(&gateway_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let response = reqwest::Client::new()
        .post(format!(
            "http://{gateway_address}{UNIFIED_USER_CREATION_RECONCILE_PATH}"
        ))
        .bearer_auth(&token)
        .json(&gateway_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let source: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_user WHERE user_id=?")
        .bind(gateway_user.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(source, 1);
    gateway_stop.send(()).unwrap();
    gateway_task.await.unwrap();
    identity_stop.send(()).unwrap();
    identity_task.await.unwrap();
}

#[tokio::test]
#[ignore = "requires a guarded, run-owned MySQL 8 schema and isolated Identity test executable"]
async fn identity_creation_startup_verifies_real_environment_and_schema() {
    use ed25519_dalek::SigningKey;
    use std::{io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf};

    struct TempManifest(PathBuf);
    impl Drop for TempManifest {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        200,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let anchors: Vec<_> = f.anchors.iter().map(|anchor| {
        let scope = anchor.scope();
        serde_json::json!({
            "kind": match scope.kind { PublicationScopeKind::CardBindings => "card_bindings", PublicationScopeKind::SharedRuleSet => "shared_rule_set" },
            "tenant_id": scope.tenant_id, "aggregate_id": scope.aggregate_id,
            "bootstrap_id": anchor.bootstrap_id(), "artifact_hash": hex::encode(anchor.boundary().artifact_hash),
            "approval_digest": hex::encode(anchor.approval_digest()),
            "evidence_reference": std::str::from_utf8(anchor.evidence_reference()).unwrap(),
            "created_at": anchor.created_at(),
        })
    }).collect();
    let document = serde_json::json!({
        "database_server_id": std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap(),
        "database_name": std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        "registry_generation": registry.generation().get(),
        "registry_hash": hex::encode(registry.content_hash()), "anchors": anchors,
    });
    let temp_dir =
        std::fs::canonicalize(std::env::var_os("ASTRAL_UNIFIED_TEST_TMP_DIR").unwrap()).unwrap();
    assert!(temp_dir.starts_with(std::fs::canonicalize("/tmp").unwrap()));
    let manifest = TempManifest(temp_dir.join(format!(
        "identity-manifest-{}.json",
        Uuid::new_v4().simple()
    )));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&manifest.0)
        .unwrap();
    file.write_all(&serde_json::to_vec(&document).unwrap())
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let executable = std::fs::canonicalize(
        std::env::var_os("ASTRAL_UNIFIED_TEST_IDENTITY_STARTUP_BIN").unwrap(),
    )
    .unwrap();
    let current = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    assert_eq!(executable.parent(), current.parent());
    assert!(executable
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("astral_identity-"));
    let secret = format!(
        "isolated-{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let public_key = hex::encode(SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes());
    async fn run_case(
        executable: &std::path::Path,
        manifest: &std::path::Path,
        secret: &str,
        key: &str,
        case: &str,
    ) {
        let enabled = if case == "disabled" { "false" } else { "true" };
        let mut command = tokio::process::Command::new(executable);
        command
            .kill_on_drop(true)
            .arg("--exact")
            .arg("runtime::unified_identity_authority::startup::tests::isolated_creation_startup")
            .arg("--ignored")
            .arg("--nocapture")
            .env("ASTRAL_UNIFIED_IDENTITY_CREATION_ENABLED", enabled)
            .env("ASTRAL_UNIFIED_TEST_STARTUP_CASE", case)
            .env("ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST", manifest)
            .env("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET", secret)
            .env("ASTRAL_UNIFIED_GOVERNANCE_PUBLIC_KEY", key)
            .env(
                "ASTRAL_UNIFIED_DATABASE_URL",
                std::env::var_os("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap(),
            )
            .env(
                "ASTRAL_UNIFIED_DATABASE_NAME",
                std::env::var_os("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
            )
            .env(
                "ASTRAL_UNIFIED_DATABASE_SERVER_ID",
                std::env::var_os("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap(),
            );
        let output = tokio::time::timeout(Duration::from_secs(40), command.output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "isolated startup case {case} failed: {}",
            output.status
        );
    }
    run_case(&executable, &manifest.0, &secret, &public_key, "ready").await;
    run_case(
        &executable,
        &manifest.0,
        &secret,
        &public_key,
        "login_disabled",
    )
    .await;
    run_case(&executable, &manifest.0, &secret, &public_key, "disabled").await;
    sqlx::query("UPDATE unified_auth_identity_schema_run SET artifact_sha256=?")
        .bind([0u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    run_case(
        &executable,
        &manifest.0,
        &secret,
        &public_key,
        "schema_mismatch",
    )
    .await;
    let hash = hex::encode(Sha256::digest(IDENTITY_MIGRATION.as_bytes()));
    sqlx::query("UPDATE unified_auth_identity_schema_run SET artifact_sha256=UNHEX(?)")
        .bind(hash)
        .execute(&pool)
        .await
        .unwrap();
}
