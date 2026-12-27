//! Real credential verification and durable unified session issuance.

use std::sync::Arc;

use astral_common::unified_gateway::{UnifiedAccessVerifier, UnifiedRefreshVerifier};
use astral_db::UnifiedDatabaseAuthority;
use astral_identity::auth::unified::{
    dispatch_session_fence, list_pending_session_fences, RevokedSessionSet, SessionFenceAttempt,
    SessionFenceConsumerWorker, SessionFenceDelivery, UnifiedLoginError, UnifiedLoginService,
};
use astral_mq::unified_session_fence::{SessionFenceKind, UnifiedSessionFence};

use super::*;

fn test_fence_context(
    operation: astral_types::unified_authorization::AuthorizationId,
) -> astral_mq::unified_session_fence::SessionFenceContext {
    astral_mq::unified_session_fence::SessionFenceContext::new(
        "test-region".into(),
        operation.to_string(),
    )
    .unwrap()
}

fn test_authority() -> UnifiedDatabaseAuthority {
    UnifiedDatabaseAuthority::new(
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap()
}

#[derive(Default)]
struct CapturingFenceTransport {
    published: std::sync::Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl astral_mq::unified_session_fence::SessionFenceTransport for CapturingFenceTransport {
    async fn publish_canonical(
        &self,
        bytes: &[u8],
    ) -> astral_mq::unified_session_fence::SessionFencePublishOutcome {
        self.published.lock().unwrap().push(bytes.to_vec());
        astral_mq::unified_session_fence::SessionFencePublishOutcome::Confirmed
    }
}

async fn assert_same_card_invalidation(
    pool: &sqlx::MySqlPool,
    operation: astral_types::unified_authorization::AuthorizationId,
    kind: SessionFenceKind,
) {
    let expected_kind = match kind {
        SessionFenceKind::SessionRefresh => "REFRESH",
        SessionFenceKind::Logout => "LOGOUT",
        SessionFenceKind::CardSwitch => panic!("switch is not a same-card invalidation"),
    };
    let row = sqlx::query(
        "SELECT rotation_kind,previous_user_card_id,target_user_card_id,previous_tenant_id,target_tenant_id \
         FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let stored_kind: Vec<u8> = row.try_get("rotation_kind").unwrap();
    assert_eq!(stored_kind, expected_kind.as_bytes());
    let previous_card: Vec<u8> = row.try_get("previous_user_card_id").unwrap();
    let target_card: Vec<u8> = row.try_get("target_user_card_id").unwrap();
    let previous_tenant: Vec<u8> = row.try_get("previous_tenant_id").unwrap();
    let target_tenant: Vec<u8> = row.try_get("target_tenant_id").unwrap();
    assert_eq!(previous_card, target_card);
    assert_eq!(previous_tenant, target_tenant);
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let event = UnifiedSessionFence::decode(&wire).unwrap();
    assert_eq!(event.payload().kind, kind);
    assert_eq!(
        event.payload().previous_user_card_id.as_bytes().as_slice(),
        previous_card.as_slice()
    );
    assert_eq!(
        event.payload().target_user_card_id.as_bytes().as_slice(),
        target_card.as_slice()
    );
    assert_eq!(
        event.payload().previous_tenant_id.as_bytes().as_slice(),
        previous_tenant.as_slice()
    );
    assert_eq!(
        event.payload().target_tenant_id.as_bytes().as_slice(),
        target_tenant.as_slice()
    );
}

#[path = "unified_login/card_options_tests.rs"]
mod card_options_tests;
#[path = "unified_login/credential_budget_tests.rs"]
mod credential_budget_tests;
#[path = "unified_login/credential_commit_tests.rs"]
mod credential_commit_tests;
#[path = "unified_login/credential_family_inventory_tests.rs"]
mod credential_family_inventory_tests;
#[cfg(feature = "credential-fence-test-support")]
#[path = "unified_login/credential_fence_tests.rs"]
mod credential_fence_tests;
#[path = "unified_login/credential_time_tests.rs"]
mod credential_time_tests;
#[path = "unified_login/node_consumer_recovery_tests.rs"]
mod node_consumer_recovery_tests;
#[path = "unified_login/operation_identity_tests.rs"]
mod operation_identity_tests;
#[path = "unified_login/session_fence_prepare_tests.rs"]
mod session_fence_prepare_tests;
#[path = "unified_login/session_operation_schema.rs"]
mod session_operation_schema;
#[path = "unified_login/switch_tests.rs"]
mod switch_tests;

struct Fixture {
    pool: MySqlPool,
    service: Arc<UnifiedLoginService>,
    access_profile: JwtTokenProfile,
    refresh_profile: JwtTokenProfile,
    identity: CandidateIdentity,
    credential: AuthorizationId,
    login: String,
    password: String,
}

async fn fixture() -> Fixture {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let identity = actor();
    let credential = id();
    let login = format!("user-{}", Uuid::new_v4().simple());
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let verifier = astral_identity::auth::hash_password(&password).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice())
        .bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(credential.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice())
        .bind(login.as_bytes()).bind(verifier.as_bytes()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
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
            authority,
            &access_profile,
            &refresh_profile,
            DEADLINE,
        )
        .unwrap(),
    );
    Fixture {
        pool,
        service,
        access_profile,
        refresh_profile,
        identity,
        credential,
        login,
        password,
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn login_commits_once_and_recreates_exact_tokens_for_same_operation() {
    let f = fixture().await;
    let operation = id();
    let first = f
        .service
        .issue(
            operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id,
        )
        .await
        .unwrap();
    assert_eq!(first.identity, f.identity);
    let access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(first.access_token())
        .unwrap();
    let refresh = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(first.refresh_token())
        .unwrap();
    assert_eq!(access.candidate_identity(), f.identity);
    assert_eq!(refresh.claims().user_id, f.identity.user_id);
    let capture = capture_session_candidate(
        &f.pool,
        f.identity,
        access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(capture
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_ok());
    let repeated = f
        .service
        .issue(
            operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id,
        )
        .await
        .unwrap();
    assert_eq!(first.access_token(), repeated.access_token());
    assert_eq!(first.refresh_token(), repeated.refresh_token());
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_issue WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    assert!(matches!(
        f.service
            .issue(id(), &f.login, "wrong".into(), f.identity.user_card_id)
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    assert!(matches!(
        f.service
            .issue(operation, &f.login, f.password.clone(), id())
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_credential SET generation=2 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let capture = capture_session_candidate(
        &f.pool,
        f.identity,
        access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(matches!(
        capture.dependency_candidate(jsonwebtoken::get_current_timestamp() as i64),
        Err(SessionCandidateError::Missing)
    ));
    assert!(matches!(
        f.service
            .issue(
                operation,
                &f.login,
                f.password.clone(),
                f.identity.user_card_id
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn concurrent_login_is_idempotent_and_mfa_never_bypasses_assurance() {
    let f = fixture().await;
    let operation = id();
    let (one, two) = tokio::join!(
        f.service.issue(
            operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id
        ),
        f.service.issue(
            operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id
        ),
    );
    let one = one.unwrap();
    let two = two.unwrap();
    assert_eq!(one.access_token(), two.access_token());
    assert_eq!(one.refresh_token(), two.refresh_token());
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_issue WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    sqlx::query("UPDATE unified_auth_credential SET mfa_required=1 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
            .await,
        Err(UnifiedLoginError::MfaRequired)
    ));
    let access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(one.access_token())
        .unwrap();
    let capture = capture_session_candidate(
        &f.pool,
        f.identity,
        access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(matches!(
        capture.dependency_candidate(jsonwebtoken::get_current_timestamp() as i64),
        Err(SessionCandidateError::Missing)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn logout_is_durable_idempotent_and_rejects_another_session() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let operation = id();
    let context = test_fence_context(operation);
    let (first, repeat) = tokio::join!(
        f.service
            .logout(operation, issued.refresh_token(), &context),
        f.service
            .logout(operation, issued.refresh_token(), &context),
    );
    first.unwrap();
    repeat.unwrap();
    assert_same_card_invalidation(&f.pool, operation, SessionFenceKind::Logout).await;
    let capture = capture_session_candidate(
        &f.pool,
        f.identity,
        access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(capture
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_err());
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_logout WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    assert!(matches!(
        f.service
            .logout(id(), issued.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    let another = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .logout(
                operation,
                another.refresh_token(),
                &test_fence_context(operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    assert!(matches!(
        f.service
            .logout(id(), "invalid-token", &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn local_revocation_accelerator_denies_active_session_without_hiding_idempotent_logout() {
    let f = fixture().await;
    let first = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let second = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let first_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(first.access_token())
        .unwrap();
    let second_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(second.access_token())
        .unwrap();
    let revoked = f.service.revoked_sessions();

    let first_logout = id();
    f.service
        .logout(
            first_logout,
            first.refresh_token(),
            &test_fence_context(first_logout),
        )
        .await
        .unwrap();
    revoked.insert(first_access.candidate_token_session().binding.session_id);
    f.service
        .logout(
            first_logout,
            first.refresh_token(),
            &test_fence_context(first_logout),
        )
        .await
        .unwrap();

    revoked.insert(second_access.candidate_token_session().binding.session_id);
    assert!(matches!(
        f.service
            .refresh_session(id(), second.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    assert!(matches!(
        f.service
            .logout(id(), second.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));

    // Expiry and capacity eviction both produce a cache miss. A miss must
    // return to the authority rather than make an already logged-out token
    // usable; the original logout operation remains idempotent.
    let first_session = first_access.candidate_token_session().binding.session_id;
    let second_session = second_access.candidate_token_session().binding.session_id;
    for value in 1u128..=4098 {
        let other = AuthorizationId::from_bytes(value.to_be_bytes());
        if other != first_session && other != second_session {
            revoked.insert(other);
        }
    }
    assert!(!revoked.contains(first_session));
    assert!(matches!(
        f.service
            .refresh_session(id(), first.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    f.service
        .logout(
            first_logout,
            first.refresh_token(),
            &test_fence_context(first_logout),
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn credential_revocation_revokes_all_sessions_and_is_idempotent() {
    let f = fixture().await;
    astral_db::unified_session_operation_schema::verify_session_operation_schema_v2(
        &f.pool,
        &test_authority(),
        DEADLINE,
    )
    .await
    .unwrap();
    let login_operation = id();
    let first = f
        .service
        .issue(
            login_operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id,
        )
        .await
        .unwrap();
    let second = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let first_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(first.access_token())
        .unwrap();
    let second_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(second.access_token())
        .unwrap();
    let first_session = first_access.candidate_token_session().binding.session_id;
    let second_session = second_access.candidate_token_session().binding.session_id;
    let second_family = second_access.candidate_token_session().binding.family_id;
    assert!(matches!(
        f.service
            .revoke_credential(
                login_operation,
                first.refresh_token(),
                &test_fence_context(login_operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    let operation = id();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, first.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    let before: (i64, Vec<u8>) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), \
         credential_state FROM unified_auth_credential WHERE credential_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .bind(f.credential.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(before, (0, b"ACTIVE".to_vec()));
    f.service
        .revoke_credential(
            operation,
            first.refresh_token(),
            &test_fence_context(operation),
        )
        .await
        .unwrap();

    let (state, generation): (Vec<u8>, u64) = sqlx::query_as(
        "SELECT credential_state,generation FROM unified_auth_credential WHERE credential_id=?",
    )
    .bind(f.credential.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"REVOKED");
    assert_eq!(generation, 2);
    for session in [first_session, second_session] {
        let session_state: Vec<u8> =
            sqlx::query_scalar("SELECT session_state FROM unified_auth_session WHERE session_id=?")
                .bind(session.as_bytes().as_slice())
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(session_state, b"REVOKED");
        let active_access: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_access_token WHERE session_id=? AND token_state='ACTIVE'",
        )
        .bind(session.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let active_refresh: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_refresh_token WHERE session_id=? AND token_state='ACTIVE'",
        )
        .bind(session.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!((active_access, active_refresh), (0, 0));
    }
    let counts: (u64, u64, u64, u64) = sqlx::query_as(
        "SELECT revoked_sessions,revoked_families,revoked_access_tokens,revoked_refresh_tokens \
         FROM unified_auth_credential_revocation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(counts, (2, 2, 2, 2));
    let (wire, digest): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT wire_envelope,wire_sha256 FROM unified_auth_credential_fence_outbox WHERE message_id=? AND delivery_state='PENDING'",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(digest, Sha256::digest(&wire).to_vec());
    let event = astral_mq::unified_credential_fence::UnifiedCredentialFence::decode(&wire).unwrap();
    assert_eq!(event.operation_id().unwrap(), operation);
    let intent: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_sha256 FROM unified_auth_credential_fence_intent WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(intent, digest);
    let mut expected_sessions = vec![first_session, second_session];
    expected_sessions.sort_by_key(|value| *value.as_bytes());
    assert_eq!(event.payload().session_ids, expected_sessions);
    assert_eq!(event.payload().credential_id, f.credential);
    let key: (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT operation_kind,user_id FROM unified_auth_session_operation_key WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        key,
        (b"CREDREV".to_vec(), f.identity.user_id.as_bytes().to_vec())
    );

    f.service
        .revoke_credential(
            operation,
            first.refresh_token(),
            &test_fence_context(operation),
        )
        .await
        .unwrap();
    f.service
        .reconcile_credential_revocation(operation, first.refresh_token())
        .await
        .unwrap();

    // A deployment may default to READ COMMITTED. The reconciliation path
    // must establish its own consistent snapshot rather than relying on that
    // session default; this also exercises the connection setup in that case.
    let read_committed_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let default_isolation: String =
        sqlx::query_scalar("SELECT CAST(@@SESSION.transaction_isolation AS CHAR)")
            .fetch_one(&read_committed_pool)
            .await
            .unwrap();
    assert_eq!(default_isolation, "READ-COMMITTED");
    let read_committed_service = UnifiedLoginService::new(
        read_committed_pool.clone(),
        test_authority(),
        &f.access_profile,
        &f.refresh_profile,
        DEADLINE,
    )
    .unwrap();
    read_committed_service
        .reconcile_credential_revocation(operation, first.refresh_token())
        .await
        .unwrap();
    read_committed_pool.close().await;

    let orphan = id();
    sqlx::query("INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) VALUES (?,'CREDREV',?,CAST(UNIX_TIMESTAMP() AS SIGNED))")
        .bind(orphan.as_bytes().as_slice())
        .bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .revoke_credential(orphan, first.refresh_token(), &test_fence_context(orphan))
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(orphan, first.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));

    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_sha256=? WHERE message_id=?")
        .bind([1u8; 32].as_slice())
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, first.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_sha256=? WHERE message_id=?")
        .bind(&digest)
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    // Recompute the outbox digest for a different, canonical context. The
    // independent transaction intent must still reject that replacement.
    let other_context = astral_mq::unified_session_fence::SessionFenceContext::new(
        "other-test-region".into(),
        operation.to_string(),
    )
    .unwrap();
    let altered = astral_mq::unified_credential_fence::UnifiedCredentialFence::new(
        operation,
        event.payload().clone(),
        &other_context,
        event.recorded_at().unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let altered_digest: [u8; 32] = Sha256::digest(&altered).into();
    assert_ne!(altered, wire);
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&altered).bind(altered_digest.as_slice()).bind(operation.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, first.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&wire).bind(&digest).bind(operation.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    f.service
        .reconcile_credential_revocation(operation, first.refresh_token())
        .await
        .unwrap();
    let other = fixture().await;
    assert!(matches!(
        other
            .service
            .issue(
                operation,
                &other.login,
                other.password.clone(),
                other.identity.user_card_id,
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    sqlx::query("DELETE FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, first.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query("INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) SELECT operation_id,'CREDREV',user_id,committed_at FROM unified_auth_credential_revocation WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    f.service
        .reconcile_credential_revocation(operation, first.refresh_token())
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, second.refresh_token())
            .await,
        Err(UnifiedLoginError::Conflict)
    ));

    // An operation row alone must not turn a later inconsistent source state
    // into a successful idempotent replay.
    let inconsistent_sources = [
        (
            "UPDATE unified_auth_credential SET credential_state='ACTIVE' WHERE credential_id=?",
            "UPDATE unified_auth_credential SET credential_state='REVOKED' WHERE credential_id=?",
            f.credential,
        ),
        (
            "UPDATE unified_auth_credential SET generation=3 WHERE credential_id=?",
            "UPDATE unified_auth_credential SET generation=2 WHERE credential_id=?",
            f.credential,
        ),
        (
            "UPDATE unified_auth_session SET session_state='ACTIVE' WHERE session_id=?",
            "UPDATE unified_auth_session SET session_state='REVOKED' WHERE session_id=?",
            second_session,
        ),
        (
            "UPDATE unified_auth_session_family SET family_state='ACTIVE' WHERE family_id=?",
            "UPDATE unified_auth_session_family SET family_state='REVOKED' WHERE family_id=?",
            second_family,
        ),
        (
            "UPDATE unified_auth_access_token SET token_state='ACTIVE' WHERE session_id=?",
            "UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE session_id=?",
            second_session,
        ),
        (
            "UPDATE unified_auth_refresh_token SET token_state='ACTIVE' WHERE session_id=?",
            "UPDATE unified_auth_refresh_token SET token_state='REVOKED' WHERE session_id=?",
            second_session,
        ),
    ];
    for (make_inconsistent, restore, target) in inconsistent_sources {
        let changed = sqlx::query(make_inconsistent)
            .bind(target.as_bytes().as_slice())
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        assert!(matches!(
            f.service
                .revoke_credential(
                    operation,
                    first.refresh_token(),
                    &test_fence_context(operation)
                )
                .await,
            Err(UnifiedLoginError::Unknown)
        ));
        assert!(matches!(
            f.service
                .reconcile_credential_revocation(operation, first.refresh_token())
                .await,
            Err(UnifiedLoginError::Unknown)
        ));
        let restored = sqlx::query(restore)
            .bind(target.as_bytes().as_slice())
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(restored.rows_affected(), 1);
    }
    f.service
        .revoke_credential(
            operation,
            first.refresh_token(),
            &test_fence_context(operation),
        )
        .await
        .unwrap();
    f.service
        .reconcile_credential_revocation(operation, first.refresh_token())
        .await
        .unwrap();
    let new_operation = id();
    assert!(matches!(
        f.service
            .revoke_credential(
                new_operation,
                first.refresh_token(),
                &test_fence_context(new_operation)
            )
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn credential_revocation_and_login_share_one_operation_identity() {
    let revoker = fixture().await;
    let issuer = fixture().await;
    let issued = revoker
        .service
        .issue(
            id(),
            &revoker.login,
            revoker.password.clone(),
            revoker.identity.user_card_id,
        )
        .await
        .unwrap();
    let operation = id();
    let revocation_context = test_fence_context(operation);
    let (revoked, logged_in) = tokio::join!(
        revoker
            .service
            .revoke_credential(operation, issued.refresh_token(), &revocation_context),
        issuer.service.issue(
            operation,
            &issuer.login,
            issuer.password.clone(),
            issuer.identity.user_card_id,
        ),
    );
    assert!(
        matches!(
            (&revoked, &logged_in),
            (
                Ok(()),
                Err(UnifiedLoginError::Conflict | UnifiedLoginError::Unknown)
            ) | (
                Err(UnifiedLoginError::Conflict | UnifiedLoginError::Unknown),
                Ok(_)
            )
        ),
        "exactly one operation kind must own the shared identity"
    );
    let shape: (i64, i64, i64) = sqlx::query_as(
        "SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_session_operation_key WHERE operation_id=?) AS SIGNED), \
         CAST(EXISTS(SELECT 1 FROM unified_auth_session_issue WHERE operation_id=?) AS SIGNED), \
         CAST(EXISTS(SELECT 1 FROM unified_auth_credential_revocation WHERE operation_id=?) AS SIGNED)",
    )
    .bind(operation.as_bytes().as_slice())
    .bind(operation.as_bytes().as_slice())
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&revoker.pool)
    .await
    .unwrap();
    assert_eq!(shape.0, 1);
    assert_eq!(shape.1 + shape.2, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, fresh, run-owned MySQL 8 schema"]
async fn credential_operation_schema_rejects_constraint_drift() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = isolated_pool().await;
    let authority = test_authority();
    let verify = || {
        astral_db::unified_session_operation_schema::verify_session_operation_schema_v2(
            &pool, &authority, DEADLINE,
        )
    };
    assert_eq!(verify().await, Ok(()));
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind, ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV','FACTOR','OTHER'))")
        .execute(&pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind, ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV','FACTOR'))")
        .execute(&pool).await.unwrap();
    assert_eq!(verify().await, Ok(()));

    // The apparent OR belongs to a single literal. MySQL renders its inner
    // apostrophes differently from the quote delimiters in CHECK_CLAUSE.
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind, ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind = 'LOGIN'')or(operation_kind=''REFRESH')")
        .execute(&pool).await.unwrap();
    assert_eq!(
        verify().await,
        Err(astral_db::unified_session_operation_schema::SessionOperationSchemaError::Mismatch)
    );
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind, ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV','FACTOR'))")
        .execute(&pool).await.unwrap();
    assert_eq!(verify().await, Ok(()));

    sqlx::raw_sql("ALTER TABLE unified_auth_credential_revocation DROP CHECK ck_unified_credential_rev_counts, ADD CONSTRAINT ck_unified_credential_rev_counts CHECK (revoked_sessions >= 0)")
        .execute(&pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_revocation DROP CHECK ck_unified_credential_rev_counts, ADD CONSTRAINT ck_unified_credential_rev_counts CHECK (revoked_sessions BETWEEN 1 AND 1024 AND revoked_families BETWEEN 1 AND 1024 AND revoked_access_tokens <= 262144 AND revoked_refresh_tokens <= 262144)")
        .execute(&pool).await.unwrap();
    assert_eq!(verify().await, Ok(()));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn relay_publishes_refresh_and_logout_invalidations_exactly() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let authority = test_authority();
    let transport = CapturingFenceTransport::default();

    let refresh_operation = id();
    let refreshed = f
        .service
        .refresh_session(
            refresh_operation,
            issued.refresh_token(),
            &test_fence_context(refresh_operation),
        )
        .await
        .unwrap();
    assert_same_card_invalidation(&f.pool, refresh_operation, SessionFenceKind::SessionRefresh)
        .await;
    let pending = list_pending_session_fences(
        &f.pool,
        &authority,
        f.identity.tenant_id,
        8,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(pending
        .iter()
        .any(|pending| pending.message_id() == refresh_operation));
    let attempt = SessionFenceAttempt::new(
        refresh_operation,
        f.identity.tenant_id,
        0,
        id(),
        b"test-relay".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        dispatch_session_fence(&f.pool, &authority, &attempt, &transport, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    {
        let published = transport.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        let event = UnifiedSessionFence::decode(&published[0]).unwrap();
        assert_eq!(event.payload().kind, SessionFenceKind::SessionRefresh);
        assert_eq!(event.operation_id().unwrap(), refresh_operation);
    }

    let logout_operation = id();
    f.service
        .logout(
            logout_operation,
            refreshed.refresh_token(),
            &test_fence_context(logout_operation),
        )
        .await
        .unwrap();
    assert_same_card_invalidation(&f.pool, logout_operation, SessionFenceKind::Logout).await;
    let pending = list_pending_session_fences(
        &f.pool,
        &authority,
        f.identity.tenant_id,
        8,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(pending
        .iter()
        .any(|pending| pending.message_id() == logout_operation));
    let attempt = SessionFenceAttempt::new(
        logout_operation,
        f.identity.tenant_id,
        0,
        id(),
        b"test-relay".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        dispatch_session_fence(&f.pool, &authority, &attempt, &transport, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    let published = transport.published.lock().unwrap();
    assert_eq!(published.len(), 2);
    let event = UnifiedSessionFence::decode(&published[1]).unwrap();
    assert_eq!(event.payload().kind, SessionFenceKind::Logout);
    assert_eq!(event.operation_id().unwrap(), logout_operation);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn node_consumer_applies_logout_fence_and_denies_session() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let session_id = access.candidate_token_session().binding.session_id;
    let logout_operation = id();
    f.service
        .logout(
            logout_operation,
            issued.refresh_token(),
            &test_fence_context(logout_operation),
        )
        .await
        .unwrap();

    let authority = test_authority();
    let rabbit_url =
        std::env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let connection = std::sync::Arc::new(
        lapin::Connection::connect(&rabbit_url, lapin::ConnectionProperties::default())
            .await
            .unwrap(),
    );
    let channel = connection.create_channel().await.unwrap();
    let publisher = astral_mq::unified_session_fence::LapinSessionFencePublisher::new(channel)
        .await
        .unwrap();
    let node = astral_mq::config::NodeIdentity::try_from_parts(
        "test-region",
        format!("consumer-{}", Uuid::new_v4().simple()),
    )
    .unwrap();
    let revoked = std::sync::Arc::new(RevokedSessionSet::new(64));
    let consumer = SessionFenceConsumerWorker::start(
        f.pool.clone(),
        authority.clone(),
        connection.clone(),
        node.clone(),
        revoked.clone(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let attempt = SessionFenceAttempt::new(
        logout_operation,
        f.identity.tenant_id,
        0,
        id(),
        b"test-publisher".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        dispatch_session_fence(&f.pool, &authority, &attempt, &publisher, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !revoked.contains(session_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "consumer did not apply the logout fence"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut inbox = 0;
    while inbox != 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "consumer did not commit the inbox receipt"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        inbox = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='APPLIED'",
        )
        .bind(node.region().as_bytes())
        .bind(node.node().as_bytes())
        .bind(logout_operation.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
    }
    assert_eq!(inbox, 1);
    consumer.shutdown_join().await.unwrap();
    connection.close(200, "done".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn refresh_rotates_once_and_rejects_replay_or_credential_change() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let old_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let operation = id();
    let context = test_fence_context(operation);
    let (first, retry) = tokio::join!(
        f.service
            .refresh_session(operation, issued.refresh_token(), &context),
        f.service
            .refresh_session(operation, issued.refresh_token(), &context),
    );
    let first = first.unwrap();
    let retry = retry.unwrap();
    assert_eq!(first.access_token(), retry.access_token());
    assert_eq!(first.refresh_token(), retry.refresh_token());
    assert_same_card_invalidation(&f.pool, operation, SessionFenceKind::SessionRefresh).await;
    let new_access = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(first.access_token())
        .unwrap();
    let new_refresh = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(first.refresh_token())
        .unwrap();
    let previous_refresh = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(issued.refresh_token())
        .unwrap();
    sqlx::query("UPDATE unified_auth_refresh_token SET token_digest=? WHERE token_id=?")
        .bind([77u8; 32].as_slice())
        .bind(previous_refresh.claims().token_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .refresh_session(
                operation,
                issued.refresh_token(),
                &test_fence_context(operation)
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_refresh_token SET token_digest=? WHERE token_id=?")
        .bind(previous_refresh.token_digest().as_slice())
        .bind(previous_refresh.claims().token_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        new_access.claims().session_version.get(),
        old_access.claims().session_version.get() + 1
    );
    assert_eq!(
        new_access.claims().session_epoch.get(),
        old_access.claims().session_epoch.get() + 1
    );
    assert_eq!(
        new_refresh.claims().session_version,
        new_access.claims().session_version
    );
    assert!(first.refresh_expires_at() <= issued.refresh_expires_at());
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
    let current = capture_session_candidate(
        &f.pool,
        f.identity,
        new_access.candidate_token_session(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(current
        .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
        .is_ok());
    assert!(matches!(
        f.service
            .refresh_session(id(), issued.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    let another = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .refresh_session(
                operation,
                another.refresh_token(),
                &test_fence_context(operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_credential SET generation=generation+1 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .refresh_session(id(), first.refresh_token(), &test_fence_context(id()))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn login_token_expiry_never_exceeds_identity_card_expiry() {
    let f = fixture().await;
    sqlx::query(
        "UPDATE memory_identity_card SET valid_until=UNIX_TIMESTAMP()+120 WHERE identity_card_id=?",
    )
    .bind(f.identity.identity_card_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let until: i64 =
        sqlx::query_scalar("SELECT valid_until FROM memory_identity_card WHERE identity_card_id=?")
            .bind(f.identity.identity_card_id.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let first = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    assert!(first.access_expires_at() <= until as u64);
    assert!(first.refresh_expires_at() <= until as u64);
    let repeat = f
        .service
        .refresh_session(id(), first.refresh_token(), &test_fence_context(id()))
        .await
        .unwrap();
    assert!(repeat.access_expires_at() <= until as u64);
    assert!(repeat.refresh_expires_at() <= until as u64);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn refresh_and_logout_of_same_session_cannot_both_succeed() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let original = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let refresh_operation = id();
    let logout_operation = id();
    let refresh_context = test_fence_context(refresh_operation);
    let logout_context = test_fence_context(logout_operation);
    let (refresh, logout) = tokio::join!(
        f.service
            .refresh_session(refresh_operation, issued.refresh_token(), &refresh_context),
        f.service
            .logout(logout_operation, issued.refresh_token(), &logout_context),
    );
    let refresh_outcome = match &refresh {
        Ok(_) => "ok".to_string(),
        Err(error) => format!("{error:?}"),
    };
    let logout_outcome = match &logout {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("{error:?}"),
    };
    let refresh_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_refresh WHERE operation_id=?",
    )
    .bind(refresh_operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let logout_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_logout WHERE operation_id=?")
            .bind(logout_operation.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    match (refresh, logout) {
        (Ok(rotated), Err(UnifiedLoginError::InvalidCredentials)) => {
            let token = UnifiedAccessVerifier::new(&f.access_profile)
                .unwrap()
                .verify(rotated.access_token())
                .unwrap();
            let current = capture_session_candidate(
                &f.pool,
                f.identity,
                token.candidate_token_session(),
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert!(
                current
                    .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
                    .is_ok()
            );
        }
        (Err(UnifiedLoginError::InvalidCredentials), Ok(())) => {
            let current = capture_session_candidate(
                &f.pool,
                f.identity,
                original.candidate_token_session(),
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert!(
                current
                    .dependency_candidate(jsonwebtoken::get_current_timestamp() as i64)
                    .is_err()
            );
        }
        _ => panic!(
            "exactly one session operation must commit: refresh={refresh_outcome} logout={logout_outcome} refresh_rows={refresh_count} logout_rows={logout_count}"
        ),
    }
    assert_eq!(refresh_count + logout_count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn user_factor_covers_new_credentials_and_rotated_families() {
    let f = fixture().await;
    let card = f.identity.user_card_id;
    let first = f
        .service
        .issue(id(), &f.login, f.password.clone(), card)
        .await
        .unwrap();
    let code = Uuid::new_v4().simple().to_string();
    let user = f.identity.user_id.as_bytes().as_slice();
    sqlx::query("INSERT INTO unified_auth_user_mfa(user_id,generation,recovery_hashes) VALUES (?,1,JSON_ARRAY(?))")
       .bind(user).bind(format!("{:x}",Sha256::digest(code.as_bytes()))).execute(&f.pool).await.unwrap();
    let other = format!("other-{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO unified_auth_credential(credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) SELECT ?,user_id,?,password_hash,'ACTIVE',1,0 FROM unified_auth_credential WHERE credential_id=?")
       .bind(id().as_bytes().as_slice()).bind(&other).bind(f.credential.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    for login in [&f.login, &other] {
        assert!(matches!(
            f.service.issue(id(), login, f.password.clone(), card).await,
            Err(UnifiedLoginError::MfaRequired)
        ));
    }
    let op = id();
    assert!(f
        .service
        .refresh_session(op, first.refresh_token(), &test_fence_context(op))
        .await
        .is_err());
    let issued = f
        .service
        .issue_with_factor(id(), &other, f.password.clone(), card, Some(code.clone()))
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .issue_with_factor(id(), &f.login, f.password.clone(), card, Some(code))
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    let op = id();
    let refreshed = f
        .service
        .refresh_session(op, issued.refresh_token(), &test_fence_context(op))
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_user_mfa SET generation=generation+1 WHERE user_id=?")
        .bind(user)
        .execute(&f.pool)
        .await
        .unwrap();
    let op = id();
    assert!(f
        .service
        .refresh_session(op, refreshed.refresh_token(), &test_fence_context(op))
        .await
        .is_err());
}
