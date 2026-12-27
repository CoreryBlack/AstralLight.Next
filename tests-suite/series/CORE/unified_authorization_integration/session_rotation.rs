//! Real database verification of atomic dual-card session switches.
use super::*;

use astral_db::UnifiedDatabaseAuthority;
use astral_identity::auth::unified::{
    apply_session_fence_delivery, commit_session_rotation, consume_session_fence_broker_delivery,
    dispatch_session_fence, expire_session_fence_attempt, inspect_session_fence_inbox,
    list_expired_session_fence_inbox, list_expired_session_fences, list_pending_session_fences,
    reconcile_session_fence_attempt, reconcile_session_rotation, recover_session_fence_inbox,
    resume_session_fence, PreparedSessionRotation, SessionFenceApplyError, SessionFenceAttempt,
    SessionFenceDelivery, SessionFenceInboxAttempt, SessionFenceInboxObservation,
    SessionFenceInboxOutcome, SessionFenceInvalidator, SessionFenceRelayError,
    SessionFenceRelayRunner, SessionRotationCommitError,
};
use astral_mq::config::NodeIdentity;
use astral_mq::unified_session_fence::{
    SessionFenceContext, SessionFencePublishOutcome, SessionFenceTransport, UnifiedSessionFence,
    UnifiedSessionFencePayload,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

#[path = "session_governance_fence.rs"]
mod session_governance_fence;

struct Fixture {
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    context: SessionFenceContext,
    source: CandidateIdentity,
    target: CandidateIdentity,
    other_target: CandidateIdentity,
    session: AuthorizationId,
    family: AuthorizationId,
    old_access: AuthorizationId,
    old_refresh: AuthorizationId,
    refresh: astral_common::unified_gateway::VerifiedUnifiedRefresh,
    access_issuer: UnifiedAccessIssuer,
    refresh_issuer: UnifiedRefreshIssuer,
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
    let source = actor();
    let target = CandidateIdentity {
        user_card_id: id(),
        ..source
    };
    let other_target = CandidateIdentity {
        user_card_id: id(),
        ..source
    };
    let session = id();
    let family = id();
    let old_access = id();
    let old_access_digest: [u8; 32] = Sha256::digest(old_access.as_bytes()).into();
    let old_refresh = id();
    let now = jsonwebtoken::get_current_timestamp();
    let refresh_profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "switch-refresh-test".into(),
        issuer: "identity".into(),
        audience: "astral-switch-refresh".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let access_profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "switch-access-test".into(),
        issuer: "identity".into(),
        audience: "astral-switch-api".into(),
        expiry_seconds: 600,
        ..Default::default()
    };
    let claims = UnifiedRefreshClaims {
        claims_version: 1,
        issuer: refresh_profile.issuer.clone(),
        audience: refresh_profile.audience.clone(),
        user_id: source.user_id,
        token_id: old_refresh,
        session_id: session,
        family_id: family,
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "REFRESH".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: now + 900,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_REFRESH_TYP.into());
    header.kid = Some(refresh_profile.kid.clone());
    let signed = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(refresh_profile.secret.as_bytes()),
    )
    .unwrap();
    let refresh = UnifiedRefreshVerifier::new(&refresh_profile)
        .unwrap()
        .verify(&signed)
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(source.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(source.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(source.identity_card_id.as_bytes().as_slice()).bind(source.user_id.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    for card in [source, target, other_target] {
        sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(card.user_card_id.as_bytes().as_slice()).bind(card.user_id.as_bytes().as_slice())
            .bind(card.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    }
    let credential = super::insert_credential(&mut tx, source.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',?)")
        .bind(family.as_bytes().as_slice()).bind(source.user_id.as_bytes().as_slice()).bind((now + 1800) as i64)
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,8,9,'ACTIVE',?)")
        .bind(session.as_bytes().as_slice()).bind(source.user_id.as_bytes().as_slice())
        .bind(source.identity_card_id.as_bytes().as_slice()).bind(source.user_card_id.as_bytes().as_slice())
        .bind(source.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).bind((now + 1500) as i64)
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_refresh_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
        .bind(old_refresh.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice())
        .bind(refresh.token_digest().as_slice()).bind((now + 900) as i64).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,8,'ACTIVE',?)")
        .bind(old_access.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice())
        .bind(old_access_digest.as_slice()).bind((now + 600) as i64).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    Fixture {
        pool,
        authority,
        context: SessionFenceContext::new("test-region".into(), "rotation-test-trace".into())
            .unwrap(),
        source,
        target,
        other_target,
        session,
        family,
        old_access,
        old_refresh,
        refresh,
        access_issuer: UnifiedAccessIssuer::new(&access_profile).unwrap(),
        refresh_issuer: UnifiedRefreshIssuer::new(&refresh_profile).unwrap(),
    }
}

async fn prepared(
    fixture: &Fixture,
    target: CandidateIdentity,
    access: AuthorizationId,
) -> PreparedSessionRotation {
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let source = capture_refresh_candidate(&fixture.pool, &fixture.refresh, CAPTURE_DEADLINE)
        .await
        .unwrap()
        .candidate(now)
        .unwrap();
    let target = capture_card_candidates(
        &fixture.pool,
        target,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let switch = source
        .prepare_switch_candidate(&target, id(), access, id(), now)
        .unwrap();
    prepare_session_rotation(switch, &fixture.access_issuer, &fixture.refresh_issuer).unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn rotation_clears_pooled_database_timestamp_override() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    let single = MySqlPoolOptions::new()
        .max_connections(1)
        .connect_with((*f.pool.connect_options()).clone())
        .await
        .unwrap();
    let mut connection = single.acquire().await.unwrap();
    sqlx::query("SET timestamp=1")
        .execute(&mut *connection)
        .await
        .unwrap();
    let overridden: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(overridden, 1);
    drop(connection);
    let receipt = commit_session_rotation(
        &single,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    assert!(receipt.recorded_at() > 1_000_000_000);
    assert!(receipt.matches(&f.authority, &prepared, &f.context));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn bounded_target_window_is_rechecked_before_rotation() {
    use astral_types::unified_authorization::ValidityWindow;

    let f = fixture().await;
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let from = now - 10;
    let until = now + 300;
    let identity_until = now + 200;
    sqlx::query("UPDATE memory_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(identity_until)
        .bind(f.target.identity_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE memory_user_card SET valid_from=?,valid_until=? WHERE user_card_id=?")
        .bind(from)
        .bind(until)
        .bind(f.target.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let prepared = prepared(&f, f.target, id()).await;
    assert_eq!(
        prepared.intent().target_card_validity,
        Some(ValidityWindow {
            from: Some(from),
            until: Some(until)
        })
    );
    assert_eq!(prepared.access_claims().exp, identity_until as u64);
    assert_eq!(prepared.refresh_claims().exp, identity_until as u64);
    sqlx::query("UPDATE memory_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(identity_until + 1)
        .bind(f.target.identity_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Changed)
    ));
    sqlx::query("UPDATE memory_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(identity_until)
        .bind(f.target.identity_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE memory_user_card SET valid_until=? WHERE user_card_id=?")
        .bind(until + 1)
        .bind(f.target.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Changed)
    ));
    let committed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(committed, 0);
    sqlx::query("UPDATE memory_user_card SET valid_until=? WHERE user_card_id=?")
        .bind(until)
        .bind(f.target.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let receipt = commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    assert!(receipt.matches(&f.authority, &prepared, &f.context));
    let token_expiries: (i64, i64) = sqlx::query_as(
        "SELECT a.expires_at,r.expires_at FROM unified_auth_access_token a \
         JOIN unified_auth_refresh_token r ON r.session_id=a.session_id AND r.family_id=a.family_id \
         WHERE a.token_id=? AND r.token_id=?",
    )
    .bind(prepared.intent().next_session.token_id.as_bytes().as_slice())
    .bind(prepared.intent().new_refresh_token_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(token_expiries, (identity_until, identity_until));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn source_card_expiry_during_switch_rolls_back_the_transaction() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    sqlx::query("UPDATE memory_user_card SET valid_until=UNIX_TIMESTAMP()+8 WHERE user_card_id=?")
        .bind(f.source.user_card_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_test_delay_switch BEFORE UPDATE ON unified_auth_session FOR EACH ROW DO SLEEP(10)")
        .execute(&f.pool).await.unwrap();
    let result = commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await;
    sqlx::raw_sql("DROP TRIGGER unified_test_delay_switch")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(result, Err(SessionRotationCommitError::Unknown)));
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    let session: (Vec<u8>, u64, u64) = sqlx::query_as(
        "SELECT user_card_id,session_version,session_epoch FROM unified_auth_session WHERE session_id=?",
    )
    .bind(f.session.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(session.0.as_slice(), f.source.user_card_id.as_bytes());
    assert_eq!((session.1, session.2), (8, 9));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn rotation_commits_credentials_audit_outbox_and_reconciles_exactly() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Unknown)
    ));
    let committed = commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    assert!(committed.matches(&f.authority, &prepared, &f.context));
    assert!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE)
            .await
            .unwrap()
            .matches(&f.authority, &prepared, &f.context)
    );
    let row = sqlx::query("SELECT user_card_id,tenant_id,session_version,session_epoch FROM unified_auth_session WHERE session_id=?")
        .bind(f.session.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        row.get::<Vec<u8>, _>("user_card_id"),
        f.target.user_card_id.as_bytes()
    );
    assert_eq!(
        row.get::<Vec<u8>, _>("tenant_id"),
        f.target.tenant_id.as_bytes()
    );
    assert_eq!(row.get::<u64, _>("session_version"), 9);
    assert_eq!(row.get::<u64, _>("session_epoch"), 10);
    for (table, token) in [
        ("unified_auth_access_token", f.old_access),
        ("unified_auth_refresh_token", f.old_refresh),
    ] {
        let sql = format!("SELECT token_state FROM {table} WHERE token_id=?");
        let state: Vec<u8> = sqlx::query_scalar(&sql)
            .bind(token.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(state, b"REVOKED");
    }
    let active_access: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_access_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE' AND token_id=? AND token_digest=?")
        .bind(f.session.as_bytes().as_slice()).bind(f.family.as_bytes().as_slice())
        .bind(prepared.intent().next_session.token_id.as_bytes().as_slice()).bind(prepared.intent().access_token_digest.as_slice())
        .fetch_one(&f.pool).await.unwrap();
    let active_refresh: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_refresh_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE' AND token_id=? AND token_digest=? AND generation=2")
        .bind(f.session.as_bytes().as_slice()).bind(f.family.as_bytes().as_slice())
        .bind(prepared.intent().new_refresh_token_id.as_bytes().as_slice()).bind(prepared.intent().refresh_token_digest.as_slice())
        .fetch_one(&f.pool).await.unwrap();
    assert_eq!((active_access, active_refresh), (1, 1));
    assert!(
        capture_refresh_candidate(&f.pool, &f.refresh, CAPTURE_DEADLINE)
            .await
            .unwrap()
            .candidate(jsonwebtoken::get_current_timestamp() as i64)
            .is_err()
    );
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Changed)
    ));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_rotation r JOIN unified_auth_session_rotation_outbox o ON o.operation_id=r.operation_id WHERE r.operation_id=? AND o.message_id=r.operation_id AND o.delivery_state='PENDING'")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 1);
    let outbox = sqlx::query("SELECT wire_envelope,wire_sha256 FROM unified_auth_session_rotation_outbox WHERE operation_id=?")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    let wire: Vec<u8> = outbox.get("wire_envelope");
    let wire_digest: Vec<u8> = outbox.get("wire_sha256");
    let expected_wire_digest: [u8; 32] = Sha256::digest(&wire).into();
    assert_eq!(wire_digest.as_slice(), expected_wire_digest.as_slice());
    let event = UnifiedSessionFence::decode(&wire).unwrap();
    assert_eq!(
        event.operation_id().unwrap(),
        prepared.intent().operation_id
    );
    assert_eq!(event.context().unwrap(), f.context);
    assert_eq!(event.payload().session_id, f.session);
    assert_eq!(event.payload().previous_user_card_id, f.source.user_card_id);
    assert_eq!(event.payload().target_user_card_id, f.target.user_card_id);
    assert_eq!(
        (
            event.payload().previous_session_epoch,
            event.payload().session_epoch
        ),
        (9, 10)
    );
    let wrong_context =
        SessionFenceContext::new("other-region".into(), "rotation-test-trace".into()).unwrap();
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &wrong_context, DEADLINE)
            .await,
        Err(SessionRotationCommitError::Conflict)
    ));
    sqlx::query("DELETE FROM unified_auth_session_rotation_outbox WHERE operation_id=?")
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Unknown)
    ));
    sqlx::query("INSERT INTO unified_auth_session_rotation_outbox (message_id,operation_id,wire_envelope,wire_sha256,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,?,?,'PENDING',0,0,1)")
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .bind(&wire)
        .bind(&wire_digest)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind([88_u8; 32].as_slice())
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Conflict)
    ));
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind(&wire_digest)
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_session_rotation SET intent_digest=? WHERE operation_id=?")
        .bind([99_u8; 32].as_slice())
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Conflict)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn rotation_failure_rolls_back_prior_mutations_and_missing_is_unknown() {
    let f = fixture().await;
    // The existing access-token ID forces INSERT to fail after the old tokens
    // and session have been updated inside the transaction.
    let prepared = prepared(&f, f.target, f.old_access).await;
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Unknown)
    ));
    let mut tx = f.pool.begin().await.unwrap();
    let row = sqlx::query("SELECT user_card_id,session_version,session_epoch FROM unified_auth_session WHERE session_id=? FOR UPDATE")
        .bind(f.session.as_bytes().as_slice()).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(
        row.get::<Vec<u8>, _>("user_card_id"),
        f.source.user_card_id.as_bytes()
    );
    assert_eq!(
        (
            row.get::<u64, _>("session_version"),
            row.get::<u64, _>("session_epoch")
        ),
        (8, 9)
    );
    tx.rollback().await.unwrap();
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_refresh_token WHERE token_id=? AND token_state='ACTIVE'",
    )
    .bind(f.old_refresh.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(active, 1);
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn concurrent_rotations_have_one_winner() {
    let f = fixture().await;
    let first = prepared(&f, f.target, id()).await;
    let second = prepared(&f, f.other_target, id()).await;
    let (a, b) = tokio::join!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &first,
            &f.context,
            DEADLINE
        ),
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &second,
            &f.context,
            DEADLINE
        ),
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(matches!(
        if a.is_err() { a } else { b },
        Err(SessionRotationCommitError::Changed)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_rotation WHERE session_id=?")
            .bind(f.session.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn rotation_rejects_wrong_authority_and_excessive_active_tokens() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    let wrong_authority =
        UnifiedDatabaseAuthority::new(id(), env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &wrong_authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Unknown)
    ));

    let credentials: Vec<_> = (0..256)
        .map(|_| {
            let token = id();
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            (token, digest)
        })
        .collect();
    let expiry = (jsonwebtoken::get_current_timestamp() + 600) as i64;
    let mut query = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) ",
    );
    query.push_values(&credentials, |mut values, (token, digest)| {
        values
            .push_bind(token.as_bytes().as_slice())
            .push_bind(f.session.as_bytes().as_slice())
            .push_bind(f.family.as_bytes().as_slice())
            .push_bind(digest.as_slice())
            .push_bind(8_u64)
            .push_bind("ACTIVE")
            .push_bind(expiry);
    });
    query.build().execute(&f.pool).await.unwrap();
    assert!(matches!(
        commit_session_rotation(
            &f.pool,
            &f.authority,
            &f.refresh,
            &prepared,
            &f.context,
            DEADLINE
        )
        .await,
        Err(SessionRotationCommitError::Capacity)
    ));
    let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_access_token WHERE session_id=? AND token_state='ACTIVE'")
        .bind(f.session.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(active, 257);
    let session_version: u64 =
        sqlx::query_scalar("SELECT session_version FROM unified_auth_session WHERE session_id=?")
            .bind(f.session.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(session_version, 8);
    assert!(matches!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE).await,
        Err(SessionRotationCommitError::Unknown)
    ));
}

struct RecordingTransport {
    outcome: SessionFencePublishOutcome,
    messages: Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl SessionFenceTransport for RecordingTransport {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionFencePublishOutcome {
        UnifiedSessionFence::decode(bytes).unwrap();
        self.messages.lock().unwrap().push(bytes.to_vec());
        self.outcome
    }
}

fn attempt(
    prepared: &PreparedSessionRotation,
    tenant: AuthorizationId,
    generation: u64,
) -> SessionFenceAttempt {
    SessionFenceAttempt::new(
        prepared.intent().operation_id,
        tenant,
        generation,
        id(),
        b"test-worker".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn fence_relay_confirms_only_once_and_reconciles_exact_attempt() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let discovered =
        list_pending_session_fences(&f.pool, &f.authority, f.target.tenant_id, 4, DEADLINE)
            .await
            .unwrap();
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].message_id(), prepared.intent().operation_id);
    assert_eq!(discovered[0].generation(), 0);
    assert!(
        list_pending_session_fences(&f.pool, &f.authority, id(), 4, DEADLINE)
            .await
            .unwrap()
            .is_empty()
    );
    let attempt = attempt(&prepared, f.target.tenant_id, 0);
    let transport = RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    };
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    assert!(matches!(
        dispatch_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE).await,
        Err(SessionFenceRelayError::Stale)
    ));
    assert_eq!(transport.messages.lock().unwrap().len(), 1);
    assert!(
        list_pending_session_fences(&f.pool, &f.authority, f.target.tenant_id, 4, DEADLINE)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        reconcile_session_rotation(&f.pool, &f.authority, &prepared, &f.context, DEADLINE)
            .await
            .is_ok()
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn fence_relay_resumes_a_claim_with_one_sending_winner() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let token = id();
    let owner = b"recovering-worker".to_vec();
    let attempt = SessionFenceAttempt::new(
        prepared.intent().operation_id,
        f.target.tenant_id,
        0,
        token,
        owner.clone(),
        Duration::from_secs(30),
    )
    .unwrap();
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state='LEASED',lease_generation=1,attempt_count=1,lease_token=?,lease_owner=?,lease_until=UNIX_TIMESTAMP()+30 WHERE message_id=?")
        .bind(token.as_bytes().as_slice()).bind(&owner).bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::Leased
    );
    let transport = RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    };
    let (first, second) = tokio::join!(
        resume_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE),
        resume_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE),
    );
    assert_ne!(first.is_ok(), second.is_ok());
    assert!(matches!(
        if first.is_err() { first } else { second },
        Err(SessionFenceRelayError::Stale | SessionFenceRelayError::Unknown)
    ));
    assert_eq!(transport.messages.lock().unwrap().len(), 1);
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn expired_unsent_fence_is_discovered_and_safely_retried_with_a_new_generation() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let token = id();
    let owner = b"stopped-worker".to_vec();
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state='LEASED',lease_generation=1,attempt_count=1,lease_token=?,lease_owner=?,lease_until=UNIX_TIMESTAMP()-1 WHERE message_id=?")
        .bind(token.as_bytes().as_slice()).bind(&owner).bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert!(
        list_expired_session_fences(&f.pool, &f.authority, id(), 4, DEADLINE)
            .await
            .unwrap()
            .is_empty()
    );
    let expired =
        list_expired_session_fences(&f.pool, &f.authority, f.target.tenant_id, 4, DEADLINE)
            .await
            .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].message_id(), prepared.intent().operation_id);
    assert_eq!(expired[0].generation(), 1);
    assert_eq!(
        expire_session_fence_attempt(&f.pool, &f.authority, expired[0].attempt(), DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::RetryScheduled
    );
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, expired[0].attempt(), DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::RetryScheduled
    );
    let transport = RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    };
    assert!(matches!(
        resume_session_fence(
            &f.pool,
            &f.authority,
            expired[0].attempt(),
            &transport,
            DEADLINE
        )
        .await,
        Err(SessionFenceRelayError::Stale)
    ));
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET available_at=1 WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let next = attempt(&prepared, f.target.tenant_id, 1);
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &next, &transport, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    assert!(matches!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, expired[0].attempt(), DEADLINE)
            .await,
        Err(SessionFenceRelayError::Stale)
    ));
    assert_eq!(transport.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn fence_relay_refuses_corrupted_outbox_before_contacting_broker() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    let receipt = commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let original: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let event = UnifiedSessionFence::decode(&original).unwrap();
    let forged_context =
        SessionFenceContext::new("forged-region".into(), "rotation-test-trace".into()).unwrap();
    let forged = UnifiedSessionFence::new(
        prepared.intent().operation_id,
        event.payload().clone(),
        &forged_context,
        receipt.recorded_at(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let forged_digest: [u8; 32] = Sha256::digest(&forged).into();
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&forged).bind(forged_digest.as_slice())
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    let attempt = attempt(&prepared, f.target.tenant_id, 0);
    let transport = RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    };
    assert!(matches!(
        dispatch_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE).await,
        Err(SessionFenceRelayError::Conflict)
    ));
    assert!(transport.messages.lock().unwrap().is_empty());
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&original).bind([73_u8; 32].as_slice())
        .bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert!(matches!(
        dispatch_session_fence(&f.pool, &f.authority, &attempt, &transport, DEADLINE).await,
        Err(SessionFenceRelayError::Conflict)
    ));
    assert!(transport.messages.lock().unwrap().is_empty());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_rotation_outbox WHERE message_id=? AND delivery_state='PENDING' AND lease_generation=0")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn fence_relay_separates_known_failure_from_unknown_and_bounds_attempts() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let first = attempt(&prepared, f.target.tenant_id, 0);
    let returned = RecordingTransport {
        outcome: SessionFencePublishOutcome::Unroutable,
        messages: Mutex::new(Vec::new()),
    };
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &first, &returned, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::RetryScheduled
    );
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &first, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::RetryScheduled
    );
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET available_at=1 WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let second = attempt(&prepared, f.target.tenant_id, 1);
    let uncertain = RecordingTransport {
        outcome: SessionFencePublishOutcome::Unknown,
        messages: Mutex::new(Vec::new()),
    };
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &second, &uncertain, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::InDoubt
    );
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &second, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::InDoubt
    );
    assert!(matches!(
        resume_session_fence(&f.pool, &f.authority, &second, &uncertain, DEADLINE).await,
        Err(SessionFenceRelayError::Stale)
    ));
    let third = attempt(&prepared, f.target.tenant_id, 2);
    assert!(matches!(
        dispatch_session_fence(&f.pool, &f.authority, &third, &uncertain, DEADLINE).await,
        Err(SessionFenceRelayError::Busy)
    ));
    assert_eq!(
        returned.messages.lock().unwrap()[0],
        uncertain.messages.lock().unwrap()[0]
    );
    assert_eq!(uncertain.messages.lock().unwrap().len(), 1);

    let another = fixture().await;
    let prepared = self::prepared(&another, another.target, id()).await;
    commit_session_rotation(
        &another.pool,
        &another.authority,
        &another.refresh,
        &prepared,
        &another.context,
        DEADLINE,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET lease_generation=7,attempt_count=7,lease_token=?,available_at=1 WHERE message_id=?")
        .bind(id().as_bytes().as_slice()).bind(prepared.intent().operation_id.as_bytes().as_slice()).execute(&another.pool).await.unwrap();
    let last = attempt(&prepared, another.target.tenant_id, 7);
    assert_eq!(
        dispatch_session_fence(
            &another.pool,
            &another.authority,
            &last,
            &returned,
            DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceDelivery::Quarantined
    );
    assert_eq!(
        reconcile_session_fence_attempt(&another.pool, &another.authority, &last, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::Quarantined
    );
}

struct BlockingTransport {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    count: AtomicUsize,
}

struct SelectivelyBlockingTransport {
    blocked: AuthorizationId,
    started: tokio::sync::Notify,
    seen: Mutex<Vec<AuthorizationId>>,
}

#[async_trait::async_trait]
impl SessionFenceTransport for SelectivelyBlockingTransport {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionFencePublishOutcome {
        let event = UnifiedSessionFence::decode(bytes).unwrap();
        let operation = event.operation_id().unwrap();
        self.seen.lock().unwrap().push(operation);
        if operation == self.blocked {
            self.started.notify_one();
            std::future::pending::<()>().await;
        }
        SessionFencePublishOutcome::Confirmed
    }
}

struct RecordingInvalidator {
    calls: AtomicUsize,
    fail: bool,
}

#[async_trait::async_trait]
impl SessionFenceInvalidator for RecordingInvalidator {
    async fn invalidate(
        &self,
        _payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(SessionFenceApplyError)
        } else {
            Ok(())
        }
    }
}

fn inbox_attempt(
    prepared: &PreparedSessionRotation,
    tenant: AuthorizationId,
    node: &str,
    generation: u64,
) -> SessionFenceInboxAttempt {
    SessionFenceInboxAttempt::new(
        NodeIdentity::try_from_parts("test-region", node).unwrap(),
        prepared.intent().operation_id,
        tenant,
        generation,
        id(),
        b"inbox-worker".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap()
}

async fn stored_wire(fixture: &Fixture, prepared: &PreparedSessionRotation) -> Vec<u8> {
    sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&fixture.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn inbox_receipts_are_per_node_and_duplicates_do_not_reapply() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let wire = stored_wire(&f, &prepared).await;
    let invalidator = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    let node_a = NodeIdentity::try_from_parts("test-region", "node-a").unwrap();
    assert_eq!(
        inspect_session_fence_inbox(&f.pool, &f.authority, &node_a, &wire, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxObservation::NotSeen
    );
    let first = inbox_attempt(&prepared, f.target.tenant_id, "node-a", 0);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &first, &wire, &invalidator, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    assert_eq!(
        inspect_session_fence_inbox(&f.pool, &f.authority, &node_a, &wire, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxObservation::Applied
    );
    let duplicate = inbox_attempt(&prepared, f.target.tenant_id, "node-a", 0);
    assert_eq!(
        apply_session_fence_delivery(
            &f.pool,
            &f.authority,
            &duplicate,
            &wire,
            &invalidator,
            DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    let second = inbox_attempt(&prepared, f.target.tenant_id, "node-b", 0);
    assert_eq!(
        apply_session_fence_delivery(
            &f.pool,
            &f.authority,
            &second,
            &wire,
            &invalidator,
            DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), 2);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE message_id=? AND receipt_state='APPLIED' AND applied_at IS NOT NULL")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 2);
    let mut forged = wire.clone();
    forged.push(b' ');
    assert!(matches!(
        apply_session_fence_delivery(
            &f.pool,
            &f.authority,
            &first,
            &forged,
            &invalidator,
            DEADLINE
        )
        .await,
        Err(SessionFenceRelayError::Conflict)
    ));
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn inbox_failures_retry_with_a_new_fence_and_exhausted_attempts_quarantine() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let wire = stored_wire(&f, &prepared).await;
    let failed = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: true,
    };
    let first = inbox_attempt(&prepared, f.target.tenant_id, "retry-node", 0);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &first, &wire, &failed, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::Retry
    );
    let node = NodeIdentity::try_from_parts("test-region", "retry-node").unwrap();
    assert_eq!(
        inspect_session_fence_inbox(&f.pool, &f.authority, &node, &wire, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxObservation::Pending { generation: 1 }
    );
    let success = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    let second = inbox_attempt(&prepared, f.target.tenant_id, "retry-node", 1);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &second, &wire, &success, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    assert_eq!(failed.calls.load(Ordering::SeqCst), 1);
    assert_eq!(success.calls.load(Ordering::SeqCst), 1);

    let first = inbox_attempt(&prepared, f.target.tenant_id, "quarantine-node", 0);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &first, &wire, &failed, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::Retry
    );
    sqlx::query("UPDATE unified_auth_session_fence_inbox SET lease_generation=7,attempt_count=7,lease_token=? WHERE node_region=? AND node_id=? AND message_id=?")
        .bind(id().as_bytes().as_slice()).bind(b"test-region".as_slice()).bind(b"quarantine-node".as_slice())
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let last = inbox_attempt(&prepared, f.target.tenant_id, "quarantine-node", 7);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &last, &wire, &failed, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::Quarantined
    );
    let duplicate = inbox_attempt(&prepared, f.target.tenant_id, "quarantine-node", 0);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &duplicate, &wire, &success, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::Quarantined
    );
    assert_eq!(success.calls.load(Ordering::SeqCst), 1);
}

struct BlockingInvalidator {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl SessionFenceInvalidator for BlockingInvalidator {
    async fn invalidate(
        &self,
        _payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        self.release.notified().await;
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn inbox_expired_apply_is_fenced_and_reapplied_before_ack() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let wire = stored_wire(&f, &prepared).await;
    let first = inbox_attempt(&prepared, f.target.tenant_id, "recover-node", 0);
    let blocked = Arc::new(BlockingInvalidator {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    });
    let pool = f.pool.clone();
    let authority = f.authority.clone();
    let attempt = first.clone();
    let delivery_wire = wire.clone();
    let worker_invalidator = blocked.clone();
    let worker = tokio::spawn(async move {
        apply_session_fence_delivery(
            &pool,
            &authority,
            &attempt,
            &delivery_wire,
            worker_invalidator.as_ref(),
            DEADLINE,
        )
        .await
    });
    tokio::time::timeout(DEADLINE, blocked.started.notified())
        .await
        .unwrap();
    let competing = inbox_attempt(&prepared, f.target.tenant_id, "recover-node", 0);
    let success = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    assert!(matches!(
        apply_session_fence_delivery(&f.pool, &f.authority, &competing, &wire, &success, DEADLINE)
            .await,
        Err(SessionFenceRelayError::Busy)
    ));
    sqlx::query("UPDATE unified_auth_session_fence_inbox SET lease_until=UNIX_TIMESTAMP()-1 WHERE node_region=? AND node_id=? AND message_id=?")
        .bind(b"test-region".as_slice()).bind(b"recover-node".as_slice()).bind(prepared.intent().operation_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    let node = NodeIdentity::try_from_parts("test-region", "recover-node").unwrap();
    assert_eq!(
        inspect_session_fence_inbox(&f.pool, &f.authority, &node, &wire, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxObservation::Processing {
            generation: 1,
            expired: true
        }
    );
    let expired = list_expired_session_fence_inbox(
        &f.pool,
        &f.authority,
        &node,
        f.target.tenant_id,
        4,
        DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].message_id(), prepared.intent().operation_id);
    assert_eq!(expired[0].generation(), 1);
    assert_eq!(expired[0].wire(), wire);
    assert!(
        list_expired_session_fence_inbox(&f.pool, &f.authority, &node, id(), 4, DEADLINE,)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        recover_session_fence_inbox(
            &f.pool,
            &f.authority,
            expired[0].attempt(),
            expired[0].wire(),
            DEADLINE,
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::Retry
    );
    assert_eq!(
        inspect_session_fence_inbox(&f.pool, &f.authority, &node, &wire, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxObservation::Pending { generation: 1 }
    );
    let second = inbox_attempt(&prepared, f.target.tenant_id, "recover-node", 1);
    assert_eq!(
        apply_session_fence_delivery(&f.pool, &f.authority, &second, &wire, &success, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    blocked.release.notify_one();
    assert!(matches!(
        worker.await.unwrap(),
        Err(SessionFenceRelayError::Unknown)
    ));
    assert_eq!(blocked.calls.load(Ordering::SeqCst), 1);
    assert_eq!(success.calls.load(Ordering::SeqCst), 1);
}

#[async_trait::async_trait]
impl SessionFenceTransport for BlockingTransport {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionFencePublishOutcome {
        UnifiedSessionFence::decode(bytes).unwrap();
        self.count.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        self.release.notified().await;
        SessionFencePublishOutcome::Confirmed
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn expired_inflight_fence_cannot_be_replayed_or_settled_as_success() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let attempt = attempt(&prepared, f.target.tenant_id, 0);
    let transport = Arc::new(BlockingTransport {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        count: AtomicUsize::new(0),
    });
    let pool = f.pool.clone();
    let authority = f.authority.clone();
    let worker_attempt = attempt.clone();
    let worker_transport = transport.clone();
    let worker = tokio::spawn(async move {
        dispatch_session_fence(
            &pool,
            &authority,
            &worker_attempt,
            worker_transport.as_ref(),
            DEADLINE,
        )
        .await
    });
    tokio::time::timeout(DEADLINE, transport.started.notified())
        .await
        .unwrap();
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::Sending
    );
    assert!(matches!(
        resume_session_fence(
            &f.pool,
            &f.authority,
            &attempt,
            transport.as_ref(),
            DEADLINE
        )
        .await,
        Err(SessionFenceRelayError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET lease_until=UNIX_TIMESTAMP()-1 WHERE message_id=?")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    assert_eq!(
        expire_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::InDoubt
    );
    transport.release.notify_one();
    assert!(matches!(
        worker.await.unwrap(),
        Err(SessionFenceRelayError::Unknown)
    ));
    assert_eq!(
        reconcile_session_fence_attempt(&f.pool, &f.authority, &attempt, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::InDoubt
    );
    assert_eq!(transport.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn fence_relay_publishes_exact_bytes_to_two_rabbit_subscribers() {
    use astral_mq::unified_session_fence::{
        LapinSessionFencePublisher, LapinSessionFenceSubscription,
    };

    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let rabbit_url =
        env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let uri: AMQPUri = rabbit_url.parse().unwrap();
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let connection = Connection::connect(&rabbit_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = connection.create_channel().await.unwrap();
    let publisher = LapinSessionFencePublisher::new(channel.clone())
        .await
        .unwrap();
    let first = attempt(&prepared, f.target.tenant_id, 0);
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &first, &publisher, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::RetryScheduled
    );
    let mut subscribers = Vec::new();
    for index in 0..2 {
        let identity =
            NodeIdentity::try_from_parts("test-region", format!("rabbit-node-{index}")).unwrap();
        subscribers.push(
            LapinSessionFenceSubscription::connect(&connection, &identity, 1)
                .await
                .unwrap(),
        );
    }
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET available_at=1 WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let second = attempt(&prepared, f.target.tenant_id, 1);
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &second, &publisher, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    let expected: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(prepared.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let invalidator = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    for (index, mut subscriber) in subscribers.into_iter().enumerate() {
        let delivery = tokio::time::timeout(DEADLINE, subscriber.next_delivery())
            .await
            .unwrap()
            .expect("subscription closed")
            .unwrap();
        assert_eq!(delivery.bytes(), expected.as_slice());
        assert_eq!(
            delivery.message_id(),
            Some(prepared.intent().operation_id.to_string().as_str()),
        );
        let node = format!("rabbit-node-{index}");
        let attempt = inbox_attempt(&prepared, f.target.tenant_id, &node, 0);
        assert_eq!(
            consume_session_fence_broker_delivery(
                &f.pool,
                &f.authority,
                &attempt,
                delivery,
                &invalidator,
                DEADLINE
            )
            .await
            .unwrap(),
            SessionFenceInboxOutcome::AckReady
        );
        subscriber.close().await.unwrap();
    }
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), 2);
    let inbox_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE message_id=? AND receipt_state='APPLIED'")
        .bind(prepared.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(inbox_count, 2);
    connection.close(200, "done".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn rabbit_redelivery_after_applied_before_ack_does_not_reapply() {
    use astral_mq::unified_session_fence::{
        LapinSessionFencePublisher, LapinSessionFenceSubscription,
    };
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let rabbit_url =
        env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let uri: AMQPUri = rabbit_url.parse().unwrap();
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let connection = Connection::connect(&rabbit_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = connection.create_channel().await.unwrap();
    let publisher = LapinSessionFencePublisher::new(channel).await.unwrap();
    let identity = NodeIdentity::try_from_parts("test-region", "redelivery-node").unwrap();
    let mut subscriber = LapinSessionFenceSubscription::connect(&connection, &identity, 1)
        .await
        .unwrap();
    assert!(
        LapinSessionFenceSubscription::connect(&connection, &identity, 1)
            .await
            .is_err()
    );
    let send_attempt = attempt(&prepared, f.target.tenant_id, 0);
    assert_eq!(
        dispatch_session_fence(&f.pool, &f.authority, &send_attempt, &publisher, DEADLINE)
            .await
            .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    let delivery = tokio::time::timeout(DEADLINE, subscriber.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let invalidator = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    let first = inbox_attempt(&prepared, f.target.tenant_id, "redelivery-node", 0);
    assert_eq!(
        apply_session_fence_delivery(
            &f.pool,
            &f.authority,
            &first,
            delivery.bytes(),
            &invalidator,
            DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    drop(delivery);
    subscriber.close().await.unwrap();
    let mut restarted = LapinSessionFenceSubscription::connect(&connection, &identity, 1)
        .await
        .unwrap();
    let redelivery = tokio::time::timeout(DEADLINE, restarted.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let duplicate = inbox_attempt(&prepared, f.target.tenant_id, "redelivery-node", 0);
    assert_eq!(
        consume_session_fence_broker_delivery(
            &f.pool,
            &f.authority,
            &duplicate,
            redelivery,
            &invalidator,
            DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), 1);
    restarted.close().await.unwrap();
    connection.close(200, "done".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_fence_clocks_ignore_pooled_overrides_and_future_receipts() {
    use sqlx::mysql::MySqlPoolOptions;

    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let wire = stored_wire(&f, &prepared).await;
    let operation = prepared.intent().operation_id;
    let source_at: i64 = sqlx::query_scalar(
        "SELECT committed_at FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let options = (*f.pool.connect_options()).clone();
    let past = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET timestamp=1").execute(connection).await?;
                Ok(())
            })
        })
        .connect_with(options.clone())
        .await
        .unwrap();
    let pending = list_pending_session_fences(&past, &f.authority, f.target.tenant_id, 4, DEADLINE)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].message_id(), operation);
    let applied = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    let first = inbox_attempt(&prepared, f.target.tenant_id, "clock-applied", 0);
    assert_eq!(
        apply_session_fence_delivery(&past, &f.authority, &first, &wire, &applied, DEADLINE)
            .await
            .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    let (received_at, applied_at): (i64, i64) = sqlx::query_as("SELECT received_at,applied_at FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=?")
        .bind(b"test-region".as_slice()).bind(b"clock-applied".as_slice()).bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert!(received_at >= source_at && applied_at >= received_at);

    // Hold a real inbox claim while another worker observes the same node.
    let blocked = Arc::new(BlockingInvalidator {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    });
    let blocked_attempt = inbox_attempt(&prepared, f.target.tenant_id, "clock-processing", 0);
    let worker_attempt = blocked_attempt.clone();
    let worker_wire = wire.clone();
    let worker_pool = f.pool.clone();
    let worker_authority = f.authority.clone();
    let worker_invalidator = blocked.clone();
    let worker = tokio::spawn(async move {
        apply_session_fence_delivery(
            &worker_pool,
            &worker_authority,
            &worker_attempt,
            &worker_wire,
            worker_invalidator.as_ref(),
            DEADLINE,
        )
        .await
    });
    tokio::time::timeout(DEADLINE, blocked.started.notified())
        .await
        .unwrap();
    let token = id();
    let owner = b"clock-outbox-worker".to_vec();
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state='LEASED',lease_generation=1,attempt_count=1,lease_token=?,lease_owner=?,lease_until=UNIX_TIMESTAMP()+30 WHERE message_id=?")
        .bind(token.as_bytes().as_slice()).bind(&owner).bind(operation.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let outbox_attempt = SessionFenceAttempt::new(
        operation,
        f.target.tenant_id,
        0,
        token,
        owner,
        Duration::from_secs(30),
    )
    .unwrap();
    let future = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET timestamp=2000000000")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .unwrap();
    assert!(
        list_expired_session_fences(&future, &f.authority, f.target.tenant_id, 4, DEADLINE)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        expire_session_fence_attempt(&future, &f.authority, &outbox_attempt, DEADLINE).await,
        Err(SessionFenceRelayError::Busy)
    ));
    let node = NodeIdentity::try_from_parts("test-region", "clock-processing").unwrap();
    assert!(list_expired_session_fence_inbox(
        &future,
        &f.authority,
        &node,
        f.target.tenant_id,
        4,
        DEADLINE
    )
    .await
    .unwrap()
    .is_empty());
    assert!(matches!(
        recover_session_fence_inbox(&future, &f.authority, &blocked_attempt, &wire, DEADLINE).await,
        Err(SessionFenceRelayError::Busy)
    ));
    blocked.release.notify_one();
    assert_eq!(
        worker.await.unwrap().unwrap(),
        SessionFenceInboxOutcome::AckReady
    );

    // A future-dated durable receipt cannot be used as an ACK proof.
    sqlx::query("UPDATE unified_auth_session_fence_inbox SET received_at=UNIX_TIMESTAMP()+3600,applied_at=UNIX_TIMESTAMP()+3600 WHERE node_region=? AND node_id=? AND message_id=?")
        .bind(b"test-region".as_slice()).bind(b"clock-applied".as_slice()).bind(operation.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    assert!(matches!(
        apply_session_fence_delivery(&f.pool, &f.authority, &first, &wire, &applied, DEADLINE)
            .await,
        Err(SessionFenceRelayError::Unknown)
    ));
    assert_eq!(applied.calls.load(Ordering::SeqCst), 1);
    past.close().await;
    future.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_fence_runner_discovers_tenants_and_never_replays_unknown_broker_results() {
    let first = fixture().await;
    let first_rotation = prepared(&first, first.target, id()).await;
    commit_session_rotation(
        &first.pool,
        &first.authority,
        &first.refresh,
        &first_rotation,
        &first.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let confirmed = Arc::new(RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    });
    let mut runner = SessionFenceRelayRunner::new(
        first.pool.clone(),
        first.authority.clone(),
        confirmed.clone(),
        b"relay-first".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let report = runner.run_once().await.unwrap();
    assert_eq!(report.broker_confirmed, 1);
    assert_eq!(report.uncertain, 0);
    assert!(!report.durable_blocked);
    assert_eq!(confirmed.messages.lock().unwrap().len(), 1);

    let second = fixture().await;
    let second_rotation = prepared(&second, second.target, id()).await;
    commit_session_rotation(
        &second.pool,
        &second.authority,
        &second.refresh,
        &second_rotation,
        &second.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let ambiguous = Arc::new(RecordingTransport {
        outcome: SessionFencePublishOutcome::Unknown,
        messages: Mutex::new(Vec::new()),
    });
    let mut uncertain_runner = SessionFenceRelayRunner::new(
        second.pool.clone(),
        second.authority.clone(),
        ambiguous.clone(),
        b"relay-unknown".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let report = uncertain_runner.run_once().await.unwrap();
    assert!(report.durable_blocked);
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(second_rotation.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&second.pool)
    .await
    .unwrap();
    assert_eq!(state, b"IN_DOUBT");
    assert_eq!(ambiguous.messages.lock().unwrap().len(), 1);
    let report = uncertain_runner.run_once().await.unwrap();
    assert!(report.durable_blocked);
    assert_eq!(ambiguous.messages.lock().unwrap().len(), 1);

    // Disabled tenants still need invalidation of previously active sessions.
    let third = fixture().await;
    let third_rotation = prepared(&third, third.target, id()).await;
    commit_session_rotation(
        &third.pool,
        &third.authority,
        &third.refresh,
        &third_rotation,
        &third.context,
        DEADLINE,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE memory_tenant SET tenant_state='DISABLED' WHERE tenant_id=?")
        .bind(third.target.tenant_id.as_bytes().as_slice())
        .execute(&third.pool)
        .await
        .unwrap();
    let a = Arc::new(RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    });
    let b = Arc::new(RecordingTransport {
        outcome: SessionFencePublishOutcome::Confirmed,
        messages: Mutex::new(Vec::new()),
    });
    let mut runner_a = SessionFenceRelayRunner::new(
        third.pool.clone(),
        third.authority.clone(),
        a.clone(),
        b"relay-a".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let mut runner_b = SessionFenceRelayRunner::new(
        third.pool.clone(),
        third.authority.clone(),
        b.clone(),
        b"relay-b".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let (left, right) = tokio::join!(runner_a.run_once(), runner_b.run_once());
    assert!(left.is_ok() && right.is_ok());
    assert_eq!(
        a.messages.lock().unwrap().len() + b.messages.lock().unwrap().len(),
        1
    );
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(third_rotation.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&third.pool)
    .await
    .unwrap();
    assert_eq!(state, b"DELIVERED");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn session_fence_runner_publishes_to_two_rabbit_nodes_with_durable_receipts() {
    runner_delivery(false).await;
}

#[path = "session_fence_peer.rs"]
mod session_fence_peer;
use session_fence_peer::{peer_node, runner_connection};

#[tokio::test]
#[ignore = "start the peer on the other host first with the same isolated database and vhost"]
async fn cross_host_runner_sender() {
    peer_node();
    runner_delivery(true).await;
}

async fn runner_delivery(remote: bool) {
    use astral_mq::unified_session_fence::{
        LapinSessionFencePublisher, LapinSessionFenceSubscription,
    };

    let f = fixture().await;
    let rotation = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &rotation,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();

    let connection = runner_connection().await;
    let mut subscribers = Vec::new();
    let local_nodes = if remote { 1 } else { 2 };
    for _ in 0..local_nodes {
        let node = format!("runner-{}", Uuid::new_v4().simple());
        let identity = NodeIdentity::try_from_parts("test-region", node.clone()).unwrap();
        let subscription = LapinSessionFenceSubscription::connect(&connection, &identity, 1)
            .await
            .unwrap();
        subscribers.push((node, subscription));
    }
    let publisher = Arc::new(
        LapinSessionFencePublisher::new(connection.create_channel().await.unwrap())
            .await
            .unwrap(),
    );
    let mut runner = SessionFenceRelayRunner::new(
        f.pool.clone(),
        f.authority.clone(),
        publisher,
        b"relay-rabbit".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let report = runner.run_once().await.unwrap();
    assert_eq!(report.broker_confirmed, 1);
    assert_eq!(report.uncertain, 0);
    assert!(!report.durable_blocked);

    let expected: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(rotation.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let invalidator = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    for (node, mut subscription) in subscribers {
        let delivery = tokio::time::timeout(DEADLINE, subscription.next_delivery())
            .await
            .unwrap()
            .expect("subscription closed")
            .unwrap();
        assert_eq!(delivery.bytes(), expected.as_slice());
        assert_eq!(
            delivery.message_id(),
            Some(rotation.intent().operation_id.to_string().as_str())
        );
        let attempt = inbox_attempt(&rotation, f.target.tenant_id, &node, 0);
        assert_eq!(
            consume_session_fence_broker_delivery(
                &f.pool,
                &f.authority,
                &attempt,
                delivery,
                &invalidator,
                DEADLINE,
            )
            .await
            .unwrap(),
            SessionFenceInboxOutcome::AckReady
        );
        subscription.close().await.unwrap();
    }
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), local_nodes);
    if remote {
        let node = peer_node();
        tokio::time::timeout(DEADLINE, async {
            loop {
                let applied: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE message_id=? AND tenant_id=? AND node_region=? AND node_id=? AND wire_sha256=? AND receipt_state='APPLIED'"
                ).bind(rotation.intent().operation_id.as_bytes().as_slice())
                 .bind(f.target.tenant_id.as_bytes().as_slice()).bind(b"test-region".as_slice())
                 .bind(node.as_bytes()).bind(Sha256::digest(&expected).to_vec())
                 .fetch_one(&f.pool).await.unwrap();
                if applied == 1 { break; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }).await.expect("missing peer receipt");
    }
    let receipts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE message_id=? AND receipt_state='APPLIED'")
        .bind(rotation.intent().operation_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(receipts, 2);
    connection.close(200, "done".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_fence_runner_cancellation_never_republishes_sending() {
    let f = fixture().await;
    let rotation = prepared(&f, f.target, id()).await;
    commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &rotation,
        &f.context,
        DEADLINE,
    )
    .await
    .unwrap();
    let transport = Arc::new(BlockingTransport {
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        count: AtomicUsize::new(0),
    });
    let mut runner = SessionFenceRelayRunner::new(
        f.pool.clone(),
        f.authority.clone(),
        transport.clone(),
        b"relay-cancel".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let mut tick = Box::pin(runner.run_once());
    tokio::select! {
        started = tokio::time::timeout(DEADLINE, transport.started.notified()) => { started.expect("transport did not start"); },
        result = &mut tick => panic!("tick ended before transport began: {result:?}"),
    }
    drop(tick);
    assert_eq!(transport.count.load(Ordering::SeqCst), 1);
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(rotation.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"SENDING");
    sqlx::query("UPDATE unified_auth_session_rotation_outbox SET lease_until=UNIX_TIMESTAMP()-1 WHERE message_id=?")
        .bind(rotation.intent().operation_id.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    runner.run_once().await.unwrap();
    let report = runner.run_once().await.unwrap();
    assert!(report.durable_blocked);
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(rotation.intent().operation_id.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"IN_DOUBT");
    runner.run_once().await.unwrap();
    assert_eq!(transport.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_fence_runner_interrupted_page_advances_to_the_next_tenant() {
    let left = fixture().await;
    let right = fixture().await;
    let (first, second) = if left.target.tenant_id.as_bytes() < right.target.tenant_id.as_bytes() {
        (left, right)
    } else {
        (right, left)
    };
    let first_rotation = prepared(&first, first.target, id()).await;
    let second_rotation = prepared(&second, second.target, id()).await;
    for (fixture, rotation) in [(&first, &first_rotation), (&second, &second_rotation)] {
        commit_session_rotation(
            &fixture.pool,
            &fixture.authority,
            &fixture.refresh,
            rotation,
            &fixture.context,
            DEADLINE,
        )
        .await
        .unwrap();
    }
    // Force more than one page. Version-4 UUIDs sort before these IDs.
    for suffix in 0..7_u8 {
        let mut tenant = [0xff_u8; 16];
        tenant[15] = suffix;
        sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'DISABLED')")
            .bind(tenant.as_slice())
            .execute(&first.pool)
            .await
            .unwrap();
    }
    let first_id = first_rotation.intent().operation_id;
    let second_id = second_rotation.intent().operation_id;
    let transport = Arc::new(SelectivelyBlockingTransport {
        blocked: first_id,
        started: tokio::sync::Notify::new(),
        seen: Mutex::new(Vec::new()),
    });
    let mut runner = SessionFenceRelayRunner::new(
        first.pool.clone(),
        first.authority.clone(),
        transport.clone(),
        b"relay-page-interrupted".to_vec(),
        Duration::from_secs(30),
        Duration::from_secs(30),
    )
    .unwrap();
    let mut tick = Box::pin(runner.run_once());
    tokio::select! {
        started = tokio::time::timeout(DEADLINE, transport.started.notified()) => { started.expect("first publish did not start"); },
        result = &mut tick => panic!("tick ended before first publish began: {result:?}"),
    }
    drop(tick);
    // Simulate a writer holding the first attempt's row. Reconciliation of
    // that attempt must be bounded so the next tenant still makes progress.
    let mut held = first.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT message_id FROM unified_auth_session_rotation_outbox WHERE message_id=? FOR UPDATE",
    )
    .bind(first_id.as_bytes().as_slice())
    .fetch_one(&mut *held)
    .await
    .unwrap();
    let report = runner.run_once().await.unwrap();
    held.rollback().await.unwrap();
    assert_eq!(report.broker_confirmed, 1);
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(second_id.as_bytes().as_slice())
    .fetch_one(&first.pool)
    .await
    .unwrap();
    assert_eq!(state, b"DELIVERED");
    assert_eq!(*transport.seen.lock().unwrap(), vec![first_id, second_id]);
}
