//! Large but bounded token-budget check in a fresh disposable MySQL instance.
use super::*;

#[tokio::test]
#[ignore = "requires guarded disposable MySQL 8, the current unified schema, and capacity for 262145 temporary token rows"]
async fn credential_revocation_rejects_token_overflow_before_bulk_update() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let refresh = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(issued.refresh_token())
        .unwrap();
    let session = refresh.claims().session_id;
    let family = refresh.claims().family_id;
    let expires = i64::try_from(jsonwebtoken::get_current_timestamp()).unwrap() + 3600;
    // Start exactly at the limit. One more token will commit after the
    // revoker's operation-key snapshot but before it acquires the family lock.
    let inserted = sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) WITH RECURSIVE seq(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n<511) SELECT UNHEX(LPAD(HEX(a.n*512+b.n+1),32,'0')),?,?,UNHEX(SHA2(CONCAT('bounded-token-test-',a.n,'-',b.n),256)),1,'ACTIVE',? FROM seq a CROSS JOIN seq b WHERE a.n*512+b.n<262143")
        .bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(expires)
        .execute(&f.pool).await.unwrap();
    assert_eq!(inserted.rows_affected(), 262_143);
    let active: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_access_token WHERE session_id=? AND token_state='ACTIVE'")
        .bind(session.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(active, 262_144);

    // The nontransactional probe is local to this disposable test schema.
    // It records whether an UPDATE was attempted even if its transaction rolls
    // back; it never participates in the application authorization path.
    sqlx::raw_sql("CREATE TABLE unified_rehearsal_token_update_probe (id TINYINT NOT NULL PRIMARY KEY) ENGINE=MyISAM")
        .execute(&f.pool).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_token_update BEFORE UPDATE ON unified_auth_access_token FOR EACH ROW INSERT IGNORE INTO unified_rehearsal_token_update_probe (id) VALUES (1)")
        .execute(&f.pool).await.unwrap();
    let service = Arc::new(
        UnifiedLoginService::new(
            f.pool.clone(),
            test_authority(),
            &f.access_profile,
            &f.refresh_profile,
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let operation = id();
    let mut locked_family = f.pool.begin().await.unwrap();
    sqlx::query("SELECT family_id FROM unified_auth_session_family WHERE family_id=? FOR UPDATE")
        .bind(family.as_bytes().as_slice())
        .fetch_one(&mut *locked_family)
        .await
        .unwrap();
    let token = issued.refresh_token().to_owned();
    let context = test_fence_context(operation);
    let started = std::time::Instant::now();
    let pending =
        tokio::spawn(async move { service.revoke_credential(operation, &token, &context).await });
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let waiting: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM performance_schema.data_lock_waits w JOIN performance_schema.data_locks l ON l.ENGINE=w.ENGINE AND l.ENGINE_LOCK_ID=w.REQUESTING_ENGINE_LOCK_ID WHERE l.OBJECT_SCHEMA=DATABASE() AND l.OBJECT_NAME='unified_auth_session_family'")
            .fetch_one(&f.pool).await.unwrap();
        if waiting > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "revoker did not reach the held family lock"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
        .bind(id().as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind([0xc9u8;32].as_slice()).bind(expires)
        .execute(&f.pool).await.unwrap();
    locked_family.commit().await.unwrap();
    assert!(matches!(
        pending.await.unwrap(),
        Err(UnifiedLoginError::Unknown)
    ));
    assert!(
        started.elapsed() < Duration::from_secs(29),
        "budget decision timed out"
    );
    let touched: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_token_update_probe",
    )
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let active_after: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_access_token WHERE session_id=? AND token_state='ACTIVE'")
        .bind(session.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    let (state, operations, events): (Vec<u8>,i64,i64) = sqlx::query_as("SELECT credential_state, (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_outbox WHERE message_id=?) FROM unified_auth_credential WHERE credential_id=?")
        .bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(touched, 0, "bulk token UPDATE ran before the budget check");
    assert_eq!(active_after, 262_145);
    assert_eq!((state, operations, events), (b"ACTIVE".to_vec(), 0, 0));
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_token_update")
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::raw_sql("DROP TABLE unified_rehearsal_token_update_probe")
        .execute(&f.pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded disposable MySQL 8 with the current unified schema"]
async fn credential_revocation_rejects_more_than_1024_sessions_atomically() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let expires = i64::try_from(jsonwebtoken::get_current_timestamp()).unwrap() + 3600;
    let families = sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) WITH RECURSIVE seq(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n<31) SELECT UNHEX(LPAD(HEX(a.n*32+b.n+1000000),32,'0')),?,1,'ACTIVE',? FROM seq a CROSS JOIN seq b")
        .bind(f.identity.user_id.as_bytes().as_slice()).bind(expires).execute(&f.pool).await.unwrap();
    assert_eq!(families.rows_affected(), 1024);
    let sessions = sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) WITH RECURSIVE seq(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n<31) SELECT UNHEX(LPAD(HEX(a.n*32+b.n+2000000),32,'0')),?,?,?,?,UNHEX(LPAD(HEX(a.n*32+b.n+1000000),32,'0')),?,1,1,1,'ACTIVE',? FROM seq a CROSS JOIN seq b")
        .bind(f.identity.user_id.as_bytes().as_slice()).bind(f.identity.identity_card_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(f.credential.as_bytes().as_slice()).bind(expires).execute(&f.pool).await.unwrap();
    assert_eq!(sessions.rows_affected(), 1024);
    let operation = id();
    assert!(matches!(
        f.service
            .revoke_credential(
                operation,
                issued.refresh_token(),
                &test_fence_context(operation)
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    let (credential_state, active, audit, keys): (Vec<u8>,i64,i64,i64) = sqlx::query_as("SELECT credential_state, (SELECT COUNT(*) FROM unified_auth_session WHERE credential_id=? AND session_state='ACTIVE'), (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_session_operation_key WHERE operation_id=?) FROM unified_auth_credential WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        (credential_state, active, audit, keys),
        (b"ACTIVE".to_vec(), 1025, 0, 0)
    );
}
