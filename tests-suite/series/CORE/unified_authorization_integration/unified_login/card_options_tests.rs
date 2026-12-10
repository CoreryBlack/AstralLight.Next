//! Identity card discovery against a guarded, disposable writer.

use super::*;
use astral_db::unified_identity_security_schema::{
    verify_identity_security_schema, IdentitySecuritySchemaError,
};
use astral_identity::auth::unified::UnifiedCardOption;

async fn authority() -> UnifiedDatabaseAuthority {
    UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap()
}

async fn wait_for_lock(pool: &MySqlPool, table: &str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let waiting: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM performance_schema.data_lock_waits w JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID=w.REQUESTING_ENGINE_LOCK_ID WHERE l.OBJECT_SCHEMA=DATABASE() AND l.OBJECT_NAME=?")
                .bind(table).fetch_one(pool).await.unwrap();
            if waiting > 0 { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("expected database lock wait did not appear");
}

async fn assert_post_commit_recheck(
    f: &Fixture,
    lock_table: &'static str,
    update: &'static str,
    target: AuthorizationId,
) {
    // The gap lock holds the audit insert until a concurrent revocation is
    // queued behind the first transaction's source lock.
    let operation = id();
    let mut gap = f.pool.begin().await.unwrap();
    let existing = sqlx::query("SELECT operation_id FROM unified_auth_identity_security_audit WHERE operation_id=? FOR UPDATE")
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut *gap).await.unwrap();
    assert!(existing.is_none());
    let service = f.service.clone();
    let login = f.login.clone();
    let password = f.password.clone();
    let request = tokio::spawn(async move {
        service
            .card_options(operation, &login, password, None)
            .await
    });
    wait_for_lock(&f.pool, "unified_auth_identity_security_audit").await;
    let pool = f.pool.clone();
    let revoker = tokio::spawn(async move {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(update)
            .bind(target.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    wait_for_lock(&f.pool, lock_table).await;
    gap.rollback().await.unwrap();
    revoker.await.unwrap();
    assert!(matches!(
        request.await.unwrap(),
        Err(UnifiedLoginError::Unknown)
    ));
    let committed: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(committed, 1);
}

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL schema with the identity security migration"]
async fn card_options_enforce_subject_scope_audit_and_credential_recheck() {
    let f = fixture().await;
    let authority = authority().await;
    verify_identity_security_schema(&f.pool, &authority, DEADLINE)
        .await
        .unwrap();

    let second_tenant = id();
    let disabled_tenant = id();
    let other_user = id();
    let other_identity = id();
    let other_credential = id();
    let other_login = format!("other-{}", Uuid::new_v4().simple());
    let other_password = Uuid::new_v4().to_string();
    let other_verifier = astral_identity::auth::hash_password(&other_password).unwrap();
    let other_card = id();
    let disabled_card = id();
    let future_card = id();
    let expired_card = id();
    let hidden_tenant_card = id();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    for (tenant, state) in [(second_tenant, "ACTIVE"), (disabled_tenant, "DISABLED")] {
        sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,?)")
            .bind(tenant.as_bytes().as_slice())
            .bind(state)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(other_user.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(other_identity.as_bytes().as_slice()).bind(other_user.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(other_credential.as_bytes().as_slice()).bind(other_user.as_bytes().as_slice())
        .bind(other_login.as_bytes()).bind(other_verifier.as_bytes()).execute(&mut *tx).await.unwrap();
    let mut expected = vec![UnifiedCardOption {
        user_card_id: f.identity.user_card_id,
        tenant_id: f.identity.tenant_id,
    }];
    for index in 0..34 {
        let card = id();
        let tenant = if index % 2 == 0 {
            f.identity.tenant_id
        } else {
            second_tenant
        };
        sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(card.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
            .bind(tenant.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        expected.push(UnifiedCardOption {
            user_card_id: card,
            tenant_id: tenant,
        });
    }
    for (card, user, tenant, state, from, until) in [
        (
            other_card,
            other_user,
            f.identity.tenant_id,
            "ACTIVE",
            None,
            None,
        ),
        (
            disabled_card,
            f.identity.user_id,
            f.identity.tenant_id,
            "DISABLED",
            None,
            None,
        ),
        (
            future_card,
            f.identity.user_id,
            f.identity.tenant_id,
            "ACTIVE",
            Some(now + 600),
            None,
        ),
        (
            expired_card,
            f.identity.user_id,
            f.identity.tenant_id,
            "ACTIVE",
            None,
            Some(now - 1),
        ),
        (
            hidden_tenant_card,
            f.identity.user_id,
            disabled_tenant,
            "ACTIVE",
            None,
            None,
        ),
    ] {
        sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation,valid_from,valid_until) VALUES (?,?,?,?,1,?,?)")
            .bind(card.as_bytes().as_slice()).bind(user.as_bytes().as_slice())
            .bind(tenant.as_bytes().as_slice()).bind(state).bind(from).bind(until)
            .execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    expected.sort_by_key(|card| card.user_card_id);

    let operation = id();
    let first = f
        .service
        .card_options(operation, &f.login, f.password.clone(), None)
        .await
        .unwrap();
    assert_eq!(first.cards, expected[..32]);
    assert_eq!(
        first.next_after_user_card_id,
        Some(expected[31].user_card_id)
    );
    let again = f
        .service
        .card_options(operation, &f.login, f.password.clone(), None)
        .await
        .unwrap();
    assert_eq!(again, first);
    let second = f
        .service
        .card_options(
            id(),
            &f.login,
            f.password.clone(),
            first.next_after_user_card_id,
        )
        .await
        .unwrap();
    assert_eq!(second.cards, expected[32..]);
    assert_eq!(second.next_after_user_card_id, None);
    assert!(matches!(
        f.service
            .card_options(
                operation,
                &f.login,
                f.password.clone(),
                first.next_after_user_card_id
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    assert!(matches!(
        f.service
            .card_options(operation, &other_login, other_password, None)
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    let concurrent_operation = id();
    let (one, two) = tokio::join!(
        f.service
            .card_options(concurrent_operation, &f.login, f.password.clone(), None),
        f.service
            .card_options(concurrent_operation, &f.login, f.password.clone(), None),
    );
    assert_eq!(one.unwrap(), first);
    assert_eq!(two.unwrap(), first);
    let concurrent_count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(concurrent_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(concurrent_count, 1);

    let options = (*f.pool.connect_options()).clone();
    let upstream =
        std::net::SocketAddr::new(options.get_host().parse().unwrap(), options.get_port());
    let (proxy, fault) =
        super::super::commit_fault_proxy::start_skipping_closed_connections(upstream, false, 1)
            .await
            .unwrap();
    let proxy_pool = sqlx::mysql::MySqlPoolOptions::new()
        .max_connections(1)
        .connect_lazy_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(proxy.port()),
        );
    let fault_service = UnifiedLoginService::new(
        proxy_pool,
        authority.clone(),
        &f.access_profile,
        &f.refresh_profile,
        DEADLINE,
    )
    .unwrap();
    let fault_operation = id();
    assert!(matches!(
        fault_service
            .card_options(fault_operation, &f.login, f.password.clone(), None)
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    assert!(tokio::time::timeout(Duration::from_secs(30), fault)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    let committed: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(fault_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(committed, 1);
    let recovered = f
        .service
        .card_options(fault_operation, &f.login, f.password.clone(), None)
        .await
        .unwrap();
    assert_eq!(recovered, first);

    let row = sqlx::query("SELECT input_bytes,output_bytes FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    let input: Vec<u8> = row.try_get("input_bytes").unwrap();
    let output: Vec<u8> = row.try_get("output_bytes").unwrap();
    assert_eq!(input, [1, 0]);
    assert_eq!(output.len(), 2 + 32 * 32);
    assert_eq!(&output[..2], &[1, 32]);
    assert!(!output
        .windows(f.password.len())
        .any(|part| part == f.password.as_bytes()));
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 1);

    let invalid_operation = id();
    assert!(matches!(
        f.service
            .card_options(invalid_operation, &f.login, "invalid".into(), None)
            .await,
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(invalid_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 0);
    sqlx::query("UPDATE unified_auth_credential SET mfa_required=1 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .card_options(id(), &f.login, f.password.clone(), None)
            .await,
        Err(UnifiedLoginError::MfaRequired)
    ));
    sqlx::query("UPDATE unified_auth_credential SET mfa_required=0 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();

    let failed_audit = id();
    sqlx::raw_sql("CREATE TRIGGER unified_idsec_test_fail BEFORE INSERT ON unified_auth_identity_security_audit FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='isolated audit failure'")
        .execute(&f.pool).await.unwrap();
    assert!(matches!(
        f.service
            .card_options(failed_audit, &f.login, f.password.clone(), None)
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::raw_sql("DROP TRIGGER unified_idsec_test_fail")
        .execute(&f.pool)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(failed_audit.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 0);
    sqlx::query(
        "UPDATE unified_auth_identity_security_audit SET output_digest=? WHERE operation_id=?",
    )
    .bind([7u8; 32].as_slice())
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert!(matches!(
        f.service
            .card_options(operation, &f.login, f.password.clone(), None)
            .await,
        Err(UnifiedLoginError::Conflict)
    ));

    assert_post_commit_recheck(
        &f,
        "unified_auth_credential",
        "UPDATE unified_auth_credential SET credential_state='DISABLED',generation=generation+1 WHERE credential_id=?",
        f.credential,
    ).await;
    sqlx::query("UPDATE unified_auth_credential SET credential_state='ACTIVE',generation=generation+1 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let revoked_card = expected[0].user_card_id;
    assert_post_commit_recheck(
        &f,
        "unified_auth_user_card",
        "UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?",
        revoked_card,
    )
    .await;
    sqlx::query("UPDATE unified_auth_user_card SET card_state='ACTIVE' WHERE user_card_id=?")
        .bind(revoked_card.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();

    // A locked, changed credential must be rechecked after password hashing.
    let mut writer = f.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT credential_id FROM unified_auth_credential WHERE credential_id=? FOR UPDATE",
    )
    .bind(f.credential.as_bytes().as_slice())
    .fetch_one(&mut *writer)
    .await
    .unwrap();
    let race_operation = id();
    let service = f.service.clone();
    let login = f.login.clone();
    let password = f.password.clone();
    let request = tokio::spawn(async move {
        service
            .card_options(race_operation, &login, password, None)
            .await
    });
    wait_for_lock(&f.pool, "unified_auth_credential").await;
    sqlx::query("UPDATE unified_auth_credential SET credential_state='DISABLED',generation=generation+1 WHERE credential_id=?")
        .bind(f.credential.as_bytes().as_slice()).execute(&mut *writer).await.unwrap();
    writer.commit().await.unwrap();
    assert!(matches!(
        request.await.unwrap(),
        Err(UnifiedLoginError::InvalidCredentials)
    ));
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=?")
        .bind(race_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 0);

    sqlx::query("ALTER TABLE unified_auth_identity_security_audit DROP CHECK ck_unified_identity_sec_output")
        .execute(&f.pool).await.unwrap();
    assert!(matches!(
        verify_identity_security_schema(&f.pool, &authority, DEADLINE).await,
        Err(IdentitySecuritySchemaError::Mismatch)
    ));
}
