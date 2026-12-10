//! Operation identities bind all session writers, including recovery paths.

use super::*;
use astral_mq::unified_session_fence::SessionFenceContext;

#[tokio::test]
#[ignore = "requires explicitly guarded, migrated, run-owned MySQL 8 schema"]
async fn session_operation_ids_reject_cross_kind_and_incomplete_records() {
    let f = fixture().await;
    let login_operation = id();
    let issued = f
        .service
        .issue(
            login_operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id,
        )
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .refresh_session(
                login_operation,
                issued.refresh_token(),
                &test_fence_context(login_operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));

    // A source row without its operation identity must never be recreated.
    sqlx::query("DELETE FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(login_operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .issue(
                login_operation,
                &f.login,
                f.password.clone(),
                f.identity.user_card_id
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));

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
    let refresh_retry = f
        .service
        .refresh_session(
            refresh_operation,
            issued.refresh_token(),
            &test_fence_context(refresh_operation),
        )
        .await
        .unwrap();
    assert_eq!(refreshed.refresh_token(), refresh_retry.refresh_token());
    assert!(matches!(
        f.service
            .logout(
                refresh_operation,
                refreshed.refresh_token(),
                &test_fence_context(refresh_operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));

    let target = CandidateIdentity {
        user_card_id: id(),
        ..f.identity
    };
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target.user_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice())
        .bind(target.tenant_id.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let context =
        SessionFenceContext::new("test-region".into(), "operation-identity".into()).unwrap();
    assert!(matches!(
        f.service
            .switch_session(
                refresh_operation,
                refreshed.refresh_token(),
                target.user_card_id,
                target.tenant_id,
                &context
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    let switch_operation = id();
    let switched = f
        .service
        .switch_session(
            switch_operation,
            refreshed.refresh_token(),
            target.user_card_id,
            target.tenant_id,
            &context,
        )
        .await
        .unwrap();
    let switch_retry = f
        .service
        .switch_session(
            switch_operation,
            refreshed.refresh_token(),
            target.user_card_id,
            target.tenant_id,
            &context,
        )
        .await
        .unwrap();
    assert_eq!(switched.refresh_token(), switch_retry.refresh_token());
    assert!(matches!(
        f.service
            .logout(
                switch_operation,
                switched.refresh_token(),
                &test_fence_context(switch_operation)
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));

    // A key without the source is unknown, and cannot revoke the live session.
    let orphan = id();
    sqlx::query("INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) VALUES (?,'LOGOUT',?,CAST(UNIX_TIMESTAMP() AS SIGNED))")
        .bind(orphan.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert!(matches!(
        f.service
            .logout(
                orphan,
                switched.refresh_token(),
                &test_fence_context(orphan)
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    let logout_operation = id();
    f.service
        .logout(
            logout_operation,
            switched.refresh_token(),
            &test_fence_context(logout_operation),
        )
        .await
        .unwrap();
    f.service
        .logout(
            logout_operation,
            switched.refresh_token(),
            &test_fence_context(logout_operation),
        )
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, migrated, run-owned MySQL 8 schema"]
async fn concurrent_session_operation_identity_has_one_cross_user_winner() {
    let left = fixture().await;
    let right = fixture().await;
    let operation = id();
    let (a, b) = tokio::join!(
        left.service.issue(
            operation,
            &left.login,
            left.password.clone(),
            left.identity.user_card_id
        ),
        right.service.issue(
            operation,
            &right.login,
            right.password.clone(),
            right.identity.user_card_id
        ),
    );
    let loser = match (a, b) {
        (Ok(_), Err(UnifiedLoginError::Conflict | UnifiedLoginError::Unknown)) => &right,
        (Err(UnifiedLoginError::Conflict | UnifiedLoginError::Unknown), Ok(_)) => &left,
        _ => panic!("exactly one user must own the operation"),
    };
    assert!(matches!(
        loser
            .service
            .issue(
                operation,
                &loser.login,
                loser.password.clone(),
                loser.identity.user_card_id
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_issue WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .fetch_one(&left.pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, migrated, run-owned MySQL 8 schema"]
async fn concurrent_different_session_kinds_share_one_operation_identity() {
    let f = fixture().await;
    let original = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let operation = id();
    let context = test_fence_context(operation);
    let (login, refresh) = tokio::join!(
        f.service.issue(
            operation,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id
        ),
        f.service
            .refresh_session(operation, original.refresh_token(), &context),
    );
    assert_ne!(login.is_ok(), refresh.is_ok(), "only one kind may succeed");
    let rows: (i64, i64) = sqlx::query_as("SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_session_issue WHERE operation_id=?) AS SIGNED),CAST(EXISTS(SELECT 1 FROM unified_auth_session_refresh WHERE operation_id=?) AS SIGNED)")
        .bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice())
        .fetch_one(&f.pool).await.unwrap();
    match rows {
        (1, 0) => {
            assert!(login.is_ok());
            assert!(matches!(
                f.service
                    .refresh_session(
                        operation,
                        original.refresh_token(),
                        &test_fence_context(operation)
                    )
                    .await,
                Err(UnifiedLoginError::Conflict)
            ));
        }
        (0, 1) => {
            assert!(refresh.is_ok());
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
        _ => panic!("exactly one durable source kind must exist"),
    }
}

async fn service_with_lost_commit(
    f: &Fixture,
) -> (
    UnifiedLoginService,
    tokio::task::JoinHandle<std::io::Result<bool>>,
) {
    let options = (*f.pool.connect_options()).clone();
    let upstream =
        std::net::SocketAddr::new(options.get_host().parse().unwrap(), options.get_port());
    let (proxy, fault) = super::super::commit_fault_proxy::start(upstream, false)
        .await
        .unwrap();
    let pool = sqlx::mysql::MySqlPoolOptions::new()
        .max_connections(1)
        .connect_lazy_with(options.host("127.0.0.1").port(proxy.port()));
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let service = UnifiedLoginService::new(
        pool,
        authority,
        &f.access_profile,
        &f.refresh_profile,
        DEADLINE,
    )
    .unwrap();
    (service, fault)
}

#[tokio::test]
#[ignore = "requires explicitly guarded, migrated, run-owned MySQL 8 schema"]
async fn refresh_and_logout_reconcile_lost_commit_with_original_operation() {
    let f = fixture().await;
    let original = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let refresh_operation = id();
    let (fault_service, fault) = service_with_lost_commit(&f).await;
    assert!(matches!(
        fault_service
            .refresh_session(
                refresh_operation,
                original.refresh_token(),
                &test_fence_context(refresh_operation)
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    assert!(fault.await.unwrap().unwrap());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_operation_key k JOIN unified_auth_session_refresh r ON r.operation_id=k.operation_id AND r.user_id=k.user_id WHERE k.operation_id=? AND k.operation_kind='REFRESH'")
        .bind(refresh_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 1);
    let recovered = f
        .service
        .refresh_session(
            refresh_operation,
            original.refresh_token(),
            &test_fence_context(refresh_operation),
        )
        .await
        .unwrap();
    let repeated = f
        .service
        .refresh_session(
            refresh_operation,
            original.refresh_token(),
            &test_fence_context(refresh_operation),
        )
        .await
        .unwrap();
    assert_eq!(recovered.access_token(), repeated.access_token());
    assert_eq!(recovered.refresh_token(), repeated.refresh_token());

    let logout_operation = id();
    let (fault_service, fault) = service_with_lost_commit(&f).await;
    assert!(matches!(
        fault_service
            .logout(
                logout_operation,
                recovered.refresh_token(),
                &test_fence_context(logout_operation)
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    assert!(fault.await.unwrap().unwrap());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_operation_key k JOIN unified_auth_session_logout l ON l.operation_id=k.operation_id AND l.user_id=k.user_id WHERE k.operation_id=? AND k.operation_kind='LOGOUT'")
        .bind(logout_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(count, 1);
    f.service
        .logout(
            logout_operation,
            recovered.refresh_token(),
            &test_fence_context(logout_operation),
        )
        .await
        .unwrap();
}
