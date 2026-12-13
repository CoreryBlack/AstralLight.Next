//! Credential revocation recovery after the writer committed but lost its reply.
use super::*;

async fn receipt_counts(pool: &MySqlPool, operation: AuthorizationId) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_intent WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_outbox WHERE message_id=?)",
    )
    .bind(operation.as_bytes().as_slice())
    .bind(operation.as_bytes().as_slice())
    .bind(operation.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires a fresh disposable MySQL 8 schema with credential fence migration and TRIGGER privilege"]
async fn failed_intent_or_outbox_insert_rolls_back_the_whole_revocation() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let verified = UnifiedRefreshVerifier::new(&f.refresh_profile)
        .unwrap()
        .verify(issued.refresh_token())
        .unwrap();
    let session = verified.claims().session_id;
    let token = verified.claims().token_id;
    for (create, drop_trigger) in [
        (
            "CREATE TRIGGER unified_test_intent_failure BEFORE INSERT ON unified_auth_credential_fence_intent FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected intent failure'",
            "DROP TRIGGER unified_test_intent_failure",
        ),
        (
            "CREATE TRIGGER unified_test_outbox_failure BEFORE INSERT ON unified_auth_credential_fence_outbox FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected outbox failure'",
            "DROP TRIGGER unified_test_outbox_failure",
        ),
    ] {
        sqlx::raw_sql(create).execute(&f.pool).await.unwrap();
        let operation = id();
        let result = f
            .service
            .revoke_credential(
                operation,
                issued.refresh_token(),
                &test_fence_context(operation),
            )
            .await;
        // Remove the fault before making assertions; a process interruption is
        // handled by discarding the entire isolated MySQL instance.
        sqlx::raw_sql(drop_trigger).execute(&f.pool).await.unwrap();
        assert!(matches!(result, Err(UnifiedLoginError::Unknown)));
        assert_eq!(receipt_counts(&f.pool, operation).await, (0, 0, 0));
        let key_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_session_operation_key WHERE operation_id=?",
        )
        .bind(operation.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(key_count, 0);
        let state: (Vec<u8>, u64, Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT c.credential_state,c.generation,s.session_state,t.token_state FROM unified_auth_credential c JOIN unified_auth_session s ON s.credential_id=c.credential_id JOIN unified_auth_refresh_token t ON t.session_id=s.session_id AND t.family_id=s.family_id WHERE c.credential_id=? AND s.session_id=? AND t.token_id=?")
            .bind(f.credential.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(token.as_bytes().as_slice())
            .fetch_one(&f.pool).await.unwrap();
        assert_eq!(
            state,
            (
                b"ACTIVE".to_vec(),
                1,
                b"ACTIVE".to_vec(),
                b"ACTIVE".to_vec()
            )
        );
    }
}

#[tokio::test]
#[ignore = "requires a fresh disposable MySQL 8 schema with credential fence migration"]
async fn concurrent_sessions_cannot_commit_two_credential_revocations() {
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
    let first_op = id();
    let second_op = id();
    let first_context = test_fence_context(first_op);
    let second_context = test_fence_context(second_op);
    let (a, b) = tokio::join!(
        f.service
            .revoke_credential(first_op, first.refresh_token(), &first_context),
        f.service
            .revoke_credential(second_op, second.refresh_token(), &second_context),
    );
    let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT operation_id FROM unified_auth_credential_revocation WHERE credential_id=? ORDER BY operation_id")
        .bind(f.credential.as_bytes().as_slice()).fetch_all(&f.pool).await.unwrap();
    assert_eq!(
        rows.len(),
        1,
        "the isolated writer must commit exactly one winner"
    );
    let (winner, loser, winner_refresh) = if rows[0].as_slice() == first_op.as_bytes() {
        assert!(b.is_err());
        (first_op, second_op, first.refresh_token())
    } else {
        assert_eq!(rows[0].as_slice(), second_op.as_bytes());
        assert!(a.is_err());
        (second_op, first_op, second.refresh_token())
    };
    assert_eq!(receipt_counts(&f.pool, winner).await, (1, 1, 1));
    assert_eq!(receipt_counts(&f.pool, loser).await, (0, 0, 0));
    f.service
        .reconcile_credential_revocation(winner, winner_refresh)
        .await
        .unwrap();
    let active: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM unified_auth_session WHERE credential_id=? AND session_state='ACTIVE'), (SELECT COUNT(*) FROM unified_auth_access_token t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id WHERE s.credential_id=? AND t.token_state='ACTIVE'), (SELECT COUNT(*) FROM unified_auth_refresh_token t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id WHERE s.credential_id=? AND t.token_state='ACTIVE')")
        .bind(f.credential.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice())
        .fetch_one(&f.pool).await.unwrap();
    assert_eq!(active, (0, 0, 0));
}

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with credential fence migration"]
async fn lost_credential_commit_reply_reconciles_exact_intent_without_replay() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let options = (*f.pool.connect_options()).clone();
    let host = options.get_host();
    let upstream_ip = match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        Err(_) if host == "localhost" => std::net::Ipv4Addr::LOCALHOST.into(),
        _ => panic!("the isolated writer must use a loopback host"),
    };
    let upstream = std::net::SocketAddr::new(upstream_ip, options.get_port());
    // The first connection performs the read-only existing-operation lookup.
    let (address, mut proxy) =
        super::super::commit_fault_proxy::start_skipping_closed_connections(upstream, false, 1)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect_lazy_with(
            options
                .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                .port(address.port()),
        );
    let service = UnifiedLoginService::new(
        proxy_pool.clone(),
        test_authority(),
        &f.access_profile,
        &f.refresh_profile,
        DEADLINE,
    )
    .unwrap();
    let operation = id();
    let attempt = service
        .revoke_credential(
            operation,
            issued.refresh_token(),
            &test_fence_context(operation),
        )
        .await;
    let observed = match tokio::time::timeout(DEADLINE, &mut proxy).await {
        Ok(result) => result.unwrap().unwrap(),
        Err(_) => {
            proxy.abort();
            let _ = proxy.await;
            panic!("fault proxy did not observe a COMMIT response");
        }
    };
    proxy_pool.close().await;
    assert!(matches!(attempt, Err(UnifiedLoginError::Unknown)));
    assert!(
        observed,
        "the dropped response must follow a successful COMMIT"
    );

    assert_eq!(receipt_counts(&f.pool, operation).await, (1, 1, 1));
    f.service
        .reconcile_credential_revocation(operation, issued.refresh_token())
        .await
        .unwrap();
    assert_eq!(receipt_counts(&f.pool, operation).await, (1, 1, 1));

    let original: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_sha256 FROM unified_auth_credential_fence_intent WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_credential_fence_intent SET wire_sha256=? WHERE operation_id=?",
    )
    .bind([9u8; 32].as_slice())
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert!(matches!(
        f.service
            .reconcile_credential_revocation(operation, issued.refresh_token())
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query(
        "UPDATE unified_auth_credential_fence_intent SET wire_sha256=? WHERE operation_id=?",
    )
    .bind(original)
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    f.service
        .reconcile_credential_revocation(operation, issued.refresh_token())
        .await
        .unwrap();
    assert_eq!(receipt_counts(&f.pool, operation).await, (1, 1, 1));
}
