//! Expired mappings cannot be restored with only update permission.

use super::*;
use astral_common::unified_gateway::{
    verify_unified_gateway_headers, ObservedGatewayRequest, UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY,
};
use astral_db::unified_sdk_mapping::{
    lock_sdk_mapping_scope, SdkMappingAdmission, SdkMappingAdmissionVerifier, SdkMappingRecord,
    SdkMappingState, SdkMappingTransition, SdkMappingValue,
};
use astral_db::unified_session_candidate::lock_access_session_candidate;
use ed25519_dalek::{Signer, SigningKey};

/// A signed, shape-valid before-image for isolation testing only; it is not a
/// production authorization or an example of an approved mapping write.
async fn seed_before_image(
    pool: &MySqlPool,
    fixture: &Fixture,
    context: &UnifiedGatewayContext,
    app: &str,
    valid_until: i64,
    now: i64,
) {
    let record = SdkMappingRecord {
        app_id: app.into(),
        generation: NonZeroU64::new(1).unwrap(),
        state: SdkMappingState::Active,
        valid_until,
        operation_id: id(),
        value: SdkMappingValue::Tenant {
            external_tenant_id: "external-tenant".into(),
            tenant_id: fixture.identity.tenant_id,
        },
    };
    let mut admission = SdkMappingAdmission {
        record: record.clone(),
        actor: fixture.identity,
        target_tenant_id: fixture.identity.tenant_id,
        scope_id: id(),
        database_fingerprint: authority().fingerprint(),
        scope_digest: [1; 32],
        request_digest: [2; 32],
        decisions_digest: [3; 32],
        issued_at: now - 21,
        recorded_at: now - 20,
        valid_until: now - 10,
    };
    let mut scope = b"astrallight/unified-sdk/mapping-locked-scope/1\0".to_vec();
    scope.extend_from_slice(admission.scope_id.as_bytes());
    scope.extend_from_slice(&admission.database_fingerprint);
    scope.extend_from_slice(&admission.request_digest);
    for value in [
        admission.actor.user_id,
        admission.actor.identity_card_id,
        admission.actor.user_card_id,
        admission.actor.tenant_id,
        context.session_id,
        context.token_id,
        context.family_id,
    ] {
        scope.extend_from_slice(value.as_bytes());
    }
    scope.extend_from_slice(&context.session_generation.get().to_be_bytes());
    scope.extend_from_slice(&context.session_epoch.get().to_be_bytes());
    scope.extend_from_slice(&(admission.issued_at * 1_000).to_be_bytes());
    scope.extend_from_slice(&record.key_digest().unwrap());
    scope.extend_from_slice(&record.digest().unwrap());
    scope.extend_from_slice(&0_u64.to_be_bytes());
    scope.push(1);
    scope.extend_from_slice(&0_u64.to_be_bytes());
    scope.extend_from_slice(&0_i64.to_be_bytes());
    scope.push(1);
    scope.extend_from_slice(fixture.identity.tenant_id.as_bytes());
    scope.extend_from_slice(&1_u64.to_be_bytes());
    scope.extend_from_slice(&[4; 32]);
    scope.push(0);
    admission.scope_digest = Sha256::digest(&scope).into();
    let signature = SigningKey::from_bytes(&[43; 32])
        .sign(&admission.signature_message().unwrap())
        .to_bytes();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes()).bind("TENANT")
        .bind(record.canonical_bytes().unwrap()).bind(record.digest().unwrap().as_slice())
        .bind(admission.actor.user_id.as_bytes().as_slice()).bind(admission.actor.identity_card_id.as_bytes().as_slice())
        .bind(admission.actor.user_card_id.as_bytes().as_slice()).bind(admission.actor.tenant_id.as_bytes().as_slice())
        .bind(admission.target_tenant_id.as_bytes().as_slice()).bind(admission.scope_id.as_bytes().as_slice())
        .bind(admission.database_fingerprint.as_slice()).bind(admission.scope_digest.as_slice())
        .bind(admission.request_digest.as_slice()).bind(admission.decisions_digest.as_slice())
        .bind(admission.issued_at).bind(admission.valid_until).bind(admission.recorded_at).bind(signature.as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_history (key_digest,generation,operation_id,record_digest,scope_bytes) VALUES (?,?,?,?,?)")
        .bind(record.key_digest().unwrap().as_slice()).bind(record.generation.get())
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.digest().unwrap().as_slice())
        .bind(scope).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,1,'ACTIVE',?,?)")
        .bind(app.as_bytes()).bind(b"external-tenant".as_slice())
        .bind(fixture.identity.tenant_id.as_bytes().as_slice()).bind(valid_until)
        .bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires a fresh run-owned MySQL 8 schema with mapping history"]
async fn expired_mapping_requires_create_and_crossing_expiry_rolls_back() {
    let pool = isolated_pool().await;
    let fixture = fixture_with_registered_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["update"],
        &["create", "update"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    seed_before_image(&pool, &fixture, &context, "expired_app", now - 5, now).await;
    seed_before_image(&pool, &fixture, &context, "live_app", now + 300, now).await;
    let router = owner(
        &pool,
        &fixture,
        context.issued_at_ms / 1_000,
        fixture.identity.tenant_id,
    )
    .await
    .router();

    let restore = id();
    let mut command = tenant_command(restore, 1, expiry - 5, "ACTIVE", fixture.identity.tenant_id);
    command["appId"] = "expired_app".into();
    let (status, body) = send(&pool, &router, &context, restore, command).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "expired mapping restore: {body}"
    );
    let denied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=? AND resource_type='sdk_tenant_mapping' AND action_code='create'")
        .bind(fixture.identity.tenant_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(denied, 1);
    let changed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(restore.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changed, 0);

    let update = id();
    let mut command = tenant_command(update, 1, expiry - 5, "ACTIVE", fixture.identity.tenant_id);
    command["appId"] = "live_app".into();
    let (status, body) = send(&pool, &router, &context, update, command).await;
    assert_eq!(status, StatusCode::CREATED, "live mapping update: {body}");

    // The engine's target validity must end at the previous mapping expiry,
    // even when the proposed replacement would remain valid for longer.
    let ttl_now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let old_until = ttl_now + 120;
    seed_before_image(&pool, &fixture, &context, "ttl_app", old_until, ttl_now).await;
    let ttl_operation = id();
    let mut command = tenant_command(
        ttl_operation,
        1,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    );
    command["appId"] = "ttl_app".into();
    let body = serde_json::to_vec(&command).unwrap();
    let mut ttl_context = context.clone();
    ttl_context.method = "POST".into();
    ttl_context.path_and_query = UNIFIED_SDK_MAPPING_CHANGE_PATH.into();
    ttl_context.operation_id = Some(ttl_operation);
    ttl_context.body_digest = unified_gateway_body_digest(&body);
    ttl_context.issued_at_ms = ttl_now * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &ttl_context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_MAPPING_CHANGE_PATH,
        body: &body,
        operation_id: Some(ttl_operation),
    };
    let gateway = verify_unified_gateway_headers(
        &[42; 32],
        &headers,
        &observed,
        ttl_now * 1_000,
        60_000,
        UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY,
    )
    .unwrap();
    let transition = SdkMappingTransition::new(
        SdkMappingRecord {
            app_id: "ttl_app".into(),
            generation: NonZeroU64::new(2).unwrap(),
            state: SdkMappingState::Active,
            valid_until: expiry - 5,
            operation_id: ttl_operation,
            value: SdkMappingValue::Tenant {
                external_tenant_id: "external-tenant".into(),
                tenant_id: fixture.identity.tenant_id,
            },
        },
        1,
    )
    .unwrap();
    let verifier = SdkMappingAdmissionVerifier::new(
        authority(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let mut session =
        lock_access_session_candidate(&mut tx, &authority(), &gateway, ttl_now, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut actor = session
        .lock_actor_policy_scope(&authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let scope = lock_sdk_mapping_scope(
        &mut actor,
        &authority(),
        &verifier,
        &gateway,
        fixture.identity.tenant_id,
        &transition,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(matches!(
        scope.targets(),
        [UnifiedTargetCandidate::TenantObject { valid_until: Some(value), .. }] if *value == old_until
    ));
    drop(scope);
    drop(actor);
    tx.rollback().await.unwrap();

    let boundary_now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    seed_before_image(
        &pool,
        &fixture,
        &context,
        "boundary_app",
        boundary_now + 14,
        boundary_now,
    )
    .await;
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_mapping_delay BEFORE INSERT ON unified_auth_sdk_mapping_change FOR EACH ROW DO SLEEP(16)")
        .execute(&pool).await.unwrap();
    let crossing = id();
    let mut command = tenant_command(
        crossing,
        1,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    );
    command["appId"] = "boundary_app".into();
    let task = tokio::spawn({
        let pool = pool.clone();
        let router = router.clone();
        let context = context.clone();
        async move { send(&pool, &router, &context, crossing, command).await }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(14);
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
            !task.is_finished() && std::time::Instant::now() < deadline,
            "update did not reach the injected delay before expiry"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (status, body) = task.await.unwrap();
    assert!(
        matches!(
            status,
            StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE
        ),
        "crossing expiry must roll back: {status} {body}"
    );
    let generation: u64 = sqlx::query_scalar("SELECT generation FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=?")
        .bind(b"boundary_app".as_slice()).bind(b"external-tenant".as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 1);
    let staged: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(crossing.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(staged, 0);
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_mapping_delay")
        .execute(&pool)
        .await
        .unwrap();

    // A Gateway signature that is valid at dispatch must not authorize a
    // mapping commit after its own lifetime expires while the DB is delayed.
    let gateway_now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    seed_before_image(
        &pool,
        &fixture,
        &context,
        "gateway_ttl_app",
        gateway_now + 300,
        gateway_now,
    )
    .await;
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_gateway_delay BEFORE INSERT ON unified_auth_sdk_mapping_change FOR EACH ROW DO SLEEP(14)")
        .execute(&pool).await.unwrap();
    let gateway_operation = id();
    let mut gateway_command = tenant_command(
        gateway_operation,
        1,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    );
    gateway_command["appId"] = "gateway_ttl_app".into();
    let body = serde_json::to_vec(&gateway_command).unwrap();
    let mut gateway_context = context.clone();
    gateway_context.method = "POST".into();
    gateway_context.path_and_query = UNIFIED_SDK_MAPPING_CHANGE_PATH.into();
    gateway_context.operation_id = Some(gateway_operation);
    gateway_context.body_digest = unified_gateway_body_digest(&body);
    gateway_context.issued_at_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        - 48_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &gateway_context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let task = tokio::spawn({
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap() }
    });
    let wait_until = std::time::Instant::now() + std::time::Duration::from_secs(12);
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
            "request did not reach the injected delay"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        task.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let generation: u64 = sqlx::query_scalar("SELECT generation FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=?")
        .bind(b"gateway_ttl_app".as_slice()).bind(b"external-tenant".as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 1);
    let records: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(gateway_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(records, 0);
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_gateway_delay")
        .execute(&pool)
        .await
        .unwrap();
}
