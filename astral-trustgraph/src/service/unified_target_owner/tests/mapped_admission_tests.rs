use super::*;

use std::{env, net::IpAddr, str::FromStr};

use astral_db::{
    unified_sdk_mapping::{
        SdkMappingAdmission, SdkMappingRecord, SdkMappingState, SdkMappingStore, SdkMappingValue,
    },
    unified_sdk_replay::UnifiedSdkReplayStore,
    UnifiedDatabaseAuthority,
};
use astral_sdk_contracts::{SignedUnifiedWriteBundle, UnifiedWriteContext, UnifiedWriteIntent};
use ed25519_dalek::Signer;
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    Connection, MySqlPool,
};
use uuid::Uuid;

async fn isolated_pool() -> (MySqlPool, UnifiedDatabaseAuthority) {
    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let server = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!((8..=64).contains(&run.len()));
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    assert!(
        options.get_host() == "localhost"
            || options
                .get_host()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(25))
        .connect_with(options)
        .await
        .unwrap();
    crate::fresh_schema::verify(&pool, &server, &run).await;
    let authority = UnifiedDatabaseAuthority::new(server.parse().unwrap(), database).unwrap();
    (pool, authority)
}

/// This fixture creates signed synthetic facts; it is not a management API or
/// evidence of a real PolicyEngine-authorized change.
async fn seed_mapping(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    key: &SigningKey,
    value: SdkMappingValue,
) {
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let record = SdkMappingRecord {
        app_id: "sample_app".into(),
        generation: NonZeroU64::new(1).unwrap(),
        state: SdkMappingState::Active,
        valid_until: now + 300,
        operation_id: Uuid::new_v4().to_string().parse().unwrap(),
        value,
    };
    let material = SdkMappingAdmission {
        record: record.clone(),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        scope_id: id(20),
        database_fingerprint: authority.fingerprint(),
        scope_digest: [21; 32],
        request_digest: [22; 32],
        decisions_digest: [23; 32],
        issued_at: now - 1,
        valid_until: now + 60,
        recorded_at: now,
    };
    let signature = key.sign(&material.signature_message().unwrap()).to_bytes();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes()).bind(record.value.kind().as_str())
        .bind(record.canonical_bytes().unwrap()).bind(record.digest().unwrap().as_slice())
        .bind(material.actor.user_id.as_bytes().as_slice()).bind(material.actor.identity_card_id.as_bytes().as_slice())
        .bind(material.actor.user_card_id.as_bytes().as_slice()).bind(material.actor.tenant_id.as_bytes().as_slice())
        .bind(material.target_tenant_id.as_bytes().as_slice()).bind(material.scope_id.as_bytes().as_slice())
        .bind(material.database_fingerprint.as_slice()).bind(material.scope_digest.as_slice()).bind(material.request_digest.as_slice())
        .bind(material.decisions_digest.as_slice()).bind(material.issued_at).bind(material.valid_until).bind(material.recorded_at)
        .bind(signature.as_slice()).execute(&mut *tx).await.unwrap();
    match &record.value {
        SdkMappingValue::Application {
            registration_digest,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_application (app_id,registration_digest,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(registration_digest.as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Subject {
            scope_tenant_id,
            issuer,
            subject,
            user_id,
            identity_card_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_subject (app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(scope_tenant_id.as_bytes().as_slice()).bind(issuer.as_bytes()).bind(subject.as_bytes())
                .bind(user_id.as_bytes().as_slice()).bind(identity_card_id.as_bytes().as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
        SdkMappingValue::Tenant {
            external_tenant_id,
            tenant_id,
        } => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(external_tenant_id.as_bytes()).bind(tenant_id.as_bytes().as_slice()).bind(record.generation.get())
                .bind(record.state.as_str()).bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        }
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn isolated_mapped_admission_claims_then_reads_authority_before_owner() {
    let (pool, authority) = isolated_pool().await;
    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let mapping_signer = SigningKey::from_bytes(&random());
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(Resolver {
        changed: Arc::new(AtomicBool::new(false)),
        calls: calls.clone(),
        nonces: Arc::new(Mutex::new(Vec::new())),
    });
    let router = Arc::new(
        UnifiedTargetOwner::new(
            UnifiedTargetOwnerConfig {
                manifest: manifest(),
                platform_key_id: "platform_key".into(),
                platform_key: platform.verifying_key(),
                owner_key_id: "owner_key".into(),
                owner_key: owner.clone(),
                max_in_flight: 4,
                lookup_timeout: Duration::from_secs(1),
            },
            resolver,
        )
        .unwrap(),
    )
    .router();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client =
        UnifiedTargetOwnerClient::new(config(endpoint.clone(), &app, &platform, &owner)).unwrap();
    let registration = client.registration_digest();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(id(1).as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(id(2).as_bytes().as_slice()).bind(id(1).as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,NULL,'ACTIVE')")
        .bind(id(4).as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1)")
        .execute(&pool)
        .await
        .unwrap();
    for value in [
        SdkMappingValue::Application {
            registration_digest: registration,
        },
        SdkMappingValue::Subject {
            scope_tenant_id: id(4),
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: id(1),
            identity_card_id: id(2),
        },
        SdkMappingValue::Tenant {
            external_tenant_id: "tenant-a".into(),
            tenant_id: id(4),
        },
    ] {
        seed_mapping(&pool, &authority, &mapping_signer, value).await;
    }
    let replay_with_shared_key =
        UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
            .await
            .unwrap();
    let mappings_with_shared_key = SdkMappingStore::open(
        &pool,
        &authority,
        app.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let client_with_shared_key =
        UnifiedTargetOwnerClient::new(config(endpoint.clone(), &app, &platform, &owner)).unwrap();
    let invalid = UnifiedSdkAdmission::new(
        client_with_shared_key,
        replay_with_shared_key,
        random::<32>().to_vec(),
        30_000,
    )
    .unwrap();
    assert!(matches!(
        UnifiedSdkMappedAdmission::new(invalid, mappings_with_shared_key),
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    for shared_seed in [app.to_bytes(), owner.to_bytes(), platform.to_bytes()] {
        let candidate =
            UnifiedTargetOwnerClient::new(config(endpoint.clone(), &app, &platform, &owner))
                .unwrap();
        let replay = UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
            .await
            .unwrap();
        assert!(matches!(
            UnifiedSdkAdmission::new(candidate, replay, shared_seed.to_vec(), 30_000),
            Err(UnifiedSdkAdmissionError::Invalid)
        ));
    }
    let shared_seed = random::<32>();
    let shared_signer = SigningKey::from_bytes(&shared_seed);
    let candidate =
        UnifiedTargetOwnerClient::new(config(endpoint, &app, &platform, &owner)).unwrap();
    let replay = UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
        .await
        .unwrap();
    let mappings = SdkMappingStore::open(
        &pool,
        &authority,
        shared_signer.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let candidate =
        UnifiedSdkAdmission::new(candidate, replay, shared_seed.to_vec(), 30_000).unwrap();
    assert!(matches!(
        UnifiedSdkMappedAdmission::new(candidate, mappings),
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    let replay = UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
        .await
        .unwrap();
    let mappings = SdkMappingStore::open(
        &pool,
        &authority,
        mapping_signer.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let secret = random::<32>();
    let inner = UnifiedSdkAdmission::new(client, replay, secret.to_vec(), 30_000).unwrap();
    let admission = UnifiedSdkMappedAdmission::new(inner, mappings).unwrap();
    let mut bare_write = request();
    bare_write.method = "POST".into();
    bare_write.action = "create".into();
    let signed = SignedUnifiedAuthorizationRequest::sign(&app, bare_write).unwrap();
    let bare_body = serde_json::to_vec(&signed).unwrap();
    let bare_gateway = self::gateway(&bare_body);
    let bare_headers = encode_unified_gateway_headers(&secret, bare_gateway.context()).unwrap();
    let bare_actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &bare_body,
        operation_id: None,
    };
    assert!(matches!(
        admission
            .begin_read_execution(&bare_headers, &bare_actual)
            .await,
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_sdk_replay_claim WHERE app_id=?")
            .bind(b"sample_app".as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let signed =
        astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(&app, request()).unwrap();
    let body = serde_json::to_vec(&signed).unwrap();
    let gateway = self::gateway(&body);
    let headers = encode_unified_gateway_headers(&secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let candidate = admission
        .begin_read_execution(&headers, &actual)
        .await
        .unwrap();
    assert_eq!(candidate.bound().kind(), UnifiedRequestKind::Read);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        admission.begin_read_execution(&headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .unwrap();
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .unwrap();
    admission
        .recheck_mappings_in_transaction(&candidate, &mut tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let mut write_request = request();
    write_request.method = "POST".into();
    write_request.action = "create".into();
    let bundle = SignedUnifiedWriteBundle::sign(
        &app,
        UnifiedWriteIntent::from_actual(write_request.clone(), b"write-one", b"etag:7").unwrap(),
    )
    .unwrap();
    let write_body = serde_json::to_vec(
        &astral_sdk_contracts::UnifiedSdkWriteExecution::new(
            bundle.clone(),
            b"write-one",
            b"etag:7",
        )
        .unwrap(),
    )
    .unwrap();
    let write_gateway = self::gateway(&write_body);
    let write_headers = encode_unified_gateway_headers(&secret, write_gateway.context()).unwrap();
    let write_actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_WRITE_EXECUTION_PATH,
        body: &write_body,
        operation_id: None,
    };
    let (write, actual_body, actual_metadata) = admission
        .begin_write_execution(&write_headers, &write_actual)
        .await
        .unwrap();
    assert_eq!(actual_body, b"write-one");
    assert_eq!(actual_metadata, b"etag:7");
    assert_eq!(write.request().bound().kind(), UnifiedRequestKind::Mutation);
    assert_eq!(write.bundle(), &bundle);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let write_bound_request = &bundle.authorization.request;
    let owner_facts = facts();
    let context = || UnifiedWriteContext {
        app_id: "sample_app",
        subject: &write_bound_request.subject,
        session_token_id: &write_bound_request.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action: "create",
        operation_id: &write_bound_request.operation_id,
        facts: &owner_facts,
    };
    let local = admission
        .verify_local_write(&write, context(), b"write-one", b"etag:7")
        .unwrap();
    assert_eq!(local.body(), b"write-one");
    assert_eq!(local.metadata(), b"etag:7");
    local.recheck().unwrap();
    assert!(matches!(
        admission.verify_local_write(&write, context(), b"write-two", b"etag:7"),
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    assert!(matches!(
        admission.verify_local_write(&write, context(), b"write-one", b"etag:8"),
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    let mut changed_facts = owner_facts.clone();
    changed_facts.revision += 1;
    let wrong_context = UnifiedWriteContext {
        facts: &changed_facts,
        ..context()
    };
    assert!(matches!(
        admission.verify_local_write(&write, wrong_context, b"write-one", b"etag:7"),
        Err(UnifiedSdkAdmissionError::Invalid)
    ));
    let write = admission.recheck_write(write).await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .unwrap();
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .unwrap();
    admission
        .recheck_mappings_in_transaction(write.request(), &mut tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(matches!(
        admission
            .begin_write_execution(&write_headers, &write_actual)
            .await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    let different = SignedUnifiedWriteBundle::sign(
        &app,
        UnifiedWriteIntent::from_actual(write_request, b"write-two", b"etag:7").unwrap(),
    )
    .unwrap();
    let different_body = serde_json::to_vec(
        &astral_sdk_contracts::UnifiedSdkWriteExecution::new(
            different.clone(),
            b"write-two",
            b"etag:7",
        )
        .unwrap(),
    )
    .unwrap();
    let different_gateway = self::gateway(&different_body);
    let different_headers =
        encode_unified_gateway_headers(&secret, different_gateway.context()).unwrap();
    let different_actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_WRITE_EXECUTION_PATH,
        body: &different_body,
        operation_id: None,
    };
    assert!(matches!(
        admission
            .begin_write_execution(&different_headers, &different_actual)
            .await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET generation=2 WHERE app_id=?")
        .bind(b"sample_app".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        admission
            .recheck_mappings_in_transaction(&candidate, &mut tx)
            .await,
        Err(UnifiedSdkAdmissionError::Unavailable)
    ));
    tx.rollback().await.unwrap();
    let signed =
        astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(&app, request()).unwrap();
    let body = serde_json::to_vec(&signed).unwrap();
    let gateway = self::gateway(&body);
    let headers = encode_unified_gateway_headers(&secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    assert!(matches!(
        admission.begin_read_execution(&headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Unavailable)
    ));
    assert!(matches!(
        admission.begin_read_execution(&headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
