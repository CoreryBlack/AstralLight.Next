use std::{
    future::Future,
    num::NonZeroU64,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, sign_unified_gateway_context, unified_gateway_body_digest,
    verify_unified_gateway_context, ObservedGatewayRequest, UnifiedGatewayContext,
};
use astral_sdk_axum::{
    ResolvedUnifiedTarget, UnifiedTargetLookupError, UnifiedTargetOwner, UnifiedTargetOwnerConfig,
    UnifiedTargetResolver,
};
use astral_sdk_contracts::{
    ExternalSubject, ManifestRoute, ResourceOperation, ResourceResolver,
    UnifiedAuthorizationRequest, UnifiedResourceFacts, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::{unified_rules::TenantRelation, UnifiedRequestKind};
use tokio::net::TcpListener;

use super::*;

mod mapped_admission_tests;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn mapping() -> UnifiedSdkMappedTarget {
    UnifiedSdkMappedTarget {
        subject_user: id(1),
        subject_identity_card: id(2),
        tenant: id(4),
        owner: None,
        relation: TenantRelation::Unknown,
        mapping_digest: random(),
        valid_until: (now_ms().unwrap() / 1_000 + 30) as i64,
    }
}

fn gateway(body: &[u8]) -> VerifiedUnifiedGatewayContext {
    let path =
        if serde_json::from_slice::<astral_sdk_contracts::UnifiedSdkWriteExecution>(body).is_ok() {
            UNIFIED_SDK_WRITE_EXECUTION_PATH
        } else {
            UNIFIED_SDK_READ_EXECUTION_PATH
        };
    let now = now_ms().unwrap();
    let context = UnifiedGatewayContext {
        identity: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        session_id: id(5),
        session_generation: NonZeroU64::new(6).unwrap(),
        session_epoch: NonZeroU64::new(7).unwrap(),
        token_id: id(8),
        family_id: id(9),
        token_expires_at: (now / 1_000 + 60) as i64,
        token_digest: random(),
        audience: "trustgraph".into(),
        method: "POST".into(),
        path_and_query: path.into(),
        body_digest: unified_gateway_body_digest(body),
        operation_id: None,
        issued_at_ms: now as i64,
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: path,
        body,
        operation_id: None,
    };
    let secret = random::<32>();
    let signature = sign_unified_gateway_context(&secret, &context).unwrap();
    verify_unified_gateway_context(
        &secret,
        context,
        &signature,
        &actual,
        now as i64,
        30_000,
        astral_sdk_contracts::MAX_REQUEST_BODY_BYTES,
    )
    .unwrap()
}

fn manifest() -> ApplicationManifest {
    ApplicationManifest {
        app_id: "sample_app".into(),
        revision: "manifest-1".into(),
        routes: [("GET", "read"), ("POST", "create")]
            .into_iter()
            .map(|(method, action)| ManifestRoute {
                method: method.into(),
                path: "/items/{id}".into(),
                resource_type: "item".into(),
                action: action.into(),
                operation: ResourceOperation::Object,
                resolver: ResourceResolver::Object {
                    target_id_path: "/{id}".into(),
                },
            })
            .collect(),
    }
}

fn facts() -> UnifiedResourceFacts {
    UnifiedResourceFacts {
        resource_type: "item".into(),
        target_id: "7".into(),
        external_tenant_id: "tenant-a".into(),
        owner: None,
        revision: 7,
        operation: ResourceOperation::Object,
    }
}

fn request() -> UnifiedAuthorizationRequest {
    let manifest = manifest();
    UnifiedAuthorizationRequest {
        schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
        app_id: manifest.app_id.clone(),
        key_id: "app_key".into(),
        manifest_digest: manifest.digest().unwrap(),
        manifest_revision: manifest.revision,
        request_id: "req-1".into(),
        nonce: URL_SAFE_NO_PAD.encode(random::<16>()),
        timestamp_ms: now_ms().unwrap(),
        session_token_id: id(8).to_string(),
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        },
        method: "GET".into(),
        path: "/items/7".into(),
        action: "read".into(),
        operation_id: "op-1".into(),
        facts: facts(),
    }
}

struct Resolver {
    changed: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    nonces: Arc<Mutex<Vec<String>>>,
}

impl UnifiedTargetResolver for Resolver {
    fn resolve<'a>(
        &'a self,
        challenge: &'a UnifiedTargetChallenge,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ResolvedUnifiedTarget, UnifiedTargetLookupError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.nonces.lock().unwrap().push(challenge.nonce.clone());
            let mut facts = facts();
            if self.changed.load(Ordering::SeqCst) {
                facts.revision += 1;
            }
            Ok(ResolvedUnifiedTarget {
                facts,
                observed_at_ms: now_ms().unwrap(),
                expires_at_ms: challenge.expires_at_ms,
            })
        })
    }
}

fn config(
    endpoint: Url,
    app: &SigningKey,
    platform: &SigningKey,
    owner: &SigningKey,
) -> UnifiedTargetOwnerClientConfig {
    UnifiedTargetOwnerClientConfig {
        manifest: manifest(),
        app_key_id: "app_key".into(),
        app_key: app.verifying_key(),
        platform_key_id: "platform_key".into(),
        platform_key: platform.clone(),
        owner_key_id: "owner_key".into(),
        owner_key: owner.verifying_key(),
        endpoint,
        timeout: Duration::from_secs(2),
        allow_insecure_loopback: true,
    }
}

#[tokio::test]
async fn owner_https_ignores_process_proxy() {
    const CHILD: &str = "ASTRAL_OWNER_PROXY_TEST_CHILD";
    const TARGET_PORT: &str = "ASTRAL_OWNER_PROXY_TEST_TARGET_PORT";
    if std::env::var_os(CHILD).is_some() {
        let port: u16 = std::env::var(TARGET_PORT).unwrap().parse().unwrap();
        let app = SigningKey::from_bytes(&random());
        let platform = SigningKey::from_bytes(&random());
        let owner = SigningKey::from_bytes(&random());
        // A hostname intentionally avoids the old literal-IP loopback exception.
        let endpoint = Url::parse(&format!("https://localhost:{port}/")).unwrap();
        let client =
            UnifiedTargetOwnerClient::new(config(endpoint, &app, &platform, &owner)).unwrap();
        let signed = SignedUnifiedAuthorizationRequest::sign(&app, request()).unwrap();
        // The local listener closes before TLS finishes; the transport must fail.
        assert!(client.observe(&signed).await.is_err());
        return;
    }

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let test_name = format!(
        "{}::owner_https_ignores_process_proxy",
        module_path!().split_once("::").unwrap().1
    );
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test_name, "--nocapture"])
        .env(CHILD, "1")
        .env(TARGET_PORT, target.local_addr().unwrap().port().to_string())
        .env("HTTPS_PROXY", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .spawn()
        .unwrap();
    let direct = tokio::time::timeout(Duration::from_secs(5), target.accept()).await;
    if let Ok(Ok((connection, _))) = direct {
        drop(connection);
    } else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("owner request did not connect directly to the target");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), proxy.accept())
            .await
            .is_err()
    );
    assert!(child.wait().unwrap().success());
}

#[tokio::test]
async fn owner_registration_digest_binds_every_deployment_identity_pin() {
    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let endpoint = Url::parse("https://owner.example/").unwrap();
    let make = || config(endpoint.clone(), &app, &platform, &owner);
    let expected = UnifiedTargetOwnerClient::new(make())
        .unwrap()
        .registration_digest();
    assert_ne!(expected, [0; 32]);
    assert_eq!(
        expected,
        UnifiedTargetOwnerClient::new(make())
            .unwrap()
            .registration_digest()
    );
    for field in 0..10 {
        let mut changed = make();
        match field {
            0 => changed.manifest.app_id = "other_app".into(),
            1 => changed.manifest.revision = "revision-2".into(),
            2 => changed.manifest.routes[0].action = "write".into(),
            3 => changed.app_key_id = "new_app_key".into(),
            4 => changed.app_key = SigningKey::from_bytes(&random()).verifying_key(),
            5 => changed.platform_key_id = "new_platform_key".into(),
            6 => changed.platform_key = SigningKey::from_bytes(&random()),
            7 => changed.owner_key_id = "new_owner_key".into(),
            8 => changed.owner_key = SigningKey::from_bytes(&random()).verifying_key(),
            9 => changed.endpoint = Url::parse("https://other.example/").unwrap(),
            _ => unreachable!(),
        }
        assert_ne!(
            expected,
            UnifiedTargetOwnerClient::new(changed)
                .unwrap()
                .registration_digest(),
            "registration pin {field} was not bound"
        );
    }
}

#[tokio::test]
async fn platform_owner_client_performs_fresh_authenticated_round_trips() {
    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let changed = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let nonces = Arc::new(Mutex::new(Vec::new()));
    let resolver = Arc::new(Resolver {
        changed: changed.clone(),
        calls: calls.clone(),
        nonces: nonces.clone(),
    });
    let owner_router = Arc::new(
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
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, owner_router).await.unwrap() });
    let endpoint = Url::parse(&format!("http://{address}/")).unwrap();
    let client =
        UnifiedTargetOwnerClient::new(config(endpoint.clone(), &app, &platform, &owner)).unwrap();
    let request = request();
    let signed = SignedUnifiedAuthorizationRequest::sign(&app, request.clone()).unwrap();

    let first = client.observe(&signed).await.unwrap();
    assert_eq!(first.facts(), &request.facts);
    let second = client.observe(&signed).await.unwrap();
    assert_eq!(second.facts(), &request.facts);
    let observed_nonces = nonces.lock().unwrap().clone();
    assert_eq!(observed_nonces.len(), 2);
    assert_ne!(observed_nonces[0], observed_nonces[1]);
    assert_ne!(observed_nonces[0], request.nonce);

    let body = serde_json::to_vec(
        &astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(
            &app,
            signed.request.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let gateway = gateway(&body);
    let envelope = client.verify_gateway_request(&gateway, &body).unwrap();
    let bound = client
        .bind_verified_request(&envelope, mapping())
        .await
        .unwrap();
    assert_eq!(bound.kind(), UnifiedRequestKind::Read);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let transport_secret = random::<32>();
    let headers = encode_unified_gateway_headers(&transport_secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let envelope = client
        .verify_gateway_http_read_execution_request(&transport_secret, &headers, &actual, 30_000)
        .unwrap();
    let transport_deadline = envelope.gateway().local_transport_deadline().unwrap();
    assert!(transport_deadline > std::time::Instant::now());
    let bound = client
        .bind_verified_request(&envelope, mapping())
        .await
        .unwrap();
    assert_eq!(
        bound.gateway().local_transport_deadline(),
        Some(transport_deadline)
    );
    assert_eq!(bound.kind(), UnifiedRequestKind::Read);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    let mut forged_headers = headers.clone();
    forged_headers.insert(
        "x-gateway-context-user-id",
        id(10).to_string().parse().unwrap(),
    );
    assert!(matches!(
        client.verify_gateway_http_read_execution_request(
            &transport_secret,
            &forged_headers,
            &actual,
            30_000
        ),
        Err(UnifiedTargetOwnerClientError::InvalidRequest)
    ));
    let mut changed_session = request.clone();
    changed_session.session_token_id = id(10).to_string();
    let wrong_session = SignedUnifiedAuthorizationRequest::sign(&app, changed_session).unwrap();
    let wrong_body = serde_json::to_vec(
        &astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(
            &app,
            wrong_session.request,
        )
        .unwrap(),
    )
    .unwrap();
    let wrong_gateway = self::gateway(&wrong_body);
    assert!(matches!(
        client.verify_gateway_request(&wrong_gateway, &wrong_body),
        Err(UnifiedTargetOwnerClientError::InvalidRequest)
    ));
    assert!(matches!(
        client.verify_gateway_request(&gateway, &wrong_body),
        Err(UnifiedTargetOwnerClientError::InvalidRequest)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    let forged = SignedUnifiedAuthorizationRequest::sign(
        &SigningKey::from_bytes(&random()),
        request.clone(),
    )
    .unwrap();
    assert_eq!(
        client.observe(&forged).await.unwrap_err(),
        UnifiedTargetOwnerClientError::InvalidRequest
    );
    let mut wrong_route = request.clone();
    wrong_route.path = "/items/8".into();
    let wrong_route = SignedUnifiedAuthorizationRequest::sign(&app, wrong_route).unwrap();
    assert_eq!(
        client.observe(&wrong_route).await.unwrap_err(),
        UnifiedTargetOwnerClientError::InvalidRequest
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    changed.store(true, Ordering::SeqCst);
    assert_eq!(
        client.observe(&signed).await.unwrap_err(),
        UnifiedTargetOwnerClientError::InvalidObservation
    );
    changed.store(false, Ordering::SeqCst);
    let wrong_owner = SigningKey::from_bytes(&random());
    let wrong_client =
        UnifiedTargetOwnerClient::new(config(endpoint.clone(), &app, &platform, &wrong_owner))
            .unwrap();
    assert_eq!(
        wrong_client.observe(&signed).await.unwrap_err(),
        UnifiedTargetOwnerClientError::InvalidObservation
    );
    let wrong_platform = SigningKey::from_bytes(&random());
    let wrong_client =
        UnifiedTargetOwnerClient::new(config(endpoint, &app, &wrong_platform, &owner)).unwrap();
    assert_eq!(
        wrong_client.observe(&signed).await.unwrap_err(),
        UnifiedTargetOwnerClientError::Unavailable
    );

    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[test]
fn platform_owner_client_requires_pinned_transport_and_separate_keys() {
    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let url = Url::parse("http://127.0.0.1:1/").unwrap();
    let mut insecure = config(url.clone(), &app, &platform, &owner);
    insecure.allow_insecure_loopback = false;
    assert!(UnifiedTargetOwnerClient::new(insecure).is_err());
    let nonliteral = config(
        Url::parse("http://localhost:1/").unwrap(),
        &app,
        &platform,
        &owner,
    );
    assert!(UnifiedTargetOwnerClient::new(nonliteral).is_err());
    let nested = config(
        Url::parse("https://example.test/other").unwrap(),
        &app,
        &platform,
        &owner,
    );
    assert!(UnifiedTargetOwnerClient::new(nested).is_err());
    let shared_key = config(url, &app, &platform, &app);
    assert!(UnifiedTargetOwnerClient::new(shared_key).is_err());
}

#[tokio::test]
async fn platform_owner_client_rejects_compressed_responses_before_decoding() {
    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let router = axum::Router::new().route(
        UNIFIED_TARGET_OBSERVATION_PATH,
        axum::routing::post(|| async {
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/json"),
                    (axum::http::header::CONTENT_ENCODING, "gzip"),
                ],
                "{}",
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let endpoint = Url::parse(&format!("http://{address}/")).unwrap();
    let client = UnifiedTargetOwnerClient::new(config(endpoint, &app, &platform, &owner)).unwrap();
    let signed = SignedUnifiedAuthorizationRequest::sign(&app, request()).unwrap();
    assert_eq!(
        client.observe(&signed).await.unwrap_err(),
        UnifiedTargetOwnerClientError::InvalidObservation
    );
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 with the current unified schema"]
async fn isolated_sdk_admission_claims_nonce_before_contacting_owner() {
    use astral_common::unified_gateway::{
        verify_unified_sdk_read_execution, UnifiedSdkEnvelopeInput,
    };
    use astral_db::{
        unified_sdk_replay::{UnifiedSdkReplayIntent, UnifiedSdkReplayStore},
        UnifiedDatabaseAuthority,
    };
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
    use std::{env, net::IpAddr, str::FromStr};

    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let server_uuid = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!((8..=64).contains(&run.len()));
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(25))
        .connect_with(options)
        .await
        .unwrap();
    crate::fresh_schema::verify(&pool, &server_uuid, &run).await;
    let authority = UnifiedDatabaseAuthority::new(server_uuid.parse().unwrap(), database).unwrap();
    let replay = UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
        .await
        .unwrap();

    let app = SigningKey::from_bytes(&random());
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let changed = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(Resolver {
        changed: changed.clone(),
        calls: calls.clone(),
        nonces: Arc::new(Mutex::new(Vec::new())),
    });
    let owner_router = Arc::new(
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
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, owner_router).await.unwrap() });
    let endpoint = Url::parse(&format!("http://{address}/")).unwrap();
    let client = UnifiedTargetOwnerClient::new(config(endpoint, &app, &platform, &owner)).unwrap();
    let secret = random::<32>();
    let admission = UnifiedSdkAdmission::new(client, replay, secret.to_vec(), 30_000).unwrap();

    let signed = SignedUnifiedAuthorizationRequest::sign(&app, request()).unwrap();
    let body = serde_json::to_vec(
        &astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(
            &app,
            signed.request.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let gateway = self::gateway(&body);
    let headers = encode_unified_gateway_headers(&secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let (envelope, receipt) = admission.reserve_read(&headers, &actual).await.unwrap();
    let candidate = admission
        .finish(envelope, mapping(), receipt)
        .await
        .unwrap();
    assert_eq!(candidate.bound().kind(), UnifiedRequestKind::Read);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        admission.reserve_read(&headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        admission.recheck(candidate).await.unwrap().bound().kind(),
        UnifiedRequestKind::Read
    );

    // Owner failure never releases the claimed nonce; replay is rejected
    // before another lookup even if the owner subsequently recovers.
    let signed = SignedUnifiedAuthorizationRequest::sign(&app, request()).unwrap();
    let body = serde_json::to_vec(
        &astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(
            &app,
            signed.request.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let gateway = self::gateway(&body);
    let headers = encode_unified_gateway_headers(&secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    changed.store(true, Ordering::SeqCst);
    let (envelope, receipt) = admission.reserve_read(&headers, &actual).await.unwrap();
    assert!(matches!(
        admission.finish(envelope, mapping(), receipt).await,
        Err(UnifiedSdkAdmissionError::Unavailable)
    ));
    let observed_calls = calls.load(Ordering::SeqCst);
    changed.store(false, Ordering::SeqCst);
    assert!(matches!(
        admission.reserve_read(&headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Replay)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), observed_calls);

    // A retained intent cannot be reconciled against forged Gateway headers,
    // and a missing claim stays UNKNOWN without consulting the owner.
    let signed = SignedUnifiedAuthorizationRequest::sign(&app, request()).unwrap();
    let body = serde_json::to_vec(
        &astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest::sign(
            &app,
            signed.request.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let gateway = self::gateway(&body);
    let headers = encode_unified_gateway_headers(&secret, gateway.context()).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let manifest = manifest();
    let app_public = app.verifying_key();
    let envelope = verify_unified_sdk_read_execution(UnifiedSdkEnvelopeInput {
        gateway: &gateway,
        body: &body,
        manifest: &manifest,
        app_key_id: "app_key",
        app_key: &app_public,
    })
    .unwrap();
    let intent = Box::new(UnifiedSdkReplayIntent::new(&envelope).unwrap());
    let mut forged = headers.clone();
    forged.insert(
        "x-gateway-context-user-id",
        id(10).to_string().parse().unwrap(),
    );
    let intent = match admission.reconcile_read(intent, &forged, &actual).await {
        Err(UnifiedSdkAdmissionError::Unknown(intent)) => intent,
        _ => panic!("forged context did not retain UNKNOWN"),
    };
    assert!(matches!(
        admission.reconcile_read(intent, &headers, &actual).await,
        Err(UnifiedSdkAdmissionError::Unknown(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), observed_calls);
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    pool.close().await;
}
