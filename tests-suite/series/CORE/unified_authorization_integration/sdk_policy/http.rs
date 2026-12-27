use super::*;
use astral_sdk::{AccessToken, ClientConfig, SdkClient, UnifiedReadContext};
use axum::{http::StatusCode, Router};

pub(super) struct LoopbackServer(tokio::task::JoinHandle<()>);

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn serve(router: Router) -> (String, LoopbackServer) {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{address}/"), LoopbackServer(task))
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_business_write_and_recovery_cross_gateway_and_same_writer() {
    use astral_sdk::SdkWriteExecutionError;
    let pool = isolated_pool().await;
    let mut harness = harness(&pool, "ALLOW").await;
    let fence =
        Arc::new(policy_engine::unified_request_fence::LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let config = harness.fault_config.take().unwrap();
    harness.authority = Arc::new(
        UnifiedBootstrapSelfAuthority::new(pool.clone(), config)
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY, result_digest BINARY(32) NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();

    let owner = Arc::new(LocalSqlOwner {
        registration: harness.admission.registration_digest(),
        resource: harness.manifest.routes[0].resource_type.clone(),
    });
    let reader = Arc::new(LocalSqlPostcondition {
        app: harness.manifest.app_id.clone(),
    });
    let decision_key = key();
    let write_api = Arc::new(
        CandidateUnifiedSdkWriteApi::new(
            harness.authority.clone(),
            harness.admission.clone(),
            owner.clone(),
            owner,
            reader.clone(),
            "decision_key".into(),
            decision_key.clone(),
        )
        .await
        .unwrap(),
    );
    let recovery_api = Arc::new(
        CandidateUnifiedSdkRecoveryApi::new(
            harness.authority.clone(),
            harness.admission.clone(),
            reader,
            "decision_key".into(),
            decision_key.clone(),
        )
        .await
        .unwrap(),
    );
    let (trustgraph_url, _trustgraph) =
        serve(write_api.router().merge(recovery_api.router())).await;
    let (profile, bearer) = super::super::sdk_mapping_governance::gateway_bearer(
        &pool,
        &harness.context,
        harness.context.token_expires_at,
    )
    .await;
    let gateway = astral_gateway::unified_sdk_business_routers_for_test(
        &profile,
        harness.secret.clone(),
        &trustgraph_url,
    )
    .unwrap();
    let (gateway_url, _gateway) = serve(gateway).await;
    let config = ClientConfig::new(
        gateway_url.parse().unwrap(),
        Duration::from_secs(30),
        8192,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let bearer = AccessToken::new(bearer).unwrap();
    let (_, signed, _) = harness.signed_request();
    let mut request = signed.request;
    request.method = "POST".into();
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: request.app_id.clone(),
        operation_id: request.operation_id.clone(),
    };
    let bundle = SignedUnifiedWriteBundle::sign(
        &harness.app_key,
        UnifiedWriteIntent::from_actual(request, b"owner-write", b"if-match:7").unwrap(),
    )
    .unwrap();
    let completed =
        dispatch_from_independent_host(&client, &bundle, b"owner-write", b"if-match:7", &bearer)
            .await
            .unwrap();
    completed.validate_for(&lookup).unwrap();
    let operation_digest = bundle.write.intent.operation_digest().unwrap();
    let request_digest = bundle.authorization.request.digest().unwrap();
    assert!(matches!(
        client
            .observe_unified_business_recovery(&lookup, &"1".repeat(64), &request_digest, &bearer)
            .await,
        Err(astral_sdk::SdkRecoveryError::Pending { .. })
    ));
    assert!(matches!(
        client
            .observe_unified_business_recovery(&lookup, &operation_digest, &"2".repeat(64), &bearer)
            .await,
        Err(astral_sdk::SdkRecoveryError::Pending { .. })
    ));
    let recovery = client
        .observe_unified_business_recovery(&lookup, &operation_digest, &request_digest, &bearer)
        .await
        .unwrap();
    assert_eq!(recovery.recorded_at, completed.recorded_at);
    assert!(matches!(
        dispatch_from_independent_host(&client, &bundle, b"owner-write", b"if-match:7", &bearer)
            .await,
        Err(SdkWriteExecutionError::Unknown)
    ));
    let (revision, audit_count): (u64, i64) = sqlx::query_as("SELECT generation, (SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_audit) FROM unified_rehearsal_sdk_target WHERE target_id=7").fetch_one(&pool).await.unwrap();
    assert_eq!((revision, audit_count), (8, 1));
    let operation = id();
    let scope = policy_engine::unified_request_fence::LocalFenceScope::Card {
        tenant: harness.context.identity.tenant_id,
        card: harness.context.identity.user_card_id,
    };
    fence.begin(operation, [87; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [87; 32]), Ok(true));
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires isolated MySQL with the current unified schema"]
async fn sdk_business_read_crosses_gateway_with_signed_audited_output() {
    use astral_sdk::SdkBusinessReadError;
    use astral_sdk_axum::{ApplicationBinding, AuthenticatedActor, UnifiedSigningInput};
    use astral_sdk_contracts::SignedUnifiedSdkBusinessReadRequest;
    use astral_trustgraph::service::unified_bootstrap_authority::{
        CandidateUnifiedSdkBusinessReadApi, CandidateUnifiedSdkBusinessRegistry,
        UnifiedSdkBusinessRegistration, UnifiedSdkBusinessRegistrationConfig,
        UnifiedSdkDecisionSigningKey,
    };
    let pool = isolated_pool().await;
    let mut harness = harness(&pool, "ALLOW").await;
    let fence =
        Arc::new(policy_engine::unified_request_fence::LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let config = harness.fault_config.as_ref().unwrap();
    let fenced_config = UnifiedBootstrapAuthorityConfig {
        database: config.database.clone(),
        gateway_secret: config.gateway_secret.clone(),
        signing_seed: config.signing_seed,
        route: config.route.clone(),
        registry_generation: config.registry_generation,
        registry_hash: config.registry_hash,
        anchors: config.anchors.clone(),
        limits: config.limits,
        max_gateway_skew_ms: config.max_gateway_skew_ms,
    };
    harness.authority = Arc::new(
        UnifiedBootstrapSelfAuthority::new(pool.clone(), fenced_config)
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let owner = Arc::new(LocalSqlOwner {
        registration: harness.admission.registration_digest(),
        resource: harness.manifest.routes[0].resource_type.clone(),
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let reader = Arc::new(LocalSqlReader {
        registration: harness.admission.registration_digest(),
        calls: calls.clone(),
    });
    assert!(CandidateUnifiedSdkBusinessReadApi::new(
        harness.authority.clone(),
        harness.admission.clone(),
        owner.clone(),
        reader.clone(),
        "decision_key".into(),
        harness.app_key.clone()
    )
    .await
    .is_err());
    let decision_key = key();
    let registration = || UnifiedSdkBusinessRegistration {
        admission: harness.admission.clone(),
        target_owner: Some(owner.clone()),
        read_owner: Some(reader.clone()),
        write_owner: None,
        postcondition_reader: None,
        decision_signer: Some(UnifiedSdkDecisionSigningKey {
            key_id: "decision_key".into(),
            key: decision_key.clone(),
        }),
    };
    assert!(CandidateUnifiedSdkBusinessRegistry::new(
        harness.authority.clone(),
        vec![registration(), registration()],
        Duration::from_secs(30)
    )
    .await
    .is_err());
    let mut second_manifest = harness.manifest.clone();
    second_manifest.app_id = format!("sdk_{}", Uuid::new_v4().simple());
    let second_app_key = key();
    let second_platform_key = key();
    let second_owner_key = key();
    let second_owner = Arc::new(Owner {
        data: harness.owner_data.clone(),
        calls: Arc::new(AtomicUsize::new(0)),
        changed_at: Arc::new(AtomicUsize::new(0)),
    });
    let second_owner_router = Arc::new(
        UnifiedTargetOwner::new(
            UnifiedTargetOwnerConfig {
                manifest: second_manifest.clone(),
                platform_key_id: "platform_key".into(),
                platform_key: second_platform_key.verifying_key(),
                owner_key_id: "owner_key".into(),
                owner_key: second_owner_key.clone(),
                max_in_flight: 4,
                lookup_timeout: Duration::from_secs(2),
            },
            second_owner,
        )
        .unwrap(),
    )
    .router();
    let (second_owner_url, _second_owner_server) = serve(second_owner_router).await;
    let second_client = UnifiedTargetOwnerClient::new(UnifiedTargetOwnerClientConfig {
        manifest: second_manifest.clone(),
        app_key_id: "app_key".into(),
        app_key: second_app_key.verifying_key(),
        platform_key_id: "platform_key".into(),
        platform_key: second_platform_key.clone(),
        owner_key_id: "owner_key".into(),
        owner_key: second_owner_key.verifying_key(),
        endpoint: second_owner_url.parse().unwrap(),
        timeout: Duration::from_secs(2),
        allow_insecure_loopback: true,
    })
    .unwrap();
    let governance_key =
        SigningKey::from_bytes(&harness.fault_config.as_ref().unwrap().signing_seed);
    let identity = harness.context.identity;
    for value in [
        SdkMappingValue::Application {
            registration_digest: second_client.registration_digest(),
        },
        SdkMappingValue::Subject {
            scope_tenant_id: identity.tenant_id,
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: identity.user_id,
            identity_card_id: identity.identity_card_id,
        },
        SdkMappingValue::Tenant {
            external_tenant_id: "tenant-a".into(),
            tenant_id: identity.tenant_id,
        },
    ] {
        seed_mapping(
            &pool,
            &governance_key,
            identity,
            &second_manifest.app_id,
            value,
        )
        .await;
    }
    let second_replay = UnifiedSdkReplayStore::open(&pool, &authority(), Duration::from_secs(25))
        .await
        .unwrap();
    let second_mappings = SdkMappingStore::open(
        &pool,
        &authority(),
        governance_key.verifying_key().to_bytes(),
        Duration::from_secs(25),
    )
    .await
    .unwrap();
    let second_admission = Arc::new(
        UnifiedSdkMappedAdmission::new(
            UnifiedSdkAdmission::new(second_client, second_replay, harness.secret.clone(), 30_000)
                .unwrap(),
            second_mappings,
        )
        .unwrap(),
    );
    let second_calls = Arc::new(AtomicUsize::new(0));
    let second_decision_key = key();
    let second_registration = || UnifiedSdkBusinessRegistration {
        admission: second_admission.clone(),
        target_owner: Some(Arc::new(LocalSqlOwner {
            registration: second_admission.registration_digest(),
            resource: second_manifest.routes[0].resource_type.clone(),
        })),
        read_owner: Some(Arc::new(LocalSqlReader {
            registration: second_admission.registration_digest(),
            calls: second_calls.clone(),
        })),
        write_owner: None,
        postcondition_reader: None,
        decision_signer: Some(UnifiedSdkDecisionSigningKey {
            key_id: "decision_key".into(),
            key: second_decision_key.clone(),
        }),
    };
    let mut first_overlapping = registration();
    first_overlapping.decision_signer.as_mut().unwrap().key = second_app_key.clone();
    assert!(CandidateUnifiedSdkBusinessRegistry::new(
        harness.authority.clone(),
        vec![first_overlapping, second_registration()],
        Duration::from_secs(30),
    )
    .await
    .is_err());
    let mut write_only = second_registration();
    write_only.read_owner = None;
    write_only.write_owner = Some(Arc::new(LocalSqlOwner {
        registration: second_admission.registration_digest(),
        resource: second_manifest.routes[0].resource_type.clone(),
    }));
    write_only.postcondition_reader = Some(Arc::new(LocalSqlPostcondition {
        app: second_manifest.app_id.clone(),
    }));
    assert!(CandidateUnifiedSdkBusinessRegistry::new(
        harness.authority.clone(),
        vec![registration(), write_only],
        Duration::from_secs(60),
    )
    .await
    .is_ok());
    let mut recovery_only = second_registration();
    recovery_only.read_owner = None;
    recovery_only.target_owner = None;
    recovery_only.postcondition_reader = Some(Arc::new(LocalSqlPostcondition {
        app: second_manifest.app_id.clone(),
    }));
    assert!(CandidateUnifiedSdkBusinessRegistry::new(
        harness.authority.clone(),
        vec![registration(), recovery_only],
        Duration::from_secs(60),
    )
    .await
    .is_ok());
    let mut second_overlapping = second_registration();
    second_overlapping.decision_signer.as_mut().unwrap().key = harness.app_key.clone();
    assert!(CandidateUnifiedSdkBusinessRegistry::new(
        harness.authority.clone(),
        vec![registration(), second_overlapping],
        Duration::from_secs(30),
    )
    .await
    .is_err());
    let configured = |target: UnifiedTargetOwnerClientConfig,
                      registration: UnifiedSdkBusinessRegistration| {
        UnifiedSdkBusinessRegistrationConfig {
            target,
            target_owner: registration.target_owner,
            read_owner: registration.read_owner,
            write_owner: registration.write_owner,
            postcondition_reader: registration.postcondition_reader,
            decision_signer: registration.decision_signer.unwrap(),
        }
    };
    let target_a = UnifiedTargetOwnerClientConfig {
        manifest: harness.manifest.clone(),
        app_key_id: "app_key".into(),
        app_key: harness.app_key.verifying_key(),
        platform_key_id: "platform_key".into(),
        platform_key: harness.platform_key.clone(),
        owner_key_id: "owner_key".into(),
        owner_key: harness.owner_public_key,
        endpoint: harness.owner_endpoint.clone(),
        timeout: Duration::from_secs(2),
        allow_insecure_loopback: true,
    };
    let target_b = UnifiedTargetOwnerClientConfig {
        manifest: second_manifest.clone(),
        app_key_id: "app_key".into(),
        app_key: second_app_key.verifying_key(),
        platform_key_id: "platform_key".into(),
        platform_key: second_platform_key,
        owner_key_id: "owner_key".into(),
        owner_key: second_owner_key.verifying_key(),
        endpoint: second_owner_url.parse().unwrap(),
        timeout: Duration::from_secs(2),
        allow_insecure_loopback: true,
    };
    let registry = Arc::new(
        CandidateUnifiedSdkBusinessRegistry::from_configs(
            harness.authority.clone(),
            vec![
                configured(target_a, registration()),
                configured(target_b, second_registration()),
            ],
            Duration::from_secs(120),
        )
        .await
        .unwrap(),
    );
    let (trustgraph_url, _trustgraph) = serve(registry.router()).await;
    let (profile, bearer) = super::super::sdk_mapping_governance::gateway_bearer(
        &pool,
        &harness.context,
        harness.context.token_expires_at,
    )
    .await;
    let gateway = astral_gateway::CandidateUnifiedSdkBusinessGateway::new(
        &profile,
        harness.secret.clone(),
        astral_gateway::GatewayTarget::loopback_fixture(&trustgraph_url).unwrap(),
    )
    .unwrap()
    .router();
    let (gateway_url, _gateway) = serve(gateway).await;
    let config = ClientConfig::new(
        gateway_url.parse().unwrap(),
        Duration::from_secs(30),
        8192,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let raw_bearer = bearer.clone();
    let bearer = AccessToken::new(bearer).unwrap();
    let (_, signed, _) = harness.signed_request();
    let subject = signed.request.subject.clone();
    let token_id = signed.request.session_token_id.clone();
    let actor = AuthenticatedActor {
        subject: subject.clone(),
        session_token_id: token_id.clone(),
        gateway_access_token: bearer,
    };
    let binding = ApplicationBinding::new(
        Arc::new(harness.manifest.clone()),
        "app_key".into(),
        harness.app_key.clone(),
    )
    .unwrap();
    let parts = axum::http::Request::builder()
        .method("GET")
        .uri("/items/7")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let read_signed =
        SignedUnifiedSdkBusinessReadRequest::sign(&harness.app_key, signed.request.clone())
            .unwrap();
    let mut wrong_application = read_signed.clone();
    wrong_application.authorization.request.app_id = "unknown_app".into();
    let raw_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .unwrap();
    let unknown = raw_client
        .post(format!(
            "{}{}",
            gateway_url.trim_end_matches('/'),
            astral_sdk_contracts::UNIFIED_SDK_READ_EXECUTION_PATH
        ))
        .header("content-type", "application/json")
        .bearer_auth(&raw_bearer)
        .body(serde_json::to_vec(&wrong_application).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::SERVICE_UNAVAILABLE);
    wrong_application.authorization.request.app_id = second_manifest.app_id.clone();
    let crossed = raw_client
        .post(format!(
            "{}{}",
            gateway_url.trim_end_matches('/'),
            astral_sdk_contracts::UNIFIED_SDK_READ_EXECUTION_PATH
        ))
        .header("content-type", "application/json")
        .bearer_auth(&raw_bearer)
        .body(serde_json::to_vec(&wrong_application).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(crossed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(second_calls.load(Ordering::SeqCst), 0);
    let mut forged = read_signed.clone();
    forged.execution_signature.push('a');
    assert!(matches!(
        client
            .execute_unified_business_read(
                &forged,
                &actor.gateway_access_token,
                local_context(&harness, &subject, &token_id),
                1024
            )
            .await,
        Err(SdkBusinessReadError::Pending { .. })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let prepared = binding
        .prepare_unified_read(UnifiedSigningInput {
            request: signed.request.clone(),
            parts: &parts,
            actor: &actor,
            operation_id: &signed.request.operation_id,
            facts: &signed.request.facts,
            body: b"",
            metadata: b"",
        })
        .unwrap();
    let result = prepared.dispatch(&client, 1024).await.unwrap();
    assert_eq!(result.body, b"source:7");
    let audit: AuthorizationId = result.audit_id.parse().unwrap();
    let digest: Vec<u8> = sqlx::query_scalar(
        "SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=?",
    )
    .bind(audit.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(digest, Sha256::digest(&result.body).to_vec());
    assert!(matches!(
        client
            .execute_unified_business_read(
                &read_signed,
                &actor.gateway_access_token,
                local_context(&harness, &subject, &token_id),
                1024
            )
            .await,
        Err(SdkBusinessReadError::Pending { .. })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut second_request = signed.request.clone();
    second_request.app_id = second_manifest.app_id.clone();
    second_request.manifest_digest = second_manifest.digest().unwrap();
    second_request.request_id = format!("req_{}", Uuid::new_v4().simple());
    second_request.operation_id = format!("op_{}", Uuid::new_v4().simple());
    second_request.nonce = Uuid::new_v4().simple().to_string();
    second_request.timestamp_ms = now_ms();
    let second_signed =
        SignedUnifiedSdkBusinessReadRequest::sign(&second_app_key, second_request).unwrap();
    let second_sdk = SdkClient::new(
        ClientConfig::new(
            gateway_url.parse().unwrap(),
            Duration::from_secs(30),
            8192,
            "decision_key",
            second_decision_key.verifying_key(),
        )
        .with_insecure_loopback_http(true),
    )
    .unwrap();
    let second_context = UnifiedReadContext {
        app_id: &second_manifest.app_id,
        subject: &subject,
        session_token_id: &token_id,
        method: "GET",
        path_and_query: "/items/7",
        action: "read",
        body: b"",
    };
    let second_result = second_sdk
        .execute_unified_business_read(
            &second_signed,
            &actor.gateway_access_token,
            second_context,
            1024,
        )
        .await
        .unwrap();
    assert_eq!(second_result.body, b"source:7");
    assert_eq!(second_calls.load(Ordering::SeqCst), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // The registered owner changing after request construction must stop
    // delivery even when the Gateway bearer is still well formed.
    let api = astral_sdk_axum::UnifiedBusinessClient {
        binding: &binding,
        client: &client,
    };
    let attempt = |operation_id| astral_sdk_axum::UnifiedRequestBuildInput {
        actor: &actor,
        parts: &parts,
        facts: &signed.request.facts,
        operation_id,
    };
    harness.owner_data.lock().unwrap().facts.revision += 1;
    assert!(api
        .read(attempt("stale-owner"), b"", b"", 1024)
        .await
        .is_err());
    harness.owner_data.lock().unwrap().facts.revision -= 1;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let operation = id();
    let scope = policy_engine::unified_request_fence::LocalFenceScope::Card {
        tenant: harness.context.identity.tenant_id,
        card: harness.context.identity.user_card_id,
    };
    fence.begin(operation, [86; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(operation, [86; 32]), Ok(true));
    assert!(api
        .read(attempt("closed-generation"), b"", b"", 1024)
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(fence.operation_drained(operation, [86; 32]), Ok(true));
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires guarded run-owned MySQL 8 with the current unified schema"]
async fn sdk_business_write_denial_carries_exact_durable_audit() {
    use astral_sdk::SdkWriteExecutionError;
    let pool = isolated_pool().await;
    let harness = harness(&pool, "DENY").await;
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, external_tenant VARBINARY(256) NOT NULL, generation BIGINT UNSIGNED NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES (7,?,7)")
        .bind(b"tenant-a".as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit (operation_id VARBINARY(64) NOT NULL PRIMARY KEY, result_digest BINARY(32) NOT NULL) ENGINE=InnoDB").execute(&pool).await.unwrap();
    let owner = Arc::new(LocalSqlOwner {
        registration: harness.admission.registration_digest(),
        resource: harness.manifest.routes[0].resource_type.clone(),
    });
    let reader = Arc::new(LocalSqlPostcondition {
        app: harness.manifest.app_id.clone(),
    });
    let decision_key = key();
    let api = Arc::new(
        CandidateUnifiedSdkWriteApi::new(
            harness.authority.clone(),
            harness.admission.clone(),
            owner.clone(),
            owner,
            reader,
            "decision_key".into(),
            decision_key.clone(),
        )
        .await
        .unwrap(),
    );
    let (trustgraph_url, _trustgraph) = serve(api.router()).await;
    let (profile, bearer) = super::super::sdk_mapping_governance::gateway_bearer(
        &pool,
        &harness.context,
        harness.context.token_expires_at,
    )
    .await;
    let gateway = astral_gateway::unified_sdk_business_routers_for_test(
        &profile,
        harness.secret.clone(),
        &trustgraph_url,
    )
    .unwrap();
    let (gateway_url, _gateway) = serve(gateway).await;
    let config = ClientConfig::new(
        gateway_url.parse().unwrap(),
        Duration::from_secs(30),
        8192,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let bearer = AccessToken::new(bearer).unwrap();
    let (_, signed, _) = harness.signed_request();
    let mut request = signed.request;
    request.method = "POST".into();
    let bundle = SignedUnifiedWriteBundle::sign(
        &harness.app_key,
        UnifiedWriteIntent::from_actual(request, b"owner-write", b"if-match:7").unwrap(),
    )
    .unwrap();
    let audit = match dispatch_from_independent_host(
        &client,
        &bundle,
        b"owner-write",
        b"if-match:7",
        &bearer,
    )
    .await
    {
        Err(SdkWriteExecutionError::Denied { audit_id }) => {
            audit_id.parse::<AuthorizationId>().unwrap()
        }
        other => panic!("expected audited denial, got {other:?}"),
    };
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_deny_audit WHERE audit_id=?",
    )
    .bind(audit.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let (revision, business_audit): (u64, i64) = sqlx::query_as("SELECT generation, (SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_audit) FROM unified_rehearsal_sdk_target WHERE target_id=7").fetch_one(&pool).await.unwrap();
    assert_eq!((audit_count, revision, business_audit), (1, 7, 0));
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_target")
        .execute(&pool)
        .await
        .unwrap();
}
fn local_context<'a>(
    harness: &'a Harness,
    subject: &'a ExternalSubject,
    token_id: &'a str,
) -> UnifiedReadContext<'a> {
    UnifiedReadContext {
        app_id: &harness.manifest.app_id,
        subject,
        session_token_id: token_id,
        method: "GET",
        path_and_query: "/items/7",
        action: "read",
        body: b"",
    }
}
