use std::sync::{
    atomic::{AtomicU8, AtomicUsize, Ordering},
    Arc,
};

use astral_sdk_contracts::{
    ContractError, DecisionOutcome, ExternalSubject, ResourceOperation,
    SignedUnifiedAuthorizationDecision, SignedUnifiedAuthorizationRequest,
    UnifiedAuthorizationDecision, UnifiedAuthorizationRequest, UnifiedResourceFacts,
    AUTHORIZATION_PATH, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use axum::{
    extract::State,
    http::{
        header::{AUTHORIZATION, CONTENT_ENCODING},
        HeaderMap, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use url::Url;

use crate::{
    unix_millis, AccessToken, ClientConfig, SdkClient, SdkError, UnifiedLockedRead,
    UnifiedOnlineReadError, UnifiedReadContext, UnifiedReadGuardError, UnifiedReadOwnerError,
};

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn random_hex() -> String {
    use std::fmt::Write;
    let mut output = String::new();
    for byte in random_bytes::<32>() {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

#[derive(Clone)]
struct MockPlatform {
    app_key: VerifyingKey,
    decision_key: SigningKey,
    unrelated_key: SigningKey,
    bearer: Arc<String>,
    mode: Arc<AtomicU8>,
    calls: Arc<AtomicUsize>,
}

async fn mock_decision(
    State(state): State<MockPlatform>,
    headers: HeaderMap,
    Json(signed): Json<SignedUnifiedAuthorizationRequest>,
) -> Result<Response, StatusCode> {
    state.calls.fetch_add(1, Ordering::SeqCst);
    let bearer = format!("Bearer {}", state.bearer);
    if headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(bearer.as_str())
        || signed.verify(&state.app_key).is_err()
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mode = state.mode.load(Ordering::SeqCst);
    if mode == 6 {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if mode == 8 {
        tokio::time::sleep(std::time::Duration::from_millis(10_500)).await;
    }
    let now = unix_millis().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut evaluated = signed.request.clone();
    if mode == 4 {
        evaluated.operation_id = "op-other".into();
    }
    let outcome = if mode == 3 {
        DecisionOutcome::Pending
    } else {
        DecisionOutcome::Allow
    };
    let (issued, expires) = if mode == 5 {
        (now - 2_000, now - 1_000)
    } else if mode == 9 {
        (now, now + 1_000)
    } else {
        (now, now + 5_000)
    };
    let decision = UnifiedAuthorizationDecision::bound_to(
        &evaluated,
        "mapping-1",
        outcome,
        None,
        issued,
        expires,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let key = if mode == 1 {
        &state.unrelated_key
    } else {
        &state.decision_key
    };
    let decision = SignedUnifiedAuthorizationDecision::sign("decision_key", key, decision)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let trace = if mode == 2 {
        "wrong-trace"
    } else {
        signed.request.request_id.as_str()
    };
    let mut response = Json(serde_json::json!({
        "success": true,
        "code": 200,
        "message": "ok",
        "timestamp": now,
        "traceId": trace,
        "data": decision,
    }))
    .into_response();
    if mode == 7 {
        response
            .headers_mut()
            .insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    }
    Ok(response)
}

fn request(mode: u8) -> UnifiedAuthorizationRequest {
    UnifiedAuthorizationRequest {
        schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
        app_id: "sample_app".into(),
        key_id: "app_key".into(),
        manifest_digest: "a".repeat(64),
        manifest_revision: "manifest-1".into(),
        request_id: format!("req-{mode}"),
        nonce: random_hex(),
        timestamp_ms: unix_millis().unwrap(),
        session_token_id: "session-1".into(),
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        },
        method: "GET".into(),
        path: "/items/7".into(),
        action: "read".into(),
        operation_id: format!("op-{mode}"),
        facts: UnifiedResourceFacts {
            resource_type: "item".into(),
            target_id: "7".into(),
            external_tenant_id: "tenant-a".into(),
            owner: None,
            revision: 1,
            operation: ResourceOperation::Object,
        },
    }
}

#[tokio::test]
async fn business_read_verifies_signed_output_and_audit_before_delivery() {
    use crate::SdkBusinessReadError;
    use astral_sdk_contracts::{
        SignedUnifiedSdkBusinessDenial, SignedUnifiedSdkBusinessReadRequest,
        SignedUnifiedSdkBusinessReadResponse, UnifiedSdkBusinessReadResponse,
        UNIFIED_SDK_READ_EXECUTION_PATH,
    };
    #[derive(Clone)]
    struct ReadMock {
        key: SigningKey,
        mode: Arc<AtomicU8>,
        calls: Arc<AtomicUsize>,
    }
    async fn mock_read(State(state): State<ReadMock>, body: axum::body::Bytes) -> Response {
        let signed: SignedUnifiedSdkBusinessReadRequest = serde_json::from_slice(&body).unwrap();
        state.calls.fetch_add(1, Ordering::SeqCst);
        let audit = "00000000-0000-4000-8000-000000000001";
        if state.mode.load(Ordering::SeqCst) == 2 {
            return Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("x-authorization-audit-id", audit)
                .body(axum::body::Body::empty())
                .unwrap();
        }
        if state.mode.load(Ordering::SeqCst) >= 3 {
            let mut denial = SignedUnifiedSdkBusinessDenial::sign_until(
                "decision_key",
                &state.key,
                UNIFIED_SDK_READ_EXECUTION_PATH,
                &body,
                audit,
                unix_millis().unwrap() + 4_000,
            )
            .unwrap();
            if state.mode.load(Ordering::SeqCst) == 4 {
                denial.signature.push('a');
            }
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .header("x-authorization-audit-id", audit)
                .body(axum::body::Body::from(serde_json::to_vec(&denial).unwrap()))
                .unwrap();
        }
        let valid_until = (unix_millis().unwrap() / 1_000 + 4) as i64;
        let response = UnifiedSdkBusinessReadResponse::new(
            &signed.authorization.request,
            audit,
            valid_until,
            b"owner-data",
        )
        .unwrap();
        let response =
            SignedUnifiedSdkBusinessReadResponse::sign("decision_key", &state.key, response)
                .unwrap();
        let mut data = serde_json::to_value(response).unwrap();
        if state.mode.load(Ordering::SeqCst) == 1 {
            data["response"]["bodyBase64"] = "ZmFsc2U".into();
        }
        let mut response = Json(serde_json::json!({"success":true,"code":200,"message":"ok","timestamp":1,"traceId":signed.authorization.request.request_id,"data":data})).into_response();
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        response
            .headers_mut()
            .insert("x-authorization-audit-id", audit.parse().unwrap());
        response
    }
    let key = SigningKey::from_bytes(&random_bytes());
    let mode = Arc::new(AtomicU8::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(mock_read))
        .with_state(ReadMock {
            key: key.clone(),
            mode: mode.clone(),
            calls: calls.clone(),
        });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        Url::parse(&format!("http://{address}/")).unwrap(),
        std::time::Duration::from_secs(2),
        8192,
        "decision_key",
        key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let token = AccessToken::new("test-token").unwrap();
    let signed = SignedUnifiedSdkBusinessReadRequest::sign(
        &SigningKey::from_bytes(&random_bytes()),
        request(5),
    )
    .unwrap();
    let context = || UnifiedReadContext {
        app_id: &signed.authorization.request.app_id,
        subject: &signed.authorization.request.subject,
        session_token_id: &signed.authorization.request.session_token_id,
        method: "GET",
        path_and_query: &signed.authorization.request.path,
        action: &signed.authorization.request.action,
        body: b"",
    };
    let result = client
        .execute_unified_business_read(&signed, &token, context(), 1024)
        .await
        .unwrap();
    assert_eq!(result.body, b"owner-data");
    assert_eq!(result.audit_id, "00000000-0000-4000-8000-000000000001");
    assert!(!format!("{result:?}").contains("owner-data"));
    mode.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_read(&signed, &token, context(), 1024)
            .await,
        Err(SdkBusinessReadError::Pending { audit_id: Some(_) })
    ));
    mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_read(&signed, &token, context(), 1024)
            .await,
        Err(SdkBusinessReadError::Pending { audit_id: Some(_) })
    ));
    mode.store(3, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_read(&signed, &token, context(), 1024)
            .await,
        Err(SdkBusinessReadError::Denied { .. })
    ));
    mode.store(4, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_read(&signed, &token, context(), 1024)
            .await,
        Err(SdkBusinessReadError::Pending { .. })
    ));
    let invalid = UnifiedReadContext {
        path_and_query: "/items/8",
        ..context()
    };
    assert!(matches!(
        client
            .execute_unified_business_read(&signed, &token, invalid, 1024)
            .await,
        Err(SdkBusinessReadError::InvalidContext(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    server.abort();
}

#[tokio::test]
async fn unified_business_write_sends_once_and_retains_unknown() {
    use crate::SdkWriteExecutionError;
    use astral_sdk_contracts::{
        SignedUnifiedSdkBusinessDenial, SignedUnifiedSdkBusinessObservation,
        SignedUnifiedWriteBundle, UnifiedSdkBusinessRecoveryObservation, UnifiedSdkWriteExecution,
        UnifiedWriteIntent, UNIFIED_SDK_WRITE_EXECUTION_PATH,
    };

    async fn mock_write(
        State((calls, mode, signer)): State<(Arc<AtomicUsize>, Arc<AtomicU8>, SigningKey)>,
        body: axum::body::Bytes,
    ) -> Response {
        let execution: UnifiedSdkWriteExecution = serde_json::from_slice(&body).unwrap();
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            execution.decode_inputs().unwrap(),
            (b"owner-write".to_vec(), b"if-match:7".to_vec())
        );
        if mode.load(Ordering::SeqCst) == 1 {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let request = &execution.bundle.authorization.request;
        if mode.load(Ordering::SeqCst) >= 3 {
            let operation = if mode.load(Ordering::SeqCst) == 5 {
                "wrong-operation"
            } else {
                request.operation_id.as_str()
            };
            let bound: &[u8] = if mode.load(Ordering::SeqCst) == 5 {
                b"other request"
            } else {
                &body
            };
            let denial = SignedUnifiedSdkBusinessDenial::sign_until(
                "decision_key",
                &signer,
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                bound,
                "00000000-0000-4000-8000-000000000001",
                unix_millis().unwrap() + 4_000,
            )
            .unwrap();
            let mut response = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .header("x-sdk-operation-id", operation)
                .header(
                    "x-authorization-audit-id",
                    "00000000-0000-4000-8000-000000000001",
                );
            if mode.load(Ordering::SeqCst) == 4 {
                response = response.header(
                    "x-authorization-audit-id",
                    "00000000-0000-4000-8000-000000000002",
                );
            }
            return response
                .body(axum::body::Body::from(serde_json::to_vec(&denial).unwrap()))
                .unwrap();
        }
        let operation = if mode.load(Ordering::SeqCst) == 2 {
            "wrong-operation"
        } else {
            &request.operation_id
        };
        let result = UnifiedSdkBusinessRecoveryObservation {
            app_id: request.app_id.clone(),
            operation_id: operation.to_owned(),
            recorded_at: 100,
            observed_at: 101,
        };
        let signed = SignedUnifiedSdkBusinessObservation::sign(
            "decision_key",
            &signer,
            UNIFIED_SDK_WRITE_EXECUTION_PATH,
            &body,
            result,
        )
        .unwrap();
        let mut response = Json(serde_json::json!({"success":true,"code":200,"message":"ok","timestamp":1,"traceId":request.operation_id,
            "data":signed})).into_response();
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().unwrap());
        response
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicU8::new(0));
    let key = SigningKey::from_bytes(&random_bytes());
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(mock_write))
        .with_state((calls.clone(), mode.clone(), key.clone()));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        Url::parse(&format!("http://{address}/")).unwrap(),
        std::time::Duration::from_secs(2),
        8192,
        "decision_key",
        key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let token = AccessToken::new("test-token").unwrap();
    let mut original = request(4);
    original.method = "POST".into();
    let bundle = SignedUnifiedWriteBundle::sign(
        &key,
        UnifiedWriteIntent::from_actual(original, b"owner-write", b"if-match:7").unwrap(),
    )
    .unwrap();
    let result = client
        .execute_unified_business_write(&bundle, b"owner-write", b"if-match:7", &token)
        .await
        .unwrap();
    assert_eq!(
        result.operation_id,
        bundle.authorization.request.operation_id
    );
    mode.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_write(&bundle, b"owner-write", b"if-match:7", &token)
            .await,
        Err(SdkWriteExecutionError::Unknown)
    ));
    mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        client
            .execute_unified_business_write(&bundle, b"owner-write", b"if-match:7", &token)
            .await,
        Err(SdkWriteExecutionError::Unknown)
    ));
    assert!(matches!(
        client
            .execute_unified_business_write(&bundle, b"wrong-body", b"if-match:7", &token)
            .await,
        Err(SdkWriteExecutionError::BeforeDispatch(_))
    ));
    mode.store(3, Ordering::SeqCst);
    assert!(
        matches!(client.execute_unified_business_write(&bundle, b"owner-write", b"if-match:7", &token).await, Err(SdkWriteExecutionError::Denied { audit_id }) if audit_id == "00000000-0000-4000-8000-000000000001")
    );
    for value in [4, 5] {
        mode.store(value, Ordering::SeqCst);
        assert!(matches!(
            client
                .execute_unified_business_write(&bundle, b"owner-write", b"if-match:7", &token)
                .await,
            Err(SdkWriteExecutionError::Unknown)
        ));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    server.abort();
}

#[tokio::test]
async fn unified_client_checks_signed_http_decisions_and_fails_closed() {
    let app_key = SigningKey::from_bytes(&random_bytes());
    let decision_key = SigningKey::from_bytes(&random_bytes());
    let bearer = Arc::new(random_hex());
    let mode = Arc::new(AtomicU8::new(0));
    let state = MockPlatform {
        app_key: app_key.verifying_key(),
        decision_key: decision_key.clone(),
        unrelated_key: SigningKey::from_bytes(&random_bytes()),
        bearer: bearer.clone(),
        mode: mode.clone(),
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(AUTHORIZATION_PATH, post(mock_decision))
        .with_state(state);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        Url::parse(&format!("http://{address}/")).unwrap(),
        std::time::Duration::from_secs(2),
        8 * 1024,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let token = AccessToken::new(bearer.as_str()).unwrap();

    for current in 0..=7 {
        mode.store(current, Ordering::SeqCst);
        let req = request(current);
        let signed = SignedUnifiedAuthorizationRequest::sign(&app_key, req.clone()).unwrap();
        let result = client.authorize_unified(&signed, &token).await;
        match current {
            0 => {
                let proof = result.unwrap();
                assert_eq!(proof.scope().facts, req.facts);
                client.consume_unified_allow(proof, &req).unwrap();
            }
            1 => assert!(matches!(
                result,
                Err(SdkError::Contract(ContractError::InvalidSignature))
            )),
            2 => assert!(matches!(result, Err(SdkError::PlatformFailure))),
            3 => assert!(matches!(
                client.consume_unified_allow(result.unwrap(), &req),
                Err(SdkError::NotAllowed)
            )),
            4 => assert!(matches!(
                result,
                Err(SdkError::Contract(ContractError::BindingMismatch))
            )),
            5 => assert!(matches!(
                result,
                Err(SdkError::Contract(ContractError::DecisionExpired))
            )),
            6 => assert!(matches!(
                result,
                Err(SdkError::HttpStatus(StatusCode::SERVICE_UNAVAILABLE))
            )),
            7 => assert!(matches!(result, Err(SdkError::ResponseTooLarge))),
            _ => unreachable!(),
        }
    }
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn unified_client_accepts_a_bounded_slow_signed_decision() {
    let app_key = SigningKey::from_bytes(&random_bytes());
    let decision_key = SigningKey::from_bytes(&random_bytes());
    let bearer = Arc::new(random_hex());
    let state = MockPlatform {
        app_key: app_key.verifying_key(),
        decision_key: decision_key.clone(),
        unrelated_key: SigningKey::from_bytes(&random_bytes()),
        bearer: bearer.clone(),
        mode: Arc::new(AtomicU8::new(8)),
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(AUTHORIZATION_PATH, post(mock_decision))
        .with_state(state);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        Url::parse(&format!("http://{address}/")).unwrap(),
        std::time::Duration::from_secs(12),
        8 * 1024,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let token = AccessToken::new(bearer.as_str()).unwrap();
    let request = request(8);
    let signed = SignedUnifiedAuthorizationRequest::sign(&app_key, request.clone()).unwrap();
    let proof = client.authorize_unified(&signed, &token).await.unwrap();
    client.consume_unified_allow(proof, &request).unwrap();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

struct OnlineSnapshot {
    facts: UnifiedResourceFacts,
    reads: Arc<AtomicUsize>,
}

impl UnifiedLockedRead for OnlineSnapshot {
    type Output = usize;

    fn facts(&self) -> &UnifiedResourceFacts {
        &self.facts
    }

    fn read(self) -> Result<Self::Output, UnifiedReadOwnerError> {
        Ok(self.reads.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

fn read_context(request: &UnifiedAuthorizationRequest) -> UnifiedReadContext<'_> {
    UnifiedReadContext {
        app_id: &request.app_id,
        subject: &request.subject,
        session_token_id: &request.session_token_id,
        method: &request.method,
        path_and_query: &request.path,
        action: &request.action,
        body: b"",
    }
}

#[tokio::test]
async fn unified_online_read_requests_a_new_decision_before_acquiring_owner_state() {
    let app_key = SigningKey::from_bytes(&random_bytes());
    let decision_key = SigningKey::from_bytes(&random_bytes());
    let bearer = Arc::new(random_hex());
    let mode = Arc::new(AtomicU8::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let state = MockPlatform {
        app_key: app_key.verifying_key(),
        decision_key: decision_key.clone(),
        unrelated_key: SigningKey::from_bytes(&random_bytes()),
        bearer: bearer.clone(),
        mode: mode.clone(),
        calls: calls.clone(),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route(AUTHORIZATION_PATH, post(mock_decision))
                .with_state(state),
        )
        .await
        .unwrap()
    });
    let config = ClientConfig::new(
        Url::parse(&format!("http://{address}/")).unwrap(),
        std::time::Duration::from_secs(2),
        8192,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let token = AccessToken::new(bearer.as_str()).unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let acquired = Arc::new(AtomicUsize::new(0));

    for case in 0_u8..=5 {
        mode.store(
            match case {
                2 => 3,
                4 => 6,
                5 => 9,
                _ => 0,
            },
            Ordering::SeqCst,
        );
        let req = request(case);
        let signed = SignedUnifiedAuthorizationRequest::sign(&app_key, req.clone()).unwrap();
        let mut context = read_context(&req);
        if case == 1 {
            context.body = b"not bound";
        }
        let before = calls.load(Ordering::SeqCst);
        let reads_before = reads.load(Ordering::SeqCst);
        let acquired_before = acquired.load(Ordering::SeqCst);
        let calls_for_owner = calls.clone();
        let acquired_for_owner = acquired.clone();
        let reads_for_owner = reads.clone();
        let mut facts = req.facts.clone();
        if case == 3 {
            facts.revision += 1;
        }
        let result = client
            .authorize_and_read_unified(&signed, &token, context, move || async move {
                assert!(calls_for_owner.load(Ordering::SeqCst) > before);
                acquired_for_owner.fetch_add(1, Ordering::SeqCst);
                if case == 5 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Ok(OnlineSnapshot {
                    facts,
                    reads: reads_for_owner,
                })
            })
            .await;
        match case {
            0 => {
                assert_eq!(result.unwrap(), 1);
                assert_eq!(reads.load(Ordering::SeqCst), reads_before + 1);
            }
            1 => {
                assert!(matches!(
                    result,
                    Err(UnifiedOnlineReadError::Guard(
                        UnifiedReadGuardError::RequestMismatch
                    ))
                ));
                assert_eq!(calls.load(Ordering::SeqCst), before);
            }
            2 => assert!(matches!(
                result,
                Err(UnifiedOnlineReadError::Guard(
                    UnifiedReadGuardError::Decision(ContractError::DecisionNotAllowed)
                ))
            )),
            3 => assert!(matches!(
                result,
                Err(UnifiedOnlineReadError::Guard(
                    UnifiedReadGuardError::TargetChanged
                ))
            )),
            4 => assert!(matches!(
                result,
                Err(UnifiedOnlineReadError::Sdk(SdkError::HttpStatus(
                    StatusCode::SERVICE_UNAVAILABLE
                )))
            )),
            5 => assert!(matches!(
                result,
                Err(UnifiedOnlineReadError::Guard(UnifiedReadGuardError::Owner(
                    _
                ))) | Err(UnifiedOnlineReadError::Guard(
                    UnifiedReadGuardError::Decision(ContractError::DecisionExpired)
                )) | Err(UnifiedOnlineReadError::Sdk(SdkError::Contract(
                    ContractError::DecisionExpired
                )))
            )),
            _ => unreachable!(),
        }
        if case != 0 {
            assert_eq!(reads.load(Ordering::SeqCst), reads_before);
        }
        if matches!(case, 1 | 2 | 4) {
            assert_eq!(acquired.load(Ordering::SeqCst), acquired_before);
        }
    }
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
