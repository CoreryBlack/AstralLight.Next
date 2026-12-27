use std::sync::{
    atomic::{AtomicU8, AtomicUsize, Ordering},
    Arc,
};

use crate::{unix_millis, AccessToken, ClientConfig, SdkClient, UnifiedReadContext};
use astral_sdk_contracts::{
    ExternalSubject, ResourceOperation, UnifiedAuthorizationRequest, UnifiedResourceFacts,
    UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::SigningKey;
use url::Url;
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
        .dispatch_write(
            astral_sdk_contracts::UnifiedSdkWriteExecution::new(
                bundle.clone(),
                b"owner-write",
                b"if-match:7",
            )
            .unwrap(),
            &token,
        )
        .await
        .unwrap();
    assert_eq!(
        result.operation_id,
        bundle.authorization.request.operation_id
    );
    mode.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .dispatch_write(
                astral_sdk_contracts::UnifiedSdkWriteExecution::new(
                    bundle.clone(),
                    b"owner-write",
                    b"if-match:7"
                )
                .unwrap(),
                &token
            )
            .await,
        Err(SdkWriteExecutionError::Unknown)
    ));
    mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        client
            .dispatch_write(
                astral_sdk_contracts::UnifiedSdkWriteExecution::new(
                    bundle.clone(),
                    b"owner-write",
                    b"if-match:7"
                )
                .unwrap(),
                &token
            )
            .await,
        Err(SdkWriteExecutionError::Unknown)
    ));
    assert!(
        crate::PreparedUnifiedWrite::new(bundle.clone(), b"wrong-body", b"if-match:7", &token)
            .is_err()
    );
    mode.store(3, Ordering::SeqCst);
    assert!(
        matches!(client.dispatch_write(astral_sdk_contracts::UnifiedSdkWriteExecution::new(bundle.clone(),b"owner-write",b"if-match:7").unwrap(),&token).await, Err(SdkWriteExecutionError::Denied { audit_id }) if audit_id == "00000000-0000-4000-8000-000000000001")
    );
    for value in [4, 5] {
        mode.store(value, Ordering::SeqCst);
        assert!(matches!(
            client
                .dispatch_write(
                    astral_sdk_contracts::UnifiedSdkWriteExecution::new(
                        bundle.clone(),
                        b"owner-write",
                        b"if-match:7"
                    )
                    .unwrap(),
                    &token
                )
                .await,
            Err(SdkWriteExecutionError::Unknown)
        ));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    server.abort();
}

#[tokio::test]
async fn expired_direct_write_never_claims_the_operation() {
    use crate::{
        PreparedUnifiedWrite, PreparedUnifiedWriteError, SdkWriteExecutionError,
        UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError, UnifiedWriteRecoveryStore,
    };
    use astral_sdk_contracts::{SignedUnifiedWriteBundle, UnifiedWriteIntent};
    use std::{future::Future, pin::Pin, time::Duration};
    struct NeverClaim;
    impl UnifiedWriteRecoveryStore for NeverClaim {
        fn claim_once<'a>(
            &'a self,
            _: &'a UnifiedWriteRecoveryClaim,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>,
                    > + Send
                    + 'a,
            >,
        > {
            panic!("expired candidate reached host storage")
        }
    }

    let client = SdkClient::new(super::config("http://127.0.0.1:1/", true)).unwrap();
    let token = AccessToken::new("test-token").unwrap();
    let mut stale = request(1);
    stale.method = "POST".into();
    stale.timestamp_ms -= 60_000;
    let bundle = SignedUnifiedWriteBundle::sign(
        &SigningKey::from_bytes(&random_bytes()),
        UnifiedWriteIntent::from_actual(stale, b"payload", b"").unwrap(),
    )
    .unwrap();
    let prepared = PreparedUnifiedWrite::new(bundle, b"payload", b"", &token).unwrap();
    let result = prepared
        .dispatch(&client, &NeverClaim, Duration::from_secs(1))
        .await;
    assert!(matches!(
        result,
        Err(PreparedUnifiedWriteError::Execution {
            source: SdkWriteExecutionError::BeforeDispatch(_),
            ..
        })
    ));
}
