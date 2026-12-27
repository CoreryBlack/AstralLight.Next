use super::*;
use crate::{ManifestBuilder, UnifiedRequestBuildInput};
use astral_sdk::{AccessToken, ClientConfig, SdkClient};
use astral_sdk_contracts::{
    ExternalSubject, ResourceOperation, ResourceResolver, SignedUnifiedSdkBusinessReadResponse,
    UnifiedSdkBusinessReadResponse, UNIFIED_SDK_READ_EXECUTION_PATH,
};
use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Mock {
    application_key: VerifyingKey,
    decision_key: SigningKey,
    calls: Arc<AtomicUsize>,
}

async fn mock_read(
    State(state): State<Mock>,
    headers: HeaderMap,
    Json(signed): Json<SignedUnifiedSdkBusinessReadRequest>,
) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
        Some("Bearer local-test-token")
    );
    assert!(signed.verify(&state.application_key).is_ok());
    assert_eq!(signed.authorization.request.path, "/items/7?view=1");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let audit = "00000000-0000-4000-8000-000000000001";
    let output = UnifiedSdkBusinessReadResponse::new(
        &signed.authorization.request,
        audit,
        (now / 1_000 + 4) as i64,
        b"owner-data",
    )
    .unwrap();
    let output =
        SignedUnifiedSdkBusinessReadResponse::sign("decision_key", &state.decision_key, output)
            .unwrap();
    let mut response = Json(serde_json::json!({"success":true,"code":200,"message":"ok","timestamp":1,"traceId":signed.authorization.request.request_id,"data":output})).into_response();
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-authorization-audit-id", audit.parse().unwrap());
    response
}

#[tokio::test]
async fn prepared_read_binds_actual_request_before_single_dispatch() {
    let mut builder = ManifestBuilder::new("sample_app", "manifest-1");
    builder
        .ordinary(
            "GET",
            "/items/{id}",
            "item",
            None,
            ResourceOperation::Object,
            ResourceResolver::Object {
                target_id_path: "/{id}".into(),
            },
        )
        .unwrap();
    let application_key = SigningKey::from_bytes(&[7; 32]);
    let decision_key = SigningKey::from_bytes(&[8; 32]);
    let binding = ApplicationBinding::new(
        Arc::new(builder.build().unwrap()),
        "app_key".into(),
        application_key.clone(),
    )
    .unwrap();
    let subject = ExternalSubject {
        issuer: "issuer.example".into(),
        subject: "subject-1".into(),
    };
    let actor = AuthenticatedActor {
        subject: subject.clone(),
        session_token_id: "session-1".into(),
        gateway_access_token: AccessToken::new("local-test-token").unwrap(),
    };
    let facts = UnifiedResourceFacts {
        resource_type: "item".into(),
        target_id: "7".into(),
        external_tenant_id: "tenant-a".into(),
        owner: Some(subject.clone()),
        revision: 7,
        operation: ResourceOperation::Object,
    };
    let parts = http::Request::builder()
        .method("GET")
        .uri("/items/7?view=1")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let request = binding
        .build_unified_request(UnifiedRequestBuildInput {
            parts: &parts,
            actor: &actor,
            facts: &facts,
            operation_id: "op-1",
        })
        .unwrap();
    assert_eq!(request.path, "/items/7?view=1");
    assert_eq!(request.action, "read");
    let input = || UnifiedSigningInput {
        request: request.clone(),
        parts: &parts,
        actor: &actor,
        operation_id: "op-1",
        facts: &facts,
        body: b"",
        metadata: b"",
    };
    // Externally supplied candidates must re-establish their registration.
    for field in [
        "app", "key", "digest", "revision", "action", "session", "subject",
    ] {
        let mut candidate = input();
        let r = &mut candidate.request;
        match field {
            "app" => r.app_id.push('x'),
            "key" => r.key_id.push('x'),
            "digest" => r.manifest_digest = "0".repeat(64),
            "revision" => r.manifest_revision.push('1'),
            "action" => r.action = "export".into(),
            "session" => r.session_token_id.push('x'),
            "subject" => r.subject.subject.push('x'),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                binding.prepare_unified_read(candidate),
                Err(UnifiedSigningError::Mismatch)
            ),
            "{field}"
        );
    }
    let wrong_parts = http::Request::builder()
        .method("GET")
        .uri("/items/7?view=2")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert!(binding
        .prepare_unified_read(UnifiedSigningInput {
            parts: &wrong_parts,
            ..input()
        })
        .is_err());
    assert!(binding
        .prepare_unified_read(UnifiedSigningInput {
            operation_id: "other-op",
            ..input()
        })
        .is_err());
    assert!(binding
        .prepare_unified_read(UnifiedSigningInput {
            body: b"body",
            ..input()
        })
        .is_err());
    assert!(binding
        .prepare_unified_read(UnifiedSigningInput {
            metadata: b"if-match:7",
            ..input()
        })
        .is_err());
    let mut changed_facts = facts.clone();
    changed_facts.revision = 8;
    assert!(binding
        .prepare_unified_read(UnifiedSigningInput {
            facts: &changed_facts,
            ..input()
        })
        .is_err());
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(mock_read))
        .with_state(Mock {
            application_key: application_key.verifying_key(),
            decision_key: decision_key.clone(),
            calls: calls.clone(),
        });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        format!("http://{address}/").parse().unwrap(),
        std::time::Duration::from_secs(2),
        8192,
        "decision_key",
        decision_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let result = binding
        .prepare_unified_read(input())
        .unwrap()
        .dispatch(&client, 1024)
        .await
        .unwrap();
    assert_eq!(result.body, b"owner-data");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.abort();
}
