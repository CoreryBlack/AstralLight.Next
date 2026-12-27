use super::*;
use crate::AuthenticatedActor;
use astral_sdk_contracts::UnifiedResourceFacts;
use std::sync::Arc;

use astral_sdk::{
    AccessToken, PreparedUnifiedWriteError, UnifiedWriteRecoveryClaim,
    UnifiedWriteRecoveryClaimError, UnifiedWriteRecoveryStore,
};
use astral_sdk_contracts::{
    ExternalSubject, ResourceOperation, ResourceResolver, UnifiedWriteVerification,
};
use ed25519_dalek::SigningKey;
use std::{future::Future, pin::Pin};

use crate::{ManifestBuilder, UnifiedRequestBuildInput};

#[derive(Default)]
struct FixtureRecoveryStore(std::sync::Mutex<Option<UnifiedWriteRecoveryClaim>>);

impl UnifiedWriteRecoveryStore for FixtureRecoveryStore {
    fn claim_once<'a>(
        &'a self,
        claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let mut existing = self
                .0
                .lock()
                .map_err(|_| UnifiedWriteRecoveryClaimError::Unknown)?;
            if let Some(previous) = existing.as_ref() {
                return Err(if previous == claim {
                    UnifiedWriteRecoveryClaimError::AlreadyExists
                } else {
                    UnifiedWriteRecoveryClaimError::Conflict
                });
            }
            *existing = Some(claim.clone());
            Ok(claim.clone())
        })
    }
}

struct UnknownRecoveryStore;
impl UnifiedWriteRecoveryStore for UnknownRecoveryStore {
    fn claim_once<'a>(
        &'a self,
        _claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(UnifiedWriteRecoveryClaimError::Unknown) })
    }
}

struct MismatchedRecoveryStore;
impl UnifiedWriteRecoveryStore for MismatchedRecoveryStore {
    fn claim_once<'a>(
        &'a self,
        claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let mut wrong = claim.clone();
            wrong.operation_digest = "0".repeat(64);
            Ok(wrong)
        })
    }
}

struct PendingRecoveryStore;
impl UnifiedWriteRecoveryStore for PendingRecoveryStore {
    fn claim_once<'a>(
        &'a self,
        _claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn app_binding_signs_only_the_registered_actual_owner_request() {
    let mut builder = ManifestBuilder::new("fixture_app", "manifest-1");
    builder
        .ordinary(
            "POST",
            "/records/{id}",
            "test_record",
            None,
            ResourceOperation::Object,
            ResourceResolver::Object {
                target_id_path: "/{id}".into(),
            },
        )
        .unwrap();
    let binding = ApplicationBinding::new(
        Arc::new(builder.build().unwrap()),
        "client_key".into(),
        SigningKey::from_bytes(&[7; 32]),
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
        resource_type: "test_record".into(),
        target_id: "7".into(),
        external_tenant_id: "tenant-a".into(),
        owner: Some(subject.clone()),
        revision: 7,
        operation: ResourceOperation::Object,
    };
    let parts = http::Request::builder()
        .method("POST")
        .uri("/records/7?version=7")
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
    let next = binding
        .build_unified_request(UnifiedRequestBuildInput {
            parts: &parts,
            actor: &actor,
            facts: &facts,
            operation_id: "op-1",
        })
        .unwrap();
    assert_ne!(request.request_id, next.request_id);
    assert_ne!(request.nonce, next.nonce);
    assert_eq!(request.operation_id, next.operation_id);
    assert_eq!(request.path, "/records/7?version=7");
    assert_eq!(request.action, "create");
    let mut wrong_target = facts.clone();
    wrong_target.target_id = "8".into();
    assert!(binding
        .build_unified_request(UnifiedRequestBuildInput {
            parts: &parts,
            actor: &actor,
            facts: &wrong_target,
            operation_id: "op-1",
        })
        .is_err());
    assert!(binding
        .build_unified_request(UnifiedRequestBuildInput {
            parts: &parts,
            actor: &actor,
            facts: &facts,
            operation_id: "INVALID",
        })
        .is_err());
    let now = request.timestamp_ms;
    let make_input = || UnifiedSigningInput {
        request: request.clone(),
        parts: &parts,
        actor: &actor,
        operation_id: "op-1",
        facts: &facts,
        body: b"body",
        metadata: b"if-match:7",
    };
    let signed = binding.sign_unified_write(make_input()).unwrap();
    let context = UnifiedWriteContext {
        app_id: &binding.manifest.app_id,
        subject: &actor.subject,
        session_token_id: &actor.session_token_id,
        method: "POST",
        path_and_query: "/records/7?version=7",
        action: "create",
        operation_id: "op-1",
        facts: &facts,
    };
    signed
        .verify_actual(UnifiedWriteVerification {
            key: &binding.signing_key.verifying_key(),
            key_id: &binding.key_id,
            manifest: &binding.manifest,
            context: &context,
            body: b"body",
            metadata: b"if-match:7",
            now_ms: now,
        })
        .unwrap();
    let other_parts = http::Request::builder()
        .method("POST")
        .uri("/records/7?version=8")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert!(binding
        .sign_unified_write(UnifiedSigningInput {
            parts: &other_parts,
            ..make_input()
        })
        .is_err());
    assert!(binding
        .sign_unified_write(UnifiedSigningInput {
            operation_id: "another-op",
            ..make_input()
        })
        .is_err());
    let mut changed_facts = facts.clone();
    changed_facts.revision += 1;
    assert!(binding
        .sign_unified_write(UnifiedSigningInput {
            facts: &changed_facts,
            ..make_input()
        })
        .is_err());
    let other_actor = AuthenticatedActor {
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-2".into(),
        },
        session_token_id: actor.session_token_id.clone(),
        gateway_access_token: AccessToken::new("local-test-token").unwrap(),
    };
    assert!(binding
        .sign_unified_write(UnifiedSigningInput {
            actor: &other_actor,
            ..make_input()
        })
        .is_err());
    let mut unregistered = request.clone();
    unregistered.action = "update".into();
    assert!(binding
        .sign_unified_write(UnifiedSigningInput {
            request: unregistered,
            ..make_input()
        })
        .is_err());

    use astral_sdk::{ClientConfig, SdkClient, SdkWriteExecutionError};
    use astral_sdk_contracts::{UnifiedSdkWriteExecution, UNIFIED_SDK_WRITE_EXECUTION_PATH};
    use axum::{
        extract::State,
        http::{header::AUTHORIZATION, HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::post,
        Json, Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    async fn unavailable(
        State(calls): State<Arc<AtomicUsize>>,
        headers: HeaderMap,
        Json(execution): Json<UnifiedSdkWriteExecution>,
    ) -> Response {
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
            Some("Bearer local-test-token")
        );
        assert_eq!(
            execution.decode_inputs().unwrap(),
            (b"body".to_vec(), b"if-match:7".to_vec())
        );
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(unavailable))
        .with_state(calls.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let config = ClientConfig::new(
        format!("http://{address}/").parse().unwrap(),
        std::time::Duration::from_secs(2),
        4096,
        "decision_key",
        binding.signing_key.verifying_key(),
    )
    .with_insecure_loopback_http(true);
    let client = SdkClient::new(config).unwrap();
    let prepared = binding.prepare_unified_write(make_input()).unwrap();
    let expected = prepared.recovery_claim().clone();
    let error = prepared
        .dispatch(
            &client,
            &UnknownRecoveryStore,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        PreparedUnifiedWriteError::Recovery {
            source: UnifiedWriteRecoveryClaimError::Unknown,
            ..
        }
    ));
    assert_eq!(error.recovery_claim(), &expected);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let prepared = binding.prepare_unified_write(make_input()).unwrap();
    let expected = prepared.recovery_claim().clone();
    let error = prepared
        .dispatch(
            &client,
            &MismatchedRecoveryStore,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        PreparedUnifiedWriteError::RecoveryMismatch { .. }
    ));
    assert_eq!(error.recovery_claim(), &expected);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let prepared = binding.prepare_unified_write(make_input()).unwrap();
    let expected = prepared.recovery_claim().clone();
    let error = prepared
        .dispatch(
            &client,
            &PendingRecoveryStore,
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        PreparedUnifiedWriteError::RecoveryUnknown { .. }
    ));
    assert_eq!(error.recovery_claim(), &expected);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let store = FixtureRecoveryStore::default();
    let prepared = binding.prepare_unified_write(make_input()).unwrap();
    let lookup = prepared.recovery_lookup().clone();
    let expected = prepared.recovery_claim().clone();
    assert_eq!(lookup.app_id, binding.manifest.app_id);
    assert_eq!(lookup.operation_id, "op-1");
    let error = prepared
        .dispatch(&client, &store, std::time::Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        PreparedUnifiedWriteError::Execution {
            source: SdkWriteExecutionError::Unknown,
            ..
        }
    ));
    assert_eq!(error.recovery_claim(), &expected);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let duplicate = binding.prepare_unified_write(make_input()).unwrap();
    assert!(matches!(
        duplicate
            .dispatch(&client, &store, std::time::Duration::from_secs(1))
            .await,
        Err(PreparedUnifiedWriteError::Recovery {
            source: UnifiedWriteRecoveryClaimError::AlreadyExists,
            ..
        })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let conflict = binding
        .prepare_unified_write(UnifiedSigningInput {
            body: b"changed body",
            ..make_input()
        })
        .unwrap();
    assert!(matches!(
        conflict
            .dispatch(&client, &store, std::time::Duration::from_secs(1))
            .await,
        Err(PreparedUnifiedWriteError::Recovery {
            source: UnifiedWriteRecoveryClaimError::Conflict,
            ..
        })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(lookup.operation_id, "op-1");
    server.abort();
}
