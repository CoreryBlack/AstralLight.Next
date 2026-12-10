use std::sync::atomic::{AtomicUsize, Ordering};

use astral_sdk_contracts::{
    ExternalSubject, ManifestRoute, ResourceOperation, ResourceResolver,
    SignedUnifiedTargetChallenge, SignedUnifiedTargetObservation, UnifiedAuthorizationRequest,
    UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use axum::body::{to_bytes, Body};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use tokio::sync::Notify;
use tower::ServiceExt;

use super::*;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

struct Resolver {
    facts: UnifiedResourceFacts,
    calls: Arc<AtomicUsize>,
    started: Arc<Notify>,
    delay: Duration,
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
            self.started.notify_one();
            tokio::time::sleep(self.delay).await;
            Ok(ResolvedUnifiedTarget {
                facts: self.facts.clone(),
                observed_at_ms: now_ms().unwrap(),
                expires_at_ms: challenge.expires_at_ms,
            })
        })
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

fn manifest() -> ApplicationManifest {
    ApplicationManifest {
        app_id: "sample_app".into(),
        revision: "manifest-1".into(),
        routes: vec![ManifestRoute {
            method: "GET".into(),
            path: "/items/{id}".into(),
            resource_type: "item".into(),
            action: "read".into(),
            operation: ResourceOperation::Object,
            resolver: ResourceResolver::Object {
                target_id_path: "/{id}".into(),
            },
        }],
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
        session_token_id: "session-1".into(),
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

fn challenge(
    request: &UnifiedAuthorizationRequest,
    key: &SigningKey,
) -> SignedUnifiedTargetChallenge {
    let now = now_ms().unwrap();
    let challenge = UnifiedTargetChallenge::new(
        request,
        URL_SAFE_NO_PAD.encode(random::<16>()),
        now,
        now + 4_000,
    )
    .unwrap();
    SignedUnifiedTargetChallenge::sign("platform_key", key, challenge).unwrap()
}

fn http_request(challenge: &SignedUnifiedTargetChallenge) -> http::Request<Body> {
    http::Request::builder()
        .method("POST")
        .uri(UNIFIED_TARGET_OBSERVATION_PATH)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(challenge).unwrap()))
        .unwrap()
}

fn owner(
    platform_key: &SigningKey,
    owner_key: &SigningKey,
    resolver: Arc<Resolver>,
    capacity: usize,
    timeout: Duration,
) -> Router {
    Arc::new(
        UnifiedTargetOwner::new(
            UnifiedTargetOwnerConfig {
                manifest: manifest(),
                platform_key_id: "platform_key".into(),
                platform_key: platform_key.verifying_key(),
                owner_key_id: "owner_key".into(),
                owner_key: owner_key.clone(),
                max_in_flight: capacity,
                lookup_timeout: timeout,
            },
            resolver,
        )
        .unwrap(),
    )
    .router()
}

#[tokio::test]
async fn owner_endpoint_authenticates_then_resolves_and_signs_exact_target() {
    let platform_key = SigningKey::from_bytes(&random());
    let owner_key = SigningKey::from_bytes(&random());
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(Resolver {
        facts: facts(),
        calls: calls.clone(),
        started: Arc::new(Notify::new()),
        delay: Duration::ZERO,
    });
    let router = owner(
        &platform_key,
        &owner_key,
        resolver,
        4,
        Duration::from_secs(1),
    );
    let request = request();
    let signed = challenge(&request, &platform_key);

    let mut forged = signed.clone();
    forged.challenge.target_id = "8".into();
    let response = router.clone().oneshot(http_request(&forged)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let mut other_app = request.clone();
    other_app.app_id = "other_app".into();
    let response = router
        .clone()
        .oneshot(http_request(&challenge(&other_app, &platform_key)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let response = router.clone().oneshot(http_request(&signed)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let observation: SignedUnifiedTargetObservation = serde_json::from_slice(&body).unwrap();
    let verified = observation
        .verify(
            &owner_key.verifying_key(),
            "owner_key",
            &signed.challenge,
            &request,
            now_ms().unwrap(),
        )
        .unwrap();
    assert_eq!(verified.facts(), &request.facts);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let mut other_tenant = request.clone();
    other_tenant.facts.external_tenant_id = "tenant-b".into();
    let response = router
        .clone()
        .oneshot(http_request(&challenge(&other_tenant, &platform_key)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let oversized = http::Request::builder()
        .method("POST")
        .uri(UNIFIED_TARGET_OBSERVATION_PATH)
        .header("content-type", "application/json")
        .body(Body::from(vec![b' '; 4097]))
        .unwrap();
    assert_eq!(
        router.oneshot(oversized).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn owner_endpoint_bounds_lookup_time_and_in_flight_requests() {
    let platform_key = SigningKey::from_bytes(&random());
    let owner_key = SigningKey::from_bytes(&random());
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let resolver = Arc::new(Resolver {
        facts: facts(),
        calls: calls.clone(),
        started: started.clone(),
        delay: Duration::from_millis(100),
    });
    let signed = challenge(&request(), &platform_key);
    let router = owner(
        &platform_key,
        &owner_key,
        resolver.clone(),
        1,
        Duration::from_millis(500),
    );
    let first = tokio::spawn(router.clone().oneshot(http_request(&signed)));
    started.notified().await;
    assert_eq!(
        router
            .oneshot(http_request(&signed))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let timeout_router = owner(
        &platform_key,
        &owner_key,
        resolver,
        1,
        Duration::from_millis(5),
    );
    assert_eq!(
        timeout_router
            .oneshot(http_request(&signed))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
