use super::*;
/// Pins must be selected from deployment-owned registration, never from the
/// request. `observation` must have been verified using the registered owner.
struct FixtureInput<'a> {
    pub gateway: &'a VerifiedUnifiedGatewayContext,
    pub body: &'a [u8],
    pub manifest: &'a ApplicationManifest,
    pub app_key_id: &'a str,
    pub app_key: &'a VerifyingKey,
    pub observation: &'a VerifiedUnifiedTargetObservation,
    pub mapping: UnifiedSdkMappedTarget,
}

/// Bind the signed business method and target into an ordinary request. It
/// cannot mint an authority proof or establish the candidate mapping.
fn bind_execution(
    input: FixtureInput<'_>,
) -> Result<BoundUnifiedRequest, UnifiedAuthorizationRequestError> {
    let pins = UnifiedSdkEnvelopeInput {
        gateway: input.gateway,
        body: input.body,
        manifest: input.manifest,
        app_key_id: input.app_key_id,
        app_key: input.app_key,
    };
    let envelope = match input.gateway.context().path_and_query.as_str() {
        UNIFIED_SDK_READ_EXECUTION_PATH => verify_unified_sdk_read_execution(pins)?,
        UNIFIED_SDK_WRITE_EXECUTION_PATH => {
            verify_unified_sdk_write_execution(pins)?
                .into_parts()
                .0
                .into_parts()
                .0
        }
        _ => return Err(UnifiedAuthorizationRequestError::Invalid),
    };
    bind_verified_unified_sdk_request(&envelope, input.observation, input.mapping)
}

use astral_sdk_contracts::{
    ExternalSubject, ManifestRoute, ResourceResolver, SignedUnifiedTargetChallenge,
    SignedUnifiedTargetObservation, SignedUnifiedWriteBundle, UnifiedAuthorizationRequest,
    UnifiedResourceFacts, UnifiedTargetChallenge, UnifiedWriteIntent,
    UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};

use crate::unified_gateway::{
    sign_unified_gateway_context, verify_unified_gateway_context, ObservedGatewayRequest,
    UnifiedGatewayContext,
};
use astral_types::unified_authorization::CandidateIdentity;

fn random<const N: usize>() -> [u8; N] {
    let mut value = [0; N];
    OsRng.fill_bytes(&mut value);
    value
}

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn manifest(app_id: &str) -> ApplicationManifest {
    let routes = [("GET", "read"), ("HEAD", "read"), ("POST", "write")]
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
        .collect();
    ApplicationManifest {
        app_id: app_id.into(),
        revision: "revision-1".into(),
        routes,
    }
}

fn gateway(body: &[u8], secret: &[u8; 32]) -> VerifiedUnifiedGatewayContext {
    let path = if serde_json::from_slice::<UnifiedSdkWriteExecution>(body).is_ok() {
        UNIFIED_SDK_WRITE_EXECUTION_PATH
    } else {
        UNIFIED_SDK_READ_EXECUTION_PATH
    };
    let now = now_ms();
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
    let signature = sign_unified_gateway_context(secret, &context).unwrap();
    verify_unified_gateway_context(
        secret,
        context,
        &signature,
        &actual,
        now as i64,
        30_000,
        MAX_REQUEST_BODY_BYTES,
    )
    .unwrap()
}

fn observation(request: &UnifiedAuthorizationRequest) -> VerifiedUnifiedTargetObservation {
    let platform = SigningKey::from_bytes(&random());
    let owner = SigningKey::from_bytes(&random());
    let now = now_ms();
    let challenge =
        UnifiedTargetChallenge::new(request, "AgICAgICAgICAgICAgICAg", now, now + 4_000).unwrap();
    let verified_challenge =
        SignedUnifiedTargetChallenge::sign("platform_key", &platform, challenge.clone())
            .unwrap()
            .verify(&platform.verifying_key(), "platform_key", now)
            .unwrap();
    SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner,
        &verified_challenge,
        request.facts.clone(),
        now,
        now + 4_000,
    )
    .unwrap()
    .verify(
        &owner.verifying_key(),
        "owner_key",
        &challenge,
        request,
        now,
    )
    .unwrap()
}

struct Fixture {
    key: SigningKey,
    public: VerifyingKey,
    manifest: ApplicationManifest,
    request: SignedUnifiedAuthorizationRequest,
    body: Vec<u8>,
    secret: [u8; 32],
    gateway: VerifiedUnifiedGatewayContext,
    observation: VerifiedUnifiedTargetObservation,
}

impl Fixture {
    fn new(app_id: &str, method: &str) -> Self {
        let key = SigningKey::from_bytes(&random());
        let public = key.verifying_key();
        let manifest = manifest(app_id);
        let subject = ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        };
        let request = UnifiedAuthorizationRequest {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: app_id.into(),
            key_id: "app_key".into(),
            manifest_digest: manifest.digest().unwrap(),
            manifest_revision: manifest.revision.clone(),
            request_id: "request-1".into(),
            nonce: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
            timestamp_ms: now_ms(),
            session_token_id: id(8).to_string(),
            subject: subject.clone(),
            method: method.into(),
            path: "/items/7".into(),
            action: if method == "POST" { "write" } else { "read" }.into(),
            operation_id: "operation-1".into(),
            facts: UnifiedResourceFacts {
                resource_type: "item".into(),
                target_id: "7".into(),
                external_tenant_id: "tenant-a".into(),
                owner: Some(subject),
                revision: 7,
                operation: ResourceOperation::Object,
            },
        };
        let observation = observation(&request);
        let request = SignedUnifiedAuthorizationRequest::sign(&key, request).unwrap();
        let body = if method == "POST" {
            let bundle = SignedUnifiedWriteBundle::sign(
                &key,
                UnifiedWriteIntent::from_actual(request.request.clone(), b"test", b"").unwrap(),
            )
            .unwrap();
            serde_json::to_vec_pretty(&UnifiedSdkWriteExecution::new(bundle, b"test", b"").unwrap())
                .unwrap()
        } else {
            serde_json::to_vec_pretty(
                &SignedUnifiedSdkBusinessReadRequest::sign(&key, request.request.clone()).unwrap(),
            )
            .unwrap()
        };
        let secret = random();
        let gateway = gateway(&body, &secret);
        Self {
            key,
            public,
            manifest,
            request,
            body,
            secret,
            gateway,
            observation,
        }
    }

    fn input(&self) -> FixtureInput<'_> {
        FixtureInput {
            gateway: &self.gateway,
            body: &self.body,
            manifest: &self.manifest,
            app_key_id: "app_key",
            app_key: &self.public,
            observation: &self.observation,
            mapping: UnifiedSdkMappedTarget {
                subject_user: id(1),
                subject_identity_card: id(2),
                tenant: id(4),
                owner: Some(id(1)),
                relation: TenantRelation::Unknown,
                mapping_digest: [11; 32],
                valid_until: (now_ms() / 1_000 + 30) as i64,
            },
        }
    }

    fn envelope_input<'a>(
        &'a self,
        gateway: &'a VerifiedUnifiedGatewayContext,
        body: &'a [u8],
    ) -> UnifiedSdkEnvelopeInput<'a> {
        UnifiedSdkEnvelopeInput {
            gateway,
            body,
            manifest: &self.manifest,
            app_key_id: "app_key",
            app_key: &self.public,
        }
    }
}

#[test]
fn write_envelope_binds_the_full_gateway_body_to_mutation_candidate() {
    let fixture = Fixture::new("sample_app", "POST");
    let build = |body: &[u8]| {
        SignedUnifiedWriteBundle::sign(
            &fixture.key,
            UnifiedWriteIntent::from_actual(fixture.request.request.clone(), body, b"if-match:7")
                .unwrap(),
        )
        .unwrap()
    };
    let first = build(b"first");
    let second = build(b"other");
    let first_execution =
        UnifiedSdkWriteExecution::new(first.clone(), b"first", b"if-match:7").unwrap();
    let first_bytes = serde_json::to_vec(&first_execution).unwrap();
    let second_bytes = serde_json::to_vec(
        &UnifiedSdkWriteExecution::new(second.clone(), b"other", b"if-match:7").unwrap(),
    )
    .unwrap();
    let first_gateway = gateway(&first_bytes, &fixture.secret);
    let second_gateway = gateway(&second_bytes, &fixture.secret);
    let verified =
        verify_unified_sdk_write_execution(fixture.envelope_input(&first_gateway, &first_bytes))
            .unwrap();
    let changed =
        verify_unified_sdk_write_execution(fixture.envelope_input(&second_gateway, &second_bytes))
            .unwrap();
    let (verified, actual, meta) = verified.into_parts();
    assert_eq!(actual, b"first");
    assert_eq!(meta, b"if-match:7");
    let (changed, _, _) = changed.into_parts();
    assert_eq!(verified.bundle(), &first);
    let first_bound = bind_verified_unified_sdk_request(
        verified.authorization_envelope(),
        &fixture.observation,
        fixture.input().mapping,
    )
    .unwrap();
    let second_bound = bind_verified_unified_sdk_request(
        changed.authorization_envelope(),
        &fixture.observation,
        fixture.input().mapping,
    )
    .unwrap();
    assert_eq!(first_bound.kind(), UnifiedRequestKind::Mutation);
    assert_ne!(first_bound.digest(), second_bound.digest());
    assert!(verify_unified_sdk_write_execution(
        fixture.envelope_input(&first_gateway, &second_bytes)
    )
    .is_err());

    let mut altered = first_execution;
    altered.bundle.write.intent.body_sha256 = second.write.intent.body_sha256;
    let altered_bytes = serde_json::to_vec(&altered).unwrap();
    let altered_gateway = gateway(&altered_bytes, &fixture.secret);
    assert!(verify_unified_sdk_write_execution(
        fixture.envelope_input(&altered_gateway, &altered_bytes)
    )
    .is_err());
    assert!(verify_unified_sdk_read_execution(
        fixture.envelope_input(&first_gateway, &first_bytes)
    )
    .is_err());
}

#[test]
fn business_method_not_transport_method_controls_request_kind() {
    for (method, expected) in [
        ("GET", UnifiedRequestKind::Read),
        ("HEAD", UnifiedRequestKind::Read),
        ("POST", UnifiedRequestKind::Mutation),
    ] {
        let fixture = Fixture::new("sample_app", method);
        let bound = bind_execution(fixture.input()).unwrap();
        assert_eq!(bound.kind(), expected);
        assert_eq!(
            bound
                .policy_request(id(20), std::time::Duration::from_secs(1))
                .unwrap()
                .kind(),
            expected
        );
        assert_eq!(
            bound.target_valid_until(),
            Some(
                ((fixture.request.request.timestamp_ms + MAX_REQUEST_CLOCK_SKEW_MS - 1_000) / 1_000)
                    as i64
            )
        );
        assert!(bound.requires_fresh_target_observation());
    }
}

#[test]
fn sdk_request_cannot_substitute_body_business_method_key_or_session() {
    let fixture = Fixture::new("sample_app", "GET");
    let mut changed: SignedUnifiedSdkBusinessReadRequest =
        serde_json::from_slice(&fixture.body).unwrap();
    changed.authorization.request.method = "HEAD".into();
    let body = serde_json::to_vec(&changed).unwrap();
    let mut input = fixture.input();
    input.body = &body;
    assert!(bind_execution(input).is_err());
    let changed_gateway = gateway(&body, &fixture.secret);
    let mut input = fixture.input();
    input.body = &body;
    input.gateway = &changed_gateway;
    assert!(bind_execution(input).is_err());

    let mut input = fixture.input();
    input.app_key_id = "other_key";
    assert!(bind_execution(input).is_err());
    let wrong_public = SigningKey::from_bytes(&random()).verifying_key();
    let mut input = fixture.input();
    input.app_key = &wrong_public;
    assert!(bind_execution(input).is_err());

    let mut changed = fixture.request.request.clone();
    changed.session_token_id = id(10).to_string();
    let body = serde_json::to_vec(
        &SignedUnifiedSdkBusinessReadRequest::sign(&fixture.key, changed).unwrap(),
    )
    .unwrap();
    let changed_gateway = gateway(&body, &fixture.secret);
    let mut input = fixture.input();
    input.body = &body;
    input.gateway = &changed_gateway;
    assert!(bind_execution(input).is_err());
}

#[test]
fn rejects_manifest_target_mapping_and_cross_request_observation() {
    let fixture = Fixture::new("sample_app", "GET");
    let mut wrong_manifest = fixture.manifest.clone();
    wrong_manifest.revision = "revision-2".into();
    let mut input = fixture.input();
    input.manifest = &wrong_manifest;
    assert!(bind_execution(input).is_err());

    let mut input = fixture.input();
    input.mapping.owner = None;
    assert!(bind_execution(input).is_err());
    let mut input = fixture.input();
    input.mapping.tenant = id(0);
    assert!(bind_execution(input).is_err());
    let mut input = fixture.input();
    input.mapping.subject_user = id(10);
    assert!(bind_execution(input).is_err());
    let mut input = fixture.input();
    input.mapping.subject_identity_card = id(10);
    assert!(bind_execution(input).is_err());
    let mut input = fixture.input();
    input.mapping.mapping_digest = [0; 32];
    assert!(bind_execution(input).is_err());
    let mut input = fixture.input();
    input.mapping.valid_until = (now_ms() / 1_000) as i64;
    assert!(bind_execution(input).is_err());

    let mut changed = fixture.request.request.clone();
    changed.operation_id = "operation-2".into();
    let body = serde_json::to_vec(
        &SignedUnifiedSdkBusinessReadRequest::sign(&fixture.key, changed).unwrap(),
    )
    .unwrap();
    let changed_gateway = gateway(&body, &fixture.secret);
    let mut input = fixture.input();
    input.body = &body;
    input.gateway = &changed_gateway;
    assert!(bind_execution(input).is_err());
}

#[test]
fn rejects_gateway_session_that_expired_after_initial_verification() {
    let fixture = Fixture::new("sample_app", "GET");
    let now = now_ms() as i64;
    let earlier = now - 10_000;
    let mut context = fixture.gateway.context().clone();
    context.issued_at_ms = earlier;
    context.token_expires_at = (now - 5_000) / 1_000;
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &fixture.body,
        operation_id: None,
    };
    let signature = sign_unified_gateway_context(&fixture.secret, &context).unwrap();
    let previously_verified = verify_unified_gateway_context(
        &fixture.secret,
        context,
        &signature,
        &actual,
        earlier,
        30_000,
        MAX_REQUEST_BODY_BYTES,
    )
    .unwrap();
    let mut input = fixture.input();
    input.gateway = &previously_verified;
    assert!(matches!(
        bind_execution(input),
        Err(UnifiedAuthorizationRequestError::Expired)
    ));
}

#[test]
fn target_key_is_scoped_to_application_and_mapping_expiry_is_conservative() {
    let one = Fixture::new("sample_app", "GET");
    let two = Fixture::new("other_app", "GET");
    let first = bind_execution(one.input()).unwrap();
    let second = bind_execution(two.input()).unwrap();
    assert_ne!(first.target_dependency(), second.target_dependency());

    let mut input = one.input();
    let early_expiry = (now_ms() / 1_000 + 1) as i64;
    input.mapping.valid_until = early_expiry;
    let limited = bind_execution(input).unwrap();
    assert_eq!(limited.target_valid_until(), Some(early_expiry));
    let mut input = one.input();
    input.mapping.mapping_digest = [12; 32];
    let next_generation = bind_execution(input).unwrap();
    assert_ne!(first.digest(), next_generation.digest());
}
