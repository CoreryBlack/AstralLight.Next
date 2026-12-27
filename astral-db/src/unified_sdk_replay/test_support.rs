//! Shared signed-Gateway fixtures for isolated SDK repository tests.

use astral_common::unified_gateway::{
    sign_unified_gateway_context, unified_gateway_body_digest, verify_unified_gateway_context,
    verify_unified_sdk_read_execution, ObservedGatewayRequest, UnifiedGatewayContext,
    UnifiedSdkEnvelopeInput, VerifiedUnifiedSdkEnvelope,
};
use astral_sdk_contracts::{
    ApplicationManifest, ExternalSubject, ManifestRoute, ResourceOperation, ResourceResolver,
    SignedUnifiedSdkBusinessReadRequest, UnifiedAuthorizationRequest, UnifiedResourceFacts,
    MAX_REQUEST_BODY_BYTES, UNIFIED_AUTHORIZATION_SCHEMA_VERSION, UNIFIED_SDK_READ_EXECUTION_PATH,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use ed25519_dalek::SigningKey;
use std::{
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub(crate) fn random32() -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

pub(crate) fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

pub(crate) fn envelope_fixture(
    app_id: &str,
    operation_id: &str,
    owner: Option<ExternalSubject>,
) -> (
    VerifiedUnifiedSdkEnvelope,
    SigningKey,
    ApplicationManifest,
    Vec<u8>,
) {
    let now = now_ms();
    let manifest = ApplicationManifest {
        app_id: app_id.into(),
        revision: "revision-1".into(),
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
    };
    let request = UnifiedAuthorizationRequest {
        schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
        app_id: app_id.into(),
        key_id: "app_key".into(),
        manifest_digest: manifest.digest().unwrap(),
        manifest_revision: manifest.revision.clone(),
        request_id: "request-1".into(),
        nonce: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
        timestamp_ms: now,
        session_token_id: id(8).to_string(),
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        },
        method: "GET".into(),
        path: "/items/7".into(),
        action: "read".into(),
        operation_id: operation_id.into(),
        facts: UnifiedResourceFacts {
            resource_type: "item".into(),
            target_id: "7".into(),
            external_tenant_id: "tenant-1".into(),
            owner,
            revision: 1,
            operation: ResourceOperation::Object,
        },
    };
    let key = SigningKey::from_bytes(&random32());
    let body =
        serde_json::to_vec(&SignedUnifiedSdkBusinessReadRequest::sign(&key, request).unwrap())
            .unwrap();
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
        token_digest: random32(),
        audience: "trustgraph".into(),
        method: "POST".into(),
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH.into(),
        body_digest: unified_gateway_body_digest(&body),
        operation_id: None,
        issued_at_ms: now as i64,
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let secret = random32();
    let mac = sign_unified_gateway_context(&secret, &context).unwrap();
    let gateway = verify_unified_gateway_context(
        &secret,
        context,
        &mac,
        &actual,
        now as i64,
        30_000,
        MAX_REQUEST_BODY_BYTES,
    )
    .unwrap();
    let envelope = verify_unified_sdk_read_execution(UnifiedSdkEnvelopeInput {
        gateway: &gateway,
        body: &body,
        manifest: &manifest,
        app_key_id: "app_key",
        app_key: &key.verifying_key(),
    })
    .unwrap();
    (envelope, key, manifest, body)
}
