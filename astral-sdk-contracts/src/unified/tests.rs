use super::*;

#[test]
fn business_recovery_lookup_is_strict_and_bounded() {
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: "course-app".into(),
        operation_id: "op-1".into(),
    };
    lookup.validate().unwrap();
    let bytes = serde_json::to_vec(&lookup).unwrap();
    assert_eq!(
        serde_json::from_slice::<UnifiedSdkBusinessRecoveryLookup>(&bytes).unwrap(),
        lookup
    );
    assert!(serde_json::from_str::<UnifiedSdkBusinessRecoveryLookup>(
        r#"{"appId":"course-app","operationId":"op-1","extra":true}"#
    )
    .is_err());
    assert!(UnifiedSdkBusinessRecoveryLookup {
        app_id: "../app".into(),
        operation_id: "op-1".into()
    }
    .validate()
    .is_err());
    assert!(UnifiedSdkBusinessRecoveryLookup {
        app_id: "app".into(),
        operation_id: "a".repeat(65)
    }
    .validate()
    .is_err());
    let observation = UnifiedSdkBusinessRecoveryObservation {
        app_id: lookup.app_id.clone(),
        operation_id: lookup.operation_id.clone(),
        recorded_at: 100,
        observed_at: 101,
    };
    observation.validate_for(&lookup).unwrap();
    let mut changed = observation.clone();
    changed.operation_id = "other-operation".into();
    assert!(changed.validate_for(&lookup).is_err());
    changed = observation;
    changed.observed_at = 99;
    assert!(changed.validate_for(&lookup).is_err());
}
use crate::{
    ApplicationManifest, AuthorizationRequest, ManifestRoute, ResourceFacts, ResourceResolver,
    SignedAuthorizationRequest,
};

const NOW: u64 = 1_800_000_000_000;

fn key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn manifest() -> ApplicationManifest {
    ApplicationManifest {
        app_id: "messaging_app".into(),
        revision: "manifest-2".into(),
        routes: vec![ManifestRoute {
            method: "POST".into(),
            path: "/messages/{id}".into(),
            resource_type: "message_record".into(),
            action: "create".into(),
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
        nonce: URL_SAFE_NO_PAD.encode([7; 16]),
        timestamp_ms: NOW,
        session_token_id: "session-token-1".into(),
        subject: ExternalSubject {
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
        },
        method: "POST".into(),
        path: "/messages/7".into(),
        action: "create".into(),
        operation_id: "op-1".into(),
        facts: UnifiedResourceFacts {
            resource_type: "message_record".into(),
            target_id: "7".into(),
            external_tenant_id: "tenant-a".into(),
            owner: Some(ExternalSubject {
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
            }),
            revision: 7,
            operation: ResourceOperation::Object,
        },
    }
}

#[test]
fn business_read_response_binds_request_audit_deadline_and_exact_output() {
    let mut request = request();
    request.method = "GET".into();
    let audit = "00000000-0000-4000-8000-000000000001";
    let response = UnifiedSdkBusinessReadResponse::new(
        &request,
        audit,
        (NOW / 1000 + 4) as i64,
        b"private-output",
    )
    .unwrap();
    assert_eq!(
        response.decode_for(&request, NOW).unwrap(),
        b"private-output"
    );
    let signer = key();
    let signed =
        SignedUnifiedSdkBusinessReadResponse::sign("decision_key", &signer, response.clone())
            .unwrap();
    assert_eq!(
        signed
            .verify(&signer.verifying_key(), "decision_key", &request, NOW)
            .unwrap(),
        b"private-output"
    );
    assert!(signed
        .verify(&key().verifying_key(), "decision_key", &request, NOW)
        .is_err());
    let mut altered = serde_json::to_value(&signed).unwrap();
    altered["response"]["bodyBase64"] = URL_SAFE_NO_PAD.encode(b"private-outpux").into();
    assert!(
        serde_json::from_value::<SignedUnifiedSdkBusinessReadResponse>(altered)
            .unwrap()
            .verify(&signer.verifying_key(), "decision_key", &request, NOW)
            .is_err()
    );
    assert!(!format!("{response:?}").contains("private-output"));
    assert!(response.decode_for(&request, NOW + 4_000).is_err());
    let mut changed = request.clone();
    changed.nonce = URL_SAFE_NO_PAD.encode([8; 16]);
    assert!(response.decode_for(&changed, NOW).is_err());
    let mut wire = serde_json::to_value(&response).unwrap();
    wire["bodyBase64"] = "cHJpdmF0ZS1vdXRwdXQ=".into();
    assert!(
        serde_json::from_value::<UnifiedSdkBusinessReadResponse>(wire)
            .unwrap()
            .decode_for(&request, NOW)
            .is_err()
    );
    assert!(UnifiedSdkBusinessReadResponse::new(
        &request,
        "invalid",
        (NOW / 1000 + 4) as i64,
        b"x"
    )
    .is_err());
    request.method = "HEAD".into();
    assert!(
        UnifiedSdkBusinessReadResponse::new(&request, audit, (NOW / 1000 + 4) as i64, b"x")
            .is_err()
    );
    assert!(UnifiedSdkBusinessReadResponse::new(
        &request,
        audit,
        (NOW / 1000 + 4) as i64,
        &vec![0; MAX_UNIFIED_SDK_READ_OUTPUT_BYTES + 1]
    )
    .is_err());
}

#[test]
fn business_read_request_has_a_separate_signature_domain() {
    let signer = key();
    let mut original = request();
    original.method = "GET".into();
    let read = SignedUnifiedSdkBusinessReadRequest::sign(&signer, original.clone()).unwrap();
    read.verify(&signer.verifying_key()).unwrap();
    let decision_only = SignedUnifiedAuthorizationRequest::sign(&signer, original.clone()).unwrap();
    assert!(
        serde_json::from_value::<SignedUnifiedSdkBusinessReadRequest>(
            serde_json::to_value(decision_only).unwrap()
        )
        .is_err()
    );
    let mut changed = read.clone();
    changed.authorization.request.nonce = URL_SAFE_NO_PAD.encode([8; 16]);
    changed.authorization =
        SignedUnifiedAuthorizationRequest::sign(&signer, changed.authorization.request).unwrap();
    assert!(changed.verify(&signer.verifying_key()).is_err());
    let other = key();
    assert!(read.verify(&other.verifying_key()).is_err());
    original.method = "POST".into();
    assert!(SignedUnifiedSdkBusinessReadRequest::sign(&signer, original).is_err());
}

#[test]
fn write_execution_binds_actual_bytes_and_rejects_noncanonical_transport() {
    let intent =
        UnifiedWriteIntent::from_actual(request(), b"business-body", b"if-match:7").unwrap();
    let bundle = SignedUnifiedWriteBundle::sign(&key(), intent).unwrap();
    let transport = UnifiedSdkWriteExecution::new(bundle, b"business-body", b"if-match:7").unwrap();
    let (body, metadata) = transport.decode_inputs().unwrap();
    assert_eq!(body, b"business-body");
    assert_eq!(metadata, b"if-match:7");
    assert!(!format!("{transport:?}").contains("business-body"));
    let mut wire = serde_json::to_value(&transport).unwrap();
    wire["bodyBase64"] = URL_SAFE_NO_PAD.encode(b"different-bod").into();
    assert!(
        serde_json::from_value::<UnifiedSdkWriteExecution>(wire.clone())
            .unwrap()
            .decode_inputs()
            .is_err()
    );
    wire["bodyBase64"] = format!("{}=", URL_SAFE_NO_PAD.encode(b"business-body")).into();
    assert!(serde_json::from_value::<UnifiedSdkWriteExecution>(wire)
        .unwrap()
        .decode_inputs()
        .is_err());
    assert!(UnifiedSdkWriteExecution::new(
        transport.bundle,
        &vec![0; MAX_UNIFIED_WRITE_BODY_BYTES + 1],
        b""
    )
    .is_err());
}

#[test]
fn write_intent_binds_actual_body_metadata_context_and_signature_domain() {
    let signer = key();
    let body = b"sensitive-business-body";
    let metadata = b"content-type:application/json\nif-match:7";
    let req = request();
    let intent = UnifiedWriteIntent::from_actual(req.clone(), body, metadata).unwrap();
    let signed = SignedUnifiedWriteIntent::sign(&signer, intent.clone()).unwrap();
    let context = UnifiedWriteContext {
        app_id: &req.app_id,
        subject: &req.subject,
        session_token_id: &req.session_token_id,
        method: &req.method,
        path_and_query: &req.path,
        action: &req.action,
        operation_id: &req.operation_id,
        facts: &req.facts,
    };
    signed
        .verify_actual(&signer.verifying_key(), &context, body, metadata, NOW)
        .unwrap();
    assert!(signed
        .verify_actual(&signer.verifying_key(), &context, b"other", metadata, NOW)
        .is_err());
    let mut same_length_body = body.to_vec();
    same_length_body[0] ^= 1;
    assert!(signed
        .verify_actual(
            &signer.verifying_key(),
            &context,
            &same_length_body,
            metadata,
            NOW
        )
        .is_err());
    assert!(signed
        .verify_actual(&signer.verifying_key(), &context, body, b"if-match:8", NOW)
        .is_err());
    assert!(signed
        .verify_actual(&key().verifying_key(), &context, body, metadata, NOW)
        .is_err());
    assert!(signed
        .verify_actual(
            &signer.verifying_key(),
            &context,
            body,
            metadata,
            NOW + MAX_CLOCK_SKEW_MS + 1
        )
        .is_err());
    let mut changed = signed.clone();
    changed.intent.request.operation_id = "another-operation".into();
    assert!(changed
        .verify_actual(&signer.verifying_key(), &context, body, metadata, NOW)
        .is_err());
    let changed_context = UnifiedWriteContext {
        operation_id: &changed.intent.request.operation_id,
        ..context
    };
    assert!(changed
        .verify_actual(
            &signer.verifying_key(),
            &changed_context,
            body,
            metadata,
            NOW
        )
        .is_err());
    let context = UnifiedWriteContext {
        operation_id: &req.operation_id,
        ..changed_context
    };
    let mut changed_path = signed.clone();
    changed_path.intent.request.path = "/messages/8".into();
    assert!(changed_path
        .verify_actual(&signer.verifying_key(), &context, body, metadata, NOW)
        .is_err());
    let prior_signature = SignedUnifiedAuthorizationRequest::sign(&signer, req.clone())
        .unwrap()
        .signature;
    let cross_domain = SignedUnifiedWriteIntent {
        intent,
        signature: prior_signature,
    };
    assert!(cross_domain
        .verify_actual(&signer.verifying_key(), &context, body, metadata, NOW)
        .is_err());
    let mut wrong_facts = req.facts.clone();
    wrong_facts.revision += 1;
    let changed_context = UnifiedWriteContext {
        facts: &wrong_facts,
        ..context
    };
    assert!(signed
        .verify_actual(
            &signer.verifying_key(),
            &changed_context,
            body,
            metadata,
            NOW
        )
        .is_err());
    let encoded = serde_json::to_vec(&signed).unwrap();
    assert!(!encoded.windows(body.len()).any(|window| window == body));
    assert!(!encoded
        .windows(metadata.len())
        .any(|window| window == metadata));
    let mut json = serde_json::to_value(&signed).unwrap();
    json["intent"]["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<SignedUnifiedWriteIntent>(json).is_err());
}

#[test]
fn write_bundle_rejects_mixed_signatures_and_unregistered_or_changed_input() {
    let signer = key();
    let verify_key = signer.verifying_key();
    let registered = manifest();
    let req = request();
    let body = b"body";
    let metadata = b"if-match:7";
    let context = UnifiedWriteContext {
        app_id: &req.app_id,
        subject: &req.subject,
        session_token_id: &req.session_token_id,
        method: &req.method,
        path_and_query: &req.path,
        action: &req.action,
        operation_id: &req.operation_id,
        facts: &req.facts,
    };
    let input = || UnifiedWriteVerification {
        key: &verify_key,
        key_id: "app_key",
        manifest: &registered,
        context: &context,
        body,
        metadata,
        now_ms: NOW,
    };
    let bundle = SignedUnifiedWriteBundle::sign(
        &signer,
        UnifiedWriteIntent::from_actual(req.clone(), body, metadata).unwrap(),
    )
    .unwrap();
    bundle
        .verify_envelope(&verify_key, "app_key", &registered, NOW)
        .unwrap();
    bundle.verify_actual(input()).unwrap();

    let mut second_request = req.clone();
    second_request.nonce = URL_SAFE_NO_PAD.encode([8; 16]);
    let second = SignedUnifiedWriteBundle::sign(
        &signer,
        UnifiedWriteIntent::from_actual(second_request, body, metadata).unwrap(),
    )
    .unwrap();
    let mut mixed = bundle.clone();
    mixed.authorization = second.authorization;
    assert!(mixed.verify_actual(input()).is_err());
    let wrong_signer = key();
    let mut mixed = bundle.clone();
    mixed.authorization =
        SignedUnifiedAuthorizationRequest::sign(&wrong_signer, req.clone()).unwrap();
    assert!(mixed.verify_actual(input()).is_err());
    let mut mixed = bundle.clone();
    mixed.write =
        SignedUnifiedWriteIntent::sign(&wrong_signer, bundle.write.intent.clone()).unwrap();
    assert!(mixed
        .verify_envelope(&verify_key, "app_key", &registered, NOW)
        .is_err());
    assert!(bundle
        .verify_actual(UnifiedWriteVerification {
            key_id: "other_key",
            ..input()
        })
        .is_err());
    let mut changed_manifest = registered.clone();
    changed_manifest.routes[0].action = "update".into();
    assert!(bundle
        .verify_actual(UnifiedWriteVerification {
            manifest: &changed_manifest,
            ..input()
        })
        .is_err());
    assert!(bundle
        .verify_actual(UnifiedWriteVerification {
            body: b"BODY",
            ..input()
        })
        .is_err());
    assert!(bundle
        .verify_actual(UnifiedWriteVerification {
            now_ms: NOW + MAX_CLOCK_SKEW_MS + 1,
            ..input()
        })
        .is_err());
    let mut oversized = bundle.clone();
    oversized.write.signature = "x".repeat(MAX_UNIFIED_WRITE_BUNDLE_BYTES);
    assert!(matches!(
        oversized.verify_actual(input()),
        Err(ContractError::PayloadTooLarge)
    ));
    let mut json = serde_json::to_value(&bundle).unwrap();
    json["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<SignedUnifiedWriteBundle>(json).is_err());
}

#[test]
fn write_operation_fingerprint_survives_attempt_changes_but_binds_business_input() {
    let original = UnifiedWriteIntent::from_actual(request(), b"body", b"if-match:7").unwrap();
    let expected = original.operation_digest().unwrap();
    let mut retry = original.clone();
    retry.request.request_id = "req-2".into();
    retry.request.nonce = URL_SAFE_NO_PAD.encode([8; 16]);
    retry.request.timestamp_ms += 1;
    retry.request.key_id = "rotated_key".into();
    assert_ne!(original.digest().unwrap(), retry.digest().unwrap());
    assert_eq!(expected, retry.operation_digest().unwrap());

    let mut changed = Vec::new();
    let mut candidate = original.clone();
    candidate.request.app_id = "other_app".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.subject.subject = "other-subject".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.session_token_id = "other-session".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.operation_id = "other-operation".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.path = "/messages/8".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.method = "PATCH".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.action = "update".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.facts.revision += 1;
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.facts.external_tenant_id = "tenant-b".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.manifest_revision = "manifest-3".into();
    changed.push(candidate);
    let mut candidate = original.clone();
    candidate.request.manifest_digest = original.body_sha256.clone();
    changed.push(candidate);
    changed.push(UnifiedWriteIntent::from_actual(request(), b"BODY", b"if-match:7").unwrap());
    changed.push(UnifiedWriteIntent::from_actual(request(), b"body", b"if-match:8").unwrap());
    for candidate in changed {
        assert_ne!(expected, candidate.operation_digest().unwrap());
    }
}

#[test]
fn write_intent_rejects_reads_and_oversized_business_inputs() {
    let mut req = request();
    req.method = "GET".into();
    assert!(UnifiedWriteIntent::from_actual(req, b"", b"").is_err());
    assert!(matches!(
        UnifiedWriteIntent::from_actual(request(), &vec![0; MAX_UNIFIED_WRITE_BODY_BYTES + 1], b""),
        Err(ContractError::PayloadTooLarge)
    ));
    assert!(matches!(
        UnifiedWriteIntent::from_actual(
            request(),
            b"",
            &vec![0; MAX_UNIFIED_WRITE_METADATA_BYTES + 1]
        ),
        Err(ContractError::PayloadTooLarge)
    ));
}

#[test]
fn unified_facts_reject_legacy_domain_bad_generations_and_noncanonical_nonces() {
    let req = request();
    req.validate_at(NOW).unwrap();
    let mut json = serde_json::to_value(&req).unwrap();
    json["facts"]["external_domain_id"] = serde_json::json!("legacy-domain");
    assert!(serde_json::from_value::<UnifiedAuthorizationRequest>(json).is_err());

    for revision in [0, u64::MAX] {
        let mut invalid = req.clone();
        invalid.facts.revision = revision;
        assert!(invalid.validate().is_err());
    }
    let mut invalid = req.clone();
    invalid.schema_version = 1;
    assert!(invalid.validate().is_err());
    invalid = req.clone();
    invalid.facts.target_id = "007".into();
    assert!(invalid.validate().is_err());
    invalid = req.clone();
    invalid.facts.operation = ResourceOperation::ScopedCollection;
    assert!(invalid.validate().is_err());
    invalid = req.clone();
    invalid.nonce = "a".repeat(22);
    assert!(invalid.validate().is_err());
    assert!(req.validate_at(NOW + MAX_CLOCK_SKEW_MS).is_ok());
    assert!(req.validate_at(NOW + MAX_CLOCK_SKEW_MS + 1).is_err());
}

#[test]
fn unified_manifest_requires_the_same_app_revision_route_and_resolved_target() {
    let approved = manifest();
    let req = request();
    assert!(approved.permits_unified_request(&req));
    for tamper in ["target", "app", "revision", "digest", "action", "route"] {
        let mut changed = req.clone();
        match tamper {
            "target" => changed.facts.target_id = "8".into(),
            "app" => changed.app_id = "other_app".into(),
            "revision" => changed.manifest_revision = "manifest-3".into(),
            "digest" => changed.manifest_digest = "a".repeat(64),
            "action" => changed.action = "delete".into(),
            "route" => changed.path = "/messages/8".into(),
            _ => unreachable!(),
        }
        assert!(!approved.permits_unified_request(&changed), "{tamper}");
    }
}

#[test]
fn unified_signature_binds_facts_session_and_isolated_protocol_domain() {
    let key = key();
    let signed = SignedUnifiedAuthorizationRequest::sign(&key, request()).unwrap();
    signed.verify(&key.verifying_key()).unwrap();
    for tamper in [
        "session",
        "owner",
        "revision",
        "tenant",
        "operation",
        "path",
    ] {
        let mut changed = signed.clone();
        match tamper {
            "session" => changed.request.session_token_id = "session-token-2".into(),
            "owner" => changed.request.facts.owner.as_mut().unwrap().subject = "subject-2".into(),
            "revision" => changed.request.facts.revision += 1,
            "tenant" => changed.request.facts.external_tenant_id = "tenant-b".into(),
            "operation" => changed.request.operation_id = "op-2".into(),
            "path" => changed.request.path = "/messages/8".into(),
            _ => unreachable!(),
        }
        assert_eq!(
            changed.verify(&key.verifying_key()),
            Err(ContractError::InvalidSignature),
            "{tamper}"
        );
    }

    let req = &signed.request;
    let old = AuthorizationRequest {
        app_id: req.app_id.clone(),
        key_id: req.key_id.clone(),
        manifest_digest: req.manifest_digest.clone(),
        revision: req.manifest_revision.clone(),
        request_id: req.request_id.clone(),
        nonce: req.nonce.clone(),
        timestamp: req.timestamp_ms,
        session_token_id: req.session_token_id.clone(),
        subject: req.subject.clone(),
        method: req.method.clone(),
        path: req.path.clone(),
        action: req.action.clone(),
        operation_id: req.operation_id.clone(),
        facts: ResourceFacts {
            resource_type: req.facts.resource_type.clone(),
            target_id: req.facts.target_id.clone(),
            external_tenant_id: req.facts.external_tenant_id.clone(),
            external_domain_id: "legacy-domain".into(),
            owner: req.facts.owner.clone(),
            revision: req.facts.revision.to_string(),
            operation: req.facts.operation,
        },
    };
    let old = SignedAuthorizationRequest::sign(&key, old).unwrap();
    let mut cross_edition = signed;
    cross_edition.signature = old.signature;
    assert_eq!(
        cross_edition.verify(&key.verifying_key()),
        Err(ContractError::InvalidSignature)
    );
}

#[test]
fn unified_decision_is_exact_short_lived_and_never_upgrades_pending_or_deny() {
    let key = key();
    let req = request();
    for outcome in [
        DecisionOutcome::Allow,
        DecisionOutcome::Deny,
        DecisionOutcome::Pending,
    ] {
        let decision = UnifiedAuthorizationDecision::bound_to(
            &req,
            "mapping-1",
            outcome.clone(),
            None,
            NOW,
            NOW + 1_000,
        )
        .unwrap();
        let signed =
            SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision).unwrap();
        let verified = signed
            .verify(&key.verifying_key(), "decision_key", &req, NOW)
            .unwrap();
        assert_eq!(verified.scope().facts, req.facts);
        if outcome == DecisionOutcome::Allow {
            assert_eq!(verified.require_allow_at(&req, NOW + 999), Ok(()));
        } else {
            assert_eq!(
                verified.require_allow_at(&req, NOW + 999),
                Err(ContractError::DecisionNotAllowed)
            );
        }
        assert_eq!(
            verified.require_allow_at(&req, NOW + 1_000),
            Err(ContractError::DecisionExpired)
        );
        assert!(signed
            .verify(&key.verifying_key(), "decision_key", &req, NOW - 1)
            .is_err());
        assert!(signed
            .verify(&key.verifying_key(), "other_key", &req, NOW)
            .is_err());

        let mut changed = signed.clone();
        changed.decision.mapping_revision = "mapping-2".into();
        assert_eq!(
            changed
                .verify(&key.verifying_key(), "decision_key", &req, NOW)
                .unwrap_err(),
            ContractError::InvalidSignature
        );
        let mut other_request = req.clone();
        other_request.facts.revision += 1;
        assert_eq!(
            signed
                .verify(&key.verifying_key(), "decision_key", &other_request, NOW)
                .unwrap_err(),
            ContractError::BindingMismatch
        );
    }
    assert!(UnifiedAuthorizationDecision::bound_to(
        &req,
        "m",
        DecisionOutcome::Allow,
        None,
        NOW,
        NOW + MAX_DECISION_TTL_MS + 1
    )
    .is_err());
    assert!(UnifiedAuthorizationDecision::bound_to(
        &req,
        "m",
        DecisionOutcome::Allow,
        None,
        NOW,
        NOW
    )
    .is_err());
}

#[test]
fn signed_decision_cannot_revive_an_old_request_or_accept_oversized_signature() {
    let key = key();
    let mut req = request();
    let mut decision = UnifiedAuthorizationDecision::bound_to(
        &req,
        "mapping-1",
        DecisionOutcome::Allow,
        None,
        NOW,
        NOW + 1_000,
    )
    .unwrap();
    req.timestamp_ms = NOW - MAX_CLOCK_SKEW_MS - 1;
    decision.request_digest = req.digest().unwrap();
    let signed = SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision).unwrap();
    assert!(signed
        .verify(&key.verifying_key(), "decision_key", &req, NOW)
        .is_err());

    let mut request = SignedUnifiedAuthorizationRequest::sign(&key, request()).unwrap();
    request.signature = "a".repeat(65_536);
    assert_eq!(
        request.verify(&key.verifying_key()),
        Err(ContractError::InvalidSignature)
    );
}

#[test]
fn verified_decision_cannot_be_revived_by_a_rolled_back_wall_clock() {
    let key = key();
    let req = request();
    let decision = UnifiedAuthorizationDecision::bound_to(
        &req,
        "mapping-1",
        DecisionOutcome::Allow,
        None,
        NOW,
        NOW + 100,
    )
    .unwrap();
    let signed = SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision).unwrap();
    let verified = signed
        .verify(&key.verifying_key(), "decision_key", &req, NOW)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(
        verified.require_allow_at(&req, NOW + 1),
        Err(ContractError::DecisionExpired)
    );
}

#[test]
fn local_verification_counts_prior_delay_and_millisecond_truncation() {
    let key = key();
    let req = request();
    let make_decision = |ttl_ms| {
        let decision = UnifiedAuthorizationDecision::bound_to(
            &req,
            "mapping-1",
            DecisionOutcome::Allow,
            None,
            NOW,
            NOW + ttl_ms,
        )
        .unwrap();
        SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision).unwrap()
    };
    let signed = make_decision(100);
    assert_eq!(
        signed
            .verify_observed(
                &key.verifying_key(),
                "decision_key",
                &req,
                VerificationClock {
                    now_ms: NOW,
                    started: Instant::now() - Duration::from_millis(200),
                    locally_sampled: true,
                },
            )
            .unwrap_err(),
        ContractError::DecisionExpired
    );
    assert_eq!(
        make_decision(1)
            .verify(&key.verifying_key(), "decision_key", &req, NOW)
            .unwrap_err(),
        ContractError::DecisionExpired
    );
}

#[test]
fn explicit_time_verification_cannot_be_consumed_as_a_local_allow() {
    let key = key();
    let mut req = request();
    let now = current_unix_millis().unwrap();
    req.timestamp_ms = now;
    let decision = UnifiedAuthorizationDecision::bound_to(
        &req,
        "mapping-1",
        DecisionOutcome::Allow,
        None,
        now,
        now + 2_000,
    )
    .unwrap();
    let signed = SignedUnifiedAuthorizationDecision::sign("decision_key", &key, decision).unwrap();
    let supplied = signed
        .verify(&key.verifying_key(), "decision_key", &req, now)
        .unwrap();
    assert_eq!(
        supplied.require_allow_current(&req),
        Err(invalid(
            "clock",
            "decision lacks a local verification sample"
        ))
    );
    let local = signed
        .verify_current(&key.verifying_key(), "decision_key", &req)
        .unwrap();
    assert_eq!(local.require_allow_current(&req), Ok(()));
}

#[test]
fn target_observation_requires_fresh_challenge_exact_facts_and_owner_signature() {
    let owner_key = key();
    let platform_key = key();
    let req = request();
    let challenge =
        UnifiedTargetChallenge::new(&req, URL_SAFE_NO_PAD.encode([9; 16]), NOW, NOW + 2_000)
            .unwrap();
    let signed_challenge =
        SignedUnifiedTargetChallenge::sign("platform_key", &platform_key, challenge.clone())
            .unwrap();
    let verified_challenge = signed_challenge
        .verify(&platform_key.verifying_key(), "platform_key", NOW)
        .unwrap();
    let signed = SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner_key,
        &verified_challenge,
        req.facts.clone(),
        NOW,
        NOW + 1_000,
    )
    .unwrap();
    let verified = signed
        .verify(
            &owner_key.verifying_key(),
            "owner_key",
            &challenge,
            &req,
            NOW,
        )
        .unwrap();
    assert_eq!(verified.facts(), &req.facts);
    assert_eq!(verified.observed_at_ms(), NOW);
    assert_eq!(verified.expires_at_ms(), NOW + 1_000);

    let new_challenge =
        UnifiedTargetChallenge::new(&req, URL_SAFE_NO_PAD.encode([10; 16]), NOW, NOW + 2_000)
            .unwrap();
    assert_eq!(
        signed
            .verify(
                &owner_key.verifying_key(),
                "owner_key",
                &new_challenge,
                &req,
                NOW
            )
            .unwrap_err(),
        ContractError::BindingMismatch
    );
    let mut changed_request = req.clone();
    changed_request.facts.revision += 1;
    assert!(signed
        .verify(
            &owner_key.verifying_key(),
            "owner_key",
            &challenge,
            &changed_request,
            NOW
        )
        .is_err());
    let mut changed = signed.clone();
    changed.observation.observed_at_ms += 1;
    assert_eq!(
        changed
            .verify(
                &owner_key.verifying_key(),
                "owner_key",
                &challenge,
                &req,
                NOW + 1
            )
            .unwrap_err(),
        ContractError::InvalidSignature
    );
    assert!(signed
        .verify(&key().verifying_key(), "owner_key", &challenge, &req, NOW)
        .is_err());
    assert!(signed
        .verify(
            &owner_key.verifying_key(),
            "other_key",
            &challenge,
            &req,
            NOW
        )
        .is_err());
    assert!(signed
        .verify(
            &owner_key.verifying_key(),
            "owner_key",
            &challenge,
            &req,
            NOW - 1
        )
        .is_err());
    assert!(signed
        .verify(
            &owner_key.verifying_key(),
            "owner_key",
            &challenge,
            &req,
            NOW + 1_000
        )
        .is_err());
}

#[test]
fn target_observation_rejects_wrong_owner_facts_and_unbounded_validity() {
    let owner_key = key();
    let platform_key = key();
    let req = request();
    let challenge =
        UnifiedTargetChallenge::new(&req, URL_SAFE_NO_PAD.encode([11; 16]), NOW, NOW + 2_000)
            .unwrap();
    let signed_challenge =
        SignedUnifiedTargetChallenge::sign("platform_key", &platform_key, challenge.clone())
            .unwrap();
    let verified_challenge = signed_challenge
        .verify(&platform_key.verifying_key(), "platform_key", NOW)
        .unwrap();
    let mut facts = req.facts.clone();
    facts.owner.as_mut().unwrap().subject = "subject-2".into();
    let signed = SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner_key,
        &verified_challenge,
        facts.clone(),
        NOW,
        NOW + 1_000,
    )
    .unwrap();
    assert_eq!(
        signed
            .verify(
                &owner_key.verifying_key(),
                "owner_key",
                &challenge,
                &req,
                NOW
            )
            .unwrap_err(),
        ContractError::BindingMismatch
    );
    let mut wrong_tenant = facts.clone();
    wrong_tenant.external_tenant_id = "tenant-b".into();
    assert!(SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner_key,
        &verified_challenge,
        wrong_tenant,
        NOW,
        NOW + 1_000
    )
    .is_err());
    facts.target_id = "8".into();
    assert!(SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner_key,
        &verified_challenge,
        facts,
        NOW,
        NOW + 1_000
    )
    .is_err());
    assert!(SignedUnifiedTargetObservation::sign(
        "owner_key",
        &owner_key,
        &verified_challenge,
        req.facts.clone(),
        NOW,
        NOW + MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS + 1
    )
    .is_err());
    let mut invalid_json = serde_json::to_value(challenge).unwrap();
    invalid_json["domain_id"] = serde_json::json!("legacy-domain");
    assert!(serde_json::from_value::<UnifiedTargetChallenge>(invalid_json).is_err());
}

#[test]
fn target_challenge_authenticates_the_platform_and_enforces_its_window() {
    let platform_key = key();
    let req = request();
    let challenge =
        UnifiedTargetChallenge::new(&req, URL_SAFE_NO_PAD.encode([12; 16]), NOW, NOW + 1_000)
            .unwrap();
    let signed =
        SignedUnifiedTargetChallenge::sign("platform_key", &platform_key, challenge.clone())
            .unwrap();
    assert_eq!(
        signed
            .verify(&platform_key.verifying_key(), "platform_key", NOW)
            .unwrap()
            .challenge(),
        &challenge
    );
    assert!(signed
        .verify(&key().verifying_key(), "platform_key", NOW)
        .is_err());
    assert!(signed
        .verify(&platform_key.verifying_key(), "other_key", NOW)
        .is_err());
    assert!(signed
        .verify(&platform_key.verifying_key(), "platform_key", NOW - 1)
        .is_err());
    assert!(signed
        .verify(&platform_key.verifying_key(), "platform_key", NOW + 1_000)
        .is_err());
    let mut changed = signed;
    changed.challenge.nonce = URL_SAFE_NO_PAD.encode([13; 16]);
    assert_eq!(
        changed
            .verify(&platform_key.verifying_key(), "platform_key", NOW)
            .unwrap_err(),
        ContractError::InvalidSignature
    );
    assert!(UnifiedTargetChallenge::new(&req, req.nonce.clone(), NOW, NOW + 1_000).is_err());
    assert!(UnifiedTargetChallenge::new(
        &req,
        URL_SAFE_NO_PAD.encode([14; 16]),
        NOW,
        NOW + MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS + 1
    )
    .is_err());
}
