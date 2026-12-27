use super::*;
fn request() -> UnifiedAuthorizationRequest {
    UnifiedAuthorizationRequest {
        app_id: "fixture_app".into(),
        key_id: "client_key_1".into(),
        schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
        manifest_digest: manifest().digest().unwrap(),
        manifest_revision: manifest().revision,
        request_id: "req_01".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        timestamp_ms: 1_800_000_000_000,
        session_token_id: "gateway-token-42".into(),
        subject: ExternalSubject {
            issuer: "https://issuer.example/".into(),
            subject: "subject-9".into(),
        },
        method: "POST".into(),
        path: "/records/7".into(),
        action: "create".into(),
        operation_id: "operation-20261005-01".into(),
        facts: UnifiedResourceFacts {
            resource_type: "test_record".into(),
            target_id: "7".into(),
            external_tenant_id: "tenant-a".into(),

            owner: Some(ExternalSubject {
                issuer: "https://issuer.example/".into(),
                subject: "subject-9".into(),
            }),
            revision: 4,
            operation: ResourceOperation::Object,
        },
    }
}

fn manifest() -> ApplicationManifest {
    ApplicationManifest {
        app_id: "fixture_app".into(),
        revision: "manifest-2".into(),
        routes: vec![ManifestRoute {
            method: "POST".into(),
            path: "/records/{id}".into(),
            resource_type: "test_record".into(),
            action: "create".into(),
            operation: ResourceOperation::Object,
            resolver: ResourceResolver::Object {
                target_id_path: "/{id}".into(),
            },
        }],
    }
}

#[test]
fn identifiers_and_manifest_mapping_are_strict() {
    assert!(identifier("test_record").is_ok());
    assert!(identifier("Bad:resource").is_err());
    assert!(identifier("resource.*").is_err());
    assert!(identifier("_resource").is_err());
    assert!(opaque_identifier("https://issuer.example/tenant-a").is_ok());
    assert!(opaque_identifier("subject with spaces").is_err());

    let mut invalid = manifest();
    invalid.app_id = "invalid app".into();
    assert!(invalid.validate().is_err());
    let mut invalid_target = request();
    invalid_target.facts.target_id = "9223372036854775808".into();
    assert!(invalid_target.validate().is_err());
    invalid_target.facts.target_id = "0".into();
    assert!(invalid_target.validate().is_err());
    invalid_target.facts.target_id = "0007".into();
    assert!(invalid_target.validate().is_err());
}

#[test]
fn serde_rejects_unknown_actor_and_platform_identity_fields() {
    let subject = r#"{"issuer":"https://issuer.example/","subject":"s1","user_id":7}"#;
    assert!(serde_json::from_str::<ExternalSubject>(subject).is_err());

    let mut value = serde_json::to_value(request()).unwrap();
    value["role"] = serde_json::json!("admin");
    assert!(serde_json::from_value::<UnifiedAuthorizationRequest>(value).is_err());
}

#[test]
fn manifest_rejects_duplicates_and_undeclared_or_mismatched_routes() {
    let declared = manifest();
    declared.validate().unwrap();
    assert!(declared.permits(
        "test_record",
        "create",
        "POST",
        "/records/7",
        ResourceOperation::Object
    ));
    assert!(!declared.permits(
        "user_card",
        "create",
        "POST",
        "/records/7",
        ResourceOperation::Object
    ));
    assert!(!declared.permits(
        "test_record",
        "delete",
        "POST",
        "/records/7",
        ResourceOperation::Object
    ));
    assert!(!declared.permits(
        "test_record",
        "create",
        "GET",
        "/records/7",
        ResourceOperation::Object
    ));
    assert!(!declared.permits(
        "test_record",
        "create",
        "POST",
        "/other/7",
        ResourceOperation::Object
    ));
    let mut mismatched_target = request();
    mismatched_target.facts.target_id = "9".into();
    assert!(!declared.permits_unified_request(&mismatched_target));
    let mut matching_request = request();
    matching_request.facts.resource_type = "test_record".into();
    matching_request.action = "create".into();
    matching_request.method = "POST".into();
    matching_request.path = "/records/7".into();
    matching_request.facts.target_id = "7".into();
    assert!(declared.permits_unified_request(&matching_request));

    let mut duplicate = manifest();
    duplicate.routes.push(duplicate.routes[0].clone());
    assert!(duplicate.validate().is_err());

    let mut ambiguous = manifest();
    ambiguous.routes[0].resolver = ResourceResolver::ScopedCollection {
        target_id_path: "/{id}".into(),
    };
    assert!(ambiguous.validate().is_err());
}

#[test]
fn request_timestamp_uses_fixed_clock_skew_window() {
    assert!(request().validate_at(1_800_000_000_001).is_ok());
    assert!(request().validate_at(1_800_000_100_000).is_err());
}

#[test]
fn overlapping_manifest_routes_are_refused() {
    let mut manifest = manifest();
    let mut other = manifest.routes[0].clone();
    other.path = "/records/{other}".into();
    other.resolver = ResourceResolver::Object {
        target_id_path: "/{other}".into(),
    };
    manifest.routes.push(other);
    assert!(manifest.validate().is_err());
}
#[test]
fn oversized_manifest_is_rejected_independently_of_field_bounds() {
    let mut value = manifest();
    value.routes = (0..128)
        .map(|index| {
            let mut route = value.routes[0].clone();
            route.path = format!("/long-route-{}-{index}/{{id}}", "x".repeat(300));
            route
        })
        .collect();
    assert!(matches!(
        value.validate(),
        Err(ContractError::PayloadTooLarge)
    ));
}
