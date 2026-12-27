use super::*;

#[test]
fn sdk_mapping_route_selection_is_explicit_and_strict() {
    assert!(!parse_sdk_mapping_enabled(None).unwrap());
    assert!(!parse_sdk_mapping_enabled(Some("false")).unwrap());
    assert!(parse_sdk_mapping_enabled(Some("true")).unwrap());
    for invalid in ["", "TRUE", " true", "1"] {
        assert!(parse_sdk_mapping_enabled(Some(invalid)).is_err());
    }
}

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn context() -> UnifiedGatewayContext {
    UnifiedGatewayContext {
        identity: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        session_id: id(5),
        session_generation: NonZeroU64::new(6).unwrap(),
        session_epoch: NonZeroU64::new(6).unwrap(),
        token_id: id(7),
        family_id: id(9),
        token_expires_at: 200,
        token_digest: [10; 32],
        audience: "trustgraph".into(),
        method: "POST".into(),
        path_and_query: "/main/api/v1/rule-sets?x=1".into(),
        body_digest: unified_gateway_body_digest(br#"{"name":"x"}"#),
        operation_id: Some(id(8)),
        issued_at_ms: 100_000,
    }
}

fn observed() -> ObservedGatewayRequest<'static> {
    ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: "/main/api/v1/rule-sets?x=1",
        body: br#"{"name":"x"}"#,
        operation_id: Some(id(8)),
    }
}

fn verify(
    context: UnifiedGatewayContext,
    signature: &[u8],
    actual: &ObservedGatewayRequest<'_>,
) -> Result<VerifiedUnifiedGatewayContext, UnifiedGatewayError> {
    verify_unified_gateway_context(&[42; 32], context, signature, actual, 100_100, 30_000, 1024)
}

#[test]
fn valid_signature_binds_two_cards_session_and_request() {
    let context = context();
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let verified = verify(context.clone(), &signature, &observed()).unwrap();
    assert!(verified.context() == &context);
    let session = verified.candidate_token_session();
    assert_eq!(session.binding.session_id, context.session_id);
    assert_eq!(session.binding.token_id, context.token_id);
    assert_eq!(session.binding.family_id, context.family_id);
    assert_eq!(session.binding.generation, context.session_generation);
    assert_eq!(session.binding.epoch, context.session_epoch);
    assert_eq!(session.token_expires_at, context.token_expires_at);
    assert_eq!(session.token_digest, context.token_digest);

    let mut changed = context.clone();
    changed.identity.user_card_id = id(9);
    assert!(matches!(
        verify(changed, &signature, &observed()),
        Err(UnifiedGatewayError::InvalidSignature)
    ));
    let mut changed = context;
    changed.session_epoch = NonZeroU64::new(7).unwrap();
    assert!(matches!(
        verify(changed, &signature, &observed()),
        Err(UnifiedGatewayError::InvalidSignature)
    ));
}

#[test]
fn verified_transport_deadline_does_not_extend_the_original_window() {
    let value = context();
    let signature = sign_unified_gateway_context(&[42; 32], &value).unwrap();
    let verified = verify(value, &signature, &observed()).unwrap();
    let started = std::time::Instant::now();
    let deadline = verified
        .transport_deadline(started, 100_100, 30_000)
        .unwrap();
    assert_eq!(deadline, started + std::time::Duration::from_millis(29_899));
    assert!(verified
        .transport_deadline(started, 130_000, 30_000)
        .is_err());
    assert!(verified.transport_deadline(started, 100_100, 0).is_err());
    assert!(verified
        .transport_deadline(
            started - std::time::Duration::from_secs(31),
            100_100,
            30_000
        )
        .is_err());
}

#[test]
fn local_gateway_verification_retains_deadline_across_clones() {
    let mut value = context();
    let now_ms: i64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    value.issued_at_ms = now_ms;
    value.token_expires_at = now_ms / 1_000 + 120;
    let headers = encode_unified_gateway_headers(&[42; 32], &value).unwrap();
    let ordinary =
        verify_unified_gateway_headers(&[42; 32], &headers, &observed(), now_ms, 30_000, 1024)
            .unwrap();
    assert!(ordinary.local_transport_deadline().is_none());
    let before = Instant::now();
    let local =
        verify_unified_gateway_headers_local(&[42; 32], &headers, &observed(), 30_000, 1024)
            .unwrap();
    let deadline = local.local_transport_deadline().unwrap();
    assert!(deadline > before);
    assert!(deadline <= before + Duration::from_secs(30));
    assert_eq!(local.clone().local_transport_deadline(), Some(deadline));
}

#[test]
fn observed_body_query_audience_and_operation_cannot_be_replaced() {
    let context = context();
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let mut actual = observed();
    actual.body = br#"{"name":"y"}"#;
    assert!(matches!(
        verify(context.clone(), &signature, &actual),
        Err(UnifiedGatewayError::RequestMismatch)
    ));
    actual = observed();
    actual.path_and_query = "/main/api/v1/rule-sets?x=2";
    assert!(matches!(
        verify(context.clone(), &signature, &actual),
        Err(UnifiedGatewayError::RequestMismatch)
    ));
    actual = observed();
    actual.audience = "identity";
    assert!(matches!(
        verify(context.clone(), &signature, &actual),
        Err(UnifiedGatewayError::RequestMismatch)
    ));
    actual = observed();
    actual.operation_id = Some(id(9));
    assert!(matches!(
        verify(context, &signature, &actual),
        Err(UnifiedGatewayError::RequestMismatch)
    ));
}

#[test]
fn rejects_bad_time_key_zero_ids_and_oversized_body() {
    let mut context = context();
    assert_eq!(
        sign_unified_gateway_context(&[1; 31], &context),
        Err(UnifiedGatewayError::InvalidKey)
    );
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    assert!(matches!(
        verify_unified_gateway_context(
            &[42; 32],
            context.clone(),
            &signature,
            &observed(),
            140_001,
            30_000,
            1024
        ),
        Err(UnifiedGatewayError::InvalidTime)
    ));
    assert!(matches!(
        verify_unified_gateway_context(
            &[42; 32],
            context.clone(),
            &signature,
            &observed(),
            100_100,
            30_000,
            1
        ),
        Err(UnifiedGatewayError::BodyTooLarge)
    ));
    context.identity.identity_card_id = id(0);
    assert_eq!(
        sign_unified_gateway_context(&[42; 32], &context),
        Err(UnifiedGatewayError::InvalidContext)
    );
}

#[test]
fn malformed_request_and_tampered_mac_fail_closed() {
    let mut malformed = context();
    malformed.path_and_query = "/a#fragment".into();
    assert_eq!(
        sign_unified_gateway_context(&[42; 32], &malformed),
        Err(UnifiedGatewayError::InvalidContext)
    );
    let context = context();
    let mut signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    signature[0] ^= 1;
    assert!(matches!(
        verify(context, &signature, &observed()),
        Err(UnifiedGatewayError::InvalidSignature)
    ));
}

#[test]
fn token_expiration_is_an_exclusive_gateway_boundary() {
    let mut context = context();
    context.issued_at_ms = 199_900;
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    assert!(verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &observed(),
        199_999,
        30_000,
        1024
    )
    .is_ok());
    assert!(matches!(
        verify_unified_gateway_context(
            &[42; 32],
            context,
            &signature,
            &observed(),
            200_000,
            30_000,
            1024
        ),
        Err(UnifiedGatewayError::InvalidTime)
    ));
}

#[test]
fn internal_header_wire_rejects_duplicates_mixed_editions_and_tampering() {
    use axum::http::HeaderValue;

    let context = context();
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let verified =
        verify_unified_gateway_headers(&[42; 32], &headers, &observed(), 100_100, 30_000, 1024)
            .unwrap();
    assert!(verified.context() == &context);

    let mut duplicate = headers.clone();
    duplicate.append(
        "x-gateway-context-user-id",
        HeaderValue::from_str(&id(9).to_string()).unwrap(),
    );
    assert!(matches!(
        verify_unified_gateway_headers(&[42; 32], &duplicate, &observed(), 100_100, 30_000, 1024),
        Err(UnifiedGatewayError::InvalidHeaders)
    ));

    let mut mixed = headers.clone();
    mixed.insert("x-gateway-signature", HeaderValue::from_static("legacy"));
    assert!(matches!(
        verify_unified_gateway_headers(&[42; 32], &mixed, &observed(), 100_100, 30_000, 1024),
        Err(UnifiedGatewayError::InvalidHeaders)
    ));

    let mut legacy_identity = headers.clone();
    legacy_identity.insert("x-user-id", HeaderValue::from_static("123"));
    assert!(matches!(
        verify_unified_gateway_headers(
            &[42; 32],
            &legacy_identity,
            &observed(),
            100_100,
            30_000,
            1024
        ),
        Err(UnifiedGatewayError::InvalidHeaders)
    ));

    let mut unknown = headers.clone();
    unknown.insert("x-gateway-context-extra", HeaderValue::from_static("value"));
    assert!(matches!(
        verify_unified_gateway_headers(&[42; 32], &unknown, &observed(), 100_100, 30_000, 1024),
        Err(UnifiedGatewayError::InvalidHeaders)
    ));

    let mut forged = headers.clone();
    forged.insert(
        "x-gateway-context-user-card-id",
        HeaderValue::from_str(&id(9).to_string()).unwrap(),
    );
    assert!(matches!(
        verify_unified_gateway_headers(&[42; 32], &forged, &observed(), 100_100, 30_000, 1024),
        Err(UnifiedGatewayError::InvalidSignature)
    ));

    let mut noncanonical = headers;
    noncanonical.insert(
        "x-gateway-context-session-generation",
        HeaderValue::from_static("06"),
    );
    assert!(matches!(
        verify_unified_gateway_headers(
            &[42; 32],
            &noncanonical,
            &observed(),
            100_100,
            30_000,
            1024
        ),
        Err(UnifiedGatewayError::InvalidHeaders)
    ));
}

#[tokio::test]
async fn hosted_context_preserves_wire_checks_and_expires_on_return() {
    use crate::unified_runtime::{with_admission_clock, TimeWindow};
    use std::{
        sync::Arc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    let sampled = Instant::now();
    let now_us = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap();
    let window = TimeWindow {
        lower_us: now_us - 500,
        upper_us: now_us + 500,
        sampled,
        until: sampled + Duration::from_secs(10),
    };
    let mut issued = context();
    issued.issued_at_ms = now_us / 1000;
    issued.token_expires_at = now_us / 1_000_000 + 100;
    let (headers, signed) = HostedGatewayContext::sign(&[42; 32], issued.clone()).unwrap();
    assert_eq!(headers.len(), 1);
    let check = |h: &axum::http::HeaderMap, body: &ObservedGatewayRequest<'_>| {
        verify_unified_gateway_headers(&[42; 32], h, body, issued.issued_at_ms, 30_000, 1024)
    };
    signed
        .dispatch(async {
            assert!(matches!(
                check(&headers, &observed()),
                Err(UnifiedGatewayError::InvalidTime)
            ));
            with_admission_clock(Arc::new(|| None), async {
                assert!(matches!(
                    check(&headers, &observed()),
                    Err(UnifiedGatewayError::InvalidTime)
                ));
            })
            .await;
            with_admission_clock(Arc::new(move || Some(window)), async {
                assert!(check(&headers, &observed()).unwrap().context() == &issued);
                let mut changed = observed();
                changed.body = b"different";
                assert!(check(&headers, &changed).is_err());
                assert!(check(&axum::http::HeaderMap::new(), &observed()).is_err());
                let encoded = encode_unified_gateway_headers(&[42; 32], &issued).unwrap();
                assert!(check(&encoded, &observed()).is_err());
                assert!(verify_unified_gateway_headers(
                    &[43; 32],
                    &headers,
                    &observed(),
                    issued.issued_at_ms,
                    30_000,
                    1024
                )
                .is_err());
            })
            .await;
        })
        .await;
    assert!(check(&headers, &observed()).is_err());
}

#[test]
fn withheld_denial_retains_audit_reference_but_never_creates_a_403_or_payload() {
    use policy_engine::{
        UnifiedDenyAuditIntent, UnifiedDenyReason, UnifiedPendingReason, UnifiedPolicyDecision,
    };
    let issued = context();
    let intent = UnifiedDenyAuditIntent {
        audit_id: id(11),
        actor: issued.identity,
        session_id: issued.session_id,
        resource: "rule_set".into(),
        action: "read".into(),
        reason: UnifiedDenyReason::MatchingDeny,
        request_digest: [5; 32],
        evidence_digest: [10; 32],
        decided_at: 101,
    };
    for cause in [
        UnifiedPendingReason::AuditUnknown,
        UnifiedPendingReason::Changed,
    ] {
        let decision = UnifiedPolicyDecision::WithheldDeny {
            cause,
            intent: Box::new(intent.clone()),
        };
        assert!(decision.is_denial());
        let r = super::guarded_response::hold_denial_response(
            decision,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(r.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            r.headers()["x-authorization-audit-id"],
            intent.audit_id.to_string()
        );
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert!(!r.headers().contains_key("content-type"));
    }
}
