use super::*;
use crate::unified_gateway::{
    sign_unified_gateway_context, unified_gateway_body_digest, verify_unified_gateway_context,
    ObservedGatewayRequest, UnifiedGatewayContext,
};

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
        session_epoch: NonZeroU64::new(7).unwrap(),
        token_id: id(8),
        family_id: id(9),
        token_expires_at: 200,
        token_digest: [10; 32],
        audience: "trustgraph".into(),
        method: "GET".into(),
        path_and_query: "/main/api/v1/item".into(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: 100_000,
    }
}
fn verified(context: UnifiedGatewayContext) -> VerifiedUnifiedGatewayContext {
    let actual = ObservedGatewayRequest {
        audience: &context.audience,
        method: &context.method,
        path_and_query: &context.path_and_query,
        body: b"",
        operation_id: context.operation_id,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &actual,
        100_000,
        30_000,
        1024,
    )
    .unwrap()
}
fn object() -> UnifiedTargetCandidate {
    UnifiedTargetCandidate::Object {
        object_key: b"invoice-1".to_vec(),
        owner: id(1),
        tenant: id(4),
        relation: TenantRelation::Descendant,
        revision: NonZeroU64::new(1).unwrap(),
        valid_until: Some(150),
    }
}
fn prepare(context: UnifiedGatewayContext, target: UnifiedTargetCandidate) -> BoundUnifiedRequest {
    prepare_unified_authorization_request(&verified(context), "invoice", "read", target).unwrap()
}
fn changed_object(field: u8) -> UnifiedTargetCandidate {
    let mut target = object();
    if let UnifiedTargetCandidate::Object {
        object_key,
        owner,
        tenant,
        relation,
        revision,
        valid_until,
    } = &mut target
    {
        match field {
            1 => *object_key = b"invoice-2".to_vec(),
            2 => *owner = id(12),
            3 => *tenant = id(12),
            4 => *relation = TenantRelation::Unrelated,
            5 => *revision = NonZeroU64::new(2).unwrap(),
            6 => *valid_until = Some(151),
            7 => object_key.clear(),
            8 => *object_key = vec![1; 256],
            9 => *owner = id(0),
            10 => *tenant = id(0),
            11 => *revision = NonZeroU64::new(u64::MAX).unwrap(),
            12 => *valid_until = Some(0),
            _ => unreachable!(),
        }
    }
    target
}

#[test]
fn recovery_read_is_restricted_to_the_exact_owner_only_post() {
    let mut recovery = context();
    recovery.method = "POST".into();
    recovery.path_and_query = crate::unified_gateway::UNIFIED_SDK_BUSINESS_RECOVERY_PATH.into();
    let gateway = verified(recovery.clone());
    let read = prepare_unified_sdk_recovery_request(&gateway, object()).unwrap();
    let normal =
        prepare_unified_authorization_request(&gateway, "sdk_business_operation", "read", object())
            .unwrap();
    assert_eq!(read.kind(), UnifiedRequestKind::Read);
    assert_eq!(normal.kind(), UnifiedRequestKind::Mutation);
    assert_ne!(read.digest(), normal.digest());
    recovery.path_and_query.push_str("?other=1");
    assert!(prepare_unified_sdk_recovery_request(&verified(recovery.clone()), object()).is_err());
    recovery.path_and_query = crate::unified_gateway::UNIFIED_SDK_BUSINESS_RECOVERY_PATH.into();
    recovery.method = "GET".into();
    assert!(prepare_unified_sdk_recovery_request(&verified(recovery), object()).is_err());
    assert!(
        prepare_unified_sdk_recovery_request(&gateway, UnifiedTargetCandidate::TypeOnly).is_err()
    );
}

#[test]
fn digest_binds_gateway_route_session_and_every_target_field() {
    let original = prepare(context(), object());
    assert_eq!(original.digest(), prepare(context(), object()).digest());
    let mut changed_context = context();
    changed_context.path_and_query.push_str("?different=1");
    assert_ne!(
        original.digest(),
        prepare(changed_context, object()).digest()
    );
    let mut changed_context = context();
    changed_context.session_epoch = NonZeroU64::new(9).unwrap();
    assert_ne!(
        original.digest(),
        prepare(changed_context, object()).digest()
    );
    let mut changed_context = context();
    changed_context.operation_id = Some(id(11));
    assert_ne!(
        original.digest(),
        prepare(changed_context, object()).digest()
    );
    let mut changed_context = context();
    changed_context.token_digest = [13; 32];
    assert_ne!(
        original.digest(),
        prepare(changed_context, object()).digest()
    );
    let mut changed_context = context();
    changed_context.body_digest = unified_gateway_body_digest(b"new body");
    let actual = ObservedGatewayRequest {
        audience: &changed_context.audience,
        method: &changed_context.method,
        path_and_query: &changed_context.path_and_query,
        body: b"new body",
        operation_id: None,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &changed_context).unwrap();
    let changed_gateway = verify_unified_gateway_context(
        &[42; 32],
        changed_context.clone(),
        &signature,
        &actual,
        100_000,
        30_000,
        1024,
    )
    .unwrap();
    let changed_body =
        prepare_unified_authorization_request(&changed_gateway, "invoice", "read", object())
            .unwrap();
    assert_ne!(original.digest(), changed_body.digest());
    let variants = (1..=6)
        .map(changed_object)
        .chain(std::iter::once(UnifiedTargetCandidate::TypeOnly));
    for variant in variants {
        assert_ne!(original.digest(), prepare(context(), variant).digest());
    }
    let write =
        prepare_unified_authorization_request(&verified(context()), "invoice", "write", object())
            .unwrap();
    assert_ne!(original.digest(), write.digest());
}

#[test]
fn rejects_invalid_target_and_expired_observations() {
    let gateway = verified(context());
    for target in (7..=12).map(changed_object) {
        assert!(matches!(
            prepare_unified_authorization_request(&gateway, "invoice", "read", target),
            Err(UnifiedAuthorizationRequestError::Invalid)
        ));
    }
    assert!(matches!(
        prepare_unified_authorization_request(&gateway, "INVOICE", "read", object()),
        Err(UnifiedAuthorizationRequestError::Invalid)
    ));
    let request = prepare(context(), object());
    assert!(request.candidate_request(100).is_ok());
    assert!(matches!(
        request.candidate_request(99),
        Err(UnifiedAuthorizationRequestError::Expired)
    ));
    assert!(matches!(
        request.candidate_request(150),
        Err(UnifiedAuthorizationRequestError::Expired)
    ));
    let type_request = prepare(context(), UnifiedTargetCandidate::TypeOnly);
    assert!(matches!(
        type_request.candidate_request(200),
        Err(UnifiedAuthorizationRequestError::Expired)
    ));
}

#[test]
fn tenant_owned_target_has_a_distinct_identity_and_exclusive_expiry() {
    let tenant_owned = UnifiedTargetCandidate::TenantObject {
        object_key: b"invoice-1".to_vec(),
        tenant: id(4),
        relation: TenantRelation::Descendant,
        revision: NonZeroU64::new(1).unwrap(),
        valid_until: Some(150),
    };
    let owned_by_user = prepare(context(), object());
    let request = prepare(context(), tenant_owned.clone());
    assert_ne!(owned_by_user.digest(), request.digest());
    assert_ne!(
        owned_by_user.target_dependency(),
        request.target_dependency()
    );
    assert!(matches!(request.candidate_request(100).unwrap().target,
        CandidateTarget::TenantObject { tenant: Some(tenant), .. } if tenant == id(4)));
    assert!(matches!(
        request.candidate_request(150),
        Err(UnifiedAuthorizationRequestError::Expired)
    ));
    let policy = request
        .policy_request(id(20), std::time::Duration::from_secs(1))
        .unwrap();
    assert!(
        matches!(policy.target(), CandidateTarget::TenantObject { tenant: Some(tenant), .. } if tenant == id(4))
    );
    let invalid = UnifiedTargetCandidate::TenantObject {
        object_key: b"invoice-1".to_vec(),
        tenant: id(0),
        relation: TenantRelation::Unknown,
        revision: NonZeroU64::MIN,
        valid_until: None,
    };
    assert!(matches!(
        prepare_unified_authorization_request(&verified(context()), "invoice", "read", invalid),
        Err(UnifiedAuthorizationRequestError::Invalid)
    ));
}
