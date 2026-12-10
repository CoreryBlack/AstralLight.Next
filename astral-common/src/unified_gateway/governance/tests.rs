use super::*;
use crate::unified_gateway::{
    sign_unified_gateway_context, verify_unified_gateway_context, ObservedGatewayRequest,
    UnifiedGatewayContext,
};
use astral_types::unified_authorization::rule_set_version_digest;
use policy_engine::unified_governance::GovernanceRequirement;
use policy_engine::unified_rules::TenantRelation;
use serde_json::{json, Value};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn bind_body() -> Value {
    json!({
        "schemaVersion": 1,
        "batchId": id(20),
        "targetTenantId": id(4),
        "changes": [{
            "operationId": id(21), "messageId": id(22),
            "expectedRuleSet": {
                "ruleSetId": id(30), "generation": 1,
                "currentVersion": "v1", "currentHash": "01".repeat(32)
            },
            "expectedBindingSet": {"userCardId": id(31), "generation": 1},
            "action": {
                "kind": "BIND_RULE_SET", "beneficiaryUserId": id(32),
                "binding": {
                    "bindingId": id(33), "userCardId": id(31), "ruleSetId": id(30),
                    "layer": "BASE", "validity": null,
                    "ownerScope": "self", "tenantScope": "self"
                },
                "confirmation": {
                    "confirmationId": id(34), "observedVersion": "v1",
                    "scope": "card:31", "confirmedAt": "100"
                }
            }
        }]
    })
}

fn verified(
    body: &[u8],
    method: &str,
    operation: Option<AuthorizationId>,
) -> VerifiedUnifiedGatewayContext {
    let context = UnifiedGatewayContext {
        identity: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        session_id: id(5),
        session_generation: NonZeroU64::MIN,
        session_epoch: NonZeroU64::MIN,
        token_id: id(6),
        family_id: id(7),
        token_expires_at: 200,
        token_digest: [8; 32],
        audience: "trustgraph".into(),
        method: method.into(),
        path_and_query: "/main/api/v1/governance/batches".into(),
        body_digest: unified_gateway_body_digest(body),
        operation_id: operation,
        issued_at_ms: 100_000,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let actual = ObservedGatewayRequest {
        audience: &context.audience,
        method: &context.method,
        path_and_query: &context.path_and_query,
        body,
        operation_id: operation,
    };
    verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &actual,
        100_000,
        30_000,
        MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
    )
    .unwrap()
}

fn bytes(body: &Value) -> Vec<u8> {
    serde_json::to_vec(body).unwrap()
}

fn bind(body: &Value) -> Result<BoundUnifiedGovernanceRequest, UnifiedGovernanceRequestError> {
    let body = bytes(body);
    bind_unified_governance_request(&verified(&body, "POST", Some(id(20))), &body)
}

fn target(requirement: &GovernanceRequirement) -> UnifiedTargetCandidate {
    match requirement.target() {
        GovernanceTarget::Binding {
            tenant_id,
            binding_id,
            beneficiary_user_id,
            ..
        } => UnifiedTargetCandidate::Object {
            object_key: binding_id.as_bytes().to_vec(),
            owner: beneficiary_user_id,
            tenant: tenant_id,
            relation: TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
        GovernanceTarget::RuleSet {
            tenant_id,
            rule_set_id,
        } => UnifiedTargetCandidate::TenantObject {
            object_key: rule_set_id.as_bytes().to_vec(),
            tenant: tenant_id,
            relation: TenantRelation::Unknown,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    }
}

#[test]
fn binds_signed_body_batch_and_confirmation_to_the_verified_actor() {
    let body = bind_body();
    let bound = bind(&body).unwrap();
    assert_eq!(bound.batch().batch_id(), id(20));
    assert_eq!(bound.batch().actor(), bound.gateway().context().identity);
    assert_eq!(bound.batch().target_tenant_id(), id(4));
    let GovernanceAction::BindRuleSet {
        confirmation,
        beneficiary_user_id,
        ..
    } = &bound.batch().changes()[0].draft().action
    else {
        panic!("wrong action")
    };
    assert_eq!(*beneficiary_user_id, id(32));
    assert_eq!(confirmation.confirmer_user_id, id(1));
    assert_eq!(confirmation.operation_id, id(21).as_bytes());
    let plan = bound.requirements();
    let requirement = &plan.requirements()[0];
    let request = bound
        .authorization_request_for(requirement, target(requirement))
        .unwrap();
    assert_eq!(requirement.permission().resource(), "binding");
    assert_eq!(requirement.permission().action(), "create");
    let confirm = &plan.requirements()[1];
    let confirmation_request = bound
        .authorization_request_for(confirm, target(confirm))
        .unwrap();
    assert_eq!(confirm.permission().action(), "confirm");
    assert_ne!(
        request.binding_digest(),
        confirmation_request.binding_digest()
    );
    assert_eq!(request.request().identity(), bound.batch().actor());
    assert_eq!(request.operation_id(), id(21));
    assert_eq!(request.message_id(), id(22));
    assert_eq!(request.batch_id(), id(20));
    assert_eq!(request.binding_digest(), request.request().digest());
    let policy = request
        .request()
        .policy_request(id(50), std::time::Duration::from_secs(2))
        .unwrap();
    assert_eq!(policy.request_digest(), request.binding_digest());
    assert_eq!(policy.identity(), bound.batch().actor());
    assert_eq!(policy.kind(), policy_engine::UnifiedRequestKind::Mutation);
    assert!(matches!(
        bound.authorization_request_for(requirement, UnifiedTargetCandidate::TypeOnly),
        Err(UnifiedGovernanceRequestError::InvalidAction)
    ));
    for field in 0..3 {
        let mut wrong = target(requirement);
        let UnifiedTargetCandidate::Object {
            object_key,
            owner,
            tenant,
            ..
        } = &mut wrong
        else {
            unreachable!()
        };
        match field {
            0 => *object_key = id(99).as_bytes().to_vec(),
            1 => *owner = id(99),
            _ => *tenant = id(99),
        }
        assert!(matches!(
            bound.authorization_request_for(requirement, wrong),
            Err(UnifiedGovernanceRequestError::InvalidAction)
        ));
    }

    let mut altered = body.clone();
    altered["changes"][0]["action"]["confirmation"]["scope"] = json!("other-card");
    let other = bind(&altered).unwrap();
    assert!(matches!(
        other.authorization_request_for(requirement, target(requirement)),
        Err(UnifiedGovernanceRequestError::InvalidAction)
    ));
    assert_ne!(bound.batch().digest(), other.batch().digest());
    let other_plan = other.requirements();
    let other_requirement = &other_plan.requirements()[0];
    assert_ne!(
        request.binding_digest(),
        other
            .authorization_request_for(other_requirement, target(other_requirement))
            .unwrap()
            .binding_digest()
    );
}

#[test]
fn per_action_binding_includes_the_complete_batch_and_exact_operation() {
    let original = bind_body();
    let single = bind(&original).unwrap();
    let single_plan = single.requirements();
    let first_requirement = &single_plan.requirements()[0];
    let first = single
        .authorization_request_for(first_requirement, target(first_requirement))
        .unwrap();
    let mut two = original;
    let mut next = two["changes"][0].clone();
    next["operationId"] = json!(id(23));
    next["messageId"] = json!(id(24));
    next["expectedBindingSet"]["generation"] = json!(2);
    next["action"]["binding"]["bindingId"] = json!(id(35));
    next["action"]["confirmation"]["confirmationId"] = json!(id(36));
    two["changes"].as_array_mut().unwrap().push(next);
    let batch = bind(&two).unwrap();
    let plan = batch.requirements();
    let one_requirement = &plan.requirements()[0];
    let second_requirement = &plan.requirements()[2];
    let one = batch
        .authorization_request_for(one_requirement, target(one_requirement))
        .unwrap();
    let second = batch
        .authorization_request_for(second_requirement, target(second_requirement))
        .unwrap();
    assert_ne!(first.binding_digest(), one.binding_digest());
    assert_ne!(one.binding_digest(), second.binding_digest());
    assert_ne!(one.request().digest(), second.request().digest());
    assert_eq!(second.operation_id(), id(23));
    assert_eq!(second.message_id(), id(24));
}

#[test]
fn rejects_substitution_method_operation_and_caller_supplied_actor() {
    let original = bytes(&bind_body());
    let gateway = verified(&original, "POST", Some(id(20)));
    let mut changed = bind_body();
    changed["targetTenantId"] = json!(id(44));
    assert!(matches!(
        bind_unified_governance_request(&gateway, &bytes(&changed)),
        Err(UnifiedGovernanceRequestError::RequestMismatch)
    ));
    assert!(matches!(
        bind_unified_governance_request(&verified(&original, "GET", Some(id(20))), &original),
        Err(UnifiedGovernanceRequestError::RequestMismatch)
    ));
    assert!(matches!(
        bind_unified_governance_request(&verified(&original, "POST", None), &original),
        Err(UnifiedGovernanceRequestError::RequestMismatch)
    ));
    assert!(matches!(
        bind_unified_governance_request(&verified(&original, "POST", Some(id(19))), &original),
        Err(UnifiedGovernanceRequestError::RequestMismatch)
    ));
    changed = bind_body();
    changed["changes"][0]["action"]["confirmation"]["confirmerUserId"] = json!(id(99));
    assert!(matches!(
        bind(&changed),
        Err(UnifiedGovernanceRequestError::InvalidBody)
    ));
    changed = bind_body();
    changed["actor"] = json!(id(99));
    assert!(matches!(
        bind(&changed),
        Err(UnifiedGovernanceRequestError::InvalidBody)
    ));
}

#[test]
fn validates_binding_confirmation_and_atomic_batch_constraints() {
    let mut invalid = bind_body();
    invalid["changes"][0]["action"]["beneficiaryUserId"] = json!(id(1));
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));
    invalid = bind_body();
    invalid["changes"][0]["action"]["confirmation"]["observedVersion"] = json!("other");
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));
    invalid = bind_body();
    invalid["changes"][0]["action"]["confirmation"]["confirmedAt"] = json!("01");
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));
    invalid = bind_body();
    invalid["changes"][0]["expectedRuleSet"]["currentHash"] = json!("FF".repeat(32));
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBody)
    ));
    invalid = bind_body();
    let duplicate = invalid["changes"][0].clone();
    invalid["changes"].as_array_mut().unwrap().push(duplicate);
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));
    invalid = bind_body();
    invalid["changes"][0]["expectedBindingSet"]["generation"] = json!(0);
    assert!(matches!(
        bind(&invalid),
        Err(UnifiedGovernanceRequestError::InvalidBody)
    ));
}

#[test]
fn rule_set_content_hash_and_unbinding_before_image_are_bound() {
    let mut body = bind_body();
    let content = r#"{"rules":[]}"#;
    let hash = rule_set_version_digest(b"v2", content.as_bytes(), b"100");
    body["changes"][0]["expectedBindingSet"] = Value::Null;
    body["changes"][0]["action"] = json!({
        "kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": id(30), "version": "v2",
        "content": content, "timestamp": "100", "hash": hex::encode(hash),
        "confirmation": {"confirmationId": id(35), "affectedScope": "tenant:4", "confirmedAt": "100"}
    });
    let bound = bind(&body).unwrap();
    assert!(matches!(
        bound.batch().changes()[0].draft().action,
        GovernanceAction::ReplaceRuleSetVersion { .. }
    ));
    let plan = bound.requirements();
    assert_eq!(
        plan.requirements()[0].permission().action(),
        "version-publish"
    );
    assert_eq!(
        plan.requirements()[1].permission().action(),
        "confirm-change"
    );
    let requirement = &plan.requirements()[0];
    assert!(bound
        .authorization_request_for(requirement, target(requirement))
        .is_ok());
    let wrong = UnifiedTargetCandidate::Object {
        object_key: id(30).as_bytes().to_vec(),
        owner: id(1),
        tenant: id(4),
        relation: TenantRelation::Unknown,
        revision: NonZeroU64::MIN,
        valid_until: None,
    };
    assert!(matches!(
        bound.authorization_request_for(requirement, wrong),
        Err(UnifiedGovernanceRequestError::InvalidAction)
    ));
    body["changes"][0]["action"]["content"] =
        json!(r#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#);
    assert!(matches!(
        bind(&body),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));

    body = bind_body();
    let before = body["changes"][0]["action"]["binding"].clone();
    body["changes"][0]["action"] = json!({
        "kind": "UNBIND_RULE_SET", "beneficiaryUserId": id(32), "bindingBefore": before,
        "confirmationSetDigest": "02".repeat(32), "affectedScope": "card:31", "removedAt": 100
    });
    assert!(bind(&body).is_ok());
    body["changes"][0]["action"]["removedAt"] = json!(0);
    assert!(matches!(
        bind(&body),
        Err(UnifiedGovernanceRequestError::InvalidBatch)
    ));
}

#[test]
fn rejects_empty_oversized_and_unknown_or_duplicate_json_fields() {
    let body = bytes(&bind_body());
    let gateway = verified(&body, "POST", Some(id(20)));
    assert!(matches!(
        bind_unified_governance_request(&gateway, &[]),
        Err(UnifiedGovernanceRequestError::InvalidSize)
    ));
    let oversized = vec![b' '; MAX_UNIFIED_GOVERNANCE_BODY_BYTES + 1];
    assert!(matches!(
        bind_unified_governance_request(&gateway, &oversized),
        Err(UnifiedGovernanceRequestError::InvalidSize)
    ));
    let duplicate = String::from_utf8(body)
        .unwrap()
        .replacen(
            "\"schemaVersion\":1",
            "\"schemaVersion\":1,\"schemaVersion\":1",
            1,
        )
        .into_bytes();
    assert!(matches!(
        bind_unified_governance_request(&verified(&duplicate, "POST", Some(id(20))), &duplicate),
        Err(UnifiedGovernanceRequestError::InvalidBody)
    ));
}
