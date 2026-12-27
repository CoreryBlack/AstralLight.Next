use super::*;
use crate::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet,
    ExpectedRuleSet, GovernanceAction, GovernanceDraft, OwnerScope, PreparedGovernanceChange,
    TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn member(node: u8, key: u8) -> FenceMember {
    FenceMember::new(id(node), id(node), [key; 32]).unwrap()
}

fn batch() -> GovernanceBatch {
    let operation = id(10);
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(20),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(31),
            generation: NonZeroU64::MIN,
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(30),
            generation: NonZeroU64::MIN,
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: BindingRecord {
                binding_id: id(50),
                user_card_id: id(30),
                rule_set_id: id(31),
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(90),
                binding_id: id(50),
                rule_set_id: id(31),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(1),
                scope: b"self".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap();
    GovernanceBatch::prepare(id(9), vec![change]).unwrap()
}

fn membership(nodes: Vec<FenceMember>) -> FenceMembership {
    FenceMembership::prepare(id(40), [50; 32], NonZeroU64::MIN, nodes).unwrap()
}

#[test]
fn recovered_plan_reconstructs_exact_digest_and_rejects_duplicate_scopes() {
    let original = FencePlan::prepare(&batch(), membership(vec![member(1, 11)])).unwrap();
    let scopes = FenceScopes::recover(original.scopes().items().iter().copied()).unwrap();
    let recovered = FencePlan::recover(
        original.batch_id(),
        *original.batch_digest(),
        original.membership().clone(),
        scopes,
    )
    .unwrap();
    assert_eq!(original, recovered);
    let scope = original.scopes().items()[0];
    assert_eq!(
        FenceScopes::recover([scope, scope]),
        Err(FenceProtocolError::Invalid)
    );
    let different = FencePlan::recover(
        original.batch_id(),
        *original.batch_digest(),
        original.membership().clone(),
        FenceScopes::recover([FenceScope::Card {
            tenant: id(4),
            card: id(99),
        }])
        .unwrap(),
    )
    .unwrap();
    assert_ne!(original.digest(), different.digest());
}

#[test]
fn membership_is_order_independent_but_binds_every_node_and_key() {
    let one = membership(vec![member(1, 11), member(2, 12)]);
    let reverse = membership(vec![member(2, 12), member(1, 11)]);
    let changed = membership(vec![member(1, 11), member(2, 13)]);
    assert_eq!(one.digest(), reverse.digest());
    assert_ne!(one.digest(), changed.digest());
    assert_eq!(one.member(id(2)).unwrap().verification_key(), &[12; 32]);
    assert_eq!(
        FenceMembership::prepare(
            id(40),
            [50; 32],
            NonZeroU64::MIN,
            vec![member(1, 11), member(1, 12)]
        ),
        Err(FenceProtocolError::DuplicateMember)
    );
    assert_eq!(
        FenceMembership::prepare(
            id(40),
            [50; 32],
            NonZeroU64::MIN,
            vec![member(1, 11), member(2, 11)]
        ),
        Err(FenceProtocolError::DuplicateMember)
    );
}

#[test]
fn plan_and_ack_bind_exact_membership_node_incarnation_and_phase() {
    let plan =
        FencePlan::prepare(&batch(), membership(vec![member(1, 11), member(2, 12)])).unwrap();
    assert_eq!(
        plan.scopes().items(),
        &[FenceScope::Card {
            tenant: id(4),
            card: id(30)
        }]
    );
    let mut ack = FenceAckMaterial {
        cluster_id: plan.membership().cluster_id(),
        database_fingerprint: *plan.membership().database_fingerprint(),
        membership_generation: plan.membership().generation(),
        membership_digest: *plan.membership().digest(),
        node_id: id(1),
        incarnation_id: id(60),
        node_generation: NonZeroU64::MIN,
        batch_id: plan.batch_id(),
        batch_digest: *plan.batch_digest(),
        plan_digest: *plan.digest(),
        phase: FenceAckPhase::Fenced,
        evidence_digest: [61; 32],
    };
    let initial = ack.signature_message(&plan).unwrap();
    ack.phase = FenceAckPhase::Applied;
    assert_ne!(ack.signature_message(&plan).unwrap(), initial);
    ack.incarnation_id = id(62);
    assert_ne!(ack.signature_message(&plan).unwrap(), initial);
    ack.node_id = id(3);
    assert_eq!(
        ack.signature_message(&plan),
        Err(FenceProtocolError::Mismatch)
    );
    ack.node_id = id(1);
    ack.membership_digest[0] ^= 1;
    assert_eq!(
        ack.signature_message(&plan),
        Err(FenceProtocolError::Mismatch)
    );
}

#[test]
fn recovery_claim_has_a_separate_domain_and_binds_phase_and_revision() {
    let plan = FencePlan::prepare(&batch(), membership(vec![member(1, 11)])).unwrap();
    let fence = FenceAckMaterial {
        cluster_id: plan.membership().cluster_id(),
        database_fingerprint: *plan.membership().database_fingerprint(),
        membership_generation: plan.membership().generation(),
        membership_digest: *plan.membership().digest(),
        node_id: id(1),
        incarnation_id: id(60),
        node_generation: NonZeroU64::MIN,
        batch_id: plan.batch_id(),
        batch_digest: *plan.batch_digest(),
        plan_digest: *plan.digest(),
        phase: FenceAckPhase::Fenced,
        evidence_digest: [61; 32],
    };
    let ordinary = fence.signature_message(&plan).unwrap();
    let mut recovery = FenceRecoveryMaterial {
        fence,
        request_digest: [62; 32],
        cluster_revision: NonZeroU64::MIN,
        phase: FenceRecoveryPhase::Preparing,
        next_live_digest: Some([64; 32]),
    };
    let initial = recovery.signature_message(&plan).unwrap();
    assert_ne!(initial, ordinary);
    let mut changed_digest = recovery.clone();
    changed_digest.next_live_digest.as_mut().unwrap()[0] ^= 1;
    assert_ne!(initial, changed_digest.signature_message(&plan).unwrap());
    changed_digest.next_live_digest = None;
    assert_eq!(
        changed_digest.signature_message(&plan),
        Err(FenceProtocolError::Invalid)
    );
    let signed = SignedFenceRecovery {
        material: recovery.clone(),
        signature: [63; 64],
    };
    let empty_digest = fence_recovery_claims_digest(&[]).unwrap();
    let nonempty_digest = fence_recovery_claims_digest(&[(&plan, &signed)]).unwrap();
    assert_ne!(empty_digest, nonempty_digest);
    assert_eq!(
        fence_recovery_claims_digest(&[(&plan, &signed), (&plan, &signed)]),
        Err(FenceProtocolError::Invalid)
    );
    let mut set = FenceRecoverySetMaterial {
        operation_id: id(70),
        cluster_id: plan.membership().cluster_id(),
        database_fingerprint: *plan.membership().database_fingerprint(),
        membership_generation: plan.membership().generation(),
        membership_digest: *plan.membership().digest(),
        node_id: id(1),
        incarnation_id: id(60),
        node_generation: NonZeroU64::MIN,
        cluster_revision: NonZeroU64::MIN,
        claim_count: 0,
        claims_digest: empty_digest,
    };
    let empty_set = set.signature_message(plan.membership()).unwrap();
    set.claim_count = 1;
    set.claims_digest = nonempty_digest;
    assert_ne!(empty_set, set.signature_message(plan.membership()).unwrap());
    set.operation_id = id(71);
    assert_ne!(empty_set, set.signature_message(plan.membership()).unwrap());
    recovery.phase = FenceRecoveryPhase::Committed;
    recovery.next_live_digest = None;
    assert_ne!(initial, recovery.signature_message(&plan).unwrap());
    recovery.phase = FenceRecoveryPhase::Published;
    assert_ne!(initial, recovery.signature_message(&plan).unwrap());
    recovery.phase = FenceRecoveryPhase::Preparing;
    recovery.next_live_digest = Some([64; 32]);
    recovery.cluster_revision = NonZeroU64::new(2).unwrap();
    assert_ne!(initial, recovery.signature_message(&plan).unwrap());
    recovery.fence.phase = FenceAckPhase::Applied;
    assert_eq!(
        recovery.signature_message(&plan),
        Err(FenceProtocolError::Invalid)
    );
}

#[test]
fn shared_rule_set_change_uses_one_global_scope() {
    use crate::unified_authorization::{
        canonical_rule_set_version_bytes, rule_set_version_digest, IntegrityCheckedRuleSetVersion,
        RuleSetChangeConfirmationRecord,
    };
    let original = batch();
    let mut draft = original.changes()[0].draft().clone();
    let version = b"v2";
    let content = br#"{"rules":[]}"#;
    let timestamp = b"time";
    let canonical = canonical_rule_set_version_bytes(version, content, timestamp);
    let digest = rule_set_version_digest(version, content, timestamp);
    draft.expected_binding_set = None;
    draft.action = GovernanceAction::ReplaceRuleSetVersion {
        rule_set_id: id(31),
        version: IntegrityCheckedRuleSetVersion::verify(
            version, content, timestamp, &canonical, &digest,
        )
        .unwrap(),
        confirmation: RuleSetChangeConfirmationRecord {
            confirmation_id: id(91),
            rule_set_id: id(31),
            version: version.to_vec(),
            confirmer_user_id: id(1),
            affected_scope: b"scope".to_vec(),
            operation_id: draft.operation_id.as_bytes().to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        },
    };
    let changed = GovernanceBatch::prepare(
        id(9),
        vec![PreparedGovernanceChange::prepare(draft).unwrap()],
    )
    .unwrap();
    let plan = FencePlan::prepare(&changed, membership(vec![member(1, 11)])).unwrap();
    assert_eq!(
        plan.scopes().items(),
        &[FenceScope::SharedRuleSet { rule_set: id(31) }]
    );
}

#[test]
fn recovered_events_derive_the_same_bounded_scope_union() {
    let original = batch();
    let events: Vec<_> = original
        .changes()
        .iter()
        .map(|change| change.event())
        .collect();
    assert_eq!(
        FenceScopes::from_events(events.iter().copied()).unwrap(),
        FenceScopes::from_batch(&original).unwrap()
    );
    assert_eq!(
        FenceScopes::from_events(std::iter::empty()),
        Err(FenceProtocolError::Invalid)
    );
    assert_eq!(
        FenceScopes::from_events(std::iter::repeat_n(events[0], 65)),
        Err(FenceProtocolError::Capacity)
    );
}

#[test]
fn each_failure_domain_counts_once_and_is_covered_by_the_membership_digest() {
    let pin = serde_json::json!({"nodeId":id(1), "failureDomain":id(31), "verificationKey": hex::encode([11;32])});
    let first = serde_json::from_value::<FenceMember>(pin.clone()).unwrap();
    assert_eq!(first.failure_domain(), id(31));
    let second = FenceMember::new(id(2), id(31), [12; 32]).unwrap();
    assert_eq!(
        FenceMembership::prepare(id(40), [50; 32], NonZeroU64::MIN, [first, second]),
        Err(FenceProtocolError::DuplicateMember)
    );
    let apart = FenceMember::new(id(2), id(32), [12; 32]).unwrap();
    let moved = FenceMember::new(id(2), id(33), [12; 32]).unwrap();
    assert_ne!(
        membership(vec![first, apart]).digest(),
        membership(vec![first, moved]).digest()
    );
    let mut missing = pin.clone();
    missing.as_object_mut().unwrap().remove("failureDomain");
    assert!(serde_json::from_value::<FenceMember>(missing).is_err());
    let mut zero = pin.clone();
    zero["failureDomain"] = serde_json::json!(id(0));
    assert!(serde_json::from_value::<FenceMember>(zero).is_err());
    let mut malformed = pin;
    malformed["verificationKey"] = serde_json::json!("AB".repeat(32));
    assert!(serde_json::from_value::<FenceMember>(malformed).is_err());
}
