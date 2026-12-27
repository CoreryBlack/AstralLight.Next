use super::*;
use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
    ExpectedBindingSet, ExpectedRuleSet, FenceAckMaterial, FenceAckPhase, FenceMember,
    GovernanceAction, GovernanceBatch, GovernanceDraft, OwnerScope, PreparedGovernanceChange,
    TenantScope,
};
use ed25519_dalek::{Signer, SigningKey};
use std::num::NonZeroU64;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

pub(super) fn batch() -> GovernanceBatch {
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

#[test]
fn node_ack_signature_cannot_be_reused_for_another_node_or_phase() {
    let first = SigningKey::from_bytes(&[11; 32]);
    let second = SigningKey::from_bytes(&[12; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        [50; 32],
        NonZeroU64::MIN,
        [
            FenceMember::new(id(1), id(1), first.verifying_key().to_bytes()).unwrap(),
            FenceMember::new(id(2), id(2), second.verifying_key().to_bytes()).unwrap(),
        ],
    )
    .unwrap();
    let plan = FencePlan::prepare(&batch(), membership.clone()).unwrap();
    let verifier = GovernanceFenceVerifier::new([50; 32], membership).unwrap();
    let material = FenceAckMaterial {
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
    let signature = first
        .sign(&material.signature_message(&plan).unwrap())
        .to_bytes();
    let signed = SignedFenceAck {
        material,
        signature,
    };
    assert!(verifier.verify(&plan, &signed).is_ok());
    let mut wrong_node = signed.clone();
    wrong_node.material.node_id = id(2);
    assert!(matches!(
        verifier.verify(&plan, &wrong_node),
        Err(GovernanceFenceVerificationError::Invalid)
    ));
    let mut wrong_phase = signed.clone();
    wrong_phase.material.phase = FenceAckPhase::Applied;
    assert!(matches!(
        verifier.verify(&plan, &wrong_phase),
        Err(GovernanceFenceVerificationError::Invalid)
    ));
    let mut wrong_plan = signed;
    wrong_plan.material.plan_digest[0] ^= 1;
    assert!(matches!(
        verifier.verify(&plan, &wrong_plan),
        Err(GovernanceFenceVerificationError::Conflict)
    ));
}

#[test]
fn recovered_node_signature_is_distinct_from_original_ack_and_rejects_tampering() {
    use astral_types::unified_authorization::{
        FenceRecoveryMaterial, FenceRecoveryPhase, SignedFenceRecovery,
    };
    let key = SigningKey::from_bytes(&[11; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        [50; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(1), id(1), key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let plan = FencePlan::prepare(&batch(), membership.clone()).unwrap();
    let verifier = GovernanceFenceVerifier::new([50; 32], membership).unwrap();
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
    let material = FenceRecoveryMaterial {
        fence,
        request_digest: [62; 32],
        cluster_revision: NonZeroU64::MIN,
        phase: FenceRecoveryPhase::Published,
        next_live_digest: None,
    };
    let signed = SignedFenceRecovery {
        signature: key
            .sign(&material.signature_message(&plan).unwrap())
            .to_bytes(),
        material,
    };
    assert!(verifier.verify_recovery(&plan, &signed).is_ok());
    let ordinary = SignedFenceAck {
        material: signed.material.fence.clone(),
        signature: signed.signature,
    };
    assert!(verifier.verify(&plan, &ordinary).is_err());
    let mut changed = signed.clone();
    changed.material.fence.incarnation_id = id(61);
    assert!(verifier.verify_recovery(&plan, &changed).is_err());
    changed = signed;
    changed.material.phase = FenceRecoveryPhase::Committed;
    assert!(verifier.verify_recovery(&plan, &changed).is_err());
}

#[test]
fn plan_signature_binds_the_locked_admission_and_pinned_membership() {
    use astral_types::unified_authorization::{
        fence_plan_admission_message, GovernanceAdmissionMaterial, SignedFencePlanAdmission,
        SignedGovernanceAdmission,
    };
    let authority = crate::UnifiedDatabaseAuthority::new(id(80), "test_schema".into()).unwrap();
    let node = SigningKey::from_bytes(&[11; 32]);
    let governance_key = SigningKey::from_bytes(&[22; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(1), id(1), node.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let batch = batch();
    let plan = FencePlan::prepare(&batch, membership.clone()).unwrap();
    let material = GovernanceAdmissionMaterial {
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        actor: batch.actor(),
        target_tenant_id: batch.target_tenant_id(),
        scope_id: id(81),
        database_fingerprint: authority.fingerprint(),
        scope_digest: [82; 32],
        decisions_digest: [83; 32],
        observed_at: 100,
        issued_at: 101,
        valid_until: 200,
    };
    let governance_admission = SignedGovernanceAdmission {
        signature: governance_key
            .sign(&material.signature_message().unwrap())
            .to_bytes(),
        material,
    };
    let signed = SignedFencePlanAdmission {
        plan_signature: governance_key
            .sign(&fence_plan_admission_message(&plan, &governance_admission, &[84; 32]).unwrap())
            .to_bytes(),
        governance_admission,
        request_digest: [84; 32],
    };
    let verifier = GovernanceFenceVerifier::new(authority.fingerprint(), membership).unwrap();
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        governance_key.verifying_key().to_bytes(),
    )
    .unwrap();
    assert!(verifier
        .verify_plan_admission(&plan, &signed, &governance)
        .is_ok());
    let mut altered = signed.clone();
    altered.plan_signature[0] ^= 1;
    assert!(matches!(
        verifier.verify_plan_admission(&plan, &altered, &governance),
        Err(GovernanceFenceVerificationError::Invalid)
    ));
    altered = signed.clone();
    altered.governance_admission.material.decisions_digest[0] ^= 1;
    assert!(matches!(
        verifier.verify_plan_admission(&plan, &altered, &governance),
        Err(GovernanceFenceVerificationError::Invalid)
    ));
    altered = signed.clone();
    altered.request_digest[0] ^= 1;
    assert!(matches!(
        verifier.verify_plan_admission(&plan, &altered, &governance),
        Err(GovernanceFenceVerificationError::Invalid)
    ));
    let other = FenceMembership::prepare(
        id(40),
        authority.fingerprint(),
        NonZeroU64::new(2).unwrap(),
        [FenceMember::new(id(1), id(1), node.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let other_plan = FencePlan::prepare(&batch, other).unwrap();
    assert!(matches!(
        verifier.verify_plan_admission(&other_plan, &signed, &governance),
        Err(GovernanceFenceVerificationError::Conflict)
    ));
}

#[test]
fn applied_ack_requires_the_same_signed_node_incarnation_and_predecessor() {
    use super::applied_ack::validate_pair;
    use std::time::Duration;

    let signer = SigningKey::from_bytes(&[11; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        [50; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(1), id(1), signer.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let plan = FencePlan::prepare(&batch(), membership.clone()).unwrap();
    let verifier = GovernanceFenceVerifier::new([50; 32], membership).unwrap();
    let material = FenceAckMaterial {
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
    let sign = |material: FenceAckMaterial| SignedFenceAck {
        signature: signer
            .sign(&material.signature_message(&plan).unwrap())
            .to_bytes(),
        material,
    };
    let fenced = sign(material.clone());
    let mut applied_material = material;
    applied_material.phase = FenceAckPhase::Applied;
    applied_material.evidence_digest = [62; 32];
    let applied = sign(applied_material.clone());
    let valid = |fenced: &SignedFenceAck, applied: &SignedFenceAck| {
        validate_pair(
            &plan,
            &[63; 32],
            fenced,
            applied,
            &verifier,
            Duration::from_secs(1),
        )
    };
    assert_eq!(valid(&fenced, &applied), Ok(()));
    let mut restarted = applied_material;
    restarted.incarnation_id = id(64);
    assert_eq!(
        valid(&fenced, &sign(restarted)),
        Err(AppliedAckError::Conflict)
    );
    let mut changed = applied.clone();
    changed.material.evidence_digest[0] ^= 1;
    assert_eq!(valid(&fenced, &changed), Err(AppliedAckError::Conflict));
    assert_eq!(valid(&fenced, &fenced), Err(AppliedAckError::Conflict));
    assert_eq!(
        validate_pair(
            &plan,
            &[0; 32],
            &fenced,
            &applied,
            &verifier,
            Duration::from_secs(1)
        ),
        Err(AppliedAckError::Conflict)
    );
}

#[test]
fn member_transition_signature_binds_incarnation_revision_and_deny_only_phase() {
    use astral_types::unified_authorization::{
        FenceMemberTransitionKind, FenceMemberTransitionMaterial, SignedFenceMemberTransition,
    };
    let signer = SigningKey::from_bytes(&[31; 32]);
    let membership = FenceMembership::prepare(
        id(40),
        [50; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(1), id(1), signer.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let verifier = GovernanceFenceVerifier::new([50; 32], membership.clone()).unwrap();
    let material = FenceMemberTransitionMaterial {
        operation_id: id(2),
        cluster_id: membership.cluster_id(),
        database_fingerprint: *membership.database_fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id: id(1),
        expected_revision: NonZeroU64::MIN,
        expected_node_generation: 1,
        expected_incarnation: Some(id(3)),
        next_incarnation: id(3),
        kind: FenceMemberTransitionKind::IsolateReady,
    };
    let signed = SignedFenceMemberTransition {
        signature: signer
            .sign(&material.signature_message(&membership).unwrap())
            .to_bytes(),
        material,
    };
    assert!(verifier.verify_member_transition(&signed).is_ok());
    let mut altered = signed.clone();
    altered.material.expected_revision = NonZeroU64::new(2).unwrap();
    assert!(verifier.verify_member_transition(&altered).is_err());
    let mut altered = signed.clone();
    altered.material.next_incarnation = id(4);
    assert!(verifier.verify_member_transition(&altered).is_err());
    let mut recovery = signed.material.clone();
    recovery.kind = FenceMemberTransitionKind::BeginRecovery;
    recovery.next_incarnation = id(4);
    let recovered = SignedFenceMemberTransition {
        signature: signer
            .sign(&recovery.signature_message(&membership).unwrap())
            .to_bytes(),
        material: recovery,
    };
    assert!(verifier.verify_member_transition(&recovered).is_ok());
    let mut wrong = recovered.clone();
    wrong.material.next_incarnation = id(3);
    assert!(verifier.verify_member_transition(&wrong).is_err());
    let mut forged = recovered;
    forged.signature[0] ^= 1;
    assert!(verifier.verify_member_transition(&forged).is_err());
}
