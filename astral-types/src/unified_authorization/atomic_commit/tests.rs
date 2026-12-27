use super::*;
use crate::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet,
    ExpectedRuleSet, GovernanceAction, GovernanceDraft, OwnerScope, PreparedGovernanceChange,
    TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn change(
    operation: u8,
    message: u8,
    card: u8,
    rule_set: u8,
    revision: u64,
) -> PreparedGovernanceChange {
    let operation_id = id(operation);
    let binding_id = id(operation + 40);
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id,
        message_id: id(message),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(rule_set),
            generation: generation(1),
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(card),
            generation: generation(revision),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: BindingRecord {
                binding_id,
                user_card_id: id(card),
                rule_set_id: id(rule_set),
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(operation + 80),
                binding_id,
                rule_set_id: id(rule_set),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(1),
                scope: b"self".to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap()
}

fn batch() -> GovernanceBatch {
    GovernanceBatch::prepare(
        id(9),
        vec![
            change(10, 20, 30, 31, 1),
            change(12, 22, 33, 34, 5),
            change(11, 21, 30, 32, 2),
        ],
    )
    .unwrap()
}

fn source(card: u8, before: u64, after: u64) -> AtomicScopeChange {
    AtomicScopeChange {
        scope: PublicationScope {
            tenant_id: id(4),
            aggregate_id: id(card),
            kind: PublicationScopeKind::CardBindings,
        },
        before_generation: generation(before),
        before_hash: [card; 32],
        before_commitment: [card + 2; 32],
        after_generation: generation(after),
        after_hash: [card + 1; 32],
    }
}

#[test]
fn binds_all_scopes_and_events_independent_of_observation_order() {
    let batch = batch();
    let first = source(30, 1, 3);
    let second = source(33, 5, 6);
    let plan = AtomicCommitPlan::prepare(&batch, &[second.clone(), first.clone()]).unwrap();
    let reordered = AtomicCommitPlan::prepare(&batch, &[first, second]).unwrap();
    assert_eq!(plan, reordered);
    assert_eq!(plan.batch_id(), batch.batch_id());
    assert_eq!(plan.batch_digest(), batch.digest());
    assert_eq!(plan.scopes().len(), 2);
    assert_eq!(plan.scopes()[0].events().len(), 2);
    assert_eq!(plan.scopes()[1].events().len(), 1);
}

#[test]
fn rejects_missing_duplicate_foreign_and_extra_scope() {
    let batch = batch();
    let first = source(30, 1, 3);
    let second = source(33, 5, 6);
    for sources in [
        vec![first.clone()],
        vec![first.clone(), first.clone()],
        vec![first.clone(), source(34, 5, 6)],
        vec![first.clone(), second.clone(), source(34, 5, 6)],
    ] {
        assert_eq!(
            AtomicCommitPlan::prepare(&batch, &sources),
            Err(AtomicCommitPlanError::ScopeCoverage)
        );
    }
    let mut foreign = second;
    foreign.scope.tenant_id = id(99);
    assert_eq!(
        AtomicCommitPlan::prepare(&batch, &[first, foreign]),
        Err(AtomicCommitPlanError::ScopeCoverage)
    );
}

#[test]
fn rejects_stale_versions_and_binds_both_source_hashes() {
    let batch = batch();
    let first = source(30, 1, 3);
    let second = source(33, 5, 6);
    let expected = AtomicCommitPlan::prepare(&batch, &[first.clone(), second.clone()]).unwrap();
    let mut stale = first.clone();
    stale.before_generation = generation(2);
    assert_eq!(
        AtomicCommitPlan::prepare(&batch, &[stale, second.clone()]),
        Err(AtomicCommitPlanError::EventConflict)
    );
    let mut incomplete = first.clone();
    incomplete.after_generation = generation(2);
    assert_eq!(
        AtomicCommitPlan::prepare(&batch, &[incomplete, second.clone()]),
        Err(AtomicCommitPlanError::SourceConflict)
    );
    for alter_before in [false, true] {
        let mut modified = first.clone();
        if alter_before {
            modified.before_hash[0] ^= 1;
        } else {
            modified.after_hash[0] ^= 1;
        }
        let changed = AtomicCommitPlan::prepare(&batch, &[modified, second.clone()]).unwrap();
        assert_ne!(expected.scopes()[0].digest(), changed.scopes()[0].digest());
    }
    let mut missing = first;
    missing.after_hash = [0; 32];
    assert_eq!(
        AtomicCommitPlan::prepare(&batch, &[missing, second]),
        Err(AtomicCommitPlanError::SourceConflict)
    );
}

#[test]
fn reconstructs_exact_signed_batch_shape_and_rejects_tampering() {
    let batch = batch();
    let observations = [source(30, 1, 3), source(33, 5, 6)];
    let events: Vec<_> = batch
        .changes()
        .iter()
        .map(|change| change.event().clone())
        .collect();
    let reconstructed = AtomicCommitPlan::from_event_rows(
        batch.batch_id(),
        batch.actor(),
        batch.target_tenant_id(),
        batch.digest(),
        &events,
        &observations,
    )
    .unwrap();
    assert_eq!(
        reconstructed,
        AtomicCommitPlan::prepare(&batch, &observations).unwrap()
    );
    let mut corrupted = events.clone();
    corrupted[0].change_digest[0] ^= 1;
    assert_eq!(
        AtomicCommitPlan::from_event_rows(
            batch.batch_id(),
            batch.actor(),
            batch.target_tenant_id(),
            batch.digest(),
            &corrupted,
            &observations,
        ),
        Err(AtomicCommitPlanError::BatchConflict)
    );
    assert_eq!(
        AtomicCommitPlan::from_event_rows(
            batch.batch_id(),
            batch.actor(),
            batch.target_tenant_id(),
            batch.digest(),
            &events[..2],
            &observations,
        ),
        Err(AtomicCommitPlanError::BatchConflict)
    );
}
