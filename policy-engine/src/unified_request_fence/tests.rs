use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn card(tenant: u8, card: u8) -> LocalFenceScope {
    LocalFenceScope::Card {
        tenant: id(tenant),
        card: id(card),
    }
}

fn ready() -> LocalRequestFence {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    fence
}

fn session_material(
    kind: astral_types::unified_authorization::SessionFenceKind,
) -> astral_types::unified_authorization::SessionFenceMaterial {
    use astral_types::unified_authorization::{SessionFenceKind, SessionFenceMaterial};
    use std::num::NonZeroU64;

    let one = NonZeroU64::new(1).unwrap();
    let two = NonZeroU64::new(2).unwrap();
    let (target_card, session_version, session_epoch, credential, old_credential, new_credential) =
        match kind {
            SessionFenceKind::CardSwitch => (id(8), two, two, None, None, None),
            SessionFenceKind::CredentialRevoke | SessionFenceKind::UserFactorChange => {
                (id(6), one, one, Some(id(9)), Some(one), Some(two))
            }
            SessionFenceKind::Logout | SessionFenceKind::Refresh => {
                (id(6), two, two, None, None, None)
            }
        };
    SessionFenceMaterial::prepare(
        id(10),
        [11; 32],
        kind,
        id(2),
        id(3),
        id(4),
        id(5),
        id(6),
        id(7),
        target_card,
        id(7),
        one,
        session_version,
        one,
        session_epoch,
        credential,
        old_credential,
        new_credential,
        if matches!(
            kind,
            SessionFenceKind::CredentialRevoke | SessionFenceKind::UserFactorChange
        ) {
            vec![id(5), id(12)]
        } else {
            vec![]
        },
    )
    .unwrap()
}

fn governance_fence_plan() -> FencePlan {
    use astral_types::unified_authorization::{
        BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
        ExpectedBindingSet, ExpectedRuleSet, FenceMember, FenceMembership, GovernanceAction,
        GovernanceDraft, OwnerScope, PreparedGovernanceChange, TenantScope,
    };
    use std::num::NonZeroU64;

    let operation = id(11);
    let prepared = PreparedGovernanceChange::prepare(GovernanceDraft {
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
    let batch = GovernanceBatch::prepare(id(9), vec![prepared]).unwrap();
    let members = FenceMembership::prepare(
        id(60),
        [61; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(62), id(62), [63; 32]).unwrap()],
    )
    .unwrap();
    FencePlan::prepare(&batch, members).unwrap()
}

#[test]
fn session_rotation_only_fences_the_affected_session() {
    use astral_types::unified_authorization::SessionFenceKind;
    for kind in [SessionFenceKind::Refresh, SessionFenceKind::CardSwitch] {
        let fence = ready();
        let material = session_material(kind);
        let plan = LocalSessionFencePlan::from_material(&material).unwrap();
        assert_eq!(
            plan.scopes(),
            &[LocalFenceScope::Session { session: id(4) }]
        );
        assert_eq!(plan.digest(), &material.digest().unwrap());
        let affected = fence
            .observe(&[
                LocalFenceScope::Session { session: id(4) },
                LocalFenceScope::SessionFamily { family: id(5) },
                LocalFenceScope::PrincipalSessions { user: id(2) },
            ])
            .unwrap();
        let other = fence
            .observe(&[
                LocalFenceScope::Session { session: id(20) },
                LocalFenceScope::SessionFamily { family: id(5) },
                LocalFenceScope::PrincipalSessions { user: id(2) },
            ])
            .unwrap();
        let LocalFenceBegin::Opened(lease) = fence
            .begin(plan.operation(), *plan.digest(), plan.scopes())
            .unwrap()
        else {
            panic!("fresh session fence must open")
        };
        assert!(fence.recheck(&affected).is_err());
        assert!(fence.recheck(&other).is_ok());
        assert_eq!(
            fence.operation_drained(plan.operation(), *plan.digest()),
            Ok(false)
        );
        assert!(matches!(
            fence.session_drain_evidence(&lease, &plan),
            Err(LocalFenceError::Blocked)
        ));
        drop(affected);
        assert_eq!(
            fence.operation_drained(plan.operation(), *plan.digest()),
            Ok(true)
        );
        let evidence = fence.session_drain_evidence(&lease, &plan).unwrap();
        assert_ne!(evidence.digest(), &[0; 32]);
        let recovered = fence.drain_active_session_plan(&plan).unwrap();
        assert!(fence
            .confirm_session_delivery_drain(&recovered, &plan)
            .is_ok());
        assert_eq!(recovered.digest(), evidence.digest());
        assert!(fence
            .recheck_session_drain_evidence(&evidence, &plan)
            .is_ok());
        assert_eq!(
            ready().recheck_session_drain_evidence(&evidence, &plan),
            Err(LocalFenceError::Changed)
        );
        assert!(fence
            .observe(&[LocalFenceScope::Session { session: id(20) }])
            .is_ok());
        fence.abort_after_confirmed_rollback(&lease).unwrap();
        assert!(fence
            .recheck_session_drain_evidence(&evidence, &plan)
            .is_err());
        let LocalFenceBegin::Opened(_next) = fence
            .begin(plan.operation(), *plan.digest(), plan.scopes())
            .unwrap()
        else {
            panic!("confirmed rollback may open a fresh attempt")
        };
        assert!(fence
            .recheck_session_drain_evidence(&evidence, &plan)
            .is_err());
    }
}

#[test]
fn logout_and_credential_revocation_fence_the_affected_families() {
    use astral_types::unified_authorization::SessionFenceKind;
    let fence = ready();
    let logout =
        LocalSessionFencePlan::from_material(&session_material(SessionFenceKind::Logout)).unwrap();
    let LocalFenceBegin::Opened(lease) = fence
        .begin(logout.operation(), *logout.digest(), logout.scopes())
        .unwrap()
    else {
        panic!("fresh logout fence must open")
    };
    assert!(fence
        .observe(&[LocalFenceScope::SessionFamily { family: id(5) }])
        .is_err());
    assert!(fence
        .observe(&[LocalFenceScope::PrincipalSessions { user: id(2) }])
        .is_ok());
    fence.abort_after_confirmed_rollback(&lease).unwrap();

    let fence = ready();
    let revoke =
        LocalSessionFencePlan::from_material(&session_material(SessionFenceKind::CredentialRevoke))
            .unwrap();
    let LocalFenceBegin::Opened(_lease) = fence
        .begin(revoke.operation(), *revoke.digest(), revoke.scopes())
        .unwrap()
    else {
        panic!("credential revocation fence must open")
    };
    assert!(fence
        .observe(&[LocalFenceScope::SessionFamily { family: id(5) }])
        .is_err());
    assert!(fence
        .observe(&[LocalFenceScope::SessionFamily { family: id(12) }])
        .is_err());
    assert!(fence
        .observe(&[LocalFenceScope::SessionFamily { family: id(20) }])
        .is_ok());
    assert!(fence
        .observe(&[LocalFenceScope::PrincipalSessions { user: id(2) }])
        .is_ok());
}

#[test]
fn credential_inventory_encoding_is_canonical_and_binds_every_family() {
    use astral_types::unified_authorization::{SessionFenceKind, SessionFenceMaterial};
    let material = session_material(SessionFenceKind::CredentialRevoke);
    let wire = material.encode().unwrap();
    assert_eq!(SessionFenceMaterial::decode(&wire).unwrap(), material);
    let mut reordered = wire.clone();
    let end = reordered.len();
    reordered[end - 32..end - 16].fill(12);
    reordered[end - 16..end].fill(5);
    assert!(SessionFenceMaterial::decode(&reordered).is_err());
    let mut duplicate = wire.clone();
    let end = duplicate.len();
    duplicate[end - 16..end].fill(5);
    assert!(SessionFenceMaterial::decode(&duplicate).is_err());
    let mut changed = wire.clone();
    let end = changed.len();
    changed[end - 16..end].fill(13);
    let changed = SessionFenceMaterial::decode(&changed).unwrap();
    assert_ne!(material.digest().unwrap(), changed.digest().unwrap());
    let mut old_version = wire;
    old_version[0] = 2;
    assert!(SessionFenceMaterial::decode(&old_version).is_err());
}

#[test]
fn exhausted_request_registration_never_wraps_or_reuses_an_id() {
    let fence = ready();
    fence.next_request_id.store(u64::MAX - 1, Ordering::Relaxed);
    let last = fence.observe(&[card(1, 2)]).unwrap();
    assert!(matches!(
        fence.observe(&[card(1, 3)]),
        Err(LocalFenceError::Capacity)
    ));
    drop(last);
    assert!(matches!(
        fence.observe(&[card(1, 3)]),
        Err(LocalFenceError::Capacity)
    ));
    assert_eq!(fence.next_request_id.load(Ordering::Relaxed), u64::MAX);
}

#[test]
fn isolation_observation_does_not_release_the_fence() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    assert_eq!(fence.is_isolated(), Ok(true));
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    assert_eq!(fence.is_isolated(), Ok(false));
    fence.isolate().unwrap();
    assert_eq!(fence.is_isolated(), Ok(true));
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
}

#[test]
fn recovery_waits_for_all_pre_isolation_request_registrations() {
    let fence = ready();
    let first = fence.observe(&[card(1, 2)]).unwrap();
    let unrelated = fence.observe(&[card(1, 3)]).unwrap();
    fence.isolate().unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    assert_eq!(fence.recovery_requests_drained(&checkpoint), Ok(false));
    assert!(matches!(
        fence.observe(&[card(1, 4)]),
        Err(LocalFenceError::Blocked)
    ));
    drop(first);
    assert_eq!(fence.recovery_requests_drained(&checkpoint), Ok(false));
    drop(unrelated);
    assert_eq!(fence.recovery_requests_drained(&checkpoint), Ok(true));
    let other = LocalRequestFence::new(8, 8).unwrap();
    assert_eq!(
        other.recovery_requests_drained(&checkpoint),
        Err(LocalFenceError::Changed)
    );
    fence.isolate().unwrap();
    assert_eq!(
        fence.recovery_requests_drained(&checkpoint),
        Err(LocalFenceError::Changed)
    );
    let current = fence.recovery_checkpoint().unwrap();
    assert_eq!(fence.recovery_requests_drained(&current), Ok(true));
    fence.restore_plans_while_isolated(&[]).unwrap();
    assert_eq!(
        fence.recovery_requests_drained(&current),
        Err(LocalFenceError::Changed)
    );
}

#[test]
fn recovery_requires_the_exact_complete_local_active_plan_set() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let first = || LocalGovernanceFencePlan {
        operation: id(10),
        digest: [11; 32],
        scopes: vec![card(1, 2)],
    };
    let second = || LocalGovernanceFencePlan {
        operation: id(12),
        digest: [13; 32],
        scopes: vec![card(1, 3)],
    };
    let initial = fence.recovery_checkpoint().unwrap();
    assert_eq!(fence.recovery_active_plans_match(&initial, &[]), Ok(true));
    fence
        .restore_plans_while_isolated(&[first(), second()])
        .unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first(), second()]),
        Ok(true)
    );
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first()]),
        Ok(false),
        "an extra local fence must not be omitted from a recovery set"
    );
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first(), first()]),
        Err(LocalFenceError::Invalid)
    );
    let mut missing = second();
    missing.operation = id(20);
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first(), missing]),
        Ok(false)
    );
    let mut different = second();
    different.digest = [14; 32];
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first(), different]),
        Ok(false)
    );
    let foreign = LocalRequestFence::new(8, 8).unwrap();
    assert_eq!(
        foreign.recovery_active_plans_match(&checkpoint, &[first(), second()]),
        Err(LocalFenceError::Changed)
    );
    fence.isolate().unwrap();
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[first(), second()]),
        Err(LocalFenceError::Changed)
    );
}

#[test]
fn recovery_restores_and_compares_both_plan_families_atomically() {
    use astral_types::unified_authorization::SessionFenceKind;
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let governance = || LocalGovernanceFencePlan {
        operation: id(22),
        digest: [23; 32],
        scopes: vec![card(1, 2)],
    };
    let session = || {
        LocalSessionFencePlan::from_material(&session_material(SessionFenceKind::Refresh)).unwrap()
    };
    fence
        .restore_mixed_plans_while_isolated(&[governance()], &[session()])
        .unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    assert_eq!(
        fence.recovery_mixed_active_plans_match(&checkpoint, &[governance()], &[session()]),
        Ok(true)
    );
    assert_eq!(
        fence.recovery_mixed_active_plans_match(&checkpoint, &[governance()], &[]),
        Ok(false)
    );
    assert_eq!(
        fence.recovery_mixed_active_plans_match(&checkpoint, &[], &[session()]),
        Ok(false)
    );
    let mut duplicate = governance();
    duplicate.operation = session().operation();
    assert_eq!(
        fence.recovery_mixed_active_plans_match(&checkpoint, &[duplicate], &[session()]),
        Err(LocalFenceError::Invalid)
    );
    let fresh = LocalRequestFence::new(8, 8).unwrap();
    let mut duplicate = governance();
    duplicate.operation = session().operation();
    assert_eq!(
        fresh.restore_mixed_plans_while_isolated(&[duplicate], &[session()]),
        Err(LocalFenceError::Invalid)
    );
    let checkpoint = fresh.recovery_checkpoint().unwrap();
    assert_eq!(
        fresh.recovery_mixed_active_plans_match(&checkpoint, &[], &[]),
        Ok(true)
    );
}

#[test]
fn recovery_rejects_missing_or_orphaned_scope_index_entries() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let plan = || LocalGovernanceFencePlan {
        operation: id(10),
        digest: [11; 32],
        scopes: vec![card(1, 2)],
    };
    fence.restore_plans_while_isolated(&[plan()]).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let original = fence.snapshot.load_full();
    let mut missing = (*original).clone();
    let mut entry = missing.scopes.get(&card(1, 2)).unwrap().clone();
    entry.operations.remove(&id(10));
    missing.scopes.insert(card(1, 2), entry);
    fence.snapshot.store(Arc::new(missing));
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[plan()]),
        Ok(false)
    );

    let mut orphaned = (*original).clone();
    let mut entry = orphaned.scopes.get(&card(1, 2)).unwrap().clone();
    entry.operations.insert(id(99));
    orphaned.scopes.insert(card(1, 2), entry);
    fence.snapshot.store(Arc::new(orphaned));
    assert_eq!(
        fence.recovery_active_plans_match(&checkpoint, &[plan()]),
        Ok(false)
    );
}

#[test]
fn isolated_plan_batch_is_atomic_and_invalidates_old_recovery_checkpoint() {
    let fence = LocalRequestFence::new(2, 2).unwrap();
    let first = LocalGovernanceFencePlan {
        operation: id(10),
        digest: [11; 32],
        scopes: vec![card(1, 2)],
    };
    let second = LocalGovernanceFencePlan {
        operation: id(12),
        digest: [13; 32],
        scopes: vec![card(1, 3), card(1, 4)],
    };
    let stale = fence.recovery_checkpoint().unwrap();
    assert_eq!(
        fence.restore_plans_while_isolated(&[first, second]),
        Err(LocalFenceError::Capacity)
    );
    assert_eq!(
        fence.operation_status(id(10), [11; 32]),
        Ok(LocalFenceOperation::Missing)
    );
    assert_eq!(
        fence.operation_status(id(12), [13; 32]),
        Ok(LocalFenceOperation::Missing)
    );
    let first = LocalGovernanceFencePlan {
        operation: id(10),
        digest: [11; 32],
        scopes: vec![card(1, 2)],
    };
    fence.restore_plans_while_isolated(&[first]).unwrap();
    assert_eq!(
        fence.record_externally_reconciled(&stale),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.operation_status(id(10), [11; 32]),
        Ok(LocalFenceOperation::Active)
    );
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
    assert!(fence.observe(&[card(1, 3)]).is_ok());
    assert_eq!(
        fence.restore_plans_while_isolated(&[]),
        Err(LocalFenceError::Conflict)
    );
}

#[test]
fn governance_plan_binds_batch_digest_and_the_complete_card_scope() {
    use astral_types::unified_authorization::{
        BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
        ExpectedBindingSet, ExpectedRuleSet, GovernanceAction, GovernanceDraft, OwnerScope,
        PreparedGovernanceChange, TenantScope,
    };
    use std::num::NonZeroU64;

    let operation = id(10);
    let prepared = PreparedGovernanceChange::prepare(GovernanceDraft {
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
    let batch = GovernanceBatch::prepare(id(9), vec![prepared]).unwrap();
    let plan = LocalGovernanceFencePlan::from_batch(&batch).unwrap();
    assert_eq!(plan.operation(), batch.batch_id());
    assert_eq!(plan.digest(), batch.digest());
    assert_eq!(plan.scopes(), &[card(4, 30)]);

    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    let members = FenceMembership::prepare(
        id(60),
        [61; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(62), id(62), [63; 32]).unwrap()],
    )
    .unwrap();
    let distributed = FencePlan::prepare(&batch, members.clone()).unwrap();
    {
        let fence = Arc::new(memory_fence());
        let horizon = Instant::now() + Duration::from_secs(5);
        let owner = fence
            .bind_generation(Arc::new(move || Some(horizon)))
            .unwrap();
        let op = plan.operation();
        let digest = *plan.digest();
        owner.hold(op, digest, plan.scopes()).unwrap();
        let drain = fence.drain_active_plan(&distributed).unwrap();
        assert!(owner
            .finish_published_governance(&distributed, &drain, [8; 32])
            .is_err());
        owner
            .hold_proposal(op, digest, plan.scopes(), [8; 32])
            .unwrap();
        assert!(owner
            .finish_published_governance(&distributed, &drain, [9; 32])
            .is_err());
        owner
            .finish_published_governance(&distributed, &drain, [8; 32])
            .unwrap();
        assert_eq!(
            fence.operation_status(op, digest),
            Ok(LocalFenceOperation::Completed)
        );
        assert!(fence.observe(plan.scopes()).is_err());
        assert_eq!(owner.hold_count(), 1);
        assert!(fence.observe(&[card(4, 99)]).is_ok());
        owner.conclude(op, digest, true).unwrap();
        assert!(fence.observe(plan.scopes()).is_ok());
    }
    let recovering = ready();
    let old_reader = recovering.observe(&[card(4, 99)]).unwrap();
    recovering.isolate().unwrap();
    recovering
        .restore_plans_while_isolated(&[
            LocalGovernanceFencePlan::from_fence_plan(&distributed).unwrap()
        ])
        .unwrap();
    let recovery_checkpoint = recovering.recovery_checkpoint().unwrap();
    assert!(matches!(
        recovering.recovery_drain_evidence(&recovery_checkpoint, &distributed),
        Err(LocalFenceError::Blocked)
    ));
    drop(old_reader);
    let recovery_evidence = recovering
        .recovery_drain_evidence(&recovery_checkpoint, &distributed)
        .unwrap();
    assert_eq!(
        recovering.recheck_recovery_drain_evidence(
            &recovery_checkpoint,
            &distributed,
            &recovery_evidence
        ),
        Ok(())
    );
    assert!(recovering.is_isolated().unwrap());
    let predicted = *recovery_evidence.next_live_digest();
    recovering
        .record_externally_reconciled(&recovery_checkpoint)
        .unwrap();
    let live = recovering.drain_active_plan(&distributed).unwrap();
    assert_eq!(live.digest(), &predicted);
    recovering.isolate().unwrap();
    assert!(recovering
        .recheck_recovery_drain_evidence(&recovery_checkpoint, &distributed, &recovery_evidence)
        .is_err());
    let recovered_local = LocalGovernanceFencePlan::from_fence_plan(&distributed).unwrap();
    assert_eq!(recovered_local.operation(), plan.operation());
    assert_eq!(recovered_local.digest(), plan.digest());
    assert_eq!(recovered_local.scopes(), plan.scopes());
    let restarting = LocalRequestFence::new(8, 8).unwrap();
    assert!(matches!(
        restarting.begin(
            recovered_local.operation(),
            *recovered_local.digest(),
            recovered_local.scopes()
        ),
        Ok(LocalFenceBegin::Opened(_))
    ));
    assert!(matches!(
        restarting.observe(&[card(4, 99)]),
        Err(LocalFenceError::Blocked)
    ));
    let checkpoint = restarting.recovery_checkpoint().unwrap();
    restarting
        .record_externally_reconciled(&checkpoint)
        .unwrap();
    assert!(matches!(
        restarting.observe(plan.scopes()),
        Err(LocalFenceError::Blocked)
    ));
    assert!(restarting.observe(&[card(4, 99)]).is_ok());
    let fence = ready();
    let reader = fence.observe(plan.scopes()).unwrap();
    let LocalFenceBegin::Opened(lease) = fence
        .begin(plan.operation(), *plan.digest(), plan.scopes())
        .unwrap()
    else {
        panic!("expected owned fence")
    };
    assert!(matches!(
        fence.drain_evidence(&lease, &distributed),
        Err(LocalFenceError::Blocked)
    ));
    drop(reader);
    let evidence = fence.drain_evidence(&lease, &distributed).unwrap();
    let commit_permit = fence.evaluation_permit_for_plan(&distributed).unwrap();
    let own = fence
        .observe_for_owned_operation(plan.scopes(), &lease)
        .unwrap();
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&own]),
        Ok(true)
    );
    assert_eq!(
        fence.recheck_drain_for_owned_commit(&evidence, &distributed, &commit_permit, &[&own]),
        Ok(())
    );
    let mut wrong_permit = commit_permit.clone();
    wrong_permit.plan_digest[0] ^= 1;
    assert_eq!(
        fence.recheck_drain_for_owned_commit(&evidence, &distributed, &wrong_permit, &[&own]),
        Err(LocalFenceError::Changed)
    );
    assert!(matches!(
        fence.drain_evidence(&lease, &distributed),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(
        fence.recheck_drain_evidence(&evidence, &distributed),
        Err(LocalFenceError::Blocked)
    );
    assert_eq!(
        fence.finish_drained_plan_after_external_reconciliation(&distributed, &evidence),
        Err(LocalFenceError::Blocked)
    );
    drop(own);
    let duplicate_evidence = fence.drain_active_plan(&distributed).unwrap();
    assert_eq!(duplicate_evidence.digest(), evidence.digest());
    let restarted = ready();
    let LocalFenceBegin::Opened(restarted_lease) = restarted
        .begin(plan.operation(), *plan.digest(), plan.scopes())
        .unwrap()
    else {
        panic!("expected restarted lease")
    };
    let restarted_evidence = restarted
        .drain_evidence(&restarted_lease, &distributed)
        .unwrap();
    assert_ne!(restarted_evidence.digest(), evidence.digest());
    assert_eq!(
        fence.finish_drained_plan_after_external_reconciliation(&distributed, &restarted_evidence),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.recheck_drain_evidence(&evidence, &distributed),
        Ok(())
    );
    let expiring = LocalRequestFence::new_generation_bound(8, 8).unwrap();
    let checkpoint = expiring.recovery_checkpoint().unwrap();
    expiring
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(2))
        .unwrap();
    expiring.record_externally_reconciled(&checkpoint).unwrap();
    let LocalFenceBegin::Opened(expiring_lease) = expiring
        .begin(plan.operation(), *plan.digest(), plan.scopes())
        .unwrap()
    else {
        panic!("expected owned fence")
    };
    {
        let mut prior = expiring.observe(&[card(4, 99)]).unwrap();
        prior.service_deadline = Some(Instant::now() - Duration::from_millis(1));
        assert!(expiring.recheck(&prior).is_err());
        let current = expiring.observe_prepare(&prior).unwrap();
        assert!(expiring.recheck(&current).is_ok());
        assert!(expiring.recheck(&prior).is_err());
        prior.node_generation += 1;
        assert!(expiring.observe_prepare(&prior).is_err());
    }
    let mut expiring_evidence = expiring
        .drain_evidence(&expiring_lease, &distributed)
        .unwrap();
    assert!(expiring
        .recheck_drain_evidence(&expiring_evidence, &distributed)
        .is_ok());
    expiring_evidence.service_deadline = Some(Instant::now() - Duration::from_millis(1));
    assert!(expiring
        .recheck_drain_evidence(&expiring_evidence, &distributed)
        .is_err());
    assert!(expiring
        .finish_drained_plan_after_external_reconciliation(&distributed, &expiring_evidence)
        .is_err());
    assert!(expiring
        .confirm_delivery_drain(&expiring_evidence, &distributed)
        .is_ok());
    assert!(expiring
        .recheck_drain_evidence(&expiring_evidence, &distributed)
        .is_err());
    {
        let permit = expiring.evaluation_permit_for_plan(&distributed).unwrap();
        let mut own = expiring
            .observe_for_owned_operation(plan.scopes(), &expiring_lease)
            .unwrap();
        own.service_deadline = expiring_evidence.service_deadline;
        let mut copy = [own.clone()];
        let live = expiring
            .observe_owned_write(&expiring_evidence, &distributed, &permit, &mut copy)
            .unwrap();
        assert_eq!(live.digest(), expiring_evidence.digest());
        assert!(expiring.recheck(&own).is_err());
        assert!(expiring
            .recheck_drain_for_owned_commit(&expiring_evidence, &distributed, &permit, &[&own])
            .is_err());
        copy[0].node_generation += 1;
        assert!(expiring
            .observe_owned_write(&expiring_evidence, &distributed, &permit, &mut copy)
            .is_err());
        let mut wrong = permit.clone();
        wrong.plan_digest[0] ^= 1;
        assert!(expiring
            .observe_owned_write(&expiring_evidence, &distributed, &wrong, &mut [own])
            .is_err());
    }
    let release = expiring.drain_active_plan(&distributed).unwrap();
    assert_eq!(release.digest(), expiring_evidence.digest());
    expiring
        .finish_drained_plan_after_external_reconciliation(&distributed, &release)
        .unwrap();
    assert!(expiring.observe(plan.scopes()).is_ok());
    assert!(expiring
        .finish_drained_plan_after_external_reconciliation(&distributed, &release)
        .is_err());
    let other_members = FenceMembership::prepare(
        id(60),
        [61; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(62), id(62), [64; 32]).unwrap()],
    )
    .unwrap();
    let other_plan = FencePlan::prepare(&batch, other_members).unwrap();
    let permit = fence.evaluation_permit_for_plan(&distributed).unwrap();
    assert!(matches!(
        fence.drain_evidence_for_permit(&permit, &other_plan),
        Err(LocalFenceError::Changed)
    ));
    assert_eq!(
        fence.recheck_drain_evidence(&evidence, &other_plan),
        Err(LocalFenceError::Changed)
    );
    fence.abort_after_confirmed_rollback(&lease).unwrap();
    assert!(matches!(
        fence.drain_evidence_for_permit(&permit, &distributed),
        Err(LocalFenceError::Changed)
    ));
    assert!(matches!(
        fence.drain_active_plan(&distributed),
        Err(LocalFenceError::Changed)
    ));
    assert_eq!(
        fence.recheck_drain_evidence(&evidence, &distributed),
        Err(LocalFenceError::Changed)
    );
}

#[test]
fn closing_cas_rechecks_a_registration_and_rejects_an_earlier_attempt() {
    let fence = ready();
    let plan = governance_fence_plan();
    let local = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    let open = || {
        let LocalFenceBegin::Opened(lease) = fence
            .begin(local.operation(), *local.digest(), local.scopes())
            .unwrap()
        else {
            panic!("expected a new attempt")
        };
        lease
    };
    let first = open();
    let stale = fence.drain_active_plan(&plan).unwrap();
    fence.abort_after_confirmed_rollback(&first).unwrap();
    let second = open();
    assert_eq!(
        fence.finish_drained_plan_after_external_reconciliation(&plan, &stale),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.confirm_delivery_drain(&stale, &plan),
        Err(LocalFenceError::Changed)
    );
    let drain = fence.drain_active_plan(&plan).unwrap();
    assert_ne!(drain.digest(), stale.digest());

    // Force a registration after the first successful check, before the CAS.
    // The second check must observe it, even though the first snapshot was clear.
    let registered = std::cell::OnceCell::new();
    let result = fence.close_operation(
        local.operation(),
        *local.digest(),
        Some(second.attempt),
        OperationState::Completed,
        || {
            fence.recheck_drain_evidence(&drain, &plan)?;
            registered.get_or_init(|| {
                fence
                    .observe_for_owned_operation(local.scopes(), &second)
                    .unwrap()
            });
            Ok(())
        },
    );
    assert_eq!(result, Err(LocalFenceError::Blocked));
    assert!(registered.get().is_some());
    assert!(fence.observe(local.scopes()).is_err());
    drop(registered);
    fence
        .finish_drained_plan_after_external_reconciliation(&plan, &drain)
        .unwrap();
    assert!(fence.observe(local.scopes()).is_ok());
}

#[test]
fn changing_one_scope_does_not_block_an_unrelated_scope() {
    let fence = ready();
    let affected = card(1, 2);
    let other = card(1, 3);
    let before_affected = fence.observe(&[affected]).unwrap();
    let before_other = fence.observe(&[other]).unwrap();
    fence.begin(id(4), [42; 32], &[affected]).unwrap();
    assert!(matches!(
        fence.observe(&[affected]),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(
        fence.recheck(&before_affected),
        Err(LocalFenceError::Blocked)
    );
    assert_eq!(fence.recheck(&before_other), Ok(()));
    fence
        .finish_after_external_reconciliation(id(4), [42; 32])
        .unwrap();
    // A fence which opened and closed is still visible to an old request.
    assert_eq!(
        fence.recheck(&before_affected),
        Err(LocalFenceError::Changed)
    );
    assert!(fence.observe(&[affected]).is_ok());
}

#[test]
fn shared_scope_and_overlapping_operations_remain_blocked_until_both_finish() {
    let fence = ready();
    let shared = LocalFenceScope::RuleSet {
        tenant: id(1),
        rule_set: id(5),
    };
    let first = [card(1, 2), shared];
    let second = [card(1, 3), shared];
    fence.begin(id(6), [42; 32], &first).unwrap();
    fence.begin(id(7), [42; 32], &second).unwrap();
    fence
        .finish_after_external_reconciliation(id(6), [42; 32])
        .unwrap();
    assert!(fence.observe(&[first[0]]).is_ok());
    assert!(matches!(
        fence.observe(&[shared]),
        Err(LocalFenceError::Blocked)
    ));
    fence
        .finish_after_external_reconciliation(id(7), [42; 32])
        .unwrap();
    assert!(fence.observe(&[shared]).is_ok());
}

#[test]
fn isolation_and_recovery_invalidate_all_old_observations() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let observation = fence.observe(&[card(1, 2)]).unwrap();
    assert!(fence.can_finish_response(&observation));
    fence.isolate().unwrap();
    assert!(!fence.can_finish_response(&observation));
    assert_eq!(fence.recheck(&observation), Err(LocalFenceError::Blocked));
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    assert!(!fence.can_finish_response(&observation));
    assert_eq!(fence.recheck(&observation), Err(LocalFenceError::Changed));
    assert!(fence.observe(&[card(1, 2)]).is_ok());
}

#[test]
fn operation_identity_cannot_be_rebound_or_replayed_after_completion() {
    let fence = ready();
    assert!(matches!(
        fence.begin(id(4), [42; 32], &[card(1, 2)]),
        Ok(LocalFenceBegin::Opened(_))
    ));
    assert_eq!(
        fence.begin(id(4), [42; 32], &[card(1, 2)]),
        Ok(LocalFenceBegin::AlreadyOpen)
    );
    assert_eq!(
        fence.begin(id(4), [43; 32], &[card(1, 2)]),
        Err(LocalFenceError::Conflict)
    );
    assert_eq!(
        fence.finish_after_external_reconciliation(id(4), [43; 32]),
        Err(LocalFenceError::Changed)
    );
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(
        fence.begin(id(4), [42; 32], &[card(1, 3)]),
        Err(LocalFenceError::Conflict)
    );
    fence
        .finish_after_external_reconciliation(id(4), [42; 32])
        .unwrap();
    assert_eq!(
        fence.begin(id(4), [42; 32], &[card(1, 2)]),
        Err(LocalFenceError::Conflict)
    );
    assert_eq!(
        fence.finish_after_external_reconciliation(id(4), [42; 32]),
        Err(LocalFenceError::Changed)
    );
}

#[test]
fn confirmed_rollback_can_retry_without_a_stale_attempt_closing_it() {
    let fence = ready();
    let scopes = [card(1, 2)];
    let LocalFenceBegin::Opened(first) = fence.begin(id(4), [42; 32], &scopes).unwrap() else {
        panic!("expected first attempt")
    };
    // Only the owning attempt can hold a lease in production. This duplicate
    // exercises a delayed/stale token explicitly inside the module test.
    let stale = LocalFenceLease {
        owner: std::sync::Arc::clone(&first.owner),
        operation: first.operation,
        digest: first.digest,
        attempt: first.attempt,
    };
    fence.abort_after_confirmed_rollback(&first).unwrap();
    assert_eq!(
        fence.operation_status(id(4), [42; 32]),
        Ok(LocalFenceOperation::RolledBack)
    );
    let LocalFenceBegin::Opened(second) = fence.begin(id(4), [42; 32], &scopes).unwrap() else {
        panic!("expected second attempt")
    };
    assert_eq!(
        fence.abort_after_confirmed_rollback(&stale),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.operation_status(id(4), [42; 32]),
        Ok(LocalFenceOperation::Active)
    );
    fence.abort_after_confirmed_rollback(&second).unwrap();
    assert!(fence.observe(&scopes).is_ok());
}

#[test]
fn owner_can_recheck_through_only_its_exact_active_fence() {
    let fence = ready();
    let scope = card(1, 2);
    let LocalFenceBegin::Opened(lease) = fence.begin(id(4), [42; 32], &[scope]).unwrap() else {
        panic!("expected owned attempt")
    };
    assert!(matches!(
        fence.observe(&[scope]),
        Err(LocalFenceError::Blocked)
    ));
    let own = fence.observe_for_owned_operation(&[scope], &lease).unwrap();
    assert_eq!(fence.recheck(&own), Ok(()));
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));

    let LocalFenceBegin::Opened(other) = fence.begin(id(5), [43; 32], &[scope]).unwrap() else {
        panic!("expected overlapping attempt")
    };
    assert_eq!(fence.recheck(&own), Err(LocalFenceError::Blocked));
    fence.abort_after_confirmed_rollback(&other).unwrap();
    // Opening and closing another operation remains visible to this request.
    assert_eq!(fence.recheck(&own), Err(LocalFenceError::Changed));
    drop(own);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    fence.abort_after_confirmed_rollback(&lease).unwrap();
}

#[test]
fn local_commit_exclusion_never_hides_requests_from_other_fences() {
    let fence = ready();
    let scope = card(1, 2);
    let prior = fence.observe(&[scope]).unwrap();
    let LocalFenceBegin::Opened(lease) = fence.begin(id(4), [42; 32], &[scope]).unwrap() else {
        panic!("expected owned attempt")
    };
    let own = fence.observe_for_owned_operation(&[scope], &lease).unwrap();
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&prior]),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&own]),
        Ok(false)
    );
    drop(prior);
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&own]),
        Ok(true)
    );
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[]),
        Err(LocalFenceError::Invalid)
    );

    let LocalFenceBegin::Opened(other) = fence.begin(id(5), [43; 32], &[scope]).unwrap() else {
        panic!("expected overlapping attempt")
    };
    assert_eq!(fence.operation_drained(id(5), [43; 32]), Ok(false));
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&own]),
        Err(LocalFenceError::Changed)
    );
    assert_eq!(
        fence.operation_drained_except_owned(&other, &[&own]),
        Err(LocalFenceError::Changed)
    );
    fence.abort_after_confirmed_rollback(&other).unwrap();
    assert_eq!(
        fence.operation_drained_except_owned(&lease, &[&own]),
        Err(LocalFenceError::Changed)
    );
    fence.abort_after_confirmed_rollback(&lease).unwrap();
    let LocalFenceBegin::Opened(new_attempt) = fence.begin(id(4), [42; 32], &[scope]).unwrap()
    else {
        panic!("expected new attempt")
    };
    assert_eq!(
        fence.operation_drained_except_owned(&new_attempt, &[&own]),
        Err(LocalFenceError::Changed)
    );
    drop(own);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    fence.abort_after_confirmed_rollback(&new_attempt).unwrap();
}

#[test]
fn racing_new_fence_must_still_wait_for_excluded_owner() {
    use std::sync::{Arc, Barrier};
    for _ in 0..100 {
        let fence = Arc::new(ready());
        let scope = card(1, 2);
        let LocalFenceBegin::Opened(lease) = fence.begin(id(4), [42; 32], &[scope]).unwrap() else {
            panic!("expected owned attempt")
        };
        let own = fence.observe_for_owned_operation(&[scope], &lease).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let writer = {
            let fence = Arc::clone(&fence);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                fence.begin(id(5), [43; 32], &[scope]).unwrap()
            })
        };
        barrier.wait();
        let result = fence.operation_drained_except_owned(&lease, &[&own]);
        assert!(matches!(result, Ok(true) | Err(LocalFenceError::Changed)));
        let LocalFenceBegin::Opened(other) = writer.join().unwrap() else {
            panic!("expected concurrent attempt")
        };
        assert_eq!(fence.operation_drained(id(5), [43; 32]), Ok(false));
        drop(own);
        assert_eq!(fence.operation_drained(id(5), [43; 32]), Ok(true));
        fence.abort_after_confirmed_rollback(&other).unwrap();
        fence.abort_after_confirmed_rollback(&lease).unwrap();
    }
}

#[test]
fn foreign_registry_cannot_use_a_local_attempt_capability() {
    let first = ready();
    let second = ready();
    let scope = card(1, 2);
    let LocalFenceBegin::Opened(lease) = first.begin(id(4), [42; 32], &[scope]).unwrap() else {
        panic!("expected owned attempt")
    };
    assert!(matches!(
        second.observe_for_owned_operation(&[scope], &lease),
        Err(LocalFenceError::Changed)
    ));
}

#[test]
fn observation_is_bound_to_its_original_registry() {
    let first = ready();
    let second = ready();
    let observation = first.observe(&[card(1, 2)]).unwrap();
    assert_eq!(second.recheck(&observation), Err(LocalFenceError::Changed));
}

#[test]
fn capacity_failure_does_not_partially_install_a_batch() {
    let fence = LocalRequestFence::new(2, 3).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let existing = card(1, 2);
    fence.begin(id(4), [42; 32], &[existing]).unwrap();
    fence
        .finish_after_external_reconciliation(id(4), [42; 32])
        .unwrap();
    fence.begin(id(6), [42; 32], &[card(1, 4)]).unwrap();
    fence
        .finish_after_external_reconciliation(id(6), [42; 32])
        .unwrap();
    let before = fence.observe(&[existing]).unwrap();
    assert_eq!(
        fence.begin(id(5), [42; 32], &[card(1, 3)]),
        Err(LocalFenceError::Capacity)
    );
    assert_eq!(fence.recheck(&before), Ok(()));
}

#[test]
fn tenant_fence_is_included_in_card_observations() {
    let fence = ready();
    let observation = fence.observe(&[card(1, 2)]).unwrap();
    let tenant = LocalFenceScope::Tenant { tenant: id(1) };
    fence.begin(id(4), [42; 32], &[tenant]).unwrap();
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(fence.recheck(&observation), Err(LocalFenceError::Blocked));
    assert!(fence.observe(&[card(2, 2)]).is_ok());
}

#[test]
fn shared_rule_set_fence_covers_consumers_in_other_tenants() {
    let fence = ready();
    let tenant_one = LocalFenceScope::RuleSet {
        tenant: id(1),
        rule_set: id(5),
    };
    let tenant_two = LocalFenceScope::RuleSet {
        tenant: id(2),
        rule_set: id(5),
    };
    let unrelated = LocalFenceScope::RuleSet {
        tenant: id(2),
        rule_set: id(6),
    };
    fence
        .begin(
            id(7),
            [42; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(5) }],
        )
        .unwrap();
    assert!(matches!(
        fence.observe(&[tenant_one]),
        Err(LocalFenceError::Blocked)
    ));
    assert!(matches!(
        fence.observe(&[tenant_two]),
        Err(LocalFenceError::Blocked)
    ));
    assert!(fence.observe(&[unrelated]).is_ok());
}

#[test]
fn recovery_checkpoint_is_invalidated_by_new_isolation_or_fence() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let first = fence.recovery_checkpoint().unwrap();
    fence.isolate().unwrap();
    assert_eq!(
        fence.record_externally_reconciled(&first),
        Err(LocalFenceError::Changed)
    );
    let second = fence.recovery_checkpoint().unwrap();
    fence.begin(id(4), [42; 32], &[card(1, 2)]).unwrap();
    assert_eq!(
        fence.record_externally_reconciled(&second),
        Err(LocalFenceError::Changed)
    );
    let latest = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&latest).unwrap();
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Blocked)
    ));
}

#[test]
fn recovery_checkpoint_observation_rejects_other_owners_and_new_isolation() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let other = LocalRequestFence::new(8, 8).unwrap();
    let initial = fence.recovery_checkpoint().unwrap();
    assert!(fence.recovery_checkpoint_is_current(&initial));
    assert!(!other.recovery_checkpoint_is_current(&initial));
    fence.isolate().unwrap();
    assert!(!fence.recovery_checkpoint_is_current(&initial));
    let latest = fence.recovery_checkpoint().unwrap();
    assert!(fence.recovery_checkpoint_is_current(&latest));
    fence.record_externally_reconciled(&latest).unwrap();
    assert!(!fence.recovery_checkpoint_is_current(&latest));
}

#[test]
fn poisoned_writer_immediately_invalidates_readers() {
    let fence = ready();
    let observation = fence.observe(&[card(1, 2)]).unwrap();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = fence.transform::<()>(|_| panic!("simulated writer failure"));
    }));
    assert!(failure.is_err());
    assert_eq!(
        fence.recheck(&observation),
        Err(LocalFenceError::Unavailable)
    );
    assert!(matches!(
        fence.observe(&[card(1, 2)]),
        Err(LocalFenceError::Unavailable)
    ));
    assert_eq!(fence.isolate(), Err(LocalFenceError::Unavailable));
}

#[test]
fn fence_drains_only_overlapping_request_lifetimes() {
    let fence = ready();
    let affected = card(1, 2);
    let unaffected = card(1, 3);
    let first = fence.observe(&[affected]).unwrap();
    let cloned = first.clone();
    let other = fence.observe(&[unaffected]).unwrap();
    fence.begin(id(4), [42; 32], &[affected]).unwrap();
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));
    assert!(matches!(
        fence.observe(&[affected]),
        Err(LocalFenceError::Blocked)
    ));
    assert!(fence.observe(&[unaffected]).is_ok());
    assert!(fence.recheck(&first).is_err());
    assert!(!fence.can_finish_response(&first));
    assert!(fence.can_finish_response(&other));
    assert!(!ready().can_finish_response(&first));
    drop(first);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));
    drop(cloned);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    // An unrelated request is still live and must not delay this operation.
    assert_eq!(fence.recheck(&other), Ok(()));
}

#[test]
fn pending_read_does_not_delay_revocation_and_cannot_enter_delivery() {
    let fence = ready();
    let scope = card(1, 2);
    let pending = fence.observe_pending(&[scope]).unwrap();
    fence.begin(id(4), [42; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    assert!(fence.recheck(&pending).is_err());
    assert!(fence.admit_delivery(&pending).is_err());
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
}

#[test]
fn admitted_delivery_drains_even_when_the_candidate_remains_alive() {
    let fence = ready();
    let scope = card(1, 2);
    let pending = fence.observe_pending(&[scope]).unwrap();
    let first = fence.admit_delivery(&pending).unwrap();
    let second = fence.admit_delivery(&pending).unwrap();
    fence.begin(id(4), [42; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));
    assert!(fence.admit_delivery(&pending).is_err());
    assert!(!fence.can_finish_response(&pending));
    drop(first);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(false));
    drop(second);
    assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    assert!(fence.recheck(&pending).is_err());
}

#[test]
fn racing_delivery_is_either_rejected_or_drained_before_revocation() {
    use std::sync::{mpsc, Arc, Barrier};
    for attempt in 0..64 {
        let fence = Arc::new(ready());
        let pending = fence.observe_pending(&[card(1, 2)]).unwrap();
        let start = Arc::new(Barrier::new(2));
        let (result_tx, result_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let reader_fence = Arc::clone(&fence);
        let reader_start = Arc::clone(&start);
        let reader = std::thread::spawn(move || {
            reader_start.wait();
            let delivery = reader_fence.admit_delivery(&pending);
            result_tx.send(delivery.is_ok()).unwrap();
            release_rx.recv().unwrap();
            drop(delivery);
        });
        start.wait();
        fence.begin(id(4), [42; 32], &[card(1, 2)]).unwrap();
        let admitted = result_rx.recv().unwrap();
        assert_eq!(
            fence.operation_drained(id(4), [42; 32]),
            Ok(!admitted),
            "attempt {attempt}"
        );
        release_tx.send(()).unwrap();
        reader.join().unwrap();
        assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    }
}

#[test]
fn isolated_node_cannot_report_its_fence_drained() {
    let fence = ready();
    fence.begin(id(4), [42; 32], &[card(1, 2)]).unwrap();
    fence.isolate().unwrap();
    assert_eq!(
        fence.operation_drained(id(4), [42; 32]),
        Err(LocalFenceError::Blocked)
    );
}

#[test]
fn racing_registration_is_either_blocked_or_visible_to_the_drain() {
    use std::sync::{mpsc, Arc, Barrier};
    for attempt in 0..64 {
        let fence = Arc::new(ready());
        let start = Arc::new(Barrier::new(2));
        let (result_tx, result_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let reader_fence = Arc::clone(&fence);
        let reader_start = Arc::clone(&start);
        let reader = std::thread::spawn(move || {
            reader_start.wait();
            let observation = reader_fence.observe(&[card(1, 2)]);
            result_tx.send(observation.is_ok()).unwrap();
            release_rx.recv().unwrap();
            drop(observation);
        });
        start.wait();
        fence.begin(id(4), [42; 32], &[card(1, 2)]).unwrap();
        let accepted = result_rx.recv().unwrap();
        assert_eq!(
            fence.operation_drained(id(4), [42; 32]),
            Ok(!accepted),
            "attempt {attempt}"
        );
        release_tx.send(()).unwrap();
        reader.join().unwrap();
        assert_eq!(fence.operation_drained(id(4), [42; 32]), Ok(true));
    }
}

#[test]
fn live_clock_cannot_resurrect_a_lost_generation_or_extend_old_observations() {
    let fence = Arc::new(memory_fence());
    let old = fence.memory_checkpoint().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    let valid = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let permit = valid.clone();
    let owner = fence
        .bind_generation(Arc::new(move || {
            permit.load(Ordering::Acquire).then_some(until)
        }))
        .unwrap();
    assert!(fence.seal_memory(old, &[card(1, 2)]).is_none());
    assert!(fence
        .bind_generation(Arc::new(move || Some(until)))
        .is_err());
    let request = fence.observe(&[card(1, 2)]).unwrap();
    assert_eq!(request.service_deadline(), Some(until));
    valid.store(false, Ordering::Release);
    assert!(fence.recheck(&request).is_err());
    assert_eq!(fence.isolate_on_qualification_loss(), Ok(true));
    valid.store(true, Ordering::Release);
    assert!(fence.observe(&[card(1, 2)]).is_err());
    assert!(owner.hold(id(6), [2; 32], &[card(1, 2)]).is_err());
    drop(request);
    assert!(owner.drained());
}

#[tokio::test]
async fn generation_installs_session_and_governance_before_persistent_notice() {
    use astral_types::unified_authorization::SessionFenceKind;
    let fence = Arc::new(memory_fence());
    let end = Instant::now() + Duration::from_secs(10);
    let owner = fence.bind_generation(Arc::new(move || Some(end))).unwrap();
    let session =
        LocalSessionFencePlan::from_material(&session_material(SessionFenceKind::Refresh)).unwrap();
    let op = session.operation();
    let digest = *session.digest();
    owner.hold(op, digest, session.scopes()).unwrap();
    owner.hold(id(89), [87; 32], &[card(1, 2)]).unwrap();
    assert!(fence.observe(session.scopes()).is_err());
    assert!(fence.observe(&[card(1, 2)]).is_err());
    assert!(fence.observe(&[card(1, 3)]).is_ok());
    let drain = fence.drain_active_session_plan(&session).unwrap();
    assert_eq!(fence.prepared(op, digest), None);
    assert!(fence.record_prepared(&drain, [0; 32]).is_err());
    let mut stale = fence.drain_active_session_plan(&session).unwrap();
    stale.attempt += 1;
    assert!(fence.record_prepared(&stale, [1; 32]).is_err());
    fence.record_prepared(&drain, [1; 32]).unwrap();
    fence.record_prepared(&drain, [1; 32]).unwrap();
    assert_eq!(
        fence.record_prepared(&drain, [2; 32]),
        Err(LocalFenceError::Conflict)
    );
    assert_eq!(fence.prepared(op, digest), Some([1; 32]));
    assert_eq!(
        owner.source_changed().await.unwrap().collect::<Vec<_>>(),
        [op]
    );
    assert!(fence
        .finish_published_session(&session, &drain, [3; 32])
        .is_err());
    fence
        .finish_published_session(&session, &drain, [1; 32])
        .unwrap();
    assert!(fence.observe(session.scopes()).is_err());
    assert_eq!(
        owner.source_changed().await.unwrap().collect::<Vec<_>>(),
        [op]
    );
    owner.conclude(op, digest, true).unwrap();
    assert!(fence.observe(&[card(1, 2)]).is_err());
    assert!(fence.observe(session.scopes()).is_ok());
}

#[test]
fn service_transition_and_recovery_checkpoint_fail_closed() {
    let fence = LocalRequestFence::new_generation_bound(8, 8).unwrap();
    let prior_observation = Instant::now() - Duration::from_millis(1);
    let checkpoint = fence.recovery_checkpoint().unwrap();
    assert_eq!(
        fence.install_recovery_window(&checkpoint, prior_observation, Duration::from_secs(5)),
        Err(LocalFenceError::Invalid)
    );
    assert_eq!(
        fence.install_recovery_window(&checkpoint, Instant::now(), Duration::ZERO),
        Err(LocalFenceError::Invalid)
    );
    assert_eq!(
        fence.install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(6)),
        Err(LocalFenceError::Invalid)
    );
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(5))
        .unwrap();
    fence.restore_plans_while_isolated(&[]).unwrap();
    let replacement = fence.recovery_checkpoint().unwrap();
    assert_eq!(
        fence.record_externally_reconciled(&replacement),
        Err(LocalFenceError::Blocked)
    );
    fence
        .install_recovery_window(&replacement, Instant::now(), Duration::from_secs(5))
        .unwrap();
    fence.record_externally_reconciled(&replacement).unwrap();
    let observed = fence.observe(&[card(1, 2)]).unwrap();
    let end = observed.service_deadline().unwrap();
    assert!(fence
        .install_recovery_window(&replacement, Instant::now(), Duration::from_secs(5))
        .is_err());
    assert_eq!(
        fence.observe(&[card(1, 3)]).unwrap().service_deadline(),
        Some(end)
    );
    fence
        .transform(|state| {
            state.recovery_deadline = Some(Instant::now() - Duration::from_millis(1));
            Ok(())
        })
        .unwrap();
    assert!(fence.observe(&[card(1, 3)]).is_err());
    assert!(fence.recheck(&observed).is_err());
    assert_eq!(fence.isolate_on_qualification_loss(), Ok(true));
    assert_eq!(fence.isolate_on_qualification_loss(), Ok(false));
}

#[test]
fn verified_recovery_release_requires_checkpoint_generation_and_service_deadline() {
    let fence = LocalRequestFence::new_generation_bound(8, 8).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let digest = [91; 32];
    assert!(matches!(
        fence.record_recovery_completed(&checkpoint, 1, &digest),
        Err(LocalFenceError::Blocked)
    ));
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        fence.record_recovery_completed(&checkpoint, 2, &digest),
        Err(LocalFenceError::Changed)
    ));
    assert!(matches!(
        fence.record_recovery_completed(&checkpoint, 1, &[0; 32]),
        Err(LocalFenceError::Changed)
    ));
    let epoch = fence
        .record_recovery_completed(&checkpoint, 1, &digest)
        .unwrap();
    assert_eq!(fence.is_isolated(), Ok(false));
    assert!(fence.recovery_is_current(&epoch));
    drop(epoch);
    assert_eq!(fence.is_isolated(), Ok(false));
    assert!(matches!(
        fence.record_recovery_completed(&checkpoint, 1, &digest),
        Err(LocalFenceError::Blocked)
    ));
}

#[test]
fn partition_requires_both_exact_locally_reconciled_publications() {
    use astral_types::unified_authorization::SessionFenceKind;
    let fence = LocalRequestFence::new_generation_bound(16, 16).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(4))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let mut governance =
        LocalGovernanceFencePlan::from_fence_plan(&governance_fence_plan()).unwrap();
    let mut session =
        LocalSessionFencePlan::from_material(&session_material(SessionFenceKind::Refresh)).unwrap();
    let ready = |g: &LocalGovernanceFencePlan, s: &LocalSessionFencePlan| {
        fence.published_scopes_protected(std::slice::from_ref(g), std::slice::from_ref(s))
    };
    assert!(fence.published_scopes_protected(&[], &[]));
    assert!(!ready(&governance, &session));
    let LocalFenceBegin::Opened(first) = fence
        .begin(
            governance.operation(),
            *governance.digest(),
            governance.scopes(),
        )
        .unwrap()
    else {
        panic!()
    };
    fence
        .begin(session.operation(), *session.digest(), session.scopes())
        .unwrap();
    assert!(!ready(&governance, &session));
    fence
        .finish_after_external_reconciliation(session.operation(), *session.digest())
        .unwrap();
    assert!(!ready(&governance, &session));
    fence.abort_after_confirmed_rollback(&first).unwrap();
    assert!(!ready(&governance, &session));
    fence
        .begin(
            governance.operation(),
            *governance.digest(),
            governance.scopes(),
        )
        .unwrap();
    fence
        .finish_after_external_reconciliation(governance.operation(), *governance.digest())
        .unwrap();
    assert!(ready(&governance, &session));
    let duplicate = LocalGovernanceFencePlan::from_fence_plan(&governance_fence_plan()).unwrap();
    let digest = governance.digest;
    governance.digest = [89; 32];
    assert!(!ready(&governance, &session));
    governance.digest = digest;
    let scopes = std::mem::replace(&mut session.scopes, vec![card(3, 4)]);
    assert!(!ready(&governance, &session));
    session.scopes = scopes;
    assert!(ready(&governance, &session));
    assert!(!fence.published_scopes_protected(&[governance, duplicate], &[]));
    fence.isolate().unwrap();
    assert!(!fence.published_scopes_protected(&[], &[session]));
}

#[test]
fn restored_published_session_cannot_authorize_its_scope_or_block_a_new_session() {
    use astral_types::unified_authorization::SessionFenceKind;
    let fence = LocalRequestFence::new_generation_bound(16, 16).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(4))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let material = session_material(SessionFenceKind::Refresh);
    let session = LocalSessionFencePlan::from_material(&material).unwrap();
    let before = fence.memory_checkpoint().unwrap();
    fence
        .begin(session.operation(), *session.digest(), session.scopes())
        .unwrap();
    let protected = || fence.published_scopes_protected(&[], std::slice::from_ref(&session));
    assert!(protected());
    assert!(fence.seal_memory(before, session.scopes()).is_none());
    for &retired in session.scopes() {
        assert!(fence
            .seal_memory(fence.memory_checkpoint().unwrap(), &[retired])
            .is_none());
    }
    let fresh = LocalFenceScope::Session { session: id(93) };
    let stamp = fence
        .seal_memory(fence.memory_checkpoint().unwrap(), &[fresh])
        .unwrap();
    assert!(fence.memory_service_deadline(&stamp).is_some());
    // Even one missing local overlay makes a restored active plan insufficient.
    let mut state = (**fence.snapshot.load()).clone();
    state.scopes.remove(&session.scopes()[0]);
    fence.snapshot.store(Arc::new(state));
    assert!(!protected());
}

fn memory_fence() -> LocalRequestFence {
    let fence = LocalRequestFence::new_generation_bound(16, 16).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_window(&checkpoint, Instant::now(), Duration::from_secs(4))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    fence
}

#[test]
fn resident_group_counts_readers_not_slots_and_preserves_scope_expansion() {
    let fence = memory_fence();
    let rule = LocalFenceScope::RuleSet {
        tenant: id(1),
        rule_set: id(9),
    };
    let scopes = [card(1, 2), rule];
    let stamp = fence
        .seal_memory(fence.memory_checkpoint().unwrap(), &scopes)
        .unwrap();
    let view = fence.snapshot.load_full();
    assert!(view.active().next().is_none());
    assert!(fence.observe_memory(&stamp, &[rule]).is_err());
    assert!(memory_fence().observe_memory(&stamp, &scopes).is_err());
    let a = fence.observe_memory(&stamp, &scopes).unwrap();
    let b = fence.observe_memory(&stamp, &scopes).unwrap();
    let body = a.clone();
    assert_ne!(a, b);
    assert_eq!(a, body);
    assert_eq!(view.active().count(), 1);
    assert!(Arc::ptr_eq(&view, &fence.snapshot.load_full()));
    fence.begin(id(30), [7; 32], &[card(3, 3)]).unwrap();
    assert_eq!(fence.operation_drained(id(30), [7; 32]), Ok(true));
    assert!(fence.recheck(&a).is_ok());
    fence
        .begin(
            id(31),
            [8; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(9) }],
        )
        .unwrap();
    assert!(fence.observe_memory(&stamp, &scopes).is_err());
    assert!(fence.recheck(&a).is_err());
    drop((a, b, stamp));
    assert_eq!(fence.operation_drained(id(31), [8; 32]), Ok(false));
    drop(body);
    assert_eq!(fence.operation_drained(id(31), [8; 32]), Ok(true));
    assert!(fence.snapshot.load().active_requests.is_empty());
}

#[test]
fn concurrent_resident_responses_drain_before_recovery() {
    let fence = memory_fence();
    let scopes = [card(1, 2)];
    let stamp = fence
        .seal_memory(fence.memory_checkpoint().unwrap(), &scopes)
        .unwrap();
    let barrier = std::sync::Barrier::new(17);
    std::thread::scope(|threads| {
        for _ in 0..16 {
            threads.spawn(|| {
                let guard = fence.observe_memory(&stamp, &scopes).unwrap();
                barrier.wait();
                barrier.wait();
                assert!(fence.recheck(&guard).is_err());
            });
        }
        barrier.wait();
        assert_eq!(fence.snapshot.load().active_requests.len(), 1);
        fence.isolate().unwrap();
        let checkpoint = fence.recovery_checkpoint().unwrap();
        assert_eq!(fence.recovery_requests_drained(&checkpoint), Ok(false));
        assert!(fence.observe_memory(&stamp, &scopes).is_err());
        barrier.wait();
    });
    let checkpoint = fence.recovery_checkpoint().unwrap();
    assert_eq!(fence.recovery_requests_drained(&checkpoint), Ok(true));
}

#[test]
fn user_factor_change_binds_every_family_without_revoking_credentials() {
    use astral_types::unified_authorization::{SessionFenceKind, SessionFenceMaterial};
    let material = session_material(SessionFenceKind::UserFactorChange);
    assert_eq!(
        SessionFenceMaterial::decode(&material.encode().unwrap()).unwrap(),
        material
    );
    assert_ne!(
        material.digest().unwrap(),
        session_material(SessionFenceKind::CredentialRevoke)
            .digest()
            .unwrap()
    );
    let plan = LocalSessionFencePlan::from_material(&material).unwrap();
    let fence = ready();
    let LocalFenceBegin::Opened(_lease) = fence
        .begin(plan.operation(), *plan.digest(), plan.scopes())
        .unwrap()
    else {
        panic!("expected open fence")
    };
    for family in [id(5), id(12)] {
        assert!(fence
            .observe(&[LocalFenceScope::SessionFamily { family }])
            .is_err());
    }
    assert!(fence
        .observe(&[LocalFenceScope::SessionFamily { family: id(19) }])
        .is_ok());
}

#[test]
fn simultaneous_disjoint_batches_preserve_every_generation() {
    let fence = ready();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for n in 1..=8 {
            let fence = &fence;
            let start = &start;
            scope.spawn(move || {
                start.wait();
                assert!(matches!(
                    fence.begin(id(n), [n; 32], &[card(1, n)]),
                    Ok(LocalFenceBegin::Opened(_))
                ));
            });
        }
    });
    let current = fence.snapshot.load();
    assert_eq!(current.operations.len(), 8);
    for n in 1..=8 {
        assert!(current.scopes[&card(1, n)].operations.contains(&id(n)));
    }
}

#[test]
fn source_completion_keeps_the_scope_blocked_until_its_generation_is_activated() {
    let fence = Arc::new(memory_fence());
    let end = Instant::now() + Duration::from_secs(5);
    let owner = fence.bind_generation(Arc::new(move || Some(end))).unwrap();
    let old = fence.memory_checkpoint().unwrap();
    let scopes = [card(1, 4)];
    owner.hold(id(7), [8; 32], &scopes).unwrap();
    fence
        .finish_after_external_reconciliation(id(7), [8; 32])
        .unwrap();
    assert!(fence.observe(&scopes).is_err());
    assert!(fence.observe(&[card(1, 5)]).is_ok());
    assert!(owner.conclude(id(7), [9; 32], true).is_err());
    assert!(fence.observe(&scopes).is_err());
    owner.hold(id(9), [3; 32], &scopes).unwrap();
    owner.conclude(id(7), [8; 32], true).unwrap();
    assert!(fence.observe(&scopes).is_err());
    owner.conclude(id(9), [3; 32], true).unwrap();
    assert!(fence.observe(&scopes).is_ok());
    assert!(fence.observe_since(&old, &scopes).is_none());
    fence.isolate().unwrap();
    assert!(owner.hold(id(10), [7; 32], &scopes).is_err());
    assert!(owner.drained());
}

#[test]
fn original_preflight_is_consumed_atomically_across_two_generation_changes() {
    let fence = Arc::new(memory_fence());
    let horizon = Instant::now() + Duration::from_secs(20);
    let owner = fence
        .bind_generation(Arc::new(move || Some(horizon)))
        .unwrap();
    let edited = card(1, 2);
    let qualification = card(1, 3);
    // Start at a nonzero generation to distinguish a stale registration
    // from a newly discovered dependency.
    for i in 1..=8 {
        owner.hold(id(i), [i; 32], &[qualification]).unwrap();
        owner.conclude(id(i), [i; 32], true).unwrap();
    }
    let initial = fence.memory_checkpoint().unwrap();
    let observed = fence.observe_pending(&[qualification]).unwrap();
    let before = observed.dependencies().to_vec();
    let queued = fence.admit_delivery(&observed).unwrap();
    owner.hold(id(9), [9; 32], &[qualification]).unwrap();
    assert!(!fence.can_finish_response(&observed));
    assert_eq!(fence.operation_drained(id(9), [9; 32]), Ok(false));
    drop(queued);
    assert_eq!(fence.operation_drained(id(9), [9; 32]), Ok(true));
    owner.conclude(id(9), [9; 32], true).unwrap();
    let fresh = fence.observe_pending(&[qualification]).unwrap();
    let version =
        |d: &[(LocalFenceScope, u64)]| d.iter().find(|pair| pair.0 == qualification).unwrap().1;
    assert_eq!(version(&before) + 2, version(fresh.dependencies()));
    assert!(fence.observe_since(&initial, &[qualification]).is_none());
    assert!(fence.admit_delivery(&observed).is_err());
    assert!(owner
        .hold_observed(id(10), [10; 32], &[edited], &[&fresh, &observed])
        .is_err());
    assert_eq!(
        fence.operation_status(id(10), [10; 32]),
        Ok(LocalFenceOperation::Missing)
    );
    assert_eq!(owner.hold_count(), 0);
    assert!(fence.observe(&[edited]).is_ok());
    owner
        .hold_observed(id(10), [10; 32], &[edited], &[&fresh])
        .unwrap();
    owner.hold(id(11), [11; 32], &[edited]).unwrap();
    owner.conclude(id(10), [10; 32], true).unwrap();
    assert!(fence.observe(&[edited]).is_err());
    assert!(fence.recheck(&fresh).is_ok());
    owner.conclude(id(11), [11; 32], true).unwrap();
    assert!(fence.observe(&[edited]).is_ok());
}

#[test]
fn issuer_approval_and_overlapping_cut_share_one_cas() {
    use std::sync::Barrier;
    for _ in 0..32 {
        let fence = Arc::new(memory_fence());
        let until = Instant::now() + Duration::from_secs(15);
        let owner = fence
            .bind_generation(Arc::new(move || Some(until)))
            .unwrap();
        let principal = card(1, 3);
        let target = card(1, 4);
        let reader = fence.observe_pending(&[principal]).unwrap();
        let start = Barrier::new(2);
        let accepted = std::thread::scope(|scope| {
            let cut = scope.spawn(|| {
                start.wait();
                owner.hold(id(21), [21; 32], &[principal]).unwrap();
            });
            start.wait();
            let result = owner.hold_observed(id(22), [22; 32], &[target], &[&reader]);
            cut.join().unwrap();
            result.is_ok()
        });
        assert!(fence.recheck(&reader).is_err());
        assert_eq!(fence.observe(&[target]).is_err(), accepted);
        assert!(owner.observe(id(22), [22; 32], &[principal]).is_err());
        owner.conclude(id(21), [21; 32], true).unwrap();
        assert!(fence.recheck(&reader).is_err());
        if accepted {
            let later = owner.observe(id(22), [22; 32], &[principal]).unwrap();
            assert_ne!(later.dependencies(), reader.dependencies());
        }
    }
}

#[test]
fn serving_publication_retries_preserve_concurrent_restrictions_and_sessions() {
    let fence = Arc::new(memory_fence());
    let until = Instant::now() + Duration::from_secs(10);
    let owner = fence
        .bind_generation(Arc::new(move || Some(until)))
        .unwrap();
    let view = owner.install_view((1u64, 0u64)).unwrap();
    assert!(owner.install_view(0u32).is_err());
    let rule = card(1, 2);
    let other = card(2, 3);
    owner.hold(id(7), [7; 32], &[rule]).unwrap();
    assert!(owner.conclude(id(7), [7; 32], true).is_err());
    assert!(view.conclude(id(7), [7; 32], true, |_, _| None).is_err());
    assert_eq!(*view.load(), (1, 0));
    assert!(fence.observe(&[rule]).is_err());
    let mut attempts = 0;
    view.conclude(id(7), [7; 32], true, |old, checkpoint| {
        attempts += 1;
        if attempts == 1 {
            assert!(fence.observe(&[rule]).is_err());
            owner.hold(id(8), [8; 32], &[other]).unwrap();
            view.update(|(value, count)| Some((*value, *count + 1)))
                .unwrap();
        } else {
            assert!(checkpoint
                .scopes
                .get(&other)
                .unwrap()
                .operations
                .contains(&id(8)));
        }
        assert_eq!(old.0, 1);
        Some((2, old.1))
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(*view.load(), (2, 1));
    assert!(fence.observe(&[rule]).is_ok());
    assert!(fence.observe(&[other]).is_err());
    assert_eq!(owner.hold_count(), 1);
    assert!(owner.cut_time(id(8), [8; 32]).is_ok());
}

#[test]
fn transactional_session_seal_is_issuer_and_scope_bound_and_cannot_survive_a_rotation() {
    let local = Arc::new(memory_fence());
    let peer = Arc::new(memory_fence());
    let until = Instant::now() + Duration::from_secs(15);
    let owner = local
        .bind_generation(Arc::new(move || Some(until)))
        .unwrap();
    let _peer = peer.bind_generation(Arc::new(move || Some(until))).unwrap();
    let scopes = [
        LocalFenceScope::Session { session: id(3) },
        LocalFenceScope::SessionFamily { family: id(4) },
        LocalFenceScope::PrincipalSessions { user: id(5) },
    ];
    let seal = local
        .seal_memory(local.memory_checkpoint().unwrap(), &scopes)
        .unwrap();
    assert!(local.stamp_current(&seal, &scopes));
    assert!(!peer.stamp_current(&seal, &scopes));
    assert!(!local.stamp_current(&seal, &scopes[1..]));
    let other = LocalFenceScope::Session { session: id(9) };
    owner.hold(id(8), [8; 32], &[other]).unwrap();
    assert!(local.stamp_current(&seal, &scopes));
    owner.conclude(id(8), [8; 32], true).unwrap();
    owner.hold(id(10), [10; 32], &scopes[0..2]).unwrap();
    assert!(!local.stamp_current(&seal, &scopes));
    owner.conclude(id(10), [10; 32], true).unwrap();
    assert!(!local.stamp_current(&seal, &scopes));
    let fresh = local
        .seal_memory(local.memory_checkpoint().unwrap(), &scopes)
        .unwrap();
    assert!(local.stamp_current(&fresh, &scopes));
    owner.hold(id(11), [11; 32], &scopes[2..]).unwrap();
    owner.conclude(id(11), [11; 32], true).unwrap();
    assert!(!local.stamp_current(&fresh, &scopes));
}

#[test]
fn election_cuts_all_old_delivery_without_dropping_local_root_or_unrelated_holds() {
    let fence = Arc::new(memory_fence());
    let end = Instant::now() + Duration::from_secs(10);
    let owner = fence.bind_generation(Arc::new(move || Some(end))).unwrap();
    let scopes = [card(1, 2)];
    let stored = fence
        .seal_memory(fence.memory_checkpoint().unwrap(), &scopes)
        .unwrap();
    let prior = fence.observe_memory(&stored, &scopes).unwrap();
    let ordinary = fence.observe(&scopes).unwrap();
    let inflight = fence.memory_checkpoint().unwrap();
    let pause = owner.pause_delivery().unwrap();
    assert!(!owner.delivery_open());
    assert!(!fence.can_finish_response(&prior));
    assert!(fence.observe(&scopes).is_err());
    assert!(fence.observe_memory(&stored, &scopes).is_err());
    assert!(owner.pause_delivery().is_err());
    let frozen = [card(9, 8)];
    owner
        .hold_proposal(id(8), [7; 32], &frozen, [5; 32])
        .unwrap();
    pause.resume().unwrap();
    assert!(owner.delivery_open());
    assert!(!fence.can_finish_response(&prior));
    assert!(fence.recheck(&ordinary).is_err());
    assert!(fence.observe_since(&inflight, &scopes).is_none());
    assert!(fence.seal_memory(inflight, &scopes).is_none());
    assert!(fence.observe_prepare(&ordinary).is_err());
    assert!(fence.observe_memory(&stored, &scopes).is_ok());
    assert!(fence.observe(&frozen).is_err());
    let second = owner.pause_delivery().unwrap();
    fence.isolate().unwrap();
    assert!(second.resume().is_err());
    assert!(!owner.delivery_open());
}

#[test]
fn lost_requalification_reply_never_reopens_delivery() {
    let fence = Arc::new(memory_fence());
    let end = Instant::now() + Duration::from_secs(10);
    let owner = fence.bind_generation(Arc::new(move || Some(end))).unwrap();
    let old = fence.observe(&[card(5, 6)]).unwrap();
    drop(owner.pause_delivery().unwrap());
    assert!(fence.recheck(&old).is_err());
    assert!(fence.observe(&[card(5, 6)]).is_err());
    assert!(!owner.delivery_open());
}

#[test]
fn reverse_scope_index_equals_scan_for_eager_pending_delivery_and_drop() {
    let fence = memory_fence();
    let mut observations = Vec::new();
    let mut deliveries = Vec::new();
    for n in 1..=96 {
        let scope = card(n % 4 + 1, n % 13 + 1);
        let observed = if n % 2 == 0 {
            fence.observe_pending(&[scope])
        } else {
            fence.observe(&[scope])
        }
        .unwrap();
        if n % 5 == 0 {
            deliveries.push(fence.admit_delivery(&observed).unwrap());
        }
        observations.push(observed);
    }
    let compare = || {
        let state = fence.snapshot.load();
        assert_eq!(
            state.by_scope.len(),
            state
                .active_requests
                .values()
                .map(|g| g.scopes.len())
                .sum::<usize>()
        );
        for n in 1..=110 {
            let scopes = [
                card(n % 5 + 1, n % 17 + 1),
                LocalFenceScope::Tenant {
                    tenant: id(n % 7 + 1),
                },
            ];
            let ignore = |key: &u64| key.is_multiple_of(3);
            let expected = state.active().any(|(key, actual)| {
                !ignore(key) && scopes.iter().any(|scope| actual.contains(scope))
            });
            assert_eq!(state.has_readers(&scopes, ignore), expected);
        }
    };
    compare();
    observations.truncate(47);
    compare();
    drop(observations);
    compare();
    drop(deliveries);
    compare();
    assert!(fence.snapshot.load().by_scope.is_empty());
}

#[test]
fn serving_view_with_resident_session_does_not_retain_its_owner() {
    let fence = Arc::new(memory_fence());
    let until = Instant::now() + Duration::from_secs(3);
    let owner = fence
        .bind_generation(Arc::new(move || Some(until)))
        .unwrap();
    let stamp = fence
        .seal_memory(fence.memory_checkpoint().unwrap(), &[card(2, 4)])
        .unwrap();
    let state = Arc::downgrade(&fence.snapshot);
    let view = owner.install_view(stamp).unwrap();
    let op = id(17);
    owner.hold(op, [18; 32], &[card(1, 3)]).unwrap();
    let cut = owner.cut_time(op, [18; 32]).unwrap();
    owner
        .hold_proposal(op, [18; 32], &[card(1, 3)], [19; 32])
        .unwrap();
    assert_eq!(owner.cut_time(op, [18; 32]).unwrap(), cut);
    assert!(owner
        .hold_proposal(op, [18; 32], &[card(1, 3)], [20; 32])
        .is_err());
    drop((fence, owner, view));
    assert!(state.upgrade().is_none());
}

#[test]
fn effect_pending_survives_request_drop_and_only_blocks_dependencies() {
    let f = ready();
    let a = card(1, 2);
    let b = card(2, 3);
    let obs = f.observe(&[a, a, b]).unwrap();
    let k = [7; 32];
    let n = f.admit_effect(&obs, k).unwrap();
    assert_eq!(f.admit_effect(&obs, k), Err(LocalFenceError::Conflict));
    drop(obs);
    for (i, c) in [(4, a), (5, b), (6, card(3, 7))] {
        f.begin(id(i), [i; 32], &[c]).unwrap();
        assert_eq!(f.effect_drain(id(i), [i; 32]).unwrap().is_some(), i == 6);
    }
    assert_eq!(
        f.settle_effect(k, n + 1, true),
        Err(LocalFenceError::Changed)
    );
    assert!(f.effect_drain(id(4), [4; 32]).unwrap().is_none());
    f.settle_effect(k, n, true).unwrap();
    assert_eq!(f.settle_effect(k, n, false), Err(LocalFenceError::Changed));
    for i in [4, 5] {
        let proof = f.effect_drain(id(i), [i; 32]).unwrap().unwrap();
        assert!(proof.complete());
        assert_eq!((proof.admitted, proof.committed, proof.aborted), (1, 1, 0));
    }
}
#[test]
fn effect_close_and_admit_are_one_atomic_decision() {
    for _ in 0..64 {
        let f = ready();
        let a = card(1, 2);
        let obs = f.observe(&[a]).unwrap();
        let gate = std::sync::Barrier::new(2);
        let n = std::thread::scope(|s| {
            let t = s.spawn(|| {
                gate.wait();
                f.admit_effect(&obs, [1; 32])
            });
            gate.wait();
            f.begin(id(9), [9; 32], &[a]).unwrap();
            t.join().unwrap()
        });
        assert!(f.admit_effect(&obs, [2; 32]).is_err());
        drop(obs);
        match n {
            Ok(n) => {
                assert!(f.effect_drain(id(9), [9; 32]).unwrap().is_none());
                f.settle_effect([1; 32], n, false).unwrap();
            }
            Err(LocalFenceError::Blocked) => {}
            Err(e) => panic!("{e:?}"),
        }
        let p = f.effect_drain(id(9), [9; 32]).unwrap().unwrap();
        assert!(p.complete());
        assert_eq!(p.aborted, u64::from(n.is_ok()));
    }
}
