use super::*;
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet,
    ExpectedRuleSet, FenceMember, GovernanceAction, GovernanceBatch, GovernanceDraft, OwnerScope,
    PreparedGovernanceChange, TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn test_plan() -> FencePlan {
    let operation = id(10);
    let draft = GovernanceDraft {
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
    };
    let batch = GovernanceBatch::prepare(
        id(9),
        vec![PreparedGovernanceChange::prepare(draft).unwrap()],
    )
    .unwrap();
    let membership = FenceMembership::prepare(
        id(60),
        [61; 32],
        NonZeroU64::MIN,
        [FenceMember::new(id(62), id(62), [63; 32]).unwrap()],
    )
    .unwrap();
    FencePlan::prepare(&batch, membership).unwrap()
}

#[test]
fn only_unsupported_canonical_transitions_are_retained_for_recovery() {
    let plan = test_plan();
    let context = SessionFenceContext::new("local".into(), "trace-1".into()).unwrap();
    let notice = |phase, generation| {
        UnifiedGovernanceFenceNotice::new(&plan, phase, generation, &context, 1_700_000_000)
            .unwrap()
            .encode()
            .unwrap()
    };
    assert!(!is_deferred_transition(&notice(
        GovernanceFenceNoticePhase::Prepare,
        1
    )));
    assert!(is_deferred_transition(&notice(
        GovernanceFenceNoticePhase::Published,
        3
    )));
    assert!(is_deferred_transition(&notice(
        GovernanceFenceNoticePhase::Cancelled,
        4
    )));
    let mut corrupted = notice(GovernanceFenceNoticePhase::Published, 3);
    corrupted.push(b' ');
    assert!(!is_deferred_transition(&corrupted));
}

#[tokio::test]
async fn dropping_an_unsettled_delivery_guard_isolates_the_node() {
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let begin = || UnsettledDeliveryGuard::begin(&fence, Duration::from_secs(1)).unwrap();
    drop(begin());
    assert_eq!(fence.is_isolated(), Ok(true));
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    begin()
        .acknowledge(async { Ok(()) }, || Ok(()))
        .await
        .unwrap();
    assert_eq!(fence.is_isolated(), Ok(false));
}

#[tokio::test]
async fn lost_ack_failed_postcheck_and_expired_budget_cannot_reopen_a_node() {
    use GovernanceFenceNodeError::Unknown;
    let fence = LocalRequestFence::new(8, 8).unwrap();
    let begin = || {
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        UnsettledDeliveryGuard::begin(&fence, Duration::from_secs(1)).unwrap()
    };
    let error = astral_mq::MqError::Consume("ack not issued".into());
    let result = begin()
        .acknowledge(async { Err(error) }, || panic!("failed ACK accepted"))
        .await;
    assert_eq!(result, Err(Unknown));
    assert_eq!(fence.is_isolated(), Ok(true));

    let result = begin().acknowledge(async { Ok(()) }, || Err(Unknown)).await;
    assert_eq!(result, Err(Unknown));
    assert_eq!(fence.is_isolated(), Ok(true));

    // Recovered before the broker replies: observing only is_isolated()
    // would incorrectly settle the previous owner's delivery.
    let result = begin()
        .acknowledge(
            async {
                fence.isolate().unwrap();
                let checkpoint = fence.recovery_checkpoint().unwrap();
                fence.record_externally_reconciled(&checkpoint).unwrap();
                assert_eq!(fence.is_isolated(), Ok(false));
                Ok(())
            },
            || Ok(()),
        )
        .await;
    assert_eq!(result, Err(Unknown));
    assert_eq!(fence.is_isolated(), Ok(true));

    let stale = begin();
    fence.isolate().unwrap();
    let result = stale
        .acknowledge(async { panic!("old generation must not ACK") }, || Ok(()))
        .await;
    assert_eq!(result, Err(Unknown));
    assert_eq!(fence.is_isolated(), Ok(true));

    let mut expired = begin();
    expired.deadline = Instant::now();
    let result = expired
        .acknowledge(async { panic!("late ACK attempted") }, || Ok(()))
        .await;
    assert_eq!(result, Err(Unknown));
    assert_eq!(fence.is_isolated(), Ok(true));

    let guard = begin();
    let waiting = guard.acknowledge(std::future::pending(), || Ok(()));
    drop(waiting);
    assert_eq!(fence.is_isolated(), Ok(true));
}

#[tokio::test]
async fn prepared_delivery_proof_is_invalidated_by_isolation() {
    let database = UnifiedDatabaseAuthority::new(id(70), "isolated_test".into()).unwrap();
    let node_key = SigningKey::from_bytes(&[71; 32]);
    let governance_key = SigningKey::from_bytes(&[72; 32]);
    let membership = FenceMembership::prepare(
        id(73),
        database.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(id(74), id(74), node_key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let original = test_plan();
    let plan = FencePlan::recover(
        original.batch_id(),
        *original.batch_digest(),
        membership.clone(),
        original.scopes().clone(),
    )
    .unwrap();
    let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let local = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    fence
        .begin(local.operation(), *local.digest(), local.scopes())
        .unwrap();
    let evidence = fence.drain_active_plan(&plan).unwrap();
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: sqlx::mysql::MySqlPoolOptions::new()
            .connect_lazy_with(sqlx::mysql::MySqlConnectOptions::new()),
        database: database.clone(),
        membership: membership.clone(),
        node: id(74),
        incarnation: id(75),
        generation: NonZeroU64::MIN,
        signing_seed: [71; 32],
        governance_key: governance_key.verifying_key().to_bytes(),
        fence: Arc::clone(&fence),
    })
    .unwrap();
    let proof = PrepareDeliveryProof::Prepared(Box::new(PreparedNodeFence {
        owner: Arc::clone(&node.owner),
        signed: SignedFenceAck {
            material: FenceAckMaterial {
                cluster_id: membership.cluster_id(),
                database_fingerprint: database.fingerprint(),
                membership_generation: membership.generation(),
                membership_digest: *membership.digest(),
                node_id: id(74),
                incarnation_id: id(75),
                node_generation: NonZeroU64::MIN,
                batch_id: plan.batch_id(),
                batch_digest: *plan.batch_digest(),
                plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced,
                evidence_digest: *evidence.digest(),
            },
            signature: [0; 64],
        },
        plan,
        evidence,
        already_recorded: false,
        write_started: AtomicBool::new(false),
    }));
    assert!(node.check_delivery_proof(&proof).is_ok());
    fence.isolate().unwrap();
    assert_eq!(
        node.check_delivery_proof(&proof),
        Err(GovernanceFenceNodeError::Unknown)
    );
}
