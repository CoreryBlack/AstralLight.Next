use super::*;

fn mutation(audit: u8) -> UnifiedPolicyRequest {
    let mut input = request_input();
    input.kind = UnifiedRequestKind::Mutation;
    input.audit_id = id(audit);
    UnifiedPolicyRequest::new(input).unwrap()
}

#[async_trait::async_trait]
impl UnifiedGroupRepository for Repository {
    async fn capture_group(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<(UnifiedGroupEvidence, UnifiedAuthorityProof), UnifiedPolicyRepositoryError> {
        let actor = self.capture(&requests[0], nonce).await?;
        let mut paths = vec![Some(None); requests.len()];
        if requests[0].audit_id == id(89) {
            paths[0] = None;
        }
        let group = UnifiedGroupEvidence::new(actor, paths);
        let mut signed = requests.to_vec();
        if requests[0].audit_id == id(88) {
            signed.reverse();
        }
        let message = group.signature_message(&signed, nonce)?;
        Ok((
            group,
            UnifiedAuthorityProof::from_signature(signing_key().sign(&message).to_bytes()),
        ))
    }
}

#[tokio::test]
async fn locked_plan_requires_exact_order_and_phase_before_capture() {
    assert!(UnifiedMutationPlan::new(vec![]).is_err());
    assert!(UnifiedMutationPlan::new(vec![mutation(90), mutation(90)]).is_err());
    let repo = Repository::new(vec![evidence(&["ALLOW"]); 2]);
    let engine = engine();
    let detached =
        with_unified_request_scope(async { UnifiedMutationPlan::new(vec![mutation(90)]).unwrap() })
            .await;
    assert!(engine.evaluate(&detached, &repo).await.is_err());
    assert_eq!(repo.reads.lock().unwrap().len(), 2);
    let drafts = with_unified_request_scope(async {
        let plan = UnifiedMutationPlan::new((90..154).map(mutation).collect()).unwrap();
        decision_proof::MATCH_CALLS.set(0);
        let drafts = engine.evaluate(&plan, &repo).await.unwrap();
        assert_eq!(drafts.len(), 64);
        assert_eq!(decision_proof::MATCH_CALLS.get(), 1);

        let pairs = || drafts.iter().map(|(r, c)| (r, c.as_ref()));
        assert!(UnifiedGroupRecheck::new(pairs().take(1)).is_err());
        assert!(UnifiedGroupRecheck::new(pairs().rev()).is_err());
        assert!(!UnifiedMutationCandidate::all_current_at(
            pairs().take(1),
            100
        ));
        assert!(UnifiedMutationRecheck::new(&drafts[0].0, &drafts[0].1).is_err());
        let check = UnifiedGroupRecheck::new(pairs()).unwrap();
        engine.evaluate(&check, &repo).await.unwrap();
        assert_eq!(decision_proof::MATCH_CALLS.get(), 1);
        assert!(engine.evaluate(&check, &repo).await.is_err());
        assert!(engine.evaluate(&plan, &repo).await.is_err());
        assert_eq!(
            *repo.reads_requested.lock().unwrap(),
            [RuleVersionRead::Full, RuleVersionRead::Metadata]
        );
        drafts
    })
    .await;
    assert!(!UnifiedMutationCandidate::all_current_at(
        drafts.iter().map(|(r, c)| (r, c.as_ref())),
        100
    ));
}

#[tokio::test]
async fn ordered_signature_is_mandatory() {
    let repo = Repository::new(vec![evidence(&["ALLOW"])]);
    let plan = UnifiedMutationPlan::new(vec![mutation(88), mutation(91)]).unwrap();
    assert!(engine().evaluate(&plan, &repo).await.is_err());
}

#[tokio::test]
async fn pending_cannot_hide_a_later_audited_denial() {
    with_unified_request_scope(async {
        let deny = Repository::new(vec![evidence(&["DENY"]); 3]);
        let plan = UnifiedMutationPlan::new(vec![mutation(89), mutation(91)]).unwrap();
        let decision = engine().evaluate(&plan, &deny).await.err().unwrap();
        assert!(
            matches!(*decision, UnifiedPolicyDecision::Deny { audit_id, .. } if audit_id == id(91)),
            "{decision:?}"
        );
        assert_eq!(deny.audit_calls.load(Ordering::SeqCst), 1);
    })
    .await;
}

#[tokio::test]
async fn audit_unknown_stops_probes_and_partial_groups_cannot_finish() {
    let mut repo = Repository::new(vec![evidence(&["DENY"]); 4]);
    repo.fail_audit = true;
    let plan = UnifiedMutationPlan::new(vec![mutation(90), mutation(91)]).unwrap();
    let decision = engine().evaluate(&plan, &repo).await.err().unwrap();
    assert!(
        matches!(
            *decision,
            UnifiedPolicyDecision::WithheldDeny {
                cause: UnifiedPendingReason::AuditUnknown,
                intent: _
            }
        ),
        "{decision:?}"
    );
    assert!(engine().evaluate(&plan, &repo).await.is_err());
    assert_eq!(repo.audit_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn changed_head_invalidates_every_prior_candidate() {
    with_unified_request_scope(async {
        let first = evidence(&["ALLOW"]);
        let mut changed = first.clone();
        changed.publication_heads[0].commitment_hash[0] ^= 1;
        let repo = Repository::new(vec![first, changed]);
        let plan = UnifiedMutationPlan::new(vec![mutation(90), mutation(91)]).unwrap();
        let engine = engine();
        let drafts = engine.evaluate(&plan, &repo).await.unwrap();
        let pairs = || drafts.iter().map(|(r, c)| (r, c.as_ref()));
        let check = UnifiedGroupRecheck::new(pairs()).unwrap();
        assert_eq!(
            engine.evaluate(&check, &repo).await,
            Err(UnifiedPendingReason::Changed)
        );
        assert!(!UnifiedMutationCandidate::all_current_at(pairs(), 100));
    })
    .await;
}

#[tokio::test]
async fn distinct_actions_do_not_share_an_allow() {
    let mut other = mutation(91);
    other.action = "write".into();
    other.request_digest = [7; 32];
    let repo = Repository::new(vec![evidence(&["ALLOW"]); 2]);
    let plan = UnifiedMutationPlan::new(vec![mutation(90), other]).unwrap();
    decision_proof::MATCH_CALLS.set(0);
    assert!(engine().evaluate(&plan, &repo).await.is_err());
    assert_eq!(decision_proof::MATCH_CALLS.get(), 2);
}
