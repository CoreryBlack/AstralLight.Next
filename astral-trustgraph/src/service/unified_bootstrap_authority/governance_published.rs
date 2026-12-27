//! Stage an already committed batch's published fence notification.
//!
//! The caller owns the transaction and eventual COMMIT. This operation does
//! not publish to a broker, prove node application, or release any fence.

use astral_db::{
    unified_atomic_commit::observe_atomic_governance_metadata_in_transaction,
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
};
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, FenceScope, GovernanceBatch, SignedRuleDelta,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::UnifiedBootstrapSelfAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePublishedStageError {
    #[error("the original committed batch, plan or notice context conflicts")]
    Conflict,
    #[error("publication is incomplete or the staging result is unknown")]
    Unknown,
}

impl UnifiedBootstrapSelfAuthority {
    pub(in crate::service) fn recovered_publication(
        &self,
        incarnation: AuthorizationId,
        generation: u64,
        notice: &UnifiedGovernanceFenceNotice,
    ) -> bool {
        let p = notice.payload();
        self.recovered_publications.get().is_some_and(|recovered| {
            recovered.incarnation == incarnation
                && recovered.generation == generation
                && recovered.plans.contains(&(p.batch_id, p.batch_digest))
        })
    }

    /// Historical settlement only. No installation, new APPLIED or requirement
    /// that a superseded version still be the current head.
    pub(in crate::service) async fn verify_completed_notice(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        notice: &UnifiedGovernanceFenceNotice,
        incarnation: AuthorizationId,
        generation: u64,
    ) -> Result<(), FencePublishedStageError> {
        use FencePublishedStageError as Error;
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        let ledger =
            astral_db::unified_governance_fence::recover_published_fence_ledger_in_transaction(
                tx,
                &self.database,
                plan,
                request_digest,
                verifier,
                &governance,
                self.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        if !ledger.all_historically_applied()
            && !self.recovered_publication(incarnation, generation, notice)
        {
            return Err(Error::Unknown);
        }
        let context = notice.context().map_err(|_| Error::Conflict)?;
        let (prepare, _) = verify_notice_in_transaction(
            tx,
            plan,
            GovernanceFenceNoticePhase::Prepare,
            1,
            &context,
            ledger.created_at(),
            None,
        )
        .await?;
        let (published, _) = verify_notice_in_transaction(
            tx,
            plan,
            GovernanceFenceNoticePhase::Published,
            3,
            &context,
            ledger.published_at(),
            Some(governance.pinned_key()),
        )
        .await?;
        if notice != &prepare && notice != &published {
            return Err(Error::Conflict);
        }
        self.database
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(())
    }

    pub(super) async fn stage_published_notice(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        revision: u64,
        recorded_at: i64,
        now: i64,
        deltas: Vec<SignedRuleDelta>,
    ) -> Result<(), FencePublishedStageError> {
        use FencePublishedStageError as Error;
        let created_at: i64 = sqlx::query_scalar(
            "SELECT created_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if created_at <= 0 || recorded_at < created_at || now < recorded_at {
            return Err(Error::Conflict);
        }
        let context = recover_prepare_context_in_transaction(tx, plan, created_at).await?;
        let notice = UnifiedGovernanceFenceNotice::new(
            plan,
            GovernanceFenceNoticePhase::Published,
            3,
            &context,
            now,
        )
        .and_then(|notice| notice.with_rule_deltas(deltas))
        .map_err(|_| Error::Conflict)?;
        verify_deltas(
            plan,
            notice.payload().rule_deltas.as_slice(),
            self.signer.verifying_key().to_bytes(),
        )?;
        let wire = notice.encode().map_err(|_| Error::Conflict)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        let barrier = sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=? WHERE batch_id=? AND cluster_id=? AND batch_digest=? AND plan_digest=? AND barrier_state='PREPARING' AND transition_generation=1")
            .bind(now).bind(plan.batch_id().as_bytes().as_slice()).bind(plan.membership().cluster_id().as_bytes().as_slice())
            .bind(plan.batch_digest().as_slice()).bind(plan.digest().as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if barrier.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let cluster = sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count>0")
            .bind(plan.membership().cluster_id().as_bytes().as_slice()).bind(revision).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if cluster.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO unified_auth_gf_outbox (message_id,batch_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,3,'PUBLISHED',?,?,'PENDING',NULL,NULL,0,NULL,0,?)")
            .bind(notice.message_id().as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice())
            .bind(&wire).bind(wire_digest.as_slice()).bind(now).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        Ok(())
    }

    pub(super) async fn verify_atomic_governance_commit(
        &self,
        tx: &mut Transaction<'_, MySql>,
        batch: &GovernanceBatch,
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<i64, FencePublishedStageError> {
        self.verify_atomic_governance_batch(tx, batch.batch_id(), batch.digest(), governance)
            .await
            .map(|observation| observation.observed_at())
    }

    pub(super) async fn verify_atomic_governance_plan(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), FencePublishedStageError> {
        self.verify_atomic_governance_batch(tx, plan.batch_id(), plan.batch_digest(), governance)
            .await
            .map(|_| ())
    }

    pub(super) async fn verify_atomic_governance_batch(
        &self,
        tx: &mut Transaction<'_, MySql>,
        batch_id: AuthorizationId,
        batch_digest: &[u8; 32],
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<
        astral_db::unified_atomic_commit::AtomicGovernanceObservation,
        FencePublishedStageError,
    > {
        use FencePublishedStageError as Error;
        let observed = observe_atomic_governance_metadata_in_transaction(
            tx,
            &self.database,
            governance,
            batch_id,
            batch_digest,
            self.limits.max_bindings,
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if observed.plan().batch_id() != batch_id || observed.plan().batch_digest() != batch_digest
        {
            return Err(Error::Conflict);
        }
        Ok(observed)
    }
}

/// Recover metadata only from the canonical durable PREPARE wire and then
/// compare the complete reconstructed notice and digest under the same lock.
pub(super) async fn recover_prepare_context_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    created_at: i64,
) -> Result<SessionFenceContext, FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let row = sqlx::query("SELECT message_id,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1 FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).map_err(|_| Error::Unknown)?;
    let context = notice.context().map_err(|_| Error::Unknown)?;
    verify_notice_row(
        row,
        plan,
        GovernanceFenceNoticePhase::Prepare,
        1,
        &context,
        created_at,
        None,
    )?;
    Ok(context)
}

fn verify_deltas(
    plan: &FencePlan,
    deltas: &[SignedRuleDelta],
    key: [u8; 32],
) -> Result<(), FencePublishedStageError> {
    use std::collections::BTreeSet;
    use FencePublishedStageError::Conflict;
    let mut required: BTreeSet<_> = plan
        .scopes()
        .items()
        .iter()
        .filter_map(|scope| match scope {
            FenceScope::SharedRuleSet { rule_set } => Some(*rule_set),
            _ => None,
        })
        .collect();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| Conflict)?;
    for signed in deltas {
        if !required.remove(&signed.patch.rule_set) {
            return Err(Conflict);
        }
        let digest = signed
            .patch
            .signing_digest(
                plan.membership().database_fingerprint(),
                plan.batch_id(),
                plan.batch_digest(),
            )
            .map_err(|_| Conflict)?;
        let signature =
            ed25519_dalek::Signature::from_slice(&signed.signature).map_err(|_| Conflict)?;
        key.verify_strict(&digest, &signature)
            .map_err(|_| Conflict)?;
    }
    if !required.is_empty() {
        return Err(Conflict);
    }
    Ok(())
}

pub(super) async fn verify_notice_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    phase: GovernanceFenceNoticePhase,
    generation: u64,
    context: &SessionFenceContext,
    at: i64,
    published_key: Option<[u8; 32]>,
) -> Result<(UnifiedGovernanceFenceNotice, [u8; 32]), FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let stored = sqlx::query("SELECT message_id,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8388609) AS wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(generation).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    verify_notice_row(stored, plan, phase, generation, context, at, published_key)
}

fn verify_notice_row(
    stored: sqlx::mysql::MySqlRow,
    plan: &FencePlan,
    phase: GovernanceFenceNoticePhase,
    generation: u64,
    context: &SessionFenceContext,
    at: i64,
    published_key: Option<[u8; 32]>,
) -> Result<(UnifiedGovernanceFenceNotice, [u8; 32]), FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let kind = match phase {
        GovernanceFenceNoticePhase::Prepare if generation == 1 => "PREPARE",
        GovernanceFenceNoticePhase::Published if generation == 3 => "PUBLISHED",
        _ => return Err(Error::Conflict),
    };
    let expected = UnifiedGovernanceFenceNotice::new(plan, phase, generation, context, at)
        .map_err(|_| Error::Conflict)?;
    let id: Vec<u8> = stored.try_get("message_id").map_err(|_| Error::Unknown)?;
    let actual_kind: String = stored.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = stored.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = stored.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let expected = if phase == GovernanceFenceNoticePhase::Published {
        let deltas = UnifiedGovernanceFenceNotice::decode(&wire)
            .map_err(|_| Error::Conflict)?
            .into_rule_deltas();
        verify_deltas(plan, &deltas, published_key.ok_or(Error::Conflict)?)?;
        expected
            .with_rule_deltas(deltas)
            .map_err(|_| Error::Conflict)?
    } else {
        expected
    };
    let expected_wire = expected.encode().map_err(|_| Error::Conflict)?;
    let expected_digest: [u8; 32] = Sha256::digest(&expected_wire).into();
    if id.as_slice() != expected.message_id().as_bytes()
        || actual_kind != kind
        || wire != expected_wire
        || digest.as_slice() != expected_digest.as_slice()
    {
        return Err(Error::Conflict);
    }
    Ok((expected, expected_digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::{
        FenceMember, FenceMembership, FenceScopes, RuleDelta,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::num::NonZeroU64;

    #[test]
    fn signed_changes_are_bound_to_the_exact_batch_scope_and_body() {
        let id = |v| AuthorizationId::from_bytes([v; 16]);
        let membership = FenceMembership::prepare(
            id(1),
            [2; 32],
            NonZeroU64::MIN,
            [FenceMember::new(id(3), id(3), [4; 32]).unwrap()],
        )
        .unwrap();
        let scopes = FenceScopes::recover([FenceScope::SharedRuleSet { rule_set: id(5) }]).unwrap();
        let plan = FencePlan::recover(id(6), [7; 32], membership.clone(), scopes.clone()).unwrap();
        use astral_types::unified_authorization::{Rule, RuleEffect, RuleSetContent};
        let mut rules: Vec<_> = (0..4096)
            .map(|i| Rule {
                rule_id: format!("entry-{i}"),
                resource: "invoice".into(),
                action: "read".into(),
                effect: RuleEffect::Allow,
                validity: None,
                owner_scope: Default::default(),
                tenant_scope: Default::default(),
            })
            .collect();
        let before = RuleSetContent::from_rules(rules.clone()).unwrap();
        rules[42].effect = RuleEffect::Deny;
        rules.swap_remove(23);
        rules.reverse();
        let after = RuleSetContent::from_rules(rules).unwrap();
        let (upserts, removed) = RuleDelta::difference(&before, &after);
        assert_eq!(upserts.len(), 1);
        assert_eq!(upserts[0].rule_id, "entry-42");
        assert_eq!(removed, ["entry-23"]);
        let patch = RuleDelta {
            tenant: id(8),
            rule_set: id(5),
            revision: 2,
            before_generation: 1,
            generation: 2,
            commitment: [9; 32],
            upserts,
            removed,
        };
        let signer = SigningKey::from_bytes(&[11; 32]);
        let key = signer.verifying_key().to_bytes();
        let digest = patch
            .signing_digest(
                plan.membership().database_fingerprint(),
                plan.batch_id(),
                plan.batch_digest(),
            )
            .unwrap();
        let delta = SignedRuleDelta {
            patch,
            signature: signer.sign(&digest).to_bytes().to_vec(),
        };
        let context = SessionFenceContext::new("local".into(), "delta-test".into()).unwrap();
        let wire = UnifiedGovernanceFenceNotice::new(
            &plan,
            GovernanceFenceNoticePhase::Published,
            3,
            &context,
            1_700_000_000,
        )
        .unwrap()
        .with_rule_deltas(vec![delta])
        .unwrap()
        .encode()
        .unwrap();
        assert!(wire.len() < 4096);
        let [mut delta]: [SignedRuleDelta; 1] = UnifiedGovernanceFenceNotice::decode(&wire)
            .unwrap()
            .into_rule_deltas()
            .try_into()
            .unwrap();
        verify_deltas(&plan, std::slice::from_ref(&delta), key).unwrap();
        assert!(verify_deltas(&plan, &[], key).is_err());
        assert!(verify_deltas(&plan, &[delta.clone(), delta.clone()], key).is_err());
        let other = FencePlan::recover(id(10), [7; 32], membership, scopes).unwrap();
        assert!(verify_deltas(&other, std::slice::from_ref(&delta), key).is_err());
        delta.patch.removed.clear();
        assert!(verify_deltas(&plan, &[delta], key).is_err());
    }
}
