//! Stage an already committed batch's published fence notification.
//!
//! The caller owns the transaction and eventual COMMIT. This operation does
//! not publish to a broker, prove node application, or release any fence.

use astral_db::{
    unified_atomic_commit::observe_atomic_governance_in_transaction,
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
};
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan, GovernanceBatch};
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
    pub(super) async fn stage_published_notice(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        revision: u64,
        recorded_at: i64,
        now: i64,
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
        .map_err(|_| Error::Conflict)?;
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
    ) -> Result<(), FencePublishedStageError> {
        self.verify_atomic_governance_batch(tx, batch.batch_id(), batch.digest(), governance)
            .await
    }

    pub(super) async fn verify_atomic_governance_plan(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), FencePublishedStageError> {
        self.verify_atomic_governance_batch(tx, plan.batch_id(), plan.batch_digest(), governance)
            .await
    }

    async fn verify_atomic_governance_batch(
        &self,
        tx: &mut Transaction<'_, MySql>,
        batch_id: AuthorizationId,
        batch_digest: &[u8; 32],
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), FencePublishedStageError> {
        use FencePublishedStageError as Error;
        let observed = observe_atomic_governance_in_transaction(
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
        Ok(())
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
    let row = sqlx::query("SELECT LEFT(wire_bytes,8193) AS wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1 FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).map_err(|_| Error::Unknown)?;
    let context = notice.context().map_err(|_| Error::Unknown)?;
    verify_notice_in_transaction(
        tx,
        plan,
        GovernanceFenceNoticePhase::Prepare,
        1,
        &context,
        created_at,
    )
    .await?;
    Ok(context)
}

pub(super) async fn verify_notice_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    phase: GovernanceFenceNoticePhase,
    generation: u64,
    context: &SessionFenceContext,
    at: i64,
) -> Result<UnifiedGovernanceFenceNotice, FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let kind = match phase {
        GovernanceFenceNoticePhase::Prepare if generation == 1 => "PREPARE",
        GovernanceFenceNoticePhase::Published if generation == 3 => "PUBLISHED",
        _ => return Err(Error::Conflict),
    };
    let expected = UnifiedGovernanceFenceNotice::new(plan, phase, generation, context, at)
        .map_err(|_| Error::Conflict)?;
    let expected_wire = expected.encode().map_err(|_| Error::Conflict)?;
    let expected_digest: [u8; 32] = Sha256::digest(&expected_wire).into();
    let stored = sqlx::query("SELECT message_id,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(generation).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let id: Vec<u8> = stored.try_get("message_id").map_err(|_| Error::Unknown)?;
    let actual_kind: String = stored.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = stored.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = stored.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    if id.as_slice() != expected.message_id().as_bytes()
        || actual_kind != kind
        || wire != expected_wire
        || digest.as_slice() != expected_digest.as_slice()
    {
        return Err(Error::Conflict);
    }
    Ok(expected)
}
