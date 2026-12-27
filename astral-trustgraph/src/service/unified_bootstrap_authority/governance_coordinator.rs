//! Execute the authorized PREPARE transaction exactly once and reconcile it.
//!
//! This is only the first phase of distributed governance. It does not send a
//! broker message, wait for remote nodes, commit the source mutation, release
//! fences or establish topology/writer completeness.

use super::{
    governance_commit::{preflight_error, session_error},
    FencePrepareError, FencePrepareReceipt, TrustedUnifiedGovernanceRequest,
    UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
};
use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::unified_session_candidate::lock_access_session_candidate;
use astral_db::UnifiedConnection;
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::FencePlan;
use std::time::Instant;

impl UnifiedBootstrapSelfAuthority {
    /// Authenticate/authorize the exact request under its actor/source locks,
    /// stage its stable PREPARE operation and outbox in that transaction,
    /// then perform independent read-only reconciliation after COMMIT.
    ///
    /// On UNKNOWN or cancellation the caller must retain the original plan,
    /// request and context and reconcile; it must not automatically replay.
    /// This method does not imply that any node has received the notice.
    pub async fn prepare_distributed_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
    ) -> Result<FencePrepareReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || Instant::now() >= trusted.gateway_deadline
            || self.local_request_fence.is_none()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(plan.membership()))
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(self.limits.timeout)
            .ok_or(Error::Unknown)?
            .min(trusted.gateway_deadline);
        let result = tokio::time::timeout_at(
            deadline.into(),
            self.prepare_distributed_governance_inner(trusted, plan, context),
        )
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_prepare_coordinator_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_prepare_coordinator_total", "outcome" => match &result {
            Ok(_) => "reconciled", Err(Error::Denied(_)) => "denied", Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    async fn prepare_distributed_governance_inner(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
    ) -> Result<FencePrepareReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        // Reserve the predecessor and drain before creating any SQL
        // publication work. A failed TRY can then end its temporary
        // barrier without a second, independently live SQL admission.
        if let Some(stage) = self.replica_stage.get() {
            if stage.local_set(trusted) {
                if stage
                    .control
                    .admitted()
                    .map_err(|_| Error::Unknown)?
                    .receipt(trusted.request().batch().batch_id())
                    .is_none()
                {
                    stage.nominate_set(self, trusted, plan).await?;
                }
            } else {
                self.prepare_pass(trusted, plan, context, true).await?;
            }
        } else if trusted
            .request()
            .edit()
            .is_some_and(|e| e.supersedes.is_some() || e.resolution.is_some())
        {
            return Err(Error::Conflict);
        }
        self.prepare_pass(trusted, plan, context, false)
            .await?
            .ok_or(Error::Unknown)
    }

    async fn prepare_pass(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
        nominate: bool,
    ) -> Result<Option<FencePrepareReceipt>, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        governance_phase!("pool_acquire");
        let mut connection = UnifiedConnection::acquire(&self.pool)
            .await
            .map_err(|_| Error::Unknown)?;
        governance_phase!("begin");
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let staged = async {
            governance_phase!("session");
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                trusted.request().gateway(),
                trusted.request().gateway().context().issued_at_ms / 1_000,
                self.limits.timeout,
            )
            .await
            .map_err(session_error)?;
            governance_phase!("actor");
            let mut actor = session
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(session_error)?;
            governance_phase!("scope");
            let mut scope = actor
                .lock_governance_scope(&self.database, trusted.request(), self.limits.timeout)
                .await
                .map_err(|_| Error::Unknown)?;
            let local = self.local_request_fence.as_deref().ok_or(Error::Unknown)?;
            let (engine, owned) = if !nominate && self.replica_stage.get().is_some() {
                let permit = local
                    .evaluation_permit_for_plan(plan)
                    .map_err(|_| Error::Unknown)?;
                let drain = local
                    .drain_evidence_for_permit(&permit, plan)
                    .map_err(|_| Error::Unknown)?;
                let engine = self
                    .governance_engine_for_permit(&mut scope, trusted, &permit)
                    .map_err(|_| Error::Unknown)?;
                (engine, Some((permit, drain)))
            } else {
                (self.policy_engine().map_err(|_| Error::Unknown)?, None)
            };
            governance_phase!("preflight");
            let preflight = self
                .preflight_governance_with_engine(&mut scope, trusted, &engine)
                .await
                .map_err(preflight_error)?;
            governance_phase!("admission");
            let admission = self
                .sign_governance_admission_with_engine(&mut scope, trusted, &preflight, &engine)
                .await
                .map_err(preflight_error)?;
            if !nominate {
                governance_phase!("stage_prepare");
                self.stage_governance_fence_prepare(&mut scope, trusted, plan, &admission, context)
                    .await
                    .map_err(|error| match error {
                        FencePrepareError::Conflict => Error::Conflict,
                        FencePrepareError::Unknown => Error::Unknown,
                    })?;
            }
            governance_phase!("clock_recheck");
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(|_| Error::Unknown)?;
            if now < admission.material.issued_at
                || now >= admission.material.valid_until
                || Instant::now() >= trusted.gateway_deadline
            {
                return Err(Error::Conflict);
            }
            Ok::<_, Error>((preflight, now, admission.material.decisions_digest, owned))
        }
        .await;
        let (preflight, now, observation, owned) = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                connection.release();
                return Err(error);
            }
        };
        let fence = self.local_request_fence.as_deref().ok_or(Error::Unknown)?;
        let current = match &owned {
            Some((permit, drain)) => policy_engine::UnifiedMutationCandidate::frozen_write_current(
                preflight.retained_actions(),
                fence,
                drain,
                plan,
                permit,
                Some(now),
            ),
            None => policy_engine::UnifiedMutationCandidate::prepare_notice_current(
                preflight.retained_actions(),
                fence,
                now,
            ),
        };
        if Instant::now() >= trusted.gateway_deadline || !current {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            connection.release();
            return Err(Error::Unknown);
        }
        // The same exact authorization is required at nomination and
        // again under the materializer's transaction locks.
        if let Some(stage) = self.replica_stage.get() {
            use astral_generation::{Change, Intent};
            use astral_types::unified_authorization::GovernanceAction;
            let local =
                policy_engine::unified_request_fence::LocalGovernanceFencePlan::from_fence_plan(
                    plan,
                )
                .map_err(|_| Error::Conflict)?;
            let batch = trusted.request().batch();
            if !nominate {
                let b = stage.control.admitted().map_err(|_| Error::Unknown)?;
                if b.receipt(batch.batch_id()).is_none_or(|r| {
                    r.digest != *batch.digest()
                        || r.submission.as_ref().map(|sub| sub.request)
                            != trusted
                                .request()
                                .edit()
                                .map(|_| trusted.request().gateway().context().body_digest)
                }) || b.plan(batch.batch_id()).is_none_or(|p| {
                    p.kind != Change::Governance
                        || p.actor != batch.actor().user_id
                        || b.material(p.id) != Some(trusted.material.as_slice())
                }) {
                    return Err(Error::Conflict);
                }
                stage
                    .control
                    .check_write(batch.batch_id())
                    .map_err(|_| Error::Unknown)?;
            } else {
                // Installing or confirming a binding can introduce DENY.
                // Do not discard its restriction on timeout or cancellation.
                let restriction = batch.changes().iter().any(|change| {
                    !matches!(
                        &change.draft().action,
                        GovernanceAction::SetUserCardState { enable: true, .. }
                    )
                });
                let observations = preflight.local_observations().ok_or(Error::Unknown)?;
                let spec = Intent {
                    id: batch.batch_id(),
                    digest: *batch.digest(),
                    actor: batch.actor().user_id,
                    kind: Change::Governance,
                    scopes: local.scopes().to_vec(),
                    observations,
                    material: trusted.material.clone(),
                    restriction,
                    deadline: trusted.gateway_deadline,
                    valid_until: preflight.valid_until().ok_or(Error::Unknown)?,
                };
                let edit = proposal_edit(stage, trusted, preflight.retained_actions())?;
                let start = Instant::now();
                let budget = preflight
                    .retained_actions()
                    .map(|(_, action)| action.remaining())
                    .collect::<Option<Vec<_>>>()
                    .and_then(|items| items.into_iter().min())
                    .ok_or(Error::Unknown)?;
                let deadline = trusted
                    .gateway_deadline
                    .min(start.checked_add(budget).ok_or(Error::Unknown)?);
                let spec = Intent { deadline, ..spec };
                let registration = match edit {
                    Some(edit) => stage.control.restrict_edit(spec, edit),
                    None => stage.control.restrict(spec),
                }
                .map_err(edit_error)?;
                drop(preflight);
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                connection.release();
                registration.replicate().await.map_err(edit_error)?;
                stage
                    .control
                    .decide(batch.batch_id(), deadline, || {
                        (Instant::now() < deadline).then_some(observation)
                    })
                    .await
                    .map_err(edit_error)?;
                return Ok(None);
            }
        }
        drop(preflight);
        // COMMIT is issued once. Even an error can mean it reached the writer;
        // independently read the exact durable state before reporting success.
        governance_phase!("db_commit");
        let committed = tx.commit().await;
        if committed.is_ok() {
            connection.release();
        } else {
            drop(connection);
        }
        governance_phase!("reconcile_prepare");
        let receipt = self
            .reconcile_governance_fence_prepare(trusted, plan, context)
            .await
            .map_err(|_| Error::Unknown)?;
        governance_phase!("return_prepare");
        if committed.is_err() {
            metrics::counter!(
                "astral_unified_governance_prepare_commit_ambiguous_reconciled_total"
            )
            .increment(1);
        }
        Ok(Some(receipt))
    }
}
pub(super) fn edit_error(err: astral_generation::Error) -> UnifiedGovernanceCommitError {
    match err {
        astral_generation::Error::Conflict | astral_generation::Error::Invalid => {
            UnifiedGovernanceCommitError::Conflict
        }
        _ => UnifiedGovernanceCommitError::Unknown,
    }
}

pub(super) fn proposal_edit<'a>(
    stage: &super::replica_reads::Stage,
    trusted: &TrustedUnifiedGovernanceRequest,
    actions: impl Iterator<
        Item = (
            &'a policy_engine::UnifiedPolicyRequest,
            &'a policy_engine::UnifiedMutationCandidate,
        ),
    >,
) -> Result<Option<astral_generation::Edit>, UnifiedGovernanceCommitError> {
    use UnifiedGovernanceCommitError as Error;
    let batch = trusted.request().batch();
    let edit = if let Some(edit) = trusted.request().edit() {
        use astral_generation::{Edit, Object, Resolution, Scope};
        let context = trusted.request().gateway().context();
        let edit = Edit {
            object: Object::scope(Scope::GlobalRuleSet {
                rule_set: edit.rule_set,
            }),
            tenant: batch.target_tenant_id(),
            source_hash: batch
                .changes()
                .first()
                .and_then(|one| one.draft().expected_rule_set.as_ref())
                .ok_or(Error::Conflict)?
                .current_hash,
            unchanged_editor_rules: stage.proves_editor_rules_unchanged(trusted, actions),
            scope: edit.scope,
            base: edit.base,
            chosen: edit.chosen,
            supersedes: edit.supersedes,
            request: context.body_digest,
            action_at: context.issued_at_ms / 1000,
            resolution: edit.resolution.as_ref().map(|r| Resolution {
                epoch: r.epoch,
                candidates: r.candidates,
                release: r.release.clone(),
            }),
        };
        Some(edit)
    } else {
        None
    };

    Ok(edit)
}
