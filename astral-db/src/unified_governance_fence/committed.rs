//! Reconcile a committed barrier and signed ledger in the same writer snapshot.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FencePlan, FenceScopes, GovernanceBatch,
    SignedFenceAck,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    fenced_ack::{verify_committed_plan_under_membership, verify_published_plan_under_membership},
    lock_fence_membership_in_transaction,
    preparing_history::MAX_HISTORY,
    GovernanceFenceVerifier, GovernanceFenceVerifiers,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_reconcile::{
        reconcile_signed_governance_in_transaction, recover_signed_governance_in_transaction,
        RecoveredSignedGovernanceLedger, SignedGovernanceLedgerReceipt,
    },
    UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CommittedFenceReconcileError {
    #[error("invalid fenced commit reconciliation request")]
    Invalid,
    #[error("the fenced commit outcome is unavailable or conflicts")]
    Unknown,
}

/// A historical observation, never permission to release a fence or serve.
pub struct CommittedFenceReceipt {
    ledger: SignedGovernanceLedgerReceipt,
    created_at: i64,
    published_at: Option<i64>,
    all_applied: bool,
    plan_digest: [u8; 32],
}

/// Historical COMMITTED ledger recovered from the signed durable facts.
/// It does not grant publication, readiness or service admission.
pub struct RecoveredCommittedFenceLedger {
    ledger: RecoveredSignedGovernanceLedger,
    plan_digest: [u8; 32],
    created_at: i64,
    updated_at: i64,
    all_applied: bool,
}
impl RecoveredCommittedFenceLedger {
    pub fn ledger(&self) -> &RecoveredSignedGovernanceLedger {
        &self.ledger
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }

    /// Recover the exact source scopes committed by this signed ledger. The
    /// current head for each scope must still be checked independently.
    pub async fn signed_scopes_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        verifier: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<
        Vec<astral_types::unified_authorization::PublicationScope>,
        CommittedFenceReconcileError,
    > {
        use crate::unified_atomic_commit::{reconstruct_scope_batch, verify_scope_signatures};
        let (batch, signatures) = reconstruct_scope_batch(tx, self.ledger.capture())
            .await
            .map_err(|_| CommittedFenceReconcileError::Unknown)?;
        verify_scope_signatures(verifier, &signatures)
            .map_err(|_| CommittedFenceReconcileError::Unknown)?;
        Ok(batch
            .scopes()
            .iter()
            .map(|item| item.change().scope)
            .collect())
    }
}

/// Signed PUBLISHED barrier and historical ledger recovered without the
/// original request body. This is neither node readiness nor publication proof.
pub struct RecoveredPublishedFenceLedger {
    ledger: RecoveredSignedGovernanceLedger,
    plan_digest: [u8; 32],
    created_at: i64,
    published_at: i64,
    all_applied: bool,
}
impl RecoveredPublishedFenceLedger {
    /// Historical signatures only. Current membership, content and the
    /// replacement process's own recovery proof are separate requirements.
    pub fn all_historically_applied(&self) -> bool {
        self.all_applied
    }

    /// Recover signed scope changes for this ledger, including superseded
    /// versions. The caller must still verify each anchored chain to its head.
    pub async fn signed_scopes_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        verifier: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<
        Vec<astral_types::unified_authorization::PublicationScope>,
        CommittedFenceReconcileError,
    > {
        use crate::unified_atomic_commit::{reconstruct_scope_batch, verify_scope_signatures};
        let (batch, signatures) = reconstruct_scope_batch(tx, self.ledger.capture())
            .await
            .map_err(|_| CommittedFenceReconcileError::Unknown)?;
        verify_scope_signatures(verifier, &signatures)
            .map_err(|_| CommittedFenceReconcileError::Unknown)?;
        Ok(batch
            .scopes()
            .iter()
            .map(|item| item.change().scope)
            .collect())
    }

    pub fn ledger(&self) -> &RecoveredSignedGovernanceLedger {
        &self.ledger
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub fn published_at(&self) -> i64 {
        self.published_at
    }
}

/// Reverify the signed published plan and historical node acknowledgements,
/// then reconstruct the committed signed ledger and derive its exact scopes.
/// This never proves node liveness, publication chain contents or release.
pub async fn recover_published_fence_ledger_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<RecoveredPublishedFenceLedger, CommittedFenceReconcileError> {
    let recovered = recover_fence_ledger_in_transaction(
        tx,
        authority,
        plan,
        request_digest,
        GovernanceFenceVerifiers::new(verifier, governance),
        timeout,
        true,
    )
    .await?;
    Ok(RecoveredPublishedFenceLedger {
        ledger: recovered.ledger,
        plan_digest: recovered.plan_digest,
        created_at: recovered.created_at,
        published_at: recovered.updated_at,
        all_applied: recovered.all_applied,
    })
}

/// Recover the COMMITTED phase without the original HTTP body. The caller
/// retains the transaction and independently verifies publication and notice.
pub async fn recover_committed_fence_ledger_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<RecoveredCommittedFenceLedger, CommittedFenceReconcileError> {
    recover_fence_ledger_in_transaction(
        tx,
        authority,
        plan,
        request_digest,
        GovernanceFenceVerifiers::new(verifier, governance),
        timeout,
        false,
    )
    .await
}

async fn recover_fence_ledger_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
    published: bool,
) -> Result<RecoveredCommittedFenceLedger, CommittedFenceReconcileError> {
    use CommittedFenceReconcileError as Error;
    let GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    if timeout.is_zero() || timeout > Duration::from_secs(30) || request_digest == &[0; 32] {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
    tokio::time::timeout(timeout, async {
        let mut membership =
            lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
                .await
                .map_err(|_| Error::Unknown)?;
        if membership.active_barriers() == 0 {
            return Err(Error::Unknown);
        }
        if published {
            verify_published_plan_under_membership(
                &mut membership,
                plan,
                request_digest,
                verifier,
                governance,
            )
            .await
        } else {
            verify_committed_plan_under_membership(
                &mut membership,
                plan,
                request_digest,
                verifier,
                governance,
            )
            .await
        }
        .map_err(|_| Error::Unknown)?;
        let tx = membership.transaction();
        let row = sqlx::query(
            "SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
        let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
        let ledger = recover_signed_governance_in_transaction(
            tx,
            authority,
            governance,
            plan.batch_id(),
            plan.batch_digest(),
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let committed_at = ledger.capture().header.committed_at;
        let scopes =
            FenceScopes::from_events(ledger.capture().items.iter().map(|item| &item.event))
                .map_err(|_| Error::Unknown)?;
        if &scopes != plan.scopes()
            || created_at <= 0
            || committed_at < created_at
            || updated_at < committed_at
        {
            return Err(Error::Unknown);
        }
        let all_applied = verify_fenced_history(
            tx,
            authority,
            plan,
            verifier,
            BarrierTimes {
                created_at,
                committed_at,
                published_at: published.then_some(updated_at),
            },
            deadline,
        )
        .await?;
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < updated_at {
            return Err(Error::Unknown);
        }
        Ok(RecoveredCommittedFenceLedger {
            ledger,
            plan_digest: *plan.digest(),
            created_at,
            updated_at,
            all_applied,
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}
impl CommittedFenceReceipt {
    /// Historical participant proofs cannot authorize a live node release.
    pub fn all_historically_applied(&self) -> bool {
        self.all_applied
    }

    pub fn publication_times(&self) -> Option<(i64, i64)> {
        self.published_at.map(|at| (self.created_at, at))
    }

    pub async fn signed_scopes_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authority: &UnifiedDatabaseAuthority,
        verifier: &UnifiedGovernanceAdmissionVerifier,
        timeout: Duration,
    ) -> Result<
        Vec<astral_types::unified_authorization::PublicationScope>,
        CommittedFenceReconcileError,
    > {
        let ledger = self.ledger.ledger();
        let (batch, committed_at) =
            crate::unified_atomic_commit::recover_atomic_plan_in_transaction(
                tx,
                authority,
                verifier,
                ledger.batch_id(),
                ledger.batch_digest(),
                timeout,
            )
            .await
            .map_err(|_| CommittedFenceReconcileError::Unknown)?;
        if committed_at != ledger.committed_at() {
            return Err(CommittedFenceReconcileError::Unknown);
        }
        Ok(batch
            .scopes()
            .iter()
            .map(|item| item.change().scope)
            .collect())
    }

    pub fn ledger(&self) -> &SignedGovernanceLedgerReceipt {
        &self.ledger
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
}

/// Caller owns the transaction, its timeout and cleanup. Read failures or
/// absent/advanced rows remain UNKNOWN; no mutation or retry is performed.
/// Current node readiness is deliberately not inferred from historical ACKs.
pub async fn reconcile_committed_fence_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    batch: &GovernanceBatch,
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<CommittedFenceReceipt, CommittedFenceReconcileError> {
    reconcile_in_state(
        tx,
        authority,
        plan,
        request_digest,
        batch,
        checks,
        PhaseRead {
            timeout,
            published: false,
        },
    )
    .await
}

/// Verify the same historical ledger and acknowledgements under a PUBLISHED
/// barrier. This does not itself verify publication events or outbox bytes.
pub async fn reconcile_published_fence_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    batch: &GovernanceBatch,
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<CommittedFenceReceipt, CommittedFenceReconcileError> {
    reconcile_in_state(
        tx,
        authority,
        plan,
        request_digest,
        batch,
        checks,
        PhaseRead {
            timeout,
            published: true,
        },
    )
    .await
}

struct PhaseRead {
    timeout: Duration,
    published: bool,
}

async fn reconcile_in_state(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    batch: &GovernanceBatch,
    checks: GovernanceFenceVerifiers<'_>,
    phase: PhaseRead,
) -> Result<CommittedFenceReceipt, CommittedFenceReconcileError> {
    use CommittedFenceReconcileError as Error;
    let GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    let PhaseRead { timeout, published } = phase;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Invalid)?
            != *plan
        || request_digest == &[0; 32]
    {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
    tokio::time::timeout(timeout, async {
        let mut membership =
            lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
                .await
                .map_err(|_| Error::Unknown)?;
        if membership.active_barriers() == 0 {
            return Err(Error::Unknown);
        }
        if published {
            verify_published_plan_under_membership(
                &mut membership,
                plan,
                request_digest,
                verifier,
                governance,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        } else {
            verify_committed_plan_under_membership(
                &mut membership,
                plan,
                request_digest,
                verifier,
                governance,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        }
        let tx = membership.transaction();
        let barrier = sqlx::query(
            "SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        let created_at: i64 = barrier.try_get("created_at").map_err(|_| Error::Unknown)?;
        let updated_at: i64 = barrier.try_get("updated_at").map_err(|_| Error::Unknown)?;
        let ledger =
            reconcile_signed_governance_in_transaction(tx, authority, governance, batch, timeout)
                .await
                .map_err(|_| Error::Unknown)?;
        let committed_at = ledger.ledger().committed_at();
        if created_at <= 0 || committed_at < created_at || updated_at < committed_at {
            return Err(Error::Unknown);
        }
        let all_applied = verify_fenced_history(
            tx,
            authority,
            plan,
            verifier,
            BarrierTimes {
                created_at,
                committed_at,
                published_at: published.then_some(updated_at),
            },
            deadline,
        )
        .await?;
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < updated_at {
            return Err(Error::Unknown);
        }
        Ok(CommittedFenceReceipt {
            ledger,
            created_at,
            published_at: published.then_some(updated_at),
            all_applied,
            plan_digest: *plan.digest(),
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}

struct BarrierTimes {
    created_at: i64,
    committed_at: i64,
    published_at: Option<i64>,
}

/// Verify historical drain acknowledgements; current service eligibility is
/// intentionally a separate concern. The caller retains all writer locks.
async fn verify_fenced_history(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    times: BarrierTimes,
    deadline: Instant,
) -> Result<bool, CommittedFenceReconcileError> {
    use CommittedFenceReconcileError as Error;
    let BarrierTimes {
        created_at,
        committed_at,
        published_at,
    } = times;
    let rows = sqlx::query("SELECT p.node_id,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,CAST(p.participant_state AS CHAR) AS participant_state,p.row_generation,p.updated_at FROM unified_auth_gf_participant p WHERE p.batch_id=? ORDER BY p.node_id LIMIT ? FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind((plan.membership().members().len()+1) as u64)
            .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if rows.len() != plan.membership().members().len() {
        return Err(Error::Unknown);
    }
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut all_applied = published_at.is_some();
    for (row, member) in rows.into_iter().zip(plan.membership().members()) {
        let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
        let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
        let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
        let evidence: Vec<u8> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
        let signature: Vec<u8> = row
            .try_get("fenced_signature")
            .map_err(|_| Error::Unknown)?;
        let applied_evidence: Option<Vec<u8>> = row
            .try_get("applied_evidence")
            .map_err(|_| Error::Unknown)?;
        let applied_signature: Option<Vec<u8>> = row
            .try_get("applied_signature")
            .map_err(|_| Error::Unknown)?;
        let state: String = row
            .try_get("participant_state")
            .map_err(|_| Error::Unknown)?;
        let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
        let participant_updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
        if node.as_slice() != member.node_id().as_bytes()
            || !(state == "FENCED" || (published_at.is_some() && state == "APPLIED"))
            || row_generation < 2
            || row_generation == u64::MAX
            || participant_updated > now
            || Instant::now() >= deadline
        {
            return Err(Error::Unknown);
        }
        // PREPARING permits 4096 FENCED records; PUBLISHED may add one APPLIED.
        let history = sqlx::query("SELECT incarnation_id,node_generation,evidence_digest,signature,recorded_at,CAST(ack_phase AS CHAR) AS ack_phase FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? ORDER BY node_generation,CASE WHEN ack_phase='FENCED' THEN 0 ELSE 1 END LIMIT 4098 FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
            .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if history.is_empty()
            || history.len() > MAX_HISTORY + 1
            || row_generation != history.len() as u64 + 1
        {
            return Err(Error::Unknown);
        }
        let mut previous_generation = 0u64;
        let mut previous_incarnation: Option<Vec<u8>> = None;
        let mut previous_time = created_at;
        let mut found_current = false;
        let mut found_applied = false;
        let mut fenced_count = 0usize;
        for item in history {
            if Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            let inc: Vec<u8> = item.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
            let ack_generation: u64 = item
                .try_get("node_generation")
                .map_err(|_| Error::Unknown)?;
            let ack_evidence: Vec<u8> = item
                .try_get("evidence_digest")
                .map_err(|_| Error::Unknown)?;
            let ack_signature: Vec<u8> = item.try_get("signature").map_err(|_| Error::Unknown)?;
            let ack_at: i64 = item.try_get("recorded_at").map_err(|_| Error::Unknown)?;
            let phase: String = item.try_get("ack_phase").map_err(|_| Error::Unknown)?;
            let ack_phase = match phase.as_str() {
                "FENCED"
                    if !found_applied
                        && ack_generation > previous_generation
                        && previous_incarnation.as_ref() != Some(&inc)
                        && ack_at >= previous_time
                        && ack_at <= committed_at =>
                {
                    fenced_count += 1;
                    if fenced_count > MAX_HISTORY {
                        return Err(Error::Unknown);
                    }
                    if ack_generation == generation {
                        if inc != incarnation
                            || ack_evidence != evidence
                            || ack_signature != signature
                        {
                            return Err(Error::Unknown);
                        }
                        found_current = true;
                    } else if found_current || ack_generation > generation {
                        return Err(Error::Unknown);
                    }
                    previous_generation = ack_generation;
                    previous_incarnation = Some(inc.clone());
                    previous_time = ack_at;
                    FenceAckPhase::Fenced
                }
                "APPLIED"
                    if published_at.is_some()
                        && state == "APPLIED"
                        && found_current
                        && !found_applied
                        && ack_generation == generation
                        && inc == incarnation
                        && applied_evidence.as_ref() == Some(&ack_evidence)
                        && applied_signature.as_ref() == Some(&ack_signature)
                        && ack_at >= previous_time
                        && ack_at >= published_at.unwrap_or(i64::MAX) =>
                {
                    found_applied = true;
                    previous_time = ack_at;
                    FenceAckPhase::Applied
                }
                _ => return Err(Error::Unknown),
            };
            let signed = SignedFenceAck {
                material: FenceAckMaterial {
                    cluster_id: plan.membership().cluster_id(),
                    database_fingerprint: authority.fingerprint(),
                    membership_generation: plan.membership().generation(),
                    membership_digest: *plan.membership().digest(),
                    node_id: member.node_id(),
                    incarnation_id: AuthorizationId::from_bytes(
                        inc.try_into().map_err(|_| Error::Unknown)?,
                    ),
                    node_generation: std::num::NonZeroU64::new(ack_generation)
                        .filter(|g| g.get() < u64::MAX)
                        .ok_or(Error::Unknown)?,
                    batch_id: plan.batch_id(),
                    batch_digest: *plan.batch_digest(),
                    plan_digest: *plan.digest(),
                    phase: ack_phase,
                    evidence_digest: ack_evidence.try_into().map_err(|_| Error::Unknown)?,
                },
                signature: ack_signature.try_into().map_err(|_| Error::Unknown)?,
            };
            verifier.verify(plan, &signed).map_err(|_| Error::Unknown)?;
        }
        all_applied &= found_applied;
        if !found_current
            || participant_updated != previous_time
            || (state == "APPLIED") != found_applied
            || (state == "FENCED" && (applied_evidence.is_some() || applied_signature.is_some()))
        {
            return Err(Error::Unknown);
        }
    }
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(all_applied)
}
