//! Independently reconcile a signed governance ledger from the selected writer.

use std::time::Duration;

use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, GovernanceAction, GovernanceAdmissionMaterial,
    GovernanceBatch, SignedGovernanceAdmission,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    matches_expectation, CommittedGovernanceLedgerReceipt, GovernanceLedgerExpectation,
    GovernanceReconcileError,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_ledger::capture_batch_ledger_in_tx, UnifiedDatabaseAuthority,
};

/// A verified signed ledger observation, not publication or current access.
pub struct SignedGovernanceLedgerReceipt {
    ledger: CommittedGovernanceLedgerReceipt,
    admission: SignedGovernanceAdmission,
}

impl SignedGovernanceLedgerReceipt {
    pub fn ledger(&self) -> &CommittedGovernanceLedgerReceipt {
        &self.ledger
    }
    pub fn admission(&self) -> &SignedGovernanceAdmission {
        &self.admission
    }
}

fn fixed<const N: usize>(value: Option<Vec<u8>>) -> Result<[u8; N], GovernanceReconcileError> {
    value
        .ok_or(GovernanceReconcileError::Conflict)?
        .try_into()
        .map_err(|_| GovernanceReconcileError::Conflict)
}

fn id(value: Vec<u8>) -> Result<AuthorizationId, GovernanceReconcileError> {
    Ok(AuthorizationId::from_bytes(fixed(Some(value))?))
}

/// Reconstruct the signed admission, exact batch/audit/outbox and all ledger
/// rows in one bounded writer snapshot. Absence or an interrupted read is
/// UNKNOWN; it never proves that an earlier COMMIT rolled back.
pub async fn reconcile_signed_governance(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch: &GovernanceBatch,
    timeout: Duration,
) -> Result<SignedGovernanceLedgerReceipt, GovernanceReconcileError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(GovernanceReconcileError::InvalidRequest);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| GovernanceReconcileError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| GovernanceReconcileError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| GovernanceReconcileError::Unknown)?;
        let receipt = reconcile_signed_governance_in_transaction(
            &mut tx, authority, verifier, batch, timeout,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|_| GovernanceReconcileError::Unknown)?;
        Ok(receipt)
    })
    .await
    .map_err(|_| GovernanceReconcileError::Unknown)?
}

/// Read and verify the ledger in the caller's transaction. The caller owns
/// isolation, identity locks, the overall deadline and transaction outcome.
/// The observation is not a policy decision or evidence of publication.
pub async fn reconcile_signed_governance_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch: &GovernanceBatch,
    timeout: Duration,
) -> Result<SignedGovernanceLedgerReceipt, GovernanceReconcileError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(GovernanceReconcileError::InvalidRequest);
    }
    tokio::time::timeout(timeout, async {
        authority.verify_in_tx(tx).await.map_err(|_| GovernanceReconcileError::Unknown)?;
        let row = sqlx::query("SELECT actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,batch_digest,admission_digest,scope_digest,admission_scope_id,admission_database_fingerprint,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,committed_at FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
            .map_err(|_| GovernanceReconcileError::Unknown)?
            .ok_or(GovernanceReconcileError::Unknown)?;
        let actor = CandidateIdentity {
            user_id: id(row.try_get("actor_user_id").map_err(|_| GovernanceReconcileError::Unknown)?)?,
            identity_card_id: id(row.try_get("actor_identity_card_id").map_err(|_| GovernanceReconcileError::Unknown)?)?,
            user_card_id: id(row.try_get("actor_user_card_id").map_err(|_| GovernanceReconcileError::Unknown)?)?,
            tenant_id: id(row.try_get("actor_tenant_id").map_err(|_| GovernanceReconcileError::Unknown)?)?,
        };
        let committed_at: i64 = row.try_get("committed_at").map_err(|_| GovernanceReconcileError::Unknown)?;
        let material = GovernanceAdmissionMaterial {
            batch_id: batch.batch_id(),
            batch_digest: fixed(Some(row.try_get("batch_digest").map_err(|_| GovernanceReconcileError::Unknown)?))?,
            actor,
            target_tenant_id: id(row.try_get("target_tenant_id").map_err(|_| GovernanceReconcileError::Unknown)?)?,
            scope_id: AuthorizationId::from_bytes(fixed(row.try_get("admission_scope_id").map_err(|_| GovernanceReconcileError::Unknown)?)?),
            database_fingerprint: fixed(row.try_get("admission_database_fingerprint").map_err(|_| GovernanceReconcileError::Unknown)?)?,
            scope_digest: fixed(Some(row.try_get("scope_digest").map_err(|_| GovernanceReconcileError::Unknown)?))?,
            decisions_digest: fixed(Some(row.try_get("admission_digest").map_err(|_| GovernanceReconcileError::Unknown)?))?,
            observed_at: row.try_get::<Option<i64>, _>("admission_observed_at").map_err(|_| GovernanceReconcileError::Unknown)?.ok_or(GovernanceReconcileError::Conflict)?,
            issued_at: row.try_get::<Option<i64>, _>("admission_issued_at").map_err(|_| GovernanceReconcileError::Unknown)?.ok_or(GovernanceReconcileError::Conflict)?,
            valid_until: row.try_get::<Option<i64>, _>("admission_valid_until").map_err(|_| GovernanceReconcileError::Unknown)?.ok_or(GovernanceReconcileError::Conflict)?,
        };
        let signature = fixed(row.try_get("admission_signature").map_err(|_| GovernanceReconcileError::Unknown)?)?;
        let admission = SignedGovernanceAdmission { material, signature };
        verifier.verify_signature(&admission).map_err(|_| GovernanceReconcileError::Conflict)?;
        if !admission.material.matches_batch(batch)
            || committed_at < admission.material.issued_at
            || committed_at >= admission.material.valid_until
        {
            return Err(GovernanceReconcileError::Conflict);
        }
        let confirmations: Vec<_> = batch.changes().iter().map(|change| match &change.draft().action {
            GovernanceAction::BindRuleSet { confirmation, .. } => Some(confirmation.confirmation_id),
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => Some(confirmation.confirmation_id),
            GovernanceAction::UnbindRuleSet { .. } => None,
        }).collect();
        let expected = GovernanceLedgerExpectation::new(
            batch, admission.material.decisions_digest, admission.material.scope_digest,
            &confirmations, committed_at,
        )?;
        let capture = capture_batch_ledger_in_tx(tx, batch.batch_id()).await
            .map_err(|_| GovernanceReconcileError::Unknown)?;
        matches_expectation(&capture, &expected)?;
        authority.verify_in_tx(tx).await.map_err(|_| GovernanceReconcileError::Unknown)?;
        Ok(SignedGovernanceLedgerReceipt {
            ledger: CommittedGovernanceLedgerReceipt {
                batch_id: batch.batch_id(), batch_digest: *batch.digest(),
                operation_count: batch.changes().len(), committed_at,
                admission_digest: admission.material.decisions_digest,
                scope_digest: admission.material.scope_digest,
                confirmation_ids: confirmations,
                authority: authority.clone(),
            },
            admission,
        })
    }).await.map_err(|_| GovernanceReconcileError::Unknown)?
}
