//! Recheck and lock the admitted batches of an authorized publication.

use std::collections::BTreeMap;

use sqlx::{MySql, Transaction};

use super::super::{read_error, PreparedPublication, PublicationWriteError as Error};
use crate::{
    unified_governance_admission::{read_admission_in_tx, UnifiedGovernanceAdmissionVerifier},
    unified_governance_ledger::capture_batch_ledger_in_tx_with_budget,
    unified_publication::read_committed_publication_chain_in_tx,
};

pub(super) async fn verify_locked(
    tx: &mut Transaction<'_, MySql>,
    prepared: &PreparedPublication,
) -> Result<(), Error> {
    let Some(key) = prepared.authorized_key else {
        return Ok(());
    };
    let verifier = UnifiedGovernanceAdmissionVerifier::new(prepared.authority.clone(), key)
        .map_err(|_| Error::Conflict)?;
    let chain = read_committed_publication_chain_in_tx(tx, &prepared.anchor, prepared.budget.read)
        .await
        .map_err(read_error)?;
    if chain.head() != &prepared.plan.previous {
        return Err(Error::Stale);
    }
    chain
        .verify_governance_admissions(&verifier)
        .map_err(read_error)?;
    let mut pending: BTreeMap<_, _> = prepared
        .events
        .iter()
        .map(|event| (event.operation_id, event))
        .collect();
    if pending.len() != prepared.events.len() {
        return Err(Error::Conflict);
    }
    let mut remaining = prepared.budget.read.max_audit_change_bytes;
    for batch_id in &prepared.batch_ids {
        let batch: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT batch_id FROM unified_auth_governance_batch WHERE batch_id=? FOR SHARE",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if batch.is_none() {
            return Err(Error::Incomplete);
        }
        let _: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT operation_id FROM unified_auth_operation WHERE batch_id=? ORDER BY batch_ordinal FOR SHARE",
        ).bind(batch_id.as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let _: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT a.operation_id FROM unified_auth_governance_audit a JOIN unified_auth_operation o ON o.operation_id=a.operation_id WHERE o.batch_id=? ORDER BY o.batch_ordinal FOR SHARE",
        ).bind(batch_id.as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let captured = capture_batch_ledger_in_tx_with_budget(tx, *batch_id, remaining)
            .await
            .map_err(|_| Error::Incomplete)?;
        remaining = remaining
            .checked_sub(captured.audit_change_bytes())
            .ok_or(Error::BudgetExceeded)?;
        let signed = read_admission_in_tx(tx, &captured.header)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Incomplete)?;
        verifier
            .verify_ledger_header(&captured.header, &signed)
            .map_err(|_| Error::Conflict)?;
        for item in captured.items {
            if let Some(expected) = pending.remove(&item.event.operation_id) {
                if *expected != item.event {
                    return Err(Error::Conflict);
                }
            }
        }
    }
    if !pending.is_empty() {
        return Err(Error::Incomplete);
    }
    Ok(())
}
