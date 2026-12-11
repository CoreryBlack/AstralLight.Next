//! Recover signed committed event identities without the original request body.
//!
//! The returned historical ledger does not prove current policy, publication,
//! complete source/writer coverage or permission to serve.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{AuthorizationId, SignedGovernanceAdmission};
use sqlx::{MySql, Transaction};

use super::GovernanceReconcileError;
use crate::{
    unified_governance_admission::{read_admission_in_tx, UnifiedGovernanceAdmissionVerifier},
    unified_governance_ledger::{
        capture_batch_ledger_with_signed_confirmations, BatchLedgerCapture,
    },
    UnifiedDatabaseAuthority,
};

/// Bounded, signature-verified historical event material. It is not the
/// original request, a current authorization or a release capability.
pub struct RecoveredSignedGovernanceLedger {
    capture: BatchLedgerCapture,
    admission: SignedGovernanceAdmission,
}
impl RecoveredSignedGovernanceLedger {
    pub fn capture(&self) -> &BatchLedgerCapture {
        &self.capture
    }
    pub fn admission(&self) -> &SignedGovernanceAdmission {
        &self.admission
    }
}

/// Reconstruct a complete signed batch using its stable identity and digest
/// from independently authenticated durable intent. Every event and canonical
/// audit preimage is checked, including its confirmation association. The
/// caller owns the repeatable-read transaction, timeout and cleanup, and must
/// separately verify publication, the source writer and node fencing.
pub async fn recover_signed_governance_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    batch_id: AuthorizationId,
    batch_digest: &[u8; 32],
    timeout: Duration,
) -> Result<RecoveredSignedGovernanceLedger, GovernanceReconcileError> {
    use GovernanceReconcileError as Error;
    if batch_id.as_bytes() == &[0; 16]
        || batch_digest == &[0; 32]
        || timeout.is_zero()
        || timeout > Duration::from_secs(30)
    {
        return Err(Error::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let capture = capture_batch_ledger_with_signed_confirmations(tx, batch_id)
            .await
            .map_err(|_| Error::Unknown)?;
        if &capture.header.batch_digest != batch_digest {
            return Err(Error::Conflict);
        }
        let admission = read_admission_in_tx(tx, &capture.header)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        verifier
            .verify_ledger_header(&capture.header, &admission)
            .map_err(|_| Error::Conflict)?;
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(RecoveredSignedGovernanceLedger { capture, admission })
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_signed_ledger_recovery_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_signed_ledger_recovery_total", "outcome" => if result.is_ok() { "verified" } else { "unavailable" }).increment(1);
    result
}
