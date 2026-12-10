//! Read a batch admission alongside its already checked ledger header.

use astral_types::unified_authorization::{
    AuthorizationId, GovernanceAdmissionMaterial, SignedGovernanceAdmission,
};
use sqlx::{MySql, Row, Transaction};

use super::GovernanceAdmissionError;
use crate::unified_governance_ledger::BatchLedgerHeader;

fn fixed<const N: usize>(value: Option<Vec<u8>>) -> Result<[u8; N], GovernanceAdmissionError> {
    value
        .ok_or(GovernanceAdmissionError::Conflict)?
        .try_into()
        .map_err(|_| GovernanceAdmissionError::Conflict)
}

/// Caller owns the repeatable-read transaction, endpoint checks and deadline.
pub(crate) async fn read_admission_in_tx(
    tx: &mut Transaction<'_, MySql>,
    header: &BatchLedgerHeader,
) -> Result<Option<SignedGovernanceAdmission>, GovernanceAdmissionError> {
    let row = sqlx::query("SELECT admission_scope_id,admission_database_fingerprint,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature FROM unified_auth_governance_batch WHERE batch_id=?")
        .bind(header.batch_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| GovernanceAdmissionError::Unknown)?
        .ok_or(GovernanceAdmissionError::Unknown)?;
    let scope: Option<Vec<u8>> = row
        .try_get("admission_scope_id")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    let database: Option<Vec<u8>> = row
        .try_get("admission_database_fingerprint")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    let observed: Option<i64> = row
        .try_get("admission_observed_at")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    let issued: Option<i64> = row
        .try_get("admission_issued_at")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    let until: Option<i64> = row
        .try_get("admission_valid_until")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    let signature: Option<Vec<u8>> = row
        .try_get("admission_signature")
        .map_err(|_| GovernanceAdmissionError::Unknown)?;
    if scope.is_none()
        && database.is_none()
        && observed.is_none()
        && issued.is_none()
        && until.is_none()
        && signature.is_none()
    {
        return Ok(None);
    }
    Ok(Some(SignedGovernanceAdmission {
        material: GovernanceAdmissionMaterial {
            batch_id: header.batch_id,
            batch_digest: header.batch_digest,
            actor: header.actor,
            target_tenant_id: header.target_tenant_id,
            scope_id: AuthorizationId::from_bytes(fixed(scope)?),
            database_fingerprint: fixed(database)?,
            scope_digest: header.scope_digest,
            decisions_digest: header.admission_digest,
            observed_at: observed.ok_or(GovernanceAdmissionError::Conflict)?,
            issued_at: issued.ok_or(GovernanceAdmissionError::Conflict)?,
            valid_until: until.ok_or(GovernanceAdmissionError::Conflict)?,
        },
        signature: fixed(signature)?,
    }))
}
