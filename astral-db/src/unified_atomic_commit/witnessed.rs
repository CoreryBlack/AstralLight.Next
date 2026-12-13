//! Reconcile atomic governance against a pinned witness observation.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    witness_governance_identity_digest, AuthorizationId, RollbackCheckpoint, RollbackTransition,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    fixed_hash, fixed_id, observe_atomic_governance_in_transaction, AtomicGovernanceObservation,
    AtomicGovernanceStageError as Error, UnifiedDatabaseAuthority,
    UnifiedGovernanceAdmissionVerifier,
};
use crate::{
    unified_governance_keys::GovernanceKeySet,
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{
        RecoveredWitnessOperation, ReservedWitnessIntent, WitnessKeySetObservation,
        WitnessOperationObservation,
    },
};

struct Expected<'a> {
    transition: &'a RollbackTransition,
    keys: &'a GovernanceKeySet,
    source_checkpoint: RollbackCheckpoint,
    source_root_schedule_commitment: [u8; 32],
    source_operation: Option<AuthorizationId>,
}

/// Reconcile a root-signed witness operation, the current witnessed key
/// inventory, the current source rollback marker and signed governance data.
/// This is a snapshot, not node readiness, complete writer coverage or final
/// authorization: callers must retain distributed fencing and recheck.
pub async fn observe_witnessed_atomic_governance_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    recovered: &RecoveredWitnessOperation,
    keyset: &WitnessKeySetObservation,
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, Error> {
    let intent = &recovered.signed().transition;
    if recovered.observation() == WitnessOperationObservation::Pending
        || recovered.witness_fingerprint() != keyset.witness_fingerprint()
        || recovered.root_key() != keyset.root_key()
        || recovered.head() != keyset.head()
        || keyset.head().pending_operation.is_some()
    {
        return Err(Error::Unknown);
    }
    observe_exact(
        tx,
        authority,
        Expected {
            transition: intent,
            keys: keyset.keys(),
            source_checkpoint: keyset.head().checkpoint,
            source_root_schedule_commitment: keyset.head().root_schedule_commitment,
            source_operation: keyset.head().committed_operation,
        },
        max_bindings,
        timeout,
    )
    .await
}

/// Observe the committed source transaction while its exact witness intent is
/// still pending. The caller must retain all fences, reconcile/finalize the
/// witness and independently prove writer coverage. Never use this as ALLOW.
pub async fn observe_pending_witnessed_atomic_governance_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    source: &RollbackSourceWriter,
    reservation: &ReservedWitnessIntent,
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, Error> {
    let intent = &reservation.signed().transition;
    if !reservation.is_live()
        || !source.matches_witness(intent.source_authority(), reservation.root_key())
    {
        return Err(Error::Unknown);
    }
    let observation = observe_exact(
        tx,
        authority,
        Expected {
            transition: intent,
            keys: reservation.keys(),
            source_checkpoint: *intent.next(),
            source_root_schedule_commitment: *reservation.next_root_schedule_commitment(),
            source_operation: Some(intent.operation_id()),
        },
        max_bindings,
        timeout,
    )
    .await?;
    if !reservation.is_live() {
        return Err(Error::Unknown);
    }
    Ok(observation)
}

async fn observe_exact(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    expected: Expected<'_>,
    max_bindings: usize,
    timeout: Duration,
) -> Result<AtomicGovernanceObservation, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) || max_bindings == 0 {
        return Err(Error::Conflict);
    }
    let intent = expected.transition;
    if intent.source_authority() != &authority.fingerprint()
        || expected.keys.source_authority() != &authority.fingerprint()
        || expected.keys.commitment() != &expected.source_checkpoint.keyset_commitment
    {
        return Err(Error::Unknown);
    }
    tokio::time::timeout(timeout, async {
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        let source = sqlx::query("SELECT generation,source_commitment,keyset_commitment,root_schedule_commitment,operation_id FROM unified_auth_rollback_head WHERE source_authority=?")
            .bind(authority.fingerprint().as_slice()).fetch_optional(&mut **tx).await
            .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
        let generation: u64 = source.try_get("generation").map_err(|_| Error::Unknown)?;
        let source_digest = fixed_hash(source.try_get("source_commitment").map_err(|_| Error::Unknown)?)?;
        let keys_digest = fixed_hash(source.try_get("keyset_commitment").map_err(|_| Error::Unknown)?)?;
        let root_pin = fixed_hash(source.try_get("root_schedule_commitment").map_err(|_| Error::Unknown)?)?;
        let operation: Option<Vec<u8>> = source.try_get("operation_id").map_err(|_| Error::Unknown)?;
        let operation = operation.map(fixed_id).transpose()?;
        if generation != expected.source_checkpoint.generation.get()
            || source_digest != expected.source_checkpoint.source_commitment
            || keys_digest != expected.source_checkpoint.keyset_commitment
            || root_pin != expected.source_root_schedule_commitment
            || operation != expected.source_operation
        { return Err(Error::Unknown); }
        let row = sqlx::query("SELECT g.batch_digest,w.witness_generation,w.key_id,w.payload_digest,w.signature FROM unified_auth_governance_batch g JOIN unified_auth_witnessed_governance w ON w.batch_id=g.batch_id WHERE g.batch_id=?")
            .bind(intent.operation_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
            .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
        let batch_digest = fixed_hash(row.try_get("batch_digest").map_err(|_| Error::Unknown)?)?;
        let generation: u64 = row.try_get("witness_generation").map_err(|_| Error::Unknown)?;
        let epoch = NonZeroU64::new(generation).ok_or(Error::Unknown)?;
        let key_id = fixed_hash(row.try_get("key_id").map_err(|_| Error::Unknown)?)?;
        let payload = fixed_hash(row.try_get("payload_digest").map_err(|_| Error::Unknown)?)?;
        let signature: [u8; 64] = row.try_get::<Vec<u8>, _>("signature").map_err(|_| Error::Unknown)?
            .try_into().map_err(|_| Error::Unknown)?;
        if epoch != intent.next().generation || &payload != intent.mutation_digest()
            || payload != witness_governance_identity_digest(intent.operation_id(), &batch_digest)
        { return Err(Error::Unknown); }
        expected.keys.verify_at(&key_id, epoch, &payload, &signature).map_err(|_| Error::Unknown)?;
        let record = expected.keys.record(&key_id).ok_or(Error::Unknown)?;
        let verifier = UnifiedGovernanceAdmissionVerifier::new(authority.clone(), *record.public_key())
            .map_err(|_| Error::Unknown)?;
        observe_atomic_governance_in_transaction(tx, authority, &verifier,
            intent.operation_id(), &batch_digest, max_bindings, timeout).await
    }).await.unwrap_or(Err(Error::Unknown))
}
