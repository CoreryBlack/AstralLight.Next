//! Restartable initial binding of a fresh source database to its independent
//! rollback witness.

use astral_types::unified_authorization::{AuthorizationId, RollbackCheckpoint};
use sqlx::MySqlPool;

use super::{genesis_signature_message, IndependentRollbackWitness, WitnessError};
use crate::{
    unified_governance_keys::GovernanceKeySet,
    unified_rollback_roots::RollbackRootSigner,
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_witness::rotation::RollbackMaintenanceFence,
    UnifiedDatabaseAuthority,
};

pub use super::rotation::RollbackMaintenanceFence as RollbackProvisioningFence;

/// Externally authorized initial checkpoint and signer for one fresh source.
pub struct RollbackGenesisRequest<'a> {
    pub checkpoint: RollbackCheckpoint,
    pub keys: &'a GovernanceKeySet,
    pub operation_id: AuthorizationId,
    pub signer: &'a dyn RollbackRootSigner,
}

/// Exact checkpoint bound to the external genesis signature.
pub struct RollbackGenesisReceipt {
    checkpoint: RollbackCheckpoint,
}

impl RollbackGenesisReceipt {
    pub fn checkpoint(&self) -> &RollbackCheckpoint {
        &self.checkpoint
    }
}

impl IndependentRollbackWitness {
    /// Provision the independent witness first, then the source marker, and
    /// reconcile either step by its exact signed postcondition. This is for a
    /// fresh closed system after its initial source facts and schema exist; it
    /// never derives a trusted checkpoint from a database row.
    pub async fn provision_rollback_genesis<F: RollbackMaintenanceFence>(
        &self,
        source_pool: &MySqlPool,
        source_authority: &UnifiedDatabaseAuthority,
        request: RollbackGenesisRequest<'_>,
        fence: &mut F,
    ) -> Result<RollbackGenesisReceipt, WitnessError> {
        let initial = request.checkpoint;
        let keys = request.keys;
        let operation_id = request.operation_id;
        let signer = request.signer;
        if source_authority.fingerprint() != self.source
            || self.roots.source_authority() != &self.source
            || self.roots.witness_authority() != &self.witness.fingerprint()
            || operation_id.as_bytes() == &[0; 16]
            || keys.source_authority() != &self.source
            || keys.commitment() != &initial.keyset_commitment
            || !keys.active_at(initial.generation)
            || signer.public_key() != self.roots.genesis_root()
            || initial.generation.get() != 1
        {
            return Err(WitnessError::Conflict);
        }
        let signature = signer.sign_digest(&genesis_signature_message(&self.source, &initial)?)?;
        self.roots.verify_genesis(&initial, &signature)?;
        let schedule_pin = self.roots.commitment_at(initial.generation.get());
        if fence.source_authority() != self.source || fence.operation_id() != operation_id {
            return Err(WitnessError::Conflict);
        }

        fence.revalidate(&schedule_pin).await?;
        if let Err(provision_error) = self.provision_genesis(initial, keys, signature).await {
            let observed = self.observe_head().await;
            match observed {
                Ok(head)
                    if head.checkpoint == initial
                        && head.root_schedule_commitment == schedule_pin
                        && head.pending_operation.is_none()
                        && head.committed_operation.is_none() => {}
                _ => return Err(provision_error),
            }
        }

        let source = RollbackSourceWriter::new_with_root_schedule(
            source_authority.clone(),
            self.roots.clone(),
            self.timeout,
        )?;
        fence.revalidate(&schedule_pin).await?;
        let mut tx = source_pool
            .begin()
            .await
            .map_err(|_| WitnessError::Unknown)?;
        let staged = source.stage_genesis(&mut tx, initial, &signature).await;
        if let Err(stage_error) = staged {
            let _ = tx.rollback().await;
            let observed = observe_source(source_pool, &source).await;
            match observed {
                Ok(head)
                    if head.checkpoint == initial
                        && head.root_schedule_commitment == schedule_pin
                        && head.operation_id.is_none() => {}
                _ => return Err(stage_error),
            }
        } else {
            if let Err(fence_error) = fence.revalidate(&schedule_pin).await {
                let _ = tx.rollback().await;
                return Err(fence_error);
            }
            // COMMIT may have an unknown response. The exact source marker is
            // read below before this operation is reported as provisioned.
            let _commit = tx.commit().await;
        }

        fence.revalidate(&schedule_pin).await?;
        let source_head = observe_source(source_pool, &source).await?;
        let witness_head = self.observe_head().await?;
        compare_rollback_observations(&source_head, &witness_head)?;
        if source_head.checkpoint != initial
            || source_head.root_schedule_commitment != schedule_pin
            || source_head.operation_id.is_some()
            || witness_head.committed_operation.is_some()
            || witness_head.pending_operation.is_some()
        {
            return Err(WitnessError::Unknown);
        }
        fence.revalidate(&schedule_pin).await?;
        Ok(RollbackGenesisReceipt {
            checkpoint: initial,
        })
    }
}

async fn observe_source(
    source_pool: &MySqlPool,
    source: &RollbackSourceWriter,
) -> Result<super::super::unified_rollback_source::SourceRollbackObservation, WitnessError> {
    let mut tx = source_pool
        .begin()
        .await
        .map_err(|_| WitnessError::Unknown)?;
    let observation = source.observe_in_transaction(&mut tx).await;
    let rollback = tx.rollback().await;
    let observation = observation?;
    rollback.map_err(|_| WitnessError::Unknown)?;
    Ok(observation)
}
