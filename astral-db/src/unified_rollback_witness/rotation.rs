//! Restartable root handover preparation and commit orchestration.
//!
//! This coordinates only the rollback marker and independent witness. It is
//! safe to call only while a deployment-owned fence covers every source writer
//! and all active processes have loaded the returned schedule. The fence is
//! deliberately an injected dependency: this crate cannot infer cluster-wide
//! writer coverage from one MySQL connection.

use std::time::Duration;

use astral_types::unified_authorization::{
    AuthorizationId, RollbackCheckpoint, RollbackTransition, SignedRollbackTransition,
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlConnection, MySqlPool};

use super::{
    completion_signature_message, IndependentRollbackWitness, WitnessError,
    WitnessOperationObservation,
};
use crate::{
    unified_governance_keys::GovernanceKeySet,
    unified_rollback_roots::{
        RollbackRootSigner, RootKeySchedule, MAX_ENCODED_ROOT_SCHEDULE_BYTES,
    },
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    UnifiedDatabaseAuthority,
};

const MAINTENANCE_FENCE_TIMEOUT: Duration = Duration::from_secs(5);

/// A deployment-owned lease over the complete source-writer set.
///
/// Implementations must keep every process capable of writing the source DB
/// fenced until this object is dropped, and must verify that all active
/// processes have loaded `schedule_commitment`. A local mutex or one node's
/// readiness flag is not sufficient. `revalidate` is called at every durable
/// boundary; loss or uncertainty keeps the operation pending and closed.
#[async_trait]
pub trait RollbackMaintenanceFence: Send {
    fn source_authority(&self) -> [u8; 32];
    fn operation_id(&self) -> AuthorizationId;
    async fn revalidate(&mut self, schedule_commitment: &[u8; 32]) -> Result<(), WitnessError>;
}

pub use RollbackMaintenanceFence as RollbackRotationFence;

/// Production maintenance fence for the main single-node runtime. It acquires
/// the same MySQL advisory lock held by `astral-single-node`; rotation therefore
/// cannot start while that composite writer is active. Its dedicated source
/// connection is dropped with the fence so MySQL releases the session lock;
/// it does not consume a connection from the business pool.
///
/// This fence is valid only for deployments where every service writer is
/// owned by `astral-single-node`. It does not fence independently launched
/// writers that ignore the shared advisory lock.
pub struct MySqlSingleNodeRollbackMaintenanceFence {
    connection: MySqlConnection,
    source_authority: UnifiedDatabaseAuthority,
    operation_id: AuthorizationId,
    schedule_commitment: [u8; 32],
}

impl MySqlSingleNodeRollbackMaintenanceFence {
    pub async fn acquire(
        source_pool: &MySqlPool,
        source_authority: UnifiedDatabaseAuthority,
        operation_id: AuthorizationId,
        schedule_commitment: [u8; 32],
    ) -> Result<Self, WitnessError> {
        if operation_id.as_bytes() == &[0; 16] || schedule_commitment == [0; 32] {
            return Err(WitnessError::Conflict);
        }
        let options = (*source_pool.connect_options()).clone();
        let mut connection = tokio::time::timeout(
            MAINTENANCE_FENCE_TIMEOUT,
            MySqlConnection::connect_with(&options),
        )
        .await
        .map_err(|_| WitnessError::Unknown)?
        .map_err(|_| WitnessError::Unknown)?;
        let acquired = tokio::time::timeout(
            MAINTENANCE_FENCE_TIMEOUT,
            sqlx::query_scalar::<_, Option<i64>>("SELECT GET_LOCK(?, 0)")
                .bind(crate::memory_projection_hub::SINGLE_NODE_WRITER_LEASE_NAME)
                .fetch_one(&mut connection),
        )
        .await
        .map_err(|_| WitnessError::Unknown)?
        .map_err(|_| WitnessError::Unknown)?;
        if acquired != Some(1) {
            return Err(WitnessError::Conflict);
        }

        let mut fence = Self {
            connection,
            source_authority,
            operation_id,
            schedule_commitment,
        };
        fence.revalidate(&schedule_commitment).await?;
        Ok(fence)
    }

    async fn verify_lease(&mut self) -> Result<(), WitnessError> {
        tokio::time::timeout(MAINTENANCE_FENCE_TIMEOUT, async {
            let lease_name = crate::memory_projection_hub::SINGLE_NODE_WRITER_LEASE_NAME;
            let (connection_id, lock_owner): (i64, Option<i64>) = sqlx::query_as(
                "SELECT CAST(CONNECTION_ID() AS SIGNED), \
                 CAST(IS_USED_LOCK(?) AS SIGNED)",
            )
            .bind(lease_name)
            .fetch_one(&mut self.connection)
            .await
            .map_err(|_| WitnessError::Unknown)?;
            if lock_owner != Some(connection_id) {
                return Err(WitnessError::Unknown);
            }

            let mut transaction = self
                .connection
                .begin()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let verified = self.source_authority.verify_in_tx(&mut transaction).await;
            let rollback = transaction.rollback().await;
            verified.map_err(|_| WitnessError::Unknown)?;
            rollback.map_err(|_| WitnessError::Unknown)
        })
        .await
        .map_err(|_| WitnessError::Unknown)?
    }

    /// Explicitly release the advisory lock and close its dedicated session.
    /// Dropping the fence without this call still closes the session and lets
    /// MySQL release the lock, but the explicit path gives rotation commands a
    /// verifiable release postcondition.
    pub async fn release(self) -> Result<(), WitnessError> {
        let Self { mut connection, .. } = self;
        let released = tokio::time::timeout(
            MAINTENANCE_FENCE_TIMEOUT,
            sqlx::query_scalar::<_, Option<i64>>("SELECT RELEASE_LOCK(?)")
                .bind(crate::memory_projection_hub::SINGLE_NODE_WRITER_LEASE_NAME)
                .fetch_one(&mut connection),
        )
        .await
        .map_err(|_| WitnessError::Unknown)?
        .map_err(|_| WitnessError::Unknown)?;
        if released != Some(1) {
            return Err(WitnessError::Unknown);
        }
        tokio::time::timeout(MAINTENANCE_FENCE_TIMEOUT, connection.close())
            .await
            .map_err(|_| WitnessError::Unknown)?
            .map_err(|_| WitnessError::Unknown)
    }
}

#[async_trait]
impl RollbackMaintenanceFence for MySqlSingleNodeRollbackMaintenanceFence {
    fn source_authority(&self) -> [u8; 32] {
        self.source_authority.fingerprint()
    }

    fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }

    async fn revalidate(&mut self, schedule_commitment: &[u8; 32]) -> Result<(), WitnessError> {
        if *schedule_commitment != self.schedule_commitment
            || self.operation_id.as_bytes() == &[0; 16]
        {
            return Err(WitnessError::Conflict);
        }
        self.verify_lease().await
    }
}

/// Durable, externally distributable handover plan. Persist these bounded
/// bytes outside both databases before calling `commit_root_rotation`; they
/// let an operator resume the exact operation after a process restart.
#[derive(Clone)]
pub struct RootRotationPlan {
    roots: RootKeySchedule,
    operation_id: AuthorizationId,
    transition: RollbackTransition,
}

impl RootRotationPlan {
    fn new(roots: RootKeySchedule, operation_id: AuthorizationId) -> Result<Self, WitnessError> {
        let certificate = roots
            .handover_for_operation(operation_id)
            .ok_or(WitnessError::Conflict)?;
        if certificate.transition.operation_id() != operation_id {
            return Err(WitnessError::Conflict);
        }
        let transition = certificate.transition.clone();
        Ok(Self {
            roots,
            operation_id,
            transition,
        })
    }

    pub fn decode(
        source_authority: [u8; 32],
        witness_authority: [u8; 32],
        genesis_root: [u8; 32],
        operation_id: AuthorizationId,
        encoded_schedule: &[u8],
    ) -> Result<Self, WitnessError> {
        if encoded_schedule.len() > MAX_ENCODED_ROOT_SCHEDULE_BYTES {
            return Err(WitnessError::Conflict);
        }
        Self::new(
            RootKeySchedule::decode(
                source_authority,
                witness_authority,
                genesis_root,
                encoded_schedule,
            )?,
            operation_id,
        )
    }

    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }

    pub fn transition(&self) -> &RollbackTransition {
        &self.transition
    }

    pub fn schedule(&self) -> &RootKeySchedule {
        &self.roots
    }

    pub fn encode_schedule(&self) -> Vec<u8> {
        self.roots.encode()
    }
}

/// Result of an exact handover, including the checkpoint to record in the
/// deployment's rotation ledger.
pub struct RootRotationReceipt {
    plan: RootRotationPlan,
    checkpoint: RollbackCheckpoint,
}

impl RootRotationReceipt {
    pub fn plan(&self) -> &RootRotationPlan {
        &self.plan
    }

    pub fn checkpoint(&self) -> &RollbackCheckpoint {
        &self.checkpoint
    }
}

impl IndependentRollbackWitness {
    /// Prepare but do not commit a root handover. The source and witness must
    /// currently agree, and the old and incoming signers both approve the
    /// exact successor checkpoint. The returned schedule contains no secrets.
    pub async fn prepare_root_rotation(
        &self,
        source_pool: &MySqlPool,
        source_authority: &UnifiedDatabaseAuthority,
        current_keys: &GovernanceKeySet,
        operation_id: AuthorizationId,
        retiring_signer: &impl RollbackRootSigner,
        incoming_signer: &impl RollbackRootSigner,
    ) -> Result<RootRotationPlan, WitnessError> {
        if source_authority.fingerprint() != self.source
            || self.roots.source_authority() != &self.source
            || self.roots.witness_authority() != &self.witness.fingerprint()
            || operation_id.as_bytes() == &[0; 16]
        {
            return Err(WitnessError::Conflict);
        }
        let source_writer = RollbackSourceWriter::new_with_root_schedule(
            source_authority.clone(),
            self.roots.clone(),
            self.timeout,
        )?;
        let source_head = observe_source(source_pool, &source_writer).await?;
        let witness_head = self.observe_head().await?;
        compare_rollback_observations(&source_head, &witness_head)?;
        let generation = source_head.checkpoint.generation;
        if witness_head.pending_operation.is_some()
            || source_head.checkpoint.keyset_commitment != *current_keys.commitment()
            || !current_keys.active_at(generation)
            || retiring_signer.public_key() != self.roots.root_at(generation.get()).to_bytes()
        {
            return Err(WitnessError::Conflict);
        }

        let incoming_root = incoming_signer.public_key();
        let mutation_digest = root_rotation_digest(
            &self.source,
            &self.witness.fingerprint(),
            operation_id,
            &source_head.checkpoint,
            &self.roots.commitment_at(generation.get()),
            &retiring_signer.public_key(),
            &incoming_root,
        );
        let transition = RollbackTransition::prepare(
            self.source,
            operation_id,
            source_head.checkpoint,
            mutation_digest,
            *current_keys.commitment(),
        )
        .map_err(|_| WitnessError::Conflict)?;
        let roots = self
            .roots
            .with_handover(&transition, retiring_signer, incoming_signer)?;
        RootRotationPlan::new(roots, operation_id)
    }

    /// Commit or resume the exact prepared rotation. The caller must persist
    /// `plan.encode_schedule()` out of band and hold a deployment-wide writer
    /// fence for this entire call. Unknown commits are reconciled from the
    /// source marker and witness operation; they are never blindly replayed.
    pub async fn commit_root_rotation<F: RollbackMaintenanceFence>(
        &self,
        source_pool: &MySqlPool,
        source_authority: &UnifiedDatabaseAuthority,
        current_keys: &GovernanceKeySet,
        plan: &RootRotationPlan,
        completion_signer: &impl RollbackRootSigner,
        fence: &mut F,
    ) -> Result<RootRotationReceipt, WitnessError> {
        let transition = plan.transition().clone();
        let certificate = plan
            .roots
            .handover_for_operation(plan.operation_id)
            .ok_or(WitnessError::Conflict)?;
        if source_authority.fingerprint() != self.source
            || plan.roots.source_authority() != &self.source
            || plan.roots.witness_authority() != &self.witness.fingerprint()
            || fence.source_authority() != self.source
            || fence.operation_id() != plan.operation_id
            || current_keys.source_authority() != &self.source
            || current_keys.commitment() != &transition.next().keyset_commitment
            || !current_keys.active_at(transition.next().generation)
        {
            return Err(WitnessError::Conflict);
        }
        let retiring_root = plan
            .roots
            .root_at(transition.previous().generation.get())
            .to_bytes();
        let incoming_root = certificate.next_root;
        if ![retiring_root, incoming_root].contains(&completion_signer.public_key()) {
            return Err(WitnessError::Conflict);
        }
        let signed = SignedRollbackTransition {
            signature: completion_signer.sign_digest(&transition.signature_message())?,
            transition: transition.clone(),
        };
        plan.roots.verify_transition(&signed)?;

        let source_writer = RollbackSourceWriter::new_with_root_schedule(
            source_authority.clone(),
            plan.roots.clone(),
            self.timeout,
        )?;
        let witness = IndependentRollbackWitness::new_with_root_schedule(
            self.pool.clone(),
            self.witness.clone(),
            source_authority,
            plan.roots.clone(),
            self.timeout,
        )?;
        fence
            .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
            .await?;

        let mut source_head = observe_source(source_pool, &source_writer).await?;
        let mut witness_head = witness.observe_head().await?;

        if source_head.checkpoint == *transition.next()
            && witness_head.checkpoint == *transition.next()
            && witness_head.committed_operation == Some(plan.operation_id)
            && source_head.operation_id == Some(plan.operation_id)
        {
            compare_rollback_observations(&source_head, &witness_head)?;
            let recovered = witness.recover_operation(plan.operation_id).await?;
            if recovered.signed() != &signed
                || recovered.observation() != WitnessOperationObservation::Current
            {
                return Err(WitnessError::Unknown);
            }
            fence
                .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
                .await?;
            return Ok(RootRotationReceipt {
                plan: plan.clone(),
                checkpoint: *transition.next(),
            });
        }

        if witness_head.pending_operation.is_none() {
            if source_head.checkpoint == *transition.previous()
                && witness_head.checkpoint == *transition.previous()
            {
                fence
                    .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
                    .await?;
                let reserve = witness.reserve(&signed, current_keys).await;
                if let Err(reserve_error) = reserve {
                    let recovered = match witness.recover_operation(plan.operation_id).await {
                        Ok(recovered) => recovered,
                        Err(_) => return Err(reserve_error),
                    };
                    if recovered.signed() != &signed
                        || recovered.observation() != WitnessOperationObservation::Pending
                    {
                        return Err(reserve_error);
                    }
                }
                witness_head = witness.observe_head().await?;
            } else if source_head.checkpoint.generation > transition.next().generation
                && witness_head.checkpoint == source_head.checkpoint
            {
                compare_rollback_observations(&source_head, &witness_head)?;
                let recovered = witness.recover_operation(plan.operation_id).await?;
                if recovered.signed() != &signed
                    || recovered.observation() != WitnessOperationObservation::Historical
                {
                    return Err(WitnessError::Unknown);
                }
                fence
                    .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
                    .await?;
                return Ok(RootRotationReceipt {
                    plan: plan.clone(),
                    checkpoint: *transition.next(),
                });
            } else {
                return Err(WitnessError::Unknown);
            }
        } else if witness_head.pending_operation != Some(plan.operation_id)
            || witness_head.checkpoint != *transition.previous()
        {
            return Err(WitnessError::Unknown);
        } else {
            let recovered = witness.recover_operation(plan.operation_id).await?;
            if recovered.signed() != &signed
                || recovered.observation() != WitnessOperationObservation::Pending
            {
                return Err(WitnessError::Unknown);
            }
        }

        if witness_head.pending_operation != Some(plan.operation_id)
            || witness_head.checkpoint != *transition.previous()
        {
            return Err(WitnessError::Unknown);
        }
        source_head = observe_source(source_pool, &source_writer).await?;
        if source_head.checkpoint == *transition.previous() {
            fence
                .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
                .await?;
            let mut tx = source_pool
                .begin()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            if let Err(error) = source_writer.stage_transition(&mut tx, &signed).await {
                let _ = tx.rollback().await;
                return Err(error);
            }
            if let Err(fence_error) = fence
                .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
                .await
            {
                let _ = tx.rollback().await;
                return Err(fence_error);
            }
            // A failed COMMIT response is reconciled below by reading the
            // source marker. The exact operation is safe to resume only while
            // the external fence remains valid.
            let _commit = tx.commit().await;
        }

        source_head = observe_source(source_pool, &source_writer).await?;
        if source_head.checkpoint != *transition.next()
            || source_head.operation_id != Some(plan.operation_id)
        {
            return Err(WitnessError::Unknown);
        }
        fence
            .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
            .await?;
        let reserved = witness.observe_reserved(plan.operation_id).await?;
        if reserved.signed() != &signed {
            return Err(WitnessError::Unknown);
        }
        let _reserved = witness.reobserve_reserved(&reserved).await?;
        let completion_message = completion_signature_message(&transition);
        let completion = completion_signer.sign_digest(&completion_message)?;
        plan.roots.verify_completion(&transition, &completion)?;
        witness.finalize(&signed, &completion).await?;

        source_head = observe_source(source_pool, &source_writer).await?;
        witness_head = witness.observe_head().await?;
        compare_rollback_observations(&source_head, &witness_head)?;
        if source_head.checkpoint != *transition.next()
            || witness_head.checkpoint != *transition.next()
            || witness_head.committed_operation != Some(plan.operation_id)
            || witness_head.pending_operation.is_some()
        {
            return Err(WitnessError::Unknown);
        }
        let recovered = witness.recover_operation(plan.operation_id).await?;
        if recovered.signed() != &signed
            || recovered.observation() != WitnessOperationObservation::Current
        {
            return Err(WitnessError::Unknown);
        }
        fence
            .revalidate(&plan.roots.commitment_at(transition.next().generation.get()))
            .await?;
        Ok(RootRotationReceipt {
            plan: plan.clone(),
            checkpoint: *transition.next(),
        })
    }
}

async fn observe_source(
    source_pool: &MySqlPool,
    source_writer: &RollbackSourceWriter,
) -> Result<super::super::unified_rollback_source::SourceRollbackObservation, WitnessError> {
    let mut tx = source_pool
        .begin()
        .await
        .map_err(|_| WitnessError::Unknown)?;
    let observation = source_writer.observe_in_transaction(&mut tx).await;
    let rollback = tx.rollback().await;
    let observation = observation?;
    rollback.map_err(|_| WitnessError::Unknown)?;
    Ok(observation)
}

fn root_rotation_digest(
    source: &[u8; 32],
    witness: &[u8; 32],
    operation: AuthorizationId,
    checkpoint: &RollbackCheckpoint,
    schedule_commitment: &[u8; 32],
    retiring_root: &[u8; 32],
    incoming_root: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rollback-root-rotation/1\0");
    hash.update(source);
    hash.update(witness);
    hash.update(operation.as_bytes());
    hash.update(checkpoint.generation.get().to_be_bytes());
    hash.update(checkpoint.source_commitment);
    hash.update(checkpoint.keyset_commitment);
    hash.update(schedule_commitment);
    hash.update(retiring_root);
    hash.update(incoming_root);
    hash.finalize().into()
}
