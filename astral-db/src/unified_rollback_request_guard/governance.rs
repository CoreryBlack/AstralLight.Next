//! Distributed governance owns the writer. Identity and HTTP middleware
//! receive only the read guard. Witness I/O never runs inside a source tx.
use super::{UnifiedRollbackRequestGuard, DEFAULT_TIMEOUT};
use crate::{
    unified_atomic_commit::observe_pending_witnessed_atomic_governance_in_transaction,
    unified_governance_keys::governance_key_id,
    unified_rollback_roots::{load_rollback_signer_from_env, RollbackRootSigner},
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_witness::{
        completion_signature_message, IndependentRollbackWitness, ReservedWitnessIntent,
        WitnessError, WitnessOperationObservation,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    witness_governance_identity_digest, witness_governance_mutation_digest, AuthorizationId,
    GovernanceBatch, RollbackTransition, SignedRollbackTransition,
};
use sqlx::MySqlPool;
use std::sync::Arc;

pub struct GovernanceRollback {
    guard: Arc<UnifiedRollbackRequestGuard>,
    authority: UnifiedDatabaseAuthority,
    signer: Arc<dyn RollbackRootSigner>,
    governance_key: [u8; 32],
    max_bindings: usize,
}

impl GovernanceRollback {
    /// Separate HTTP read traffic from witness reservations. The two pools
    /// share the same deployment pins and the original four-connection budget.
    pub async fn read_observer(
        &self,
        pool: MySqlPool,
    ) -> Result<UnifiedRollbackRequestGuard, WitnessError> {
        let (witness_pool, witness_authority) = self.guard.witness.read_pool();
        let observer = UnifiedRollbackRequestGuard::new(
            pool,
            self.authority.clone(),
            witness_pool,
            witness_authority,
            self.guard.roots.clone(),
            super::DEFAULT_TIMEOUT,
        )?;
        observer.check().await?;
        Ok(observer)
    }

    pub async fn from_env(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        governance_public: [u8; 32],
        max_bindings: usize,
    ) -> Result<Self, WitnessError> {
        let mut guard = UnifiedRollbackRequestGuard::load(pool, authority.clone(), 2).await?;
        guard.witness.configure_writer_budget(
            astral_common::unified_runtime::unified_authority_timeout()
                .map_err(|_| WitnessError::Conflict)?,
        )?;
        let signer = load_rollback_signer_from_env()?;
        let owner = Self {
            guard: Arc::new(guard),
            authority,
            signer: Arc::new(signer),
            governance_key: governance_key_id(&governance_public)
                .map_err(|_| WitnessError::Conflict)?,
            max_bindings,
        };
        let head = owner.guard.witness.observe_head().await?;
        if owner.signer.public_key()
            != owner
                .guard
                .roots
                .root_at(head.checkpoint.generation.get())
                .to_bytes()
            || owner.signer.public_key() == governance_public
            || max_bindings == 0
        {
            return Err(WitnessError::Conflict);
        }
        // Startup can reconcile a lost post-COMMIT response. A missing marker
        // is never sufficient authority to cancel or complete a reservation.
        if let Some(batch) = head.pending_operation {
            let pending = owner.guard.witness.observe_reserved(batch).await?;
            owner.complete(&pending).await?;
        }
        owner.guard.check().await?;
        let keys = owner.guard.witness.observe_current_keyset().await?;
        if keys.keys().active_key_id() != &owner.governance_key {
            return Err(WitnessError::Conflict);
        }
        Ok(owner)
    }

    pub fn observer(&self) -> &Arc<UnifiedRollbackRequestGuard> {
        &self.guard
    }

    /// Confirm this writer observes the deployment's exact pinned witness and
    /// genesis root before it may be installed. Startup-only; never proof that
    /// a current head matches or that a request may proceed.
    pub fn matches_pins(
        &self,
        source_authority: &UnifiedDatabaseAuthority,
        witness_authority: &[u8; 32],
        genesis_root: &[u8; 32],
    ) -> bool {
        self.guard
            .matches_pins(source_authority, witness_authority, genesis_root)
    }

    pub fn source(&self) -> &RollbackSourceWriter {
        &self.guard.source
    }

    pub fn witness(&self) -> &IndependentRollbackWitness {
        &self.guard.witness
    }

    /// The signed batch is already fenced. Do not join a competing pending
    /// reservation or retry an ambiguous reserve against a different head.
    pub async fn reserve(
        &self,
        batch: &GovernanceBatch,
    ) -> Result<ReservedWitnessIntent, WitnessError> {
        // Read both independent heads concurrently. A mismatched pair is
        // rejected; reserve still performs the witness CAS and the source
        // transaction must recheck the signed predecessor under lock.
        let (keys, source) = tokio::try_join!(
            self.guard.witness.observe_current_keyset(),
            self.guard.read_source_head()
        )?;
        let previous = keys.head().checkpoint;
        if self.signer.public_key()
            != self
                .guard
                .roots
                .root_at(previous.generation.get())
                .to_bytes()
            || keys.keys().active_key_id() != &self.governance_key
        {
            return Err(WitnessError::Conflict);
        }
        compare_rollback_observations(&source, keys.head())?;
        let transition = RollbackTransition::prepare(
            self.authority.fingerprint(),
            batch.batch_id(),
            previous,
            witness_governance_mutation_digest(batch),
            *keys.keys().commitment(),
        )
        .map_err(|_| WitnessError::Conflict)?;
        let signed = SignedRollbackTransition {
            signature: self.signer.sign_digest(&transition.signature_message())?,
            transition,
        };
        self.guard.roots.verify_transition(&signed)?;
        self.guard.witness.reserve(&signed, keys.keys()).await?;
        let observed = self
            .guard
            .witness
            .observe_reserved(batch.batch_id())
            .await?;
        if observed.signed() != &signed || !observed.is_live() {
            return Err(WitnessError::Unknown);
        }
        Ok(observed)
    }

    /// Sign completion only after reading the exact committed marker, batch
    /// signature, audit ledger and live scope versions from the source.
    pub async fn complete(&self, reservation: &ReservedWitnessIntent) -> Result<(), WitnessError> {
        self.complete_with_receipt(reservation, std::future::ready(Ok(())))
            .await
    }

    /// Independently read the committed source and reconcile the caller's
    /// fenced receipt concurrently. Neither read authorizes completion alone.
    /// Both transactions must be closed before signing or writing the witness.
    pub async fn complete_with_receipt<T>(
        &self,
        reservation: &ReservedWitnessIntent,
        receipt: impl std::future::Future<Output = Result<T, WitnessError>>,
    ) -> Result<T, WitnessError> {
        let signed = reservation.signed();
        let intent = &signed.transition;
        if intent.previous().keyset_commitment != intent.next().keyset_commitment
            || reservation.keys().active_key_id() != &self.governance_key
            || self.signer.public_key()
                != self
                    .guard
                    .roots
                    .root_at(intent.previous().generation.get())
                    .to_bytes()
        {
            return Err(WitnessError::Conflict);
        }
        let verify = async {
            let exact = self.guard.witness.reobserve_reserved(reservation).await?;
            let mut tx = self
                .guard
                .source_pool
                .begin()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let verified = observe_pending_witnessed_atomic_governance_in_transaction(
                &mut tx,
                &self.authority,
                &self.guard.source,
                &exact,
                self.max_bindings,
                DEFAULT_TIMEOUT,
            )
            .await;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            let verified = verified.map_err(|_| WitnessError::Unknown)?;
            if verified.plan().batch_id() != intent.operation_id() || !exact.is_live() {
                return Err(WitnessError::Unknown);
            }
            Ok::<_, WitnessError>(exact)
        };
        let (verified, reconciled) = tokio::join!(verify, receipt);
        let exact = verified?;
        let result = reconciled?;
        if !exact.is_live() {
            return Err(WitnessError::Unknown);
        }
        let proof = self
            .signer
            .sign_digest(&completion_signature_message(intent))?;
        // Reconcile even when the final COMMIT response was lost. No replay.
        let _result = self.guard.witness.finalize(signed, &proof).await;
        // Preserve source-before-witness ordering. The recovery snapshot
        // authenticates the transition, completion, active keys and head
        // together. Comparing that exact head avoids a second witness read.
        let source = self.guard.read_source_head().await?;
        let recovered = self
            .guard
            .witness
            .recover_operation(intent.operation_id())
            .await?;
        if recovered.signed() != signed
            || recovered.observation() != WitnessOperationObservation::Current
        {
            return Err(WitnessError::Unknown);
        }
        compare_rollback_observations(&source, recovered.head())?;
        Ok(result)
    }

    /// Authenticate the exact operation even after subsequent batches have
    /// superseded its scopes. Callers separately verify the anchored ledger.
    pub async fn require_confirmed(
        &self,
        batch: AuthorizationId,
        digest: &[u8; 32],
    ) -> Result<[u8; 32], WitnessError> {
        let operation = self.guard.witness.recover_operation(batch).await?;
        let transition = &operation.signed().transition;
        if operation.observation() == WitnessOperationObservation::Pending
            || operation.head().pending_operation.is_some()
            || transition.operation_id() != batch
            || transition.mutation_digest() != &witness_governance_identity_digest(batch, digest)
        {
            return Err(WitnessError::Unknown);
        }
        self.guard.check().await?;
        Ok(transition.next().source_commitment)
    }

    /// Reconcile one lost post-COMMIT response: re-read the exact pending
    /// reservation and complete it from the committed source. A missing
    /// reservation, a failed source proof or a finalization conflict remains
    /// UNKNOWN; this never replays the source transaction.
    pub async fn reconcile_commitment(
        &self,
        batch: AuthorizationId,
        digest: &[u8; 32],
    ) -> Result<[u8; 32], WitnessError> {
        if let Ok(proof) = self.require_confirmed(batch, digest).await {
            return Ok(proof);
        }
        let reservation = self.guard.witness.observe_reserved(batch).await?;
        let intent = &reservation.signed().transition;
        if intent.operation_id() != batch
            || intent.mutation_digest() != &witness_governance_identity_digest(batch, digest)
        {
            return Err(WitnessError::Conflict);
        }
        self.complete(&reservation).await?;
        self.require_confirmed(batch, digest).await
    }

    /// Hold one relay attempt while this batch's witnessed operation is still
    /// pending. A finalized operation (current or superseded) is relayable; a
    /// missing row or an unresolved head keeps the notice held.
    pub async fn require_relayable(&self, batch: AuthorizationId) -> Result<(), WitnessError> {
        let operation = self.guard.witness.recover_operation(batch).await?;
        if operation.observation() == WitnessOperationObservation::Pending
            || operation.head().pending_operation.is_some()
        {
            return Err(WitnessError::Unknown);
        }
        Ok(())
    }
}
