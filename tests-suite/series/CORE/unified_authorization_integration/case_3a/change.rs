//! Signed one-member governance change. The verifier processes have no role
//! in deciding what the fixture writes.
use super::*;
use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::{
    unified_governance_fence::GovernanceFenceVerifier,
    unified_governance_keys::{GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus},
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{
        completion_signature_message, genesis_signature_message, IndependentRollbackWitness,
        WitnessOperationObservation,
    },
};
use astral_trustgraph::service::unified_bootstrap_authority::WitnessedFencedCommitOptions;
use astral_types::unified_authorization::{
    witness_governance_mutation_digest, RollbackCheckpoint, RollbackTransition,
    SignedRollbackTransition,
};
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::unified_request_fence::LocalRequestFence;
use std::sync::Arc;

pub(super) struct Change {
    db: MySqlPool,
    source: UnifiedDatabaseAuthority,
    witness: UnifiedDatabaseAuthority,
    observer: IndependentRollbackWitness,
    writer: RollbackSourceWriter,
    keys: GovernanceKeySet,
    root: SigningKey,
    genesis: RollbackCheckpoint,
}

impl Change {
    pub(super) async fn genesis(
        db: MySqlPool,
        source: UnifiedDatabaseAuthority,
        witness: UnifiedDatabaseAuthority,
        other: MySqlPool,
        pins: &Pins,
    ) -> Self {
        let root = SigningKey::from_bytes(&[74; 32]);
        assert_eq!(root.verifying_key().to_bytes(), pins.root);
        let key = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Active {
                first: NonZeroU64::MIN,
            },
        )
        .unwrap();
        let keys = GovernanceKeySet::prepare(source.fingerprint(), [key]).unwrap();
        let mut hash = Sha256::new();
        hash.update(b"case3a/genesis/1");
        for anchor in &pins.anchors {
            hash.update(anchor.artifact);
        }
        let genesis = RollbackCheckpoint {
            generation: NonZeroU64::MIN,
            source_commitment: hash.finalize().into(),
            keyset_commitment: *keys.commitment(),
        };
        let sig = root
            .sign(&genesis_signature_message(&source.fingerprint(), &genesis).unwrap())
            .to_bytes();
        let writer =
            RollbackSourceWriter::new(source.clone(), pins.root, CAPTURE_DEADLINE).unwrap();
        let mut tx = db.begin().await.unwrap();
        writer.stage_genesis(&mut tx, genesis, &sig).await.unwrap();
        tx.commit().await.unwrap();
        let observer = IndependentRollbackWitness::new(
            other,
            witness.clone(),
            &source,
            pins.root,
            CAPTURE_DEADLINE,
        )
        .unwrap();
        observer
            .provision_genesis(genesis, &keys, sig)
            .await
            .unwrap();
        assert_eq!(observer.observe_head().await.unwrap().checkpoint, genesis);
        Self {
            db,
            source,
            witness,
            observer,
            writer,
            keys,
            root,
            genesis,
        }
    }

    pub(super) async fn restrict(
        &self,
        pins: &Pins,
        mut context: UnifiedGatewayContext,
        fixture: &Fixture,
        old: &[u8],
    ) -> RollbackCheckpoint {
        let node = ruleset_fixture::member(&self.db, &self.source).await;
        let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
        fence
            .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
            .unwrap();
        let service = pins
            .service(self.db.clone())
            .with_local_request_fence(fence.clone())
            .with_governance_fence_verifier(Arc::new(
                GovernanceFenceVerifier::new(self.source.fingerprint(), node.0.clone()).unwrap(),
            ))
            .unwrap()
            .with_rollback_witness_pin(&self.witness, pins.root)
            .unwrap();
        let (batch, body) =
            ruleset_fixture::restrictive_batch(fixture, old, context.issued_at_ms / 1000);
        context.method = "POST".into();
        context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
        context.operation_id = Some(batch);
        context.body_digest = unified_gateway_body_digest(&body);
        let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
        let trusted = service
            .bind_governance(
                &headers,
                &ObservedGatewayRequest {
                    audience: "trustgraph",
                    method: "POST",
                    path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
                    body: &body,
                    operation_id: Some(batch),
                },
            )
            .unwrap();
        let (plan, _lease) = ruleset_fixture::prepare(
            &self.db,
            self.source.clone(),
            &service,
            &trusted,
            &fence,
            node,
        )
        .await;
        let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
        let transition = RollbackTransition::prepare(
            self.source.fingerprint(),
            batch,
            self.genesis,
            witness_governance_mutation_digest(trusted.request().batch()),
            *self.keys.commitment(),
        )
        .unwrap();
        let signed = SignedRollbackTransition {
            signature: self.root.sign(&transition.signature_message()).to_bytes(),
            transition,
        };
        self.observer.reserve(&signed, &self.keys).await.unwrap();
        let reservation = Arc::new(self.observer.observe_reserved(batch).await.unwrap());
        let intent = service.prepare_fenced_commit(&trusted, &plan).unwrap();
        let receipt = service
            .commit_witnessed_prepared_fenced_governance(
                &intent,
                &trusted,
                &plan,
                &permit,
                WitnessedFencedCommitOptions {
                    source: &self.writer,
                    witness: &self.observer,
                    reservation: &reservation,
                    timeout: CAPTURE_DEADLINE,
                },
            )
            .await
            .unwrap();
        assert_eq!(receipt.atomic().plan().batch_id(), batch);
        assert_eq!(fence.is_isolated(), Ok(true));
        let proof = self
            .root
            .sign(&completion_signature_message(&signed.transition))
            .to_bytes();
        self.observer.finalize(&signed, &proof).await.unwrap();
        assert_eq!(
            self.observer.observe_operation(&signed).await.unwrap(),
            WitnessOperationObservation::Current
        );
        let next = *signed.transition.next();
        assert_eq!(self.observer.observe_head().await.unwrap().checkpoint, next);
        let mut tx = self.db.begin().await.unwrap();
        let observed = self.writer.observe_in_transaction(&mut tx).await.unwrap();
        assert_eq!(observed.checkpoint, next);
        assert_eq!(observed.operation_id, Some(batch));
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_operation o
             JOIN unified_auth_governance_audit a USING(operation_id)
             JOIN unified_auth_mutation_outbox m USING(operation_id) WHERE o.batch_id=?",
        )
        .bind(batch.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(count, 1);
        tx.rollback().await.unwrap();
        next
    }
    pub(super) fn first(&self) -> RollbackCheckpoint {
        self.genesis
    }
}
