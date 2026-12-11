//! Bind a verified recovery candidate to a node-signed durable READY fact.
//!
//! This module only prepares the transition. A caller may release the local
//! fence only after the signed operation has been independently reconciled.

use std::sync::Arc;

use super::{
    member_transition::PreparedNodeMemberTransition, GovernanceFenceNode, GovernanceFenceNodeError,
};
use astral_db::unified_governance_fence::{FenceNodeState, LockedActiveFenceSnapshot};
use astral_types::unified_authorization::{
    FenceMemberTransitionKind, FenceMemberTransitionMaterial, SignedFenceMemberTransition,
};
use ed25519_dalek::Signer;
use policy_engine::unified_request_fence::LocalRecoveryCheckpoint;
use sha2::{Digest, Sha256};

impl GovernanceFenceNode {
    /// Prepare the exact RECOVERING -> READY transition while the complete
    /// active writer snapshot is locked. The digest binds the persisted
    /// recovery set and the independently compared local content commitment.
    pub(crate) fn prepare_recovery_completion(
        &self,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
        observed: &super::RecoveredNodeFenceSet,
        checkpoint: &LocalRecoveryCheckpoint,
        content_commitment: &[u8; 32],
    ) -> Result<PreparedNodeMemberTransition, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !self.recovered_fences_are_current(observed, snapshot) || *content_commitment == [0; 32]
        {
            return Err(Error::Unknown);
        }
        let member = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == self.node)
            .ok_or(Error::Unknown)?;
        if member.state() != FenceNodeState::Recovering
            || member.incarnation_id() != Some(self.incarnation)
            || member.generation() != self.runtime_generation().get()
            || member.reconciled_digest().is_some()
        {
            return Err(Error::Unknown);
        }
        let material = FenceMemberTransitionMaterial {
            operation_id: observed.signed_set().material.operation_id,
            cluster_id: self.membership.cluster_id(),
            database_fingerprint: self.database.fingerprint(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            node_id: self.node,
            expected_revision: snapshot.revision(),
            expected_node_generation: self.runtime_generation().get(),
            expected_incarnation: Some(self.incarnation),
            next_incarnation: self.incarnation,
            kind: FenceMemberTransitionKind::FinishRecovery,
        };
        let message = material
            .signature_message(&self.membership)
            .map_err(|_| Error::Invalid)?;
        let signed = SignedFenceMemberTransition {
            material: material.clone(),
            signature: self.signer.sign(&message).to_bytes(),
        };
        self.verifier
            .verify_member_transition(&signed)
            .map_err(|_| Error::Unknown)?;
        let mut digest = Sha256::new();
        digest.update(b"astrallight/unified-fence-recovery-completion/1\0");
        digest.update(material.operation_id.as_bytes());
        digest.update(observed.signed_set().material.claims_digest);
        digest.update(observed.signed_set().signature);
        digest.update(content_commitment);
        let completion_digest: [u8; 32] = digest.finalize().into();
        PreparedNodeMemberTransition::recovery_completion(
            Arc::clone(&self.owner),
            checkpoint.clone(),
            material,
            signed,
            completion_digest,
        )
    }
}
