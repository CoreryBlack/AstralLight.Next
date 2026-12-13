//! Externally pinned, monotonic root-key schedule for rollback witnesses.
//!
//! Root handovers require both the retiring key and the incoming key to sign
//! the exact next rollback transition. The active schedule commitment advances
//! only when that transition is committed, so processes pinned to a shorter
//! schedule fail closed after activation.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    RollbackCheckpoint, RollbackTransition, SignedRollbackTransition,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::unified_rollback_witness::{completion_signature_message, WitnessError};

mod signer_file;
pub use signer_file::{load_rollback_signer, load_rollback_signer_from_env};

const MAX_HANDOVERS: usize = 64;
const ROOT_SCHEDULE_MAGIC: &[u8; 8] = b"ALRTROOT";
const ROOT_SCHEDULE_VERSION: u16 = 2;
const ROOT_SCHEDULE_HEADER_BYTES: usize = 12;
const ROOT_HANDOVER_BYTES: usize = 408;
pub const MAX_ENCODED_ROOT_SCHEDULE_BYTES: usize =
    ROOT_SCHEDULE_HEADER_BYTES + MAX_HANDOVERS * ROOT_HANDOVER_BYTES;

/// Signing boundary for rollback roots. Deployments can implement this with
/// an HSM or remote signer so long-lived root secrets do not enter service
/// processes. Signatures are checked against `public_key` before use.
pub trait RollbackRootSigner: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], WitnessError>;
}

impl RollbackRootSigner for SigningKey {
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], WitnessError> {
        Ok(self.sign(digest).to_bytes())
    }
}

/// Dual-signed root handover, valid for exactly one successor transition.
/// Both signatures cover the complete transition digest, including its
/// mutation and target checkpoint, as well as the source, independent witness,
/// prior checkpoint and schedule pin, operation ID and both root keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootHandoverCertificate {
    pub transition: RollbackTransition,
    pub previous_schedule_commitment: [u8; 32],
    pub previous_root: [u8; 32],
    pub next_root: [u8; 32],
    pub previous_signature: [u8; 64],
    pub next_signature: [u8; 64],
}

impl RootHandoverCertificate {
    /// Canonical digest to be signed by both the retiring and incoming roots.
    pub fn signature_message(
        source_authority: &[u8; 32],
        witness_authority: &[u8; 32],
        transition: &RollbackTransition,
        previous_schedule_commitment: &[u8; 32],
        previous_root: &[u8; 32],
        next_root: &[u8; 32],
    ) -> Result<[u8; 32], WitnessError> {
        if transition.source_authority() != source_authority {
            return Err(WitnessError::Conflict);
        }
        certificate_signature_message(
            source_authority,
            witness_authority,
            RootHandoverBinding {
                transition,
                previous_schedule_commitment,
                previous_root,
                next_root,
            },
        )
    }

    /// Commitment to the signed certificate, chained into the active pin.
    pub fn commitment(
        &self,
        source_authority: &[u8; 32],
        witness_authority: &[u8; 32],
    ) -> Result<[u8; 32], WitnessError> {
        let message = certificate_signature_message(
            source_authority,
            witness_authority,
            RootHandoverBinding {
                transition: &self.transition,
                previous_schedule_commitment: &self.previous_schedule_commitment,
                previous_root: &self.previous_root,
                next_root: &self.next_root,
            },
        )?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/rollback-root-handover-commitment/2\0");
        hash.update(message);
        hash.update(self.previous_signature);
        hash.update(self.next_signature);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone)]
struct ActivatedRoot {
    generation: u64,
    key: VerifyingKey,
    commitment: [u8; 32],
    handover: RootHandoverCertificate,
}

/// A schedule is trusted only when its genesis root is pinned out of band.
/// The witness head persists the active prefix commitment; a process with a
/// stale/truncated schedule cannot write after a handover has activated.
#[derive(Clone)]
pub struct RootKeySchedule {
    source_authority: [u8; 32],
    witness_authority: [u8; 32],
    genesis_root: VerifyingKey,
    genesis_commitment: [u8; 32],
    activated: Vec<ActivatedRoot>,
}

impl RootKeySchedule {
    pub fn single_root(
        source_authority: [u8; 32],
        witness_authority: [u8; 32],
        genesis_root: [u8; 32],
    ) -> Result<Self, WitnessError> {
        Self::new(
            source_authority,
            witness_authority,
            genesis_root,
            Vec::new(),
        )
    }

    /// A source-side writer may be configured before an independent witness is
    /// attached. This genesis pin is identical to the witness-side pin; root
    /// handovers still require a schedule bound to a nonzero witness identity.
    pub fn single_source(
        source_authority: [u8; 32],
        genesis_root: [u8; 32],
    ) -> Result<Self, WitnessError> {
        Self::new(source_authority, [0; 32], genesis_root, Vec::new())
    }

    pub fn new(
        source_authority: [u8; 32],
        witness_authority: [u8; 32],
        genesis_root: [u8; 32],
        handovers: Vec<RootHandoverCertificate>,
    ) -> Result<Self, WitnessError> {
        if source_authority == [0; 32]
            || (witness_authority != [0; 32] && source_authority == witness_authority)
            || (witness_authority == [0; 32] && !handovers.is_empty())
            || handovers.len() > MAX_HANDOVERS
        {
            return Err(WitnessError::Conflict);
        }
        let genesis_root = verifying_key(&genesis_root)?;
        let genesis_commitment = genesis_commitment(&source_authority, &genesis_root.to_bytes());
        let mut schedule = Self {
            source_authority,
            witness_authority,
            genesis_root,
            genesis_commitment,
            activated: Vec::with_capacity(handovers.len()),
        };
        let mut used_roots = vec![schedule.genesis_root.to_bytes()];
        let mut used_operations = Vec::with_capacity(handovers.len());
        let mut prior_generation = 0;
        for certificate in handovers {
            let generation = certificate
                .transition
                .previous()
                .generation
                .get()
                .checked_add(1)
                .filter(|generation| *generation < u64::MAX)
                .ok_or(WitnessError::Conflict)?;
            if certificate.transition.source_authority() != &schedule.source_authority
                || generation <= prior_generation
                || certificate.previous_schedule_commitment
                    != schedule.commitment_at(certificate.transition.previous().generation.get())
                || used_operations.contains(&certificate.transition.operation_id())
            {
                return Err(WitnessError::Conflict);
            }
            let active_root = schedule.root_at(certificate.transition.previous().generation.get());
            if active_root.to_bytes() != certificate.previous_root
                || used_roots.contains(&certificate.next_root)
            {
                return Err(WitnessError::Conflict);
            }
            let next_root = verifying_key(&certificate.next_root)?;
            let message = certificate_signature_message(
                &schedule.source_authority,
                &schedule.witness_authority,
                RootHandoverBinding {
                    transition: &certificate.transition,
                    previous_schedule_commitment: &certificate.previous_schedule_commitment,
                    previous_root: &certificate.previous_root,
                    next_root: &certificate.next_root,
                },
            )?;
            verify(&active_root, &message, &certificate.previous_signature)?;
            verify(&next_root, &message, &certificate.next_signature)?;
            let mut hash = Sha256::new();
            hash.update(b"astrallight/unified-authorization/rollback-root-schedule/2\0");
            hash.update(certificate.previous_schedule_commitment);
            hash.update(
                certificate.commitment(&schedule.source_authority, &schedule.witness_authority)?,
            );
            let commitment = hash.finalize().into();
            used_roots.push(certificate.next_root);
            used_operations.push(certificate.transition.operation_id());
            prior_generation = generation;
            schedule.activated.push(ActivatedRoot {
                generation,
                key: next_root,
                commitment,
                handover: certificate,
            });
        }
        Ok(schedule)
    }

    /// Sign one exact successor transition with both the active and incoming
    /// roots. The returned certificate is not activated until the schedule is
    /// installed on both source and witness and the transition is committed.
    pub fn prepare_handover(
        &self,
        transition: &RollbackTransition,
        retiring: &impl RollbackRootSigner,
        incoming: &impl RollbackRootSigner,
    ) -> Result<RootHandoverCertificate, WitnessError> {
        let previous_generation = transition.previous().generation.get();
        let next_generation = transition.next().generation.get();
        let retiring_root = retiring.public_key();
        let incoming_root = incoming.public_key();
        if self.witness_authority == [0; 32]
            || transition.source_authority() != &self.source_authority
            || next_generation != previous_generation + 1
            || self
                .activated
                .iter()
                .any(|root| root.generation == next_generation)
            || self
                .activated
                .iter()
                .any(|root| root.handover.transition.operation_id() == transition.operation_id())
            || self.root_at(previous_generation).to_bytes() != retiring_root
            || incoming_root == retiring_root
            || self.genesis_root.to_bytes() == incoming_root
            || self
                .activated
                .iter()
                .any(|root| root.key.to_bytes() == incoming_root)
        {
            return Err(WitnessError::Conflict);
        }
        verifying_key(&retiring_root)?;
        verifying_key(&incoming_root)?;
        let previous_schedule_commitment = self.commitment_at(previous_generation);
        let message = RootHandoverCertificate::signature_message(
            &self.source_authority,
            &self.witness_authority,
            transition,
            &previous_schedule_commitment,
            &retiring_root,
            &incoming_root,
        )?;
        let previous_signature = retiring.sign_digest(&message)?;
        let next_signature = incoming.sign_digest(&message)?;
        verify(
            &verifying_key(&retiring_root)?,
            &message,
            &previous_signature,
        )?;
        verify(&verifying_key(&incoming_root)?, &message, &next_signature)?;
        Ok(RootHandoverCertificate {
            transition: transition.clone(),
            previous_schedule_commitment,
            previous_root: retiring_root,
            next_root: incoming_root,
            previous_signature,
            next_signature,
        })
    }

    /// Build the next schedule from a dual-signed exact transition.
    pub fn with_handover(
        &self,
        transition: &RollbackTransition,
        retiring: &impl RollbackRootSigner,
        incoming: &impl RollbackRootSigner,
    ) -> Result<Self, WitnessError> {
        let certificate = self.prepare_handover(transition, retiring, incoming)?;
        let mut handovers = self
            .activated
            .iter()
            .map(|root| root.handover.clone())
            .collect::<Vec<_>>();
        handovers.push(certificate);
        handovers.sort_by_key(|handover| handover.transition.previous().generation.get());
        Self::new(
            self.source_authority,
            self.witness_authority,
            self.genesis_root.to_bytes(),
            handovers,
        )
    }

    /// Encode the certificate chain for bounded, out-of-band configuration.
    /// Source, witness and genesis pins remain external trust inputs.
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(
            ROOT_SCHEDULE_HEADER_BYTES + self.activated.len() * ROOT_HANDOVER_BYTES,
        );
        encoded.extend_from_slice(ROOT_SCHEDULE_MAGIC);
        encoded.extend_from_slice(&ROOT_SCHEDULE_VERSION.to_be_bytes());
        encoded.extend_from_slice(&(self.activated.len() as u16).to_be_bytes());
        for activated in &self.activated {
            let certificate = &activated.handover;
            let transition = &certificate.transition;
            encoded.extend_from_slice(transition.source_authority());
            encoded.extend_from_slice(transition.operation_id().as_bytes());
            encoded.extend_from_slice(&transition.previous().generation.get().to_be_bytes());
            encoded.extend_from_slice(&transition.previous().source_commitment);
            encoded.extend_from_slice(&transition.previous().keyset_commitment);
            encoded.extend_from_slice(transition.mutation_digest());
            encoded.extend_from_slice(&transition.next().keyset_commitment);
            encoded.extend_from_slice(&certificate.previous_schedule_commitment);
            encoded.extend_from_slice(&certificate.previous_root);
            encoded.extend_from_slice(&certificate.next_root);
            encoded.extend_from_slice(&certificate.previous_signature);
            encoded.extend_from_slice(&certificate.next_signature);
        }
        encoded
    }

    /// Decode and verify a bounded certificate chain against external pins.
    pub fn decode(
        source_authority: [u8; 32],
        witness_authority: [u8; 32],
        genesis_root: [u8; 32],
        encoded: &[u8],
    ) -> Result<Self, WitnessError> {
        if encoded.len() < ROOT_SCHEDULE_HEADER_BYTES
            || &encoded[..ROOT_SCHEDULE_MAGIC.len()] != ROOT_SCHEDULE_MAGIC
            || u16::from_be_bytes(
                encoded[8..10]
                    .try_into()
                    .map_err(|_| WitnessError::Conflict)?,
            ) != ROOT_SCHEDULE_VERSION
        {
            return Err(WitnessError::Conflict);
        }
        let count = u16::from_be_bytes(
            encoded[10..12]
                .try_into()
                .map_err(|_| WitnessError::Conflict)?,
        ) as usize;
        if count > MAX_HANDOVERS
            || encoded.len() != ROOT_SCHEDULE_HEADER_BYTES + count * ROOT_HANDOVER_BYTES
        {
            return Err(WitnessError::Conflict);
        }
        let mut cursor = ROOT_SCHEDULE_HEADER_BYTES;
        let mut handovers = Vec::with_capacity(count);
        for _ in 0..count {
            let encoded_source = read_array::<32>(encoded, &mut cursor)?;
            let operation_id = astral_types::unified_authorization::AuthorizationId::from_bytes(
                read_array::<16>(encoded, &mut cursor)?,
            );
            let previous = RollbackCheckpoint {
                generation: NonZeroU64::new(read_u64(encoded, &mut cursor)?)
                    .ok_or(WitnessError::Conflict)?,
                source_commitment: read_array::<32>(encoded, &mut cursor)?,
                keyset_commitment: read_array::<32>(encoded, &mut cursor)?,
            };
            let mutation_digest = read_array::<32>(encoded, &mut cursor)?;
            let next_keyset = read_array::<32>(encoded, &mut cursor)?;
            let transition = RollbackTransition::prepare(
                encoded_source,
                operation_id,
                previous,
                mutation_digest,
                next_keyset,
            )
            .map_err(|_| WitnessError::Conflict)?;
            handovers.push(RootHandoverCertificate {
                transition,
                previous_schedule_commitment: read_array::<32>(encoded, &mut cursor)?,
                previous_root: read_array::<32>(encoded, &mut cursor)?,
                next_root: read_array::<32>(encoded, &mut cursor)?,
                previous_signature: read_array::<64>(encoded, &mut cursor)?,
                next_signature: read_array::<64>(encoded, &mut cursor)?,
            });
        }
        Self::new(source_authority, witness_authority, genesis_root, handovers)
    }

    pub fn source_authority(&self) -> &[u8; 32] {
        &self.source_authority
    }

    pub fn witness_authority(&self) -> &[u8; 32] {
        &self.witness_authority
    }

    pub fn genesis_root(&self) -> [u8; 32] {
        self.genesis_root.to_bytes()
    }

    pub fn genesis_commitment(&self) -> &[u8; 32] {
        &self.genesis_commitment
    }

    pub fn commitment_at(&self, generation: u64) -> [u8; 32] {
        self.activated
            .iter()
            .rev()
            .find(|root| root.generation <= generation)
            .map_or(self.genesis_commitment, |root| root.commitment)
    }

    pub fn root_at(&self, generation: u64) -> VerifyingKey {
        self.activated
            .iter()
            .rev()
            .find(|root| root.generation <= generation)
            .map_or(self.genesis_root, |root| root.key)
    }

    /// Return the exact active pin expected before and after this transition.
    /// A transition reserved for a handover slot must match that certificate.
    pub fn transition_pins(
        &self,
        transition: &RollbackTransition,
    ) -> Result<([u8; 32], [u8; 32]), WitnessError> {
        if transition.source_authority() != &self.source_authority {
            return Err(WitnessError::Conflict);
        }
        let previous_generation = transition.previous().generation.get();
        let next_generation = transition.next().generation.get();
        let previous_pin = self.commitment_at(previous_generation);
        if let Some(handover) = self
            .activated
            .iter()
            .find(|root| root.generation == next_generation)
        {
            if handover.handover.transition != *transition {
                return Err(WitnessError::Conflict);
            }
        }
        Ok((previous_pin, self.commitment_at(next_generation)))
    }

    pub fn handover_for_operation(
        &self,
        operation: astral_types::unified_authorization::AuthorizationId,
    ) -> Option<&RootHandoverCertificate> {
        self.activated
            .iter()
            .find(|root| root.handover.transition.operation_id() == operation)
            .map(|root| &root.handover)
    }

    pub fn verify_transition(
        &self,
        signed: &SignedRollbackTransition,
    ) -> Result<([u8; 32], [u8; 32]), WitnessError> {
        let (previous, next) = self.transition_pins(&signed.transition)?;
        let root = self.root_at(signed.transition.previous().generation.get());
        let message = signed.transition.signature_message();
        if verify(&root, &message, &signed.signature).is_err() {
            let handover = self
                .handover_for_operation(signed.transition.operation_id())
                .filter(|certificate| certificate.transition == signed.transition)
                .ok_or(WitnessError::Conflict)?;
            verify(
                &verifying_key(&handover.next_root)?,
                &message,
                &signed.signature,
            )?;
        }
        Ok((previous, next))
    }

    pub fn verify_completion(
        &self,
        transition: &RollbackTransition,
        signature: &[u8; 64],
    ) -> Result<(), WitnessError> {
        self.transition_pins(transition)?;
        let message = completion_signature_message(transition);
        let retiring = self.root_at(transition.previous().generation.get());
        if verify(&retiring, &message, signature).is_ok() {
            return Ok(());
        }
        // The incoming root co-approved this exact one-step transition in the
        // dual-signed handover certificate, so it can complete reconciliation
        // if the retiring signer becomes unavailable after source COMMIT.
        if let Some(handover) = self.handover_for_operation(transition.operation_id()) {
            if handover.transition == *transition {
                let incoming = verifying_key(&handover.next_root)?;
                return verify(&incoming, &message, signature);
            }
        }
        Err(WitnessError::Conflict)
    }

    pub fn verify_genesis(
        &self,
        checkpoint: &RollbackCheckpoint,
        signature: &[u8; 64],
    ) -> Result<(), WitnessError> {
        if checkpoint.generation != NonZeroU64::MIN {
            return Err(WitnessError::Conflict);
        }
        let message = crate::unified_rollback_witness::genesis_signature_message(
            &self.source_authority,
            checkpoint,
        )?;
        verify(&self.genesis_root, &message, signature)
    }
}

fn verifying_key(bytes: &[u8; 32]) -> Result<VerifyingKey, WitnessError> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| WitnessError::Conflict)?;
    if key.is_weak() {
        return Err(WitnessError::Conflict);
    }
    Ok(key)
}

fn verify(
    key: &VerifyingKey,
    message: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), WitnessError> {
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| WitnessError::Conflict)
}

fn genesis_commitment(source: &[u8; 32], root: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rollback-root-genesis/1\0");
    hash.update(source);
    hash.update(root);
    hash.finalize().into()
}

fn read_array<const LEN: usize>(
    encoded: &[u8],
    cursor: &mut usize,
) -> Result<[u8; LEN], WitnessError> {
    let end = cursor.checked_add(LEN).ok_or(WitnessError::Conflict)?;
    let value = encoded
        .get(*cursor..end)
        .ok_or(WitnessError::Conflict)?
        .try_into()
        .map_err(|_| WitnessError::Conflict)?;
    *cursor = end;
    Ok(value)
}

fn read_u64(encoded: &[u8], cursor: &mut usize) -> Result<u64, WitnessError> {
    Ok(u64::from_be_bytes(read_array(encoded, cursor)?))
}

struct RootHandoverBinding<'a> {
    transition: &'a RollbackTransition,
    previous_schedule_commitment: &'a [u8; 32],
    previous_root: &'a [u8; 32],
    next_root: &'a [u8; 32],
}

fn certificate_signature_message(
    source_authority: &[u8; 32],
    witness_authority: &[u8; 32],
    binding: RootHandoverBinding<'_>,
) -> Result<[u8; 32], WitnessError> {
    if *source_authority == [0; 32]
        || *witness_authority == [0; 32]
        || binding.transition.source_authority() != source_authority
        || !binding.transition.previous().is_valid()
        || binding.transition.operation_id().as_bytes() == &[0; 16]
        || *binding.previous_schedule_commitment == [0; 32]
        || binding.previous_root == binding.next_root
        || *binding.previous_root == [0; 32]
        || *binding.next_root == [0; 32]
    {
        return Err(WitnessError::Conflict);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rollback-root-handover/2\0");
    hash.update(source_authority);
    hash.update(witness_authority);
    hash.update(binding.transition.signature_message());
    hash.update(binding.previous_schedule_commitment);
    hash.update(binding.previous_root);
    hash.update(binding.next_root);
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::AuthorizationId;
    use ed25519_dalek::{Signer, SigningKey};

    fn checkpoint(generation: u64, byte: u8) -> RollbackCheckpoint {
        RollbackCheckpoint {
            generation: NonZeroU64::new(generation).unwrap(),
            source_commitment: [byte; 32],
            keyset_commitment: [byte + 1; 32],
        }
    }

    fn planned_transition(
        source: [u8; 32],
        operation: [u8; 16],
        previous: RollbackCheckpoint,
        mutation_digest: [u8; 32],
    ) -> RollbackTransition {
        RollbackTransition::prepare(
            source,
            AuthorizationId::from_bytes(operation),
            previous,
            mutation_digest,
            previous.keyset_commitment,
        )
        .unwrap()
    }

    fn signed_transition(
        signer: &SigningKey,
        transition: RollbackTransition,
    ) -> SignedRollbackTransition {
        SignedRollbackTransition {
            signature: signer.sign(&transition.signature_message()).to_bytes(),
            transition,
        }
    }

    fn transition(
        signer: &SigningKey,
        source: [u8; 32],
        operation: [u8; 16],
        previous: RollbackCheckpoint,
    ) -> SignedRollbackTransition {
        signed_transition(
            signer,
            RollbackTransition::prepare(
                source,
                AuthorizationId::from_bytes(operation),
                previous,
                [17; 32],
                previous.keyset_commitment,
            )
            .unwrap(),
        )
    }

    fn handover(
        schedule: &RootKeySchedule,
        transition: &RollbackTransition,
        old: &SigningKey,
        new: &SigningKey,
    ) -> RootHandoverCertificate {
        schedule.prepare_handover(transition, old, new).unwrap()
    }

    #[test]
    fn handover_is_dual_signed_exact_and_activates_only_at_successor() {
        let source = [1; 32];
        let witness = [2; 32];
        let old = SigningKey::from_bytes(&[3; 32]);
        let new = SigningKey::from_bytes(&[4; 32]);
        let base =
            RootKeySchedule::single_root(source, witness, old.verifying_key().to_bytes()).unwrap();
        let previous = checkpoint(1, 5);
        let rotation_plan = planned_transition(source, [6; 16], previous, [17; 32]);
        let schedule = base.with_handover(&rotation_plan, &old, &new).unwrap();
        assert_eq!(
            schedule.root_at(1).to_bytes(),
            old.verifying_key().to_bytes()
        );
        assert_eq!(
            schedule.root_at(2).to_bytes(),
            new.verifying_key().to_bytes()
        );
        assert_eq!(schedule.commitment_at(1), *base.genesis_commitment());
        assert_ne!(schedule.commitment_at(2), *base.genesis_commitment());
        let encoded = schedule.encode();
        let decoded =
            RootKeySchedule::decode(source, witness, old.verifying_key().to_bytes(), &encoded)
                .unwrap();
        assert_eq!(decoded.commitment_at(2), schedule.commitment_at(2));
        assert_eq!(
            decoded.root_at(2).to_bytes(),
            new.verifying_key().to_bytes()
        );
        assert!(RootKeySchedule::decode(
            source,
            witness,
            old.verifying_key().to_bytes(),
            &encoded[..encoded.len() - 1],
        )
        .is_err());
        let mut altered_chain = encoded;
        let last = altered_chain.len() - 1;
        altered_chain[last] ^= 1;
        assert!(RootKeySchedule::decode(
            source,
            witness,
            old.verifying_key().to_bytes(),
            &altered_chain,
        )
        .is_err());

        let rotation = signed_transition(&old, rotation_plan);
        let (prior_pin, next_pin) = schedule.verify_transition(&rotation).unwrap();
        assert_eq!(prior_pin, schedule.commitment_at(1));
        assert_eq!(next_pin, schedule.commitment_at(2));
        let completion = old
            .sign(&completion_signature_message(&rotation.transition))
            .to_bytes();
        schedule
            .verify_completion(&rotation.transition, &completion)
            .unwrap();
        let incoming_signed = signed_transition(&new, rotation.transition.clone());
        schedule.verify_transition(&incoming_signed).unwrap();
        let incoming_completion = new
            .sign(&completion_signature_message(&rotation.transition))
            .to_bytes();
        schedule
            .verify_completion(&rotation.transition, &incoming_completion)
            .unwrap();
        assert!(base.verify_transition(&incoming_signed).is_err());

        let next = transition(&new, source, [7; 16], *rotation.transition.next());
        schedule.verify_transition(&next).unwrap();
        assert!(base.verify_transition(&next).is_err());
    }

    #[test]
    fn handover_rejects_wrong_witness_checkpoint_signature_and_reused_roots() {
        let source = [11; 32];
        let witness = [12; 32];
        let old = SigningKey::from_bytes(&[13; 32]);
        let new = SigningKey::from_bytes(&[14; 32]);
        let base =
            RootKeySchedule::single_root(source, witness, old.verifying_key().to_bytes()).unwrap();
        let first_plan = planned_transition(source, [16; 16], checkpoint(1, 15), [17; 32]);
        let certificate = handover(&base, &first_plan, &old, &new);
        assert!(RootKeySchedule::new(
            source,
            [99; 32],
            old.verifying_key().to_bytes(),
            vec![certificate.clone()],
        )
        .is_err());
        let mut bad_new_proof = certificate.clone();
        bad_new_proof.next_signature = [0; 64];
        assert!(RootKeySchedule::new(
            source,
            witness,
            old.verifying_key().to_bytes(),
            vec![bad_new_proof],
        )
        .is_err());
        let mut changed_checkpoint = certificate.clone();
        changed_checkpoint.transition =
            planned_transition(source, [16; 16], checkpoint(1, 77), [17; 32]);
        assert!(RootKeySchedule::new(
            source,
            witness,
            old.verifying_key().to_bytes(),
            vec![changed_checkpoint],
        )
        .is_err());
        let first_schedule = RootKeySchedule::new(
            source,
            witness,
            old.verifying_key().to_bytes(),
            vec![certificate.clone()],
        )
        .unwrap();
        let third = SigningKey::from_bytes(&[19; 32]);
        let duplicate_plan = planned_transition(source, [16; 16], checkpoint(2, 17), [17; 32]);
        assert!(first_schedule
            .prepare_handover(&duplicate_plan, &new, &third)
            .is_err());
        let reused_plan = planned_transition(source, [18; 16], checkpoint(2, 17), [17; 32]);
        assert!(first_schedule
            .prepare_handover(&reused_plan, &new, &old)
            .is_err());
    }

    #[test]
    fn stale_schedule_pin_differs_after_rotation_and_rejects_wrong_handover_slot() {
        let source = [21; 32];
        let witness = [22; 32];
        let old = SigningKey::from_bytes(&[23; 32]);
        let new = SigningKey::from_bytes(&[24; 32]);
        let base =
            RootKeySchedule::single_root(source, witness, old.verifying_key().to_bytes()).unwrap();
        let handover_plan = planned_transition(source, [26; 16], checkpoint(4, 25), [17; 32]);
        let certificate = handover(&base, &handover_plan, &old, &new);
        let extended = RootKeySchedule::new(
            source,
            witness,
            old.verifying_key().to_bytes(),
            vec![certificate],
        )
        .unwrap();
        assert_eq!(base.commitment_at(4), extended.commitment_at(4));
        assert_ne!(base.commitment_at(5), extended.commitment_at(5));
        let impostor = transition(&old, source, [27; 16], checkpoint(4, 25));
        assert!(extended.verify_transition(&impostor).is_err());
        let altered_mutation = planned_transition(source, [26; 16], checkpoint(4, 25), [88; 32]);
        let altered_signed = signed_transition(&old, altered_mutation);
        assert!(extended.verify_transition(&altered_signed).is_err());
    }
}
