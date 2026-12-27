//! The CAS that accepts a business commit competes with hold_observed on
//! exactly the same snapshot. An uncertain dispatch outlives the HTTP future.
use super::*;

#[derive(Clone, Default)]
pub(super) struct Effects {
    sequence: u64,
    pub(super) pending: OrdMap<[u8; 32], Pending>,
    scopes: OrdMap<LocalFenceScope, Totals>,
}
#[derive(Clone)]
pub(super) struct Pending {
    observation: LocalFenceObservation,
    sequence: u64,
}
#[derive(Clone, Copy, Default)]
struct Totals {
    through: u64,
    admitted: u64,
    committed: u64,
    aborted: u64,
    chain: [u8; 32],
}

/// Counts are per dependency edge. A compound operation is admitted in one
/// CAS and contributes exactly once to each of its distinct dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EffectDrain {
    pub through: u64,
    pub admitted: u64,
    pub committed: u64,
    pub aborted: u64,
    pub commitment: [u8; 32],
}
impl EffectDrain {
    pub fn complete(&self) -> bool {
        self.commitment != [0; 32]
            && self.committed.checked_add(self.aborted) == Some(self.admitted)
            && (self.admitted == 0 || self.through > 0)
    }
}

impl LocalRequestFence {
    pub fn admit_effect(
        &self,
        observation: &LocalFenceObservation,
        key: [u8; 32],
    ) -> Result<u64, LocalFenceError> {
        if key == [0; 32] || observation.owned_operation.is_some() || observation.review.is_some() {
            return Err(LocalFenceError::Invalid);
        }
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            let old = self.snapshot.load_full();
            self.recheck_in(&old, observation)?;
            if old.effects.pending.contains_key(&key) {
                return Err(LocalFenceError::Conflict);
            }
            if old.effects.pending.len() >= MAX_ACTIVE_REQUESTS {
                return Err(LocalFenceError::Capacity);
            }
            let mut next = (*old).clone();
            let effects = &mut next.effects;
            let sequence = effects
                .sequence
                .checked_add(1)
                .ok_or(LocalFenceError::Capacity)?;
            effects.sequence = sequence;
            for &(scope, _) in observation.dependencies() {
                let total = effects.scopes.entry(scope).or_default();
                total.through = sequence;
                total.admitted += 1;
            }
            if effects.scopes.len() > self.max_scopes {
                return Err(LocalFenceError::Capacity);
            }
            let mut retained = observation.clone();
            retained.registration = observation.registration.group.enter()?;
            effects.pending.insert(
                key,
                Pending {
                    sequence,
                    observation: retained,
                },
            );
            if Arc::ptr_eq(&old, &*self.snapshot.compare_and_swap(&old, Arc::new(next))) {
                return Ok(sequence);
            }
        }
        Err(LocalFenceError::Unavailable)
    }
    /// Only called after a definitive business receipt or before dispatch.
    /// Timeout, task cancellation and missing rows are never an abort.
    pub fn settle_effect(
        &self,
        key: [u8; 32],
        sequence: u64,
        committed: bool,
    ) -> Result<(), LocalFenceError> {
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            let old = self.snapshot.load_full();
            let mut next = (*old).clone();
            let pending = next
                .effects
                .pending
                .remove(&key)
                .filter(|p| p.sequence == sequence)
                .ok_or(LocalFenceError::Changed)?;
            for &(scope, generation) in pending.observation.dependencies() {
                let t = next
                    .effects
                    .scopes
                    .get_mut(&scope)
                    .ok_or(LocalFenceError::Changed)?;
                if committed {
                    t.committed += 1
                } else {
                    t.aborted += 1
                }
                t.chain = Sha256::new()
                    .chain_update(b"astral/effect/1")
                    .chain_update(t.chain)
                    .chain_update(key)
                    .chain_update(sequence.to_be_bytes())
                    .chain_update(generation.to_be_bytes())
                    .chain_update([committed as u8])
                    .finalize()
                    .into();
            }
            if Arc::ptr_eq(&old, &*self.snapshot.compare_and_swap(&old, Arc::new(next))) {
                return Ok(());
            }
        }
        Err(LocalFenceError::Unavailable)
    }
    pub fn pending_effect(&self, key: [u8; 32]) -> Option<(u64, LocalFenceObservation)> {
        self.snapshot
            .load()
            .effects
            .pending
            .get(&key)
            .map(|p| (p.sequence, p.observation.clone()))
    }
    pub fn effect_drain(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
    ) -> Result<Option<EffectDrain>, LocalFenceError> {
        if !self.operation_drained(op, digest)? {
            return Ok(None);
        }
        let state = self.snapshot.load();
        let entry = state
            .operations
            .get(&op)
            .filter(|e| e.state == OperationState::Active && e.digest == digest)
            .ok_or(LocalFenceError::Changed)?;
        let mut h = Sha256::new()
            .chain_update(b"astral/drain/1")
            .chain_update(op.as_bytes())
            .chain_update(digest);
        let mut proof = EffectDrain {
            through: 0,
            admitted: 0,
            committed: 0,
            aborted: 0,
            commitment: [0; 32],
        };
        for scope in entry.scopes.iter() {
            let t = state.effects.scopes.get(scope).copied().unwrap_or_default();
            if t.committed.checked_add(t.aborted) != Some(t.admitted) {
                return Ok(None);
            }
            h.update(serde_json::to_vec(scope).map_err(|_| LocalFenceError::Invalid)?);
            proof.through = proof.through.max(t.through);
            h.update(t.chain);
            proof.admitted = proof
                .admitted
                .checked_add(t.admitted)
                .ok_or(LocalFenceError::Capacity)?;
            proof.committed = proof
                .committed
                .checked_add(t.committed)
                .ok_or(LocalFenceError::Capacity)?;
            proof.aborted = proof
                .aborted
                .checked_add(t.aborted)
                .ok_or(LocalFenceError::Capacity)?;
        }
        proof.commitment = h.finalize().into();
        Ok(Some(proof))
    }
}
