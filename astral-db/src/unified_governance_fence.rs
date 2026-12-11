//! Verify node signatures against a deployment-pinned membership.
//!
//! Signature verification is not a durable acknowledgement, a proof of
//! request drain, an exact content reconciliation, or cluster completion.
//! The future barrier store must independently enforce the writer identity,
//! current membership, node incarnation, ordered state transitions and durable
//! acknowledgement before a governance source transaction may commit.

use astral_types::unified_authorization::{
    fence_plan_admission_message, FenceMembership, FencePlan, SignedCandidateContent,
    SignedFenceAck, SignedFenceMemberTransition, SignedFencePlanAdmission, SignedFenceRecovery,
    SignedFenceRecoverySet,
};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;

mod ack_reconcile;
mod active_snapshot;
mod all_applied;
mod all_fenced;
mod applied_ack;
mod candidate_observation;
mod committed;
mod fenced_ack;
mod member_transition;
mod membership;
mod pending_snapshot;
mod preparing_history;
mod recovery_preparing_ack;
mod recovery_set;
mod session_verifier;
pub use ack_reconcile::{reconcile_fenced_ack, FenceAckReceipt, FenceAckReconcileError};
pub use active_snapshot::{
    lock_active_fence_snapshot, relock_unchanged_active_fence_snapshot, ActiveFencePhase,
    ActiveFenceSnapshotError, ActiveFenceSnapshotStamp, LockedActiveFenceSnapshot,
    RecoveredActiveFence,
};
#[cfg(any(test, feature = "test-support"))]
pub use all_applied::{lock_all_applied_from_store, LockedAllApplied};
pub use all_applied::{lock_all_applied_with_ledger, AllAppliedError, LockedAllAppliedWithLedger};
pub use all_fenced::{
    lock_all_fenced, lock_all_fenced_from_store, AllFencedError, LockedAllFenced,
};
pub use applied_ack::{
    reconcile_applied_ack, stage_applied_ack_in_transaction, AppliedAckError, AppliedAckReceipt,
    SignedFenceAckPair, UncommittedAppliedAck,
};
pub use candidate_observation::{
    reconcile_candidate_observation, stage_candidate_observation_in_transaction,
    CandidateObservationError, CandidateObservationReceipt, UncommittedCandidateObservation,
};
pub use committed::{
    reconcile_committed_fence_in_transaction, reconcile_published_fence_in_transaction,
    recover_committed_fence_ledger_in_transaction, recover_published_fence_ledger_in_transaction,
    CommittedFenceReceipt, CommittedFenceReconcileError, RecoveredCommittedFenceLedger,
    RecoveredPublishedFenceLedger,
};
pub use fenced_ack::{
    recover_advanced_plan_under_membership, recover_preparing_plan_under_membership,
    recover_published_plan_under_membership, stage_fenced_ack_in_transaction,
    verify_preparing_plan_under_membership, AdvancedFencePhase, FenceAckWriteError,
    RecoveredAdvancedFence, RecoveredPreparingFence, RecoveredPublishedFence, UncommittedFenceAck,
};
pub use member_transition::{
    reconcile_member_transition, stage_member_transition_in_transaction,
    FenceMemberTransitionError, MemberTransitionReceipt, UncommittedMemberTransition,
};
pub use membership::{
    lock_fence_membership_in_transaction, FenceMembershipCaptureError, FenceNodeState,
    LockedFenceMembership, LockedFenceNode,
};
pub use pending_snapshot::{
    lock_preparing_fence_snapshot, relock_unchanged_preparing_fence_snapshot,
    LockedPreparingFenceSnapshot, PendingFenceSnapshotError, PreparingFenceSnapshotStamp,
};
pub use preparing_history::{
    verify_preparing_participant_history_in_transaction, PreparingParticipantHistory,
    PreparingParticipantHistoryError, PreparingParticipantState,
};
pub use recovery_preparing_ack::{
    read_recovered_preparing_acks_in_transaction, stage_recovered_preparing_acks_in_transaction,
    RecoveredPreparingAcksError, RecoveredPreparingAcksReceipt,
};
pub use recovery_set::{
    read_recovery_set_in_transaction, stage_recovery_set_in_transaction, RecoveryFenceSetError,
    RecoveryFenceSetReceipt,
};
pub use session_verifier::{
    ExpectedSessionFenceAck, SessionFenceVerificationError, SessionFenceVerifier,
    VerifiedSessionFenceAck, VerifiedSessionFenceAdmission, VerifiedSessionFencePlan,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GovernanceFenceVerificationError {
    #[error("membership or node verification key is invalid")]
    Invalid,
    #[error("fence plan or acknowledgement does not match pinned authority")]
    Conflict,
}

/// Holds an independently supplied membership pin. The caller must establish
/// that the pin actually covers every process able to serve requests.
pub struct GovernanceFenceVerifier {
    membership: FenceMembership,
}

/// The independently pinned node and governance verifiers used together.
#[derive(Clone, Copy)]
pub struct GovernanceFenceVerifiers<'a> {
    fence: &'a GovernanceFenceVerifier,
    governance: &'a UnifiedGovernanceAdmissionVerifier,
}

impl<'a> GovernanceFenceVerifiers<'a> {
    pub fn new(
        fence: &'a GovernanceFenceVerifier,
        governance: &'a UnifiedGovernanceAdmissionVerifier,
    ) -> Self {
        Self { fence, governance }
    }
}

/// Cryptographic verification only; the material remains an uncommitted
/// observation until a bounded, fenced store checks and persists it.
pub struct VerifiedFenceAck {
    signed: SignedFenceAck,
}

/// Cryptographic correlation only; this does not prove the preflight's locked
/// scope is still held, its deadline is current, or any barrier was committed.
pub struct VerifiedFencePlanAdmission {
    signed: SignedFencePlanAdmission,
    plan_digest: [u8; 32],
}

impl VerifiedFencePlanAdmission {
    pub fn signed(&self) -> &SignedFencePlanAdmission {
        &self.signed
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
}

impl VerifiedFenceAck {
    pub fn signed(&self) -> &SignedFenceAck {
        &self.signed
    }
}

impl GovernanceFenceVerifier {
    pub fn verify_recovery_set(
        &self,
        signed: &SignedFenceRecoverySet,
    ) -> Result<(), GovernanceFenceVerificationError> {
        let member = signed
            .material
            .member(&self.membership)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let message = signed
            .material
            .signature_message(&self.membership)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)
    }
    /// Verify only the recovery claim's signature, not its local or durable state.
    pub fn verify_recovery(
        &self,
        plan: &FencePlan,
        signed: &SignedFenceRecovery,
    ) -> Result<(), GovernanceFenceVerificationError> {
        if !self.matches_membership(plan.membership()) {
            return Err(GovernanceFenceVerificationError::Conflict);
        }
        let member = signed
            .material
            .fence
            .validate_for(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let message = signed
            .material
            .signature_message(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)
    }
    /// Verify only the member's pinned signature; the storage owner must
    /// separately enforce current state, generation, revision and durable CAS.
    pub fn verify_member_transition(
        &self,
        signed: &SignedFenceMemberTransition,
    ) -> Result<(), GovernanceFenceVerificationError> {
        let member = signed
            .material
            .validate_for(&self.membership)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let message = signed
            .material
            .signature_message(&self.membership)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)
    }
    pub fn new(
        expected_database_fingerprint: [u8; 32],
        membership: FenceMembership,
    ) -> Result<Self, GovernanceFenceVerificationError> {
        if expected_database_fingerprint == [0; 32]
            || membership.database_fingerprint() != &expected_database_fingerprint
        {
            return Err(GovernanceFenceVerificationError::Conflict);
        }
        for member in membership.members() {
            let key = VerifyingKey::from_bytes(member.verification_key())
                .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
            if key.is_weak() {
                return Err(GovernanceFenceVerificationError::Invalid);
            }
        }
        Ok(Self { membership })
    }

    /// Compare with the independently installed pin; this is not proof that
    /// the pin covers all real deployment nodes or writers.
    pub fn matches_membership(&self, membership: &FenceMembership) -> bool {
        &self.membership == membership
    }

    pub fn database_fingerprint(&self) -> &[u8; 32] {
        self.membership.database_fingerprint()
    }

    /// Cryptographic verification of a candidate observation only. The
    /// caller must separately verify the durable predecessor and local state.
    pub fn verify_candidate_content(
        &self,
        plan: &FencePlan,
        candidate: &SignedCandidateContent,
    ) -> Result<(), GovernanceFenceVerificationError> {
        if plan.membership() != &self.membership {
            return Err(GovernanceFenceVerificationError::Conflict);
        }
        let member = candidate
            .material
            .fenced
            .validate_for(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let message = candidate
            .material
            .signature_message(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&candidate.signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)
    }

    pub fn verify(
        &self,
        plan: &FencePlan,
        ack: &SignedFenceAck,
    ) -> Result<VerifiedFenceAck, GovernanceFenceVerificationError> {
        if plan.membership() != &self.membership {
            return Err(GovernanceFenceVerificationError::Conflict);
        }
        let member = ack
            .material
            .validate_for(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let message = ack
            .material
            .signature_message(plan)
            .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(member.verification_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        key.verify_strict(&message, &Signature::from_bytes(&ack.signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        Ok(VerifiedFenceAck {
            signed: ack.clone(),
        })
    }

    /// Verify both the original governance admission and its distinct
    /// plan-binding signature against the independently pinned authority key.
    pub fn verify_plan_admission(
        &self,
        plan: &FencePlan,
        signed: &SignedFencePlanAdmission,
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<VerifiedFencePlanAdmission, GovernanceFenceVerificationError> {
        if plan.membership() != &self.membership {
            return Err(GovernanceFenceVerificationError::Conflict);
        }
        governance
            .verify_signature(&signed.governance_admission)
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        let message = fence_plan_admission_message(
            plan,
            &signed.governance_admission,
            &signed.request_digest,
        )
        .map_err(|_| GovernanceFenceVerificationError::Conflict)?;
        let key = VerifyingKey::from_bytes(&governance.pinned_key())
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        if key.is_weak() {
            return Err(GovernanceFenceVerificationError::Invalid);
        }
        key.verify_strict(&message, &Signature::from_bytes(&signed.plan_signature))
            .map_err(|_| GovernanceFenceVerificationError::Invalid)?;
        Ok(VerifiedFencePlanAdmission {
            signed: signed.clone(),
            plan_digest: *plan.digest(),
        })
    }
}

#[cfg(test)]
mod tests;
