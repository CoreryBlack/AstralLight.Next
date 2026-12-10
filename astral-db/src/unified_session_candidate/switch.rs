//! Prepare a refresh-authenticated card switch without mutating a session.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    validate_card_references, AuthorizationId, CandidateIdentity, IdentityCardRecord,
    LifecycleState, TenantRecord, UserCardRecord, UserRecord, ValidityWindow,
};
use policy_engine::unified_rules::CandidateSessionBinding;
use sha2::{Digest, Sha256};

use crate::unified_candidate::{CaptureCoverage, CardCandidateCapture};

use super::{LockedTargetCardCandidate, RefreshSessionCandidate, SessionCandidateError};

/// Before/after candidate, never a durable switch receipt or token admission.
///
/// The writer must authenticate the old refresh credential, revalidate the
/// session and target card, CAS all dependencies, rotate refresh and access,
/// write audit/outbox in the same transaction and prove commit before delivery.
pub struct SessionSwitchCandidate {
    pub operation_id: AuthorizationId,
    pub source_identity: CandidateIdentity,
    pub target_identity: CandidateIdentity,
    pub previous_refresh_token_id: AuthorizationId,
    pub previous_refresh_generation: NonZeroU64,
    pub previous_session_version: NonZeroU64,
    pub previous_session_epoch: NonZeroU64,
    /// Latest time at which the authenticated source session remains valid.
    pub source_valid_until: i64,
    pub next_session: CandidateSessionBinding,
    pub new_refresh_token_id: AuthorizationId,
    pub identity_generation: NonZeroU64,
    pub target_card_generation: NonZeroU64,
    pub target_identity_validity: Option<ValidityWindow>,
    pub target_card_validity: Option<ValidityWindow>,
    pub source_session_facts_hash: [u8; 32],
    pub switch_digest: [u8; 32],
    pub coverage: CaptureCoverage,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionSwitchError {
    #[error("source refresh session is not a valid candidate")]
    Source(#[from] SessionCandidateError),
    #[error("target identity or card facts are missing")]
    MissingTarget,
    #[error("target card does not belong to the authenticated user")]
    InvalidTarget,
    #[error("switch operation or token identity is invalid")]
    InvalidOperation,
    #[error("session revision is exhausted")]
    Exhausted,
}

fn next(value: NonZeroU64) -> Result<NonZeroU64, SessionSwitchError> {
    value
        .get()
        .checked_add(1)
        .filter(|next| *next < u64::MAX)
        .and_then(NonZeroU64::new)
        .ok_or(SessionSwitchError::Exhausted)
}

fn hash_window(hash: &mut Sha256, window: Option<ValidityWindow>) {
    match window {
        None => hash.update([0]),
        Some(window) => {
            hash.update([1]);
            for boundary in [window.from, window.until] {
                match boundary {
                    None => hash.update([0]),
                    Some(value) => {
                        hash.update([1]);
                        hash.update(value.to_be_bytes());
                    }
                }
            }
        }
    }
}

impl SessionSwitchCandidate {
    fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-identity/refresh-session-switch/2\0");
        for id in [
            self.operation_id,
            self.source_identity.user_id,
            self.source_identity.identity_card_id,
            self.source_identity.user_card_id,
            self.source_identity.tenant_id,
            self.target_identity.user_card_id,
            self.target_identity.tenant_id,
            self.next_session.session_id,
            self.next_session.family_id,
            self.previous_refresh_token_id,
            self.next_session.token_id,
            self.new_refresh_token_id,
        ] {
            hash.update(id.as_bytes());
        }
        for generation in [
            self.previous_session_version,
            self.previous_session_epoch,
            self.previous_refresh_generation,
            self.next_session.generation,
            self.next_session.epoch,
            self.identity_generation,
            self.target_card_generation,
        ] {
            hash.update(generation.get().to_be_bytes());
        }
        hash.update(self.source_session_facts_hash);
        hash.update(self.source_valid_until.to_be_bytes());
        hash_window(&mut hash, self.target_identity_validity);
        hash_window(&mut hash, self.target_card_validity);
        hash.finalize().into()
    }

    /// Detect local mutation of the candidate, not forged or stale authority.
    pub fn has_valid_integrity(&self) -> bool {
        [
            self.operation_id,
            self.source_identity.user_id,
            self.source_identity.identity_card_id,
            self.source_identity.user_card_id,
            self.source_identity.tenant_id,
            self.target_identity.user_card_id,
            self.target_identity.tenant_id,
            self.previous_refresh_token_id,
            self.next_session.session_id,
            self.next_session.family_id,
            self.next_session.token_id,
            self.new_refresh_token_id,
        ]
        .into_iter()
        .all(|id| id.as_bytes() != &[0; 16])
            && self.source_identity.user_id == self.target_identity.user_id
            && self.source_identity.identity_card_id == self.target_identity.identity_card_id
            && self.source_identity.user_card_id != self.target_identity.user_card_id
            && self.new_refresh_token_id != self.previous_refresh_token_id
            && self.new_refresh_token_id != self.next_session.token_id
            && self.identity_generation.get() < u64::MAX
            && self.target_card_generation.get() < u64::MAX
            && self.source_valid_until > 0
            && next(self.previous_refresh_generation).is_ok()
            && self
                .target_identity_validity
                .is_none_or(|window| window.is_valid())
            && self
                .target_card_validity
                .is_none_or(|window| window.is_valid())
            && next(self.previous_session_version).ok() == Some(self.next_session.generation)
            && next(self.previous_session_epoch).ok() == Some(self.next_session.epoch)
            && astral_common::middleware::constant_time_eq(&self.digest(), &self.switch_digest)
    }
}

struct TargetParts<'a> {
    requested: CandidateIdentity,
    user: &'a UserRecord,
    identity: &'a IdentityCardRecord,
    card: &'a UserCardRecord,
    tenant: &'a TenantRecord,
    identity_generation: NonZeroU64,
    card_generation: NonZeroU64,
    coverage: CaptureCoverage,
}

impl RefreshSessionCandidate {
    /// Prepare a switch using a refresh/session candidate. Old access may have
    /// expired; the session owner must still prove this refresh is current.
    pub fn prepare_switch_candidate(
        &self,
        target: &CardCandidateCapture,
        operation_id: AuthorizationId,
        new_access_token_id: AuthorizationId,
        new_refresh_token_id: AuthorizationId,
        observed_at: i64,
    ) -> Result<SessionSwitchCandidate, SessionSwitchError> {
        let (
            Some(user),
            Some(identity),
            Some(card),
            Some(tenant),
            Some(identity_generation),
            Some(card_generation),
        ) = (
            &target.user,
            &target.identity_card,
            &target.user_card,
            &target.tenant,
            target.generations.identity,
            target.generations.binding_set,
        )
        else {
            return Err(SessionSwitchError::MissingTarget);
        };
        self.prepare_switch_from_parts(
            TargetParts {
                requested: target.requested,
                user,
                identity,
                card,
                tenant,
                identity_generation,
                card_generation,
                coverage: target.coverage,
            },
            operation_id,
            new_access_token_id,
            new_refresh_token_id,
            observed_at,
        )
    }

    /// Build the same candidate from rows locked in the caller's transaction.
    /// Neither the locks nor this candidate establish external eligibility.
    pub fn prepare_locked_switch_candidate(
        &self,
        target: &LockedTargetCardCandidate,
        operation_id: AuthorizationId,
        new_access_token_id: AuthorizationId,
        new_refresh_token_id: AuthorizationId,
        observed_at: i64,
    ) -> Result<SessionSwitchCandidate, SessionSwitchError> {
        if target
            .source_card_validity
            .is_some_and(|window| !window.contains(observed_at))
        {
            return Err(SessionCandidateError::Inactive.into());
        }
        self.prepare_switch_from_parts(
            TargetParts {
                requested: target.requested,
                user: &target.user,
                identity: &target.identity_card,
                card: &target.card,
                tenant: &target.tenant,
                identity_generation: target.identity_generation,
                card_generation: target.card_generation,
                coverage: target.coverage,
            },
            operation_id,
            new_access_token_id,
            new_refresh_token_id,
            observed_at,
        )
    }

    fn prepare_switch_from_parts(
        &self,
        target: TargetParts<'_>,
        operation_id: AuthorizationId,
        new_access_token_id: AuthorizationId,
        new_refresh_token_id: AuthorizationId,
        observed_at: i64,
    ) -> Result<SessionSwitchCandidate, SessionSwitchError> {
        if operation_id.as_bytes() == &[0; 16]
            || new_access_token_id.as_bytes() == &[0; 16]
            || new_refresh_token_id.as_bytes() == &[0; 16]
            || new_refresh_token_id == self.refresh_token_id
            || new_refresh_token_id == new_access_token_id
        {
            return Err(SessionSwitchError::InvalidOperation);
        }
        if observed_at <= 0 || observed_at >= self.valid_until {
            return Err(SessionCandidateError::Inactive.into());
        }
        if target.requested.user_id != self.identity.user_id
            || target.requested.identity_card_id != self.identity.identity_card_id
            || target.requested.user_card_id == self.identity.user_card_id
            || target.user.user_id != target.requested.user_id
            || target.user.state != LifecycleState::Active
            || target.tenant.tenant_id != target.requested.tenant_id
            || target.tenant.state != LifecycleState::Active
            || target.card_generation.get() == u64::MAX
            || target.identity_generation.get() == u64::MAX
            || validate_card_references(target.requested, target.identity, target.card, observed_at)
                .is_err()
        {
            return Err(SessionSwitchError::InvalidTarget);
        }
        let next_session = CandidateSessionBinding {
            session_id: self.session_id,
            token_id: new_access_token_id,
            family_id: self.family_id,
            generation: next(self.session_version)?,
            epoch: next(self.session_epoch)?,
        };
        let coverage = match (self.coverage, target.coverage) {
            (CaptureCoverage::Unknown, CaptureCoverage::Unknown) => CaptureCoverage::Unknown,
        };
        let mut candidate = SessionSwitchCandidate {
            operation_id,
            source_identity: self.identity,
            target_identity: target.requested,
            previous_refresh_token_id: self.refresh_token_id,
            previous_refresh_generation: self.refresh_generation,
            previous_session_version: self.session_version,
            previous_session_epoch: self.session_epoch,
            source_valid_until: self.valid_until,
            next_session,
            new_refresh_token_id,
            identity_generation: target.identity_generation,
            target_card_generation: target.card_generation,
            target_identity_validity: ValidityWindow::normalize_optional(target.identity.validity),
            target_card_validity: ValidityWindow::normalize_optional(target.card.validity),
            source_session_facts_hash: self.source_facts_hash,
            switch_digest: [0; 32],
            coverage,
        };
        candidate.switch_digest = candidate.digest();
        if !candidate.has_valid_integrity() {
            return Err(SessionSwitchError::InvalidOperation);
        }
        Ok(candidate)
    }
}
