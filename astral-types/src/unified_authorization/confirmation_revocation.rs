//! Pure before/after candidate for withdrawing a binding confirmation.
//!
//! This does not authorize or execute a withdrawal. The durable owner must
//! prove complete inputs, lock and recheck the same before-image, evaluate
//! every affected rule, and atomically commit source, audit and publication.

use super::{
    binding_confirmation_set_digest, classify_binding_confirmations,
    confirmation_timeline_valid_at, parse_confirmation_time, AuthorizationId,
    BindingConfirmationRecord, BindingConfirmationState, Removal,
};

pub struct BindingConfirmationRevocationInput<'a> {
    pub binding_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub beneficiary_user_id: AuthorizationId,
    pub confirmation_id: AuthorizationId,
    pub expected_set_digest: [u8; 32],
    pub confirmations: &'a [BindingConfirmationRecord],
    pub revoked_by: AuthorizationId,
    pub revoked_at: i64,
    pub observed_at: i64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum BindingConfirmationRevocationError {
    #[error("invalid revocation identity or time")]
    Invalid,
    #[error("confirmation set or target conflicts with the expected before-image")]
    Conflict,
}

/// A deterministic candidate, not a proof of source completeness or consent.
pub struct BindingConfirmationRevocationCandidate {
    before_digest: [u8; 32],
    after_digest: [u8; 32],
    confirmations: Vec<BindingConfirmationRecord>,
}

impl BindingConfirmationRevocationCandidate {
    pub fn before_digest(&self) -> &[u8; 32] {
        &self.before_digest
    }

    pub fn after_digest(&self) -> &[u8; 32] {
        &self.after_digest
    }

    pub fn confirmations(&self) -> &[BindingConfirmationRecord] {
        &self.confirmations
    }
}

pub fn prepare_binding_confirmation_revocation(
    input: BindingConfirmationRevocationInput<'_>,
) -> Result<BindingConfirmationRevocationCandidate, BindingConfirmationRevocationError> {
    use BindingConfirmationRevocationError as Error;
    if [
        input.binding_id,
        input.rule_set_id,
        input.beneficiary_user_id,
        input.confirmation_id,
        input.revoked_by,
    ]
    .iter()
    .any(|id| id.as_bytes() == &[0; 16])
        || input.expected_set_digest == [0; 32]
        || input.confirmations.len() > 64
        || input.revoked_at <= 0
        || input.observed_at < input.revoked_at
    {
        return Err(Error::Invalid);
    }
    if input.confirmations.iter().any(|confirmation| {
        !confirmation_timeline_valid_at(
            &confirmation.confirmed_at,
            confirmation.revocation,
            input.observed_at,
        )
    }) || classify_binding_confirmations(
        input.confirmations,
        input.binding_id,
        input.rule_set_id,
        input.beneficiary_user_id,
    ) != BindingConfirmationState::Active
    {
        return Err(Error::Conflict);
    }
    let before_digest =
        binding_confirmation_set_digest(input.binding_id, input.rule_set_id, input.confirmations)
            .map_err(|_| Error::Conflict)?;
    if before_digest != input.expected_set_digest {
        return Err(Error::Conflict);
    }
    let mut confirmations = input.confirmations.to_vec();
    let target = confirmations
        .iter_mut()
        .find(|confirmation| confirmation.confirmation_id == input.confirmation_id)
        .ok_or(Error::Conflict)?;
    if target.revocation.is_some()
        || parse_confirmation_time(&target.confirmed_at)
            .is_none_or(|confirmed_at| input.revoked_at < confirmed_at)
    {
        return Err(Error::Conflict);
    }
    target.revocation = Some(Removal {
        removed_at: input.revoked_at,
        removed_by: input.revoked_by,
    });
    if classify_binding_confirmations(
        &confirmations,
        input.binding_id,
        input.rule_set_id,
        input.beneficiary_user_id,
    ) != BindingConfirmationState::Withdrawn
    {
        return Err(Error::Conflict);
    }
    let after_digest =
        binding_confirmation_set_digest(input.binding_id, input.rule_set_id, &confirmations)
            .map_err(|_| Error::Conflict)?;
    Ok(BindingConfirmationRevocationCandidate {
        before_digest,
        after_digest,
        confirmations,
    })
}

#[cfg(test)]
mod tests;
