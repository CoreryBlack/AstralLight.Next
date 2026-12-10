//! Exact version transitions for the future governed SDK mapping writer.
//!
//! Validation here is not a policy decision, lock, or commit proof. A writer
//! must first prove the signed before-image and hold the same transaction for
//! every required old/new scope decision, history, audit, and source mutation.

use super::{SdkMappingAdmissionError, SdkMappingRecord, SdkMappingState};

/// The explicit registry action needed for a mapping transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkMappingAction {
    Create,
    Update,
    Delete,
}

impl SdkMappingAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

/// A proposed next record and its expected committed predecessor generation.
#[derive(Clone, Debug)]
pub struct SdkMappingTransition {
    record: SdkMappingRecord,
    expected_generation: u64,
}

impl SdkMappingTransition {
    pub fn new(
        record: SdkMappingRecord,
        expected_generation: u64,
    ) -> Result<Self, SdkMappingAdmissionError> {
        record.validate()?;
        if expected_generation.checked_add(1) != Some(record.generation.get()) {
            return Err(SdkMappingAdmissionError::Conflict);
        }
        Ok(Self {
            record,
            expected_generation,
        })
    }

    pub fn record(&self) -> &SdkMappingRecord {
        &self.record
    }

    pub fn expected_generation(&self) -> u64 {
        self.expected_generation
    }

    /// Check a locked, independently signature-verified before-image at the
    /// writer's current time. Reactivating a disabled, revoked or expired
    /// mapping needs CREATE, never replay of an old grant.
    /// The caller must separately authorize the previous and next tenant when
    /// a tenant mapping changes its internal target.
    pub fn action_at(
        &self,
        previous: Option<&SdkMappingRecord>,
        observed_at: i64,
    ) -> Result<SdkMappingAction, SdkMappingAdmissionError> {
        if observed_at <= 0 || self.record.valid_until <= observed_at {
            return Err(SdkMappingAdmissionError::Conflict);
        }
        let Some(previous) = previous else {
            return if self.expected_generation == 0 && self.record.state == SdkMappingState::Active
            {
                Ok(SdkMappingAction::Create)
            } else {
                Err(SdkMappingAdmissionError::Conflict)
            };
        };
        previous.validate()?;
        if previous.generation.get() != self.expected_generation
            || previous.key_digest()? != self.record.key_digest()?
            || previous.operation_id == self.record.operation_id
        {
            return Err(SdkMappingAdmissionError::Conflict);
        }
        match (previous.state, self.record.state) {
            (SdkMappingState::Active, SdkMappingState::Active)
                if previous.valid_until <= observed_at =>
            {
                Ok(SdkMappingAction::Create)
            }
            (SdkMappingState::Active, SdkMappingState::Active) => Ok(SdkMappingAction::Update),
            (SdkMappingState::Active, SdkMappingState::Disabled | SdkMappingState::Revoked)
            | (SdkMappingState::Disabled, SdkMappingState::Revoked) => Ok(SdkMappingAction::Delete),
            (SdkMappingState::Disabled | SdkMappingState::Revoked, SdkMappingState::Active) => {
                Ok(SdkMappingAction::Create)
            }
            _ => Err(SdkMappingAdmissionError::Conflict),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use astral_types::unified_authorization::AuthorizationId;

    use super::*;
    use crate::unified_sdk_mapping::SdkMappingValue;

    fn record(generation: u64, state: SdkMappingState) -> SdkMappingRecord {
        SdkMappingRecord {
            app_id: "application".into(),
            generation: NonZeroU64::new(generation).unwrap(),
            state,
            valid_until: 500,
            operation_id: AuthorizationId::from_bytes([generation as u8; 16]),
            value: SdkMappingValue::Tenant {
                external_tenant_id: "tenant".into(),
                tenant_id: AuthorizationId::from_bytes([11; 16]),
            },
        }
    }

    #[test]
    fn generation_and_reactivation_require_distinct_explicit_actions() {
        let create = SdkMappingTransition::new(record(1, SdkMappingState::Active), 0).unwrap();
        assert_eq!(create.action_at(None, 100), Ok(SdkMappingAction::Create));
        assert!(SdkMappingTransition::new(record(2, SdkMappingState::Active), 0).is_err());
        let initial = record(1, SdkMappingState::Active);
        let revoke = SdkMappingTransition::new(record(2, SdkMappingState::Revoked), 1).unwrap();
        assert_eq!(
            revoke.action_at(Some(&initial), 100),
            Ok(SdkMappingAction::Delete)
        );
        assert!(revoke.action_at(None, 100).is_err());
        let regrant = SdkMappingTransition::new(record(3, SdkMappingState::Active), 2).unwrap();
        assert_eq!(
            regrant.action_at(Some(revoke.record()), 100),
            Ok(SdkMappingAction::Create)
        );
        let repeat = SdkMappingTransition::new(record(3, SdkMappingState::Revoked), 2).unwrap();
        assert!(repeat.action_at(Some(revoke.record()), 100).is_err());
    }

    #[test]
    fn expected_predecessor_and_mapping_key_cannot_be_substituted() {
        let initial = record(1, SdkMappingState::Active);
        let update = SdkMappingTransition::new(record(2, SdkMappingState::Active), 1).unwrap();
        assert_eq!(
            update.action_at(Some(&initial), 100),
            Ok(SdkMappingAction::Update)
        );
        let mut other = initial.clone();
        other.app_id = "other_application".into();
        assert!(update.action_at(Some(&other), 100).is_err());
        other = initial.clone();
        other.operation_id = update.record().operation_id;
        assert!(update.action_at(Some(&other), 100).is_err());
        other = initial;
        other.generation = NonZeroU64::new(2).unwrap();
        assert!(update.action_at(Some(&other), 100).is_err());
    }

    #[test]
    fn expired_active_mapping_requires_create_and_invalid_times_fail_closed() {
        let previous = record(1, SdkMappingState::Active);
        let mut next = record(2, SdkMappingState::Active);
        next.valid_until = 900;
        let transition = SdkMappingTransition::new(next, 1).unwrap();
        assert_eq!(
            transition.action_at(Some(&previous), 499),
            Ok(SdkMappingAction::Update)
        );
        assert_eq!(
            transition.action_at(Some(&previous), 500),
            Ok(SdkMappingAction::Create)
        );
        assert_eq!(
            transition.action_at(Some(&previous), 501),
            Ok(SdkMappingAction::Create)
        );
        assert!(transition.action_at(Some(&previous), 0).is_err());
        assert!(transition.action_at(Some(&previous), 900).is_err());
    }
}
