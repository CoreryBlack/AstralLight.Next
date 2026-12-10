//! Bounded registry capture in the same untrusted source snapshot.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use astral_types::unified_authorization::{RegistrationState, RegistryEntry, RegistrySnapshot};
use sqlx::{MySql, Row, Transaction};

use super::CaptureError;

const MAX_RESOURCES: usize = 4096;
const MAX_ROWS: usize = 32768;

fn state(value: &[u8]) -> Result<RegistrationState, CaptureError> {
    match value {
        b"ACTIVE" => Ok(RegistrationState::Active),
        b"RETIRE_REQUESTED" => Ok(RegistrationState::RetireRequested),
        b"RETIRED" => Ok(RegistrationState::Retired),
        _ => Err(CaptureError::InvalidField),
    }
}

pub(super) async fn capture(
    tx: &mut Transaction<'_, MySql>,
    generation: NonZeroU64,
) -> Result<RegistrySnapshot, CaptureError> {
    // One sentinel row prevents a truncated registry from looking complete.
    // Both variable-width columns have one extra character so malformed data
    // fails validation rather than becoming a different, valid identifier.
    let rows = sqlx::query(
        "SELECT LEFT(r.resource_type, 129) AS resource_type, \
         LEFT(r.registration_state, 25) AS registration_state, \
         LEFT(a.action_code, 65) AS action_code \
         FROM unified_auth_resource r LEFT JOIN unified_auth_resource_action a \
         ON a.resource_type = r.resource_type ORDER BY r.resource_type, a.action_code LIMIT ?",
    )
    .bind((MAX_ROWS + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() > MAX_ROWS {
        return Err(CaptureError::TooManyRegistryRows);
    }
    let mut entries: BTreeMap<String, RegistryEntry> = BTreeMap::new();
    for row in rows {
        let resource = String::from_utf8(row.try_get("resource_type")?)
            .map_err(|_| CaptureError::InvalidField)?;
        let registration_state = state(&row.try_get::<Vec<u8>, _>("registration_state")?)?;
        let action: Option<Vec<u8>> = row.try_get("action_code")?;
        let action = action
            .map(String::from_utf8)
            .transpose()
            .map_err(|_| CaptureError::InvalidField)?;
        let entry = entries
            .entry(resource.clone())
            .or_insert_with(|| RegistryEntry {
                resource,
                actions: Vec::new(),
                state: registration_state,
            });
        if entry.state != registration_state {
            return Err(CaptureError::InvalidField);
        }
        if let Some(action) = action {
            entry.actions.push(action);
            if entry.actions.len() > 64 {
                return Err(CaptureError::TooManyRegistryRows);
            }
        }
        if entries.len() > MAX_RESOURCES {
            return Err(CaptureError::TooManyRegistryRows);
        }
    }
    RegistrySnapshot::new(generation, entries.into_values()).map_err(|_| CaptureError::InvalidField)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_registration_states() {
        assert_eq!(state(b"ACTIVE").unwrap(), RegistrationState::Active);
        assert_eq!(
            state(b"RETIRE_REQUESTED").unwrap(),
            RegistrationState::RetireRequested
        );
        assert_eq!(state(b"RETIRED").unwrap(), RegistrationState::Retired);
        assert!(state(b"active").is_err());
        assert!(state(b"UNKNOWN").is_err());
    }
}
