//! Bounded capture of tenant-tree and resource registry facts.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::valid_resource_action_identifiers;
use futures_util::TryStreamExt;
use sqlx::{MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

const MAX_RESOURCES: usize = 4096;
const MAX_ACTION_ROWS: usize = 32768;
const MAX_ACTIONS_PER_RESOURCE: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RegistryContentCaptureError {
    #[error("invalid registry-content capture request")]
    Invalid,
    #[error("registry-content capture exceeded its bounds")]
    Capacity,
    #[error("registry-content capture is unavailable or structurally inconsistent")]
    Unknown,
}
pub struct RegistryContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl RegistryContentCapture {
    pub fn families(&self) -> &[(ContentFamily, Vec<CandidateContentRow>)] {
        &self.families
    }
    pub fn into_families(self) -> Vec<(ContentFamily, Vec<CandidateContentRow>)> {
        self.families
    }
    pub fn row_count(&self) -> usize {
        self.row_count
    }
    pub fn byte_count(&self) -> usize {
        self.byte_count
    }
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer_fingerprint
    }
}
fn append(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}
fn resource_name(value: Vec<u8>) -> Result<String, RegistryContentCaptureError> {
    let value = String::from_utf8(value).map_err(|_| RegistryContentCaptureError::Unknown)?;
    if !valid_resource_action_identifiers(&value, "read") {
        return Err(RegistryContentCaptureError::Unknown);
    }
    Ok(value)
}

/// The caller owns one consistent transaction across every content family,
/// rolls back/discards the connection on failure and independently verifies
/// topology, writer/DDL fencing and all other facts. These rows do not grant.
pub async fn capture_registry_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<RegistryContentCapture, RegistryContentCaptureError> {
    use RegistryContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_registry_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_registry_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
) -> Result<RegistryContentCapture, RegistryContentCaptureError> {
    use RegistryContentCaptureError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    // Static SQL selected by the owner; neither table nor column names come
    // from the caller. A missing or extra singleton never becomes an empty head.
    let mut families = Vec::with_capacity(4);
    for (family, query) in [
        (
            ContentFamily::TenantTreeHead,
            "SELECT singleton_id,generation FROM unified_auth_tenant_tree_head LIMIT 2",
        ),
        (
            ContentFamily::RegistryHead,
            "SELECT singleton_id,generation FROM unified_auth_registry_head LIMIT 2",
        ),
    ] {
        let rows = sqlx::query(query)
            .fetch_all(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if rows.len() != 1 {
            return Err(Error::Unknown);
        }
        let id: u8 = rows[0]
            .try_get("singleton_id")
            .map_err(|_| Error::Unknown)?;
        let generation: u64 = rows[0].try_get("generation").map_err(|_| Error::Unknown)?;
        if id != 1 || generation == 0 || generation == u64::MAX {
            return Err(Error::Unknown);
        }
        let mut value = vec![1, family as u8];
        value.extend_from_slice(&generation.to_be_bytes());
        families.push((
            family,
            vec![budget.add(vec![id], value).map_err(|_| Error::Capacity)?],
        ));
    }
    let mut names = BTreeMap::<String, usize>::new();
    let mut resources = Vec::new();
    {
        let mut rows = sqlx::query("SELECT LEFT(resource_type,129) AS resource_type,LEFT(registration_state,25) AS registration_state FROM unified_auth_resource ORDER BY resource_type LIMIT ?")
            .bind(budget.sql_limit().min((MAX_RESOURCES+1) as u64)).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            if resources.len() >= MAX_RESOURCES {
                return Err(Error::Capacity);
            }
            let resource =
                resource_name(row.try_get("resource_type").map_err(|_| Error::Unknown)?)?;
            let state: Vec<u8> = row
                .try_get("registration_state")
                .map_err(|_| Error::Unknown)?;
            let tag = match state.as_slice() {
                b"ACTIVE" => 1,
                b"RETIRE_REQUESTED" => 2,
                b"RETIRED" => 3,
                _ => return Err(Error::Unknown),
            };
            if names.insert(resource.clone(), 0).is_some() {
                return Err(Error::Unknown);
            }
            resources.push(
                budget
                    .add(
                        resource.into_bytes(),
                        vec![1, ContentFamily::Resources as u8, tag],
                    )
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let mut actions = Vec::new();
    {
        let mut rows = sqlx::query("SELECT LEFT(resource_type,129) AS resource_type,LEFT(action_code,65) AS action_code FROM unified_auth_resource_action ORDER BY resource_type,action_code LIMIT ?")
            .bind(budget.sql_limit().min((MAX_ACTION_ROWS+1) as u64)).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            if actions.len() >= MAX_ACTION_ROWS {
                return Err(Error::Capacity);
            }
            let resource =
                resource_name(row.try_get("resource_type").map_err(|_| Error::Unknown)?)?;
            let action = String::from_utf8(row.try_get("action_code").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Unknown)?;
            if !valid_resource_action_identifiers(&resource, &action) {
                return Err(Error::Unknown);
            }
            let count = names.get_mut(&resource).ok_or(Error::Unknown)?;
            *count += 1;
            if *count > MAX_ACTIONS_PER_RESOURCE {
                return Err(Error::Capacity);
            }
            let mut key = Vec::new();
            append(&mut key, resource.as_bytes());
            append(&mut key, action.as_bytes());
            actions.push(
                budget
                    .add(key, vec![1, ContentFamily::ResourceActions as u8])
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    if names.values().any(|count| *count == 0) {
        return Err(Error::Unknown);
    }
    families.push((ContentFamily::Resources, resources));
    families.push((ContentFamily::ResourceActions, actions));
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(RegistryContentCapture {
        families,
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resource_keys_are_unambiguous_and_invalid_identifiers_fail() {
        let mut first = vec![];
        append(&mut first, b"a");
        append(&mut first, b"bc");
        let mut second = vec![];
        append(&mut second, b"ab");
        append(&mut second, b"c");
        assert_ne!(first, second);
        assert!(resource_name(b"binding".to_vec()).is_ok());
        assert_eq!(
            resource_name(vec![0]),
            Err(RegistryContentCaptureError::Unknown)
        );
    }
}
