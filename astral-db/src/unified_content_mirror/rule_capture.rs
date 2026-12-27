//! Bounded rule-set and version capture. No candidate authorizes a request.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::canonical_rule_set_version_bytes;
use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

const MAX_VERSION: usize = 255;
const MAX_CONTENT: usize = 16 * 1024 * 1024;
const MAX_HASH_INPUT: usize = MAX_CONTENT + 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RuleContentCaptureError {
    #[error("invalid rule-content capture request")]
    Invalid,
    #[error("rule-content capture exceeded its bounds")]
    Capacity,
    #[error("rule-content capture is unavailable or structurally inconsistent")]
    Unknown,
}

pub struct RuleContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl RuleContentCapture {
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

fn id(value: Vec<u8>) -> Result<[u8; 16], RuleContentCaptureError> {
    let id: [u8; 16] = value
        .try_into()
        .map_err(|_| RuleContentCaptureError::Unknown)?;
    if id == [0; 16] {
        return Err(RuleContentCaptureError::Unknown);
    }
    Ok(id)
}
fn field(value: Vec<u8>, limit: usize) -> Result<Vec<u8>, RuleContentCaptureError> {
    if value.is_empty() || value.len() > limit {
        return Err(RuleContentCaptureError::Unknown);
    }
    Ok(value)
}
fn append(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

/// Reads all rule-set and version rows in the caller's consistent transaction.
/// It does not prove that transaction is complete, current, or authorized;
/// other content families and all writer/DDL fences must be handled by the
/// recovery owner. Failure or cancellation requires rollback and connection
/// disposal. Large blobs stream one row at a time with SQL-side length limits.
pub async fn capture_rule_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<RuleContentCapture, RuleContentCaptureError> {
    use RuleContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits, None))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_rule_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_rule_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

pub(super) async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    scope: Option<astral_types::unified_authorization::PublicationScope>,
) -> Result<RuleContentCapture, RuleContentCaptureError> {
    use RuleContentCaptureError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let target = scope.as_ref().map(|s| s.aggregate_id.as_bytes().as_slice());
    let mut sets = Vec::new();
    let mut current_version = None;
    {
        let mut rows = super::capture_util::target_query!(target,"SELECT LEFT(rule_set_id,17) AS rule_set_id,LEFT(owner_tenant_id,17) AS owner_tenant_id,LEFT(current_version_bytes,256) AS current_version_bytes,CAST(status AS CHAR) AS status,generation FROM memory_rule_set", " ORDER BY rule_set_id", " WHERE rule_set_id=?").bind(budget.sql_limit()).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("rule_set_id").map_err(|_| Error::Unknown)?)?;
            let owner = id(row.try_get("owner_tenant_id").map_err(|_| Error::Unknown)?)?;
            let version = field(
                row.try_get("current_version_bytes")
                    .map_err(|_| Error::Unknown)?,
                MAX_VERSION,
            )?;
            if scope
                .as_ref()
                .is_some_and(|scope| scope.aggregate_id.as_bytes().as_slice() == key.as_slice())
            {
                current_version = Some(version.clone());
            }
            let state: String = row.try_get("status").map_err(|_| Error::Unknown)?;
            let tag = match state.as_str() {
                "ACTIVE" => 1,
                "RETIRED" => 2,
                _ => return Err(Error::Unknown),
            };
            let generation: u64 = row.try_get("generation").map_err(|_| Error::Unknown)?;
            if generation == 0 || generation == u64::MAX {
                return Err(Error::Unknown);
            }
            let mut value = vec![1, ContentFamily::RuleSets as u8];
            value.extend_from_slice(&owner);
            append(&mut value, &version);
            value.push(tag);
            value.extend_from_slice(&generation.to_be_bytes());
            sets.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let mut versions = Vec::new();
    {
        let content_limit = limits.max_bytes.min(MAX_CONTENT) + 1;
        let input_limit = limits.max_bytes.min(MAX_HASH_INPUT) + 1;
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(rule_set_id,17) AS rule_set_id,LEFT(version_bytes,256) AS version_bytes,LEFT(content_bytes,",
        );
        query
            .push_bind(content_limit as u64)
            .push(") AS content_bytes,LEFT(timestamp_bytes,256) AS timestamp_bytes,LEFT(hash_input_bytes,")
            .push_bind(input_limit as u64)
            .push(") AS hash_input_bytes,LEFT(hash_bytes,33) AS hash_bytes FROM memory_rule_set_version");
        if let Some(scope) = scope {
            let version = current_version.as_ref().ok_or(Error::Unknown)?;
            query
                .push(" WHERE rule_set_id=")
                .push_bind(scope.aggregate_id.as_bytes().to_vec())
                .push(" AND version_bytes=")
                .push_bind(version.clone());
        }
        query.push(" ORDER BY rule_set_id,version_bytes LIMIT ");
        let mut rows = query.push_bind(budget.sql_limit()).build().fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let set = id(row.try_get("rule_set_id").map_err(|_| Error::Unknown)?)?;
            let version = field(
                row.try_get("version_bytes").map_err(|_| Error::Unknown)?,
                MAX_VERSION,
            )?;
            let content = field(
                row.try_get("content_bytes").map_err(|_| Error::Unknown)?,
                MAX_CONTENT,
            )?;
            let timestamp = field(
                row.try_get("timestamp_bytes").map_err(|_| Error::Unknown)?,
                MAX_VERSION,
            )?;
            let hash_input = field(
                row.try_get("hash_input_bytes")
                    .map_err(|_| Error::Unknown)?,
                MAX_HASH_INPUT,
            )?;
            let hash = field(row.try_get("hash_bytes").map_err(|_| Error::Unknown)?, 32)?;
            if content.len() > limits.max_bytes || hash_input.len() > limits.max_bytes {
                return Err(Error::Capacity);
            }
            let encoded_bytes = 16_usize
                .checked_add(4)
                .and_then(|n| n.checked_add(version.len()))
                .and_then(|n| n.checked_add(2 + 4 * 4))
                .and_then(|n| n.checked_add(content.len()))
                .and_then(|n| n.checked_add(timestamp.len()))
                .and_then(|n| n.checked_add(hash_input.len()))
                .and_then(|n| n.checked_add(hash.len()))
                .ok_or(Error::Capacity)?;
            if budget.rows >= limits.max_rows
                || budget
                    .bytes
                    .checked_add(encoded_bytes)
                    .is_none_or(|n| n > limits.max_bytes)
            {
                return Err(Error::Capacity);
            }
            if hash.len() != 32
                || hash_input != canonical_rule_set_version_bytes(&version, &content, &timestamp)
                || hash.as_slice() != Sha256::digest(&hash_input).as_slice()
            {
                return Err(Error::Unknown);
            }
            let mut key = set.to_vec();
            append(&mut key, &version);
            let mut value = vec![1, ContentFamily::RuleSetVersions as u8];
            append(&mut value, &content);
            append(&mut value, &timestamp);
            append(&mut value, &hash_input);
            append(&mut value, &hash);
            versions.push(budget.add(key, value).map_err(|_| Error::Capacity)?);
        }
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(RuleContentCapture {
        families: vec![
            (ContentFamily::RuleSets, sets),
            (ContentFamily::RuleSetVersions, versions),
        ],
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn length_framing_and_validation_preserve_exact_fields() {
        let mut first = vec![];
        append(&mut first, b"a");
        append(&mut first, b"bc");
        let mut second = vec![];
        append(&mut second, b"ab");
        append(&mut second, b"c");
        assert_ne!(first, second);
        assert_eq!(field(vec![], 1), Err(RuleContentCaptureError::Unknown));
        assert_eq!(field(vec![1, 2], 1), Err(RuleContentCaptureError::Unknown));
        assert_eq!(id(vec![0; 16]), Err(RuleContentCaptureError::Unknown));
    }
}
