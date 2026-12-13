//! Bounded comparison of local candidate bytes and one checked DB observation.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use super::{ContentMirror, ContentObservation, PublicationCheckedContentSnapshot};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ContentComparisonError {
    #[error("invalid content comparison deadline")]
    Invalid,
    #[error("content is unavailable, differs, changed or expired")]
    Unknown,
}

/// A short-lived equality observation, not a recovery or authorization proof.
/// Rechecking it and releasing isolation are separate, non-atomic operations.
pub struct ContentMatchObservation {
    local: ContentObservation,
    writer: [u8; 32],
    governance_key: [u8; 32],
    checked_scopes: usize,
    checked_sdk_mappings: usize,
    deadline: Instant,
}

impl ContentMatchObservation {
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer
    }
    pub fn governance_key(&self) -> &[u8; 32] {
        &self.governance_key
    }
    pub fn checked_scopes(&self) -> usize {
        self.checked_scopes
    }
    pub fn checked_sdk_mappings(&self) -> usize {
        self.checked_sdk_mappings
    }
    /// Checks only local root identity and the observation deadline, not the
    /// database head, writer/DDL fencing, identity secrets or node admission.
    pub fn is_current(&self, mirror: &ContentMirror) -> bool {
        Instant::now() < self.deadline && mirror.is_current(&self.local)
    }

    /// A domain-separated commitment to exactly the compared candidate image,
    /// not a proof that the image covers every fact or remains current later.
    pub fn commitment(&self, mirror: &ContentMirror) -> Option<[u8; 32]> {
        if !self.is_current(mirror) {
            return None;
        }
        let image = self.local.image()?;
        let rows = u64::try_from(image.row_count).ok()?;
        let bytes = u64::try_from(image.byte_count).ok()?;
        let scopes = u64::try_from(self.checked_scopes).ok()?;
        let mappings = u64::try_from(self.checked_sdk_mappings).ok()?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-candidate-content-match/3\0");
        hash.update(self.writer);
        hash.update(self.governance_key);
        hash.update(self.local.generation().to_be_bytes());
        hash.update(image.digest);
        hash.update(rows.to_be_bytes());
        hash.update(bytes.to_be_bytes());
        hash.update(scopes.to_be_bytes());
        hash.update(mappings.to_be_bytes());
        let digest = hash.finalize().into();
        self.is_current(mirror).then_some(digest)
    }
}

/// Compare all represented keys and bytes, including after a digest match.
/// The caller must independently prove the inventory, pins and all writers;
/// this function cannot mark a node ready or suppress its isolation fence.
pub fn compare_publication_checked_content(
    mirror: &ContentMirror,
    snapshot: &PublicationCheckedContentSnapshot,
    timeout: Duration,
) -> Result<ContentMatchObservation, ContentComparisonError> {
    use ContentComparisonError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::Invalid)?
        .min(snapshot.snapshot().deadline());
    let local = mirror.observe();
    let left = local.image().ok_or(Error::Unknown)?;
    let right = snapshot.snapshot().image().ok_or(Error::Unknown)?;
    if Instant::now() >= deadline
        || !mirror.is_current(&local)
        || left.row_count != right.row_count
        || left.byte_count != right.byte_count
        || left.digest != right.digest
        || left.rows.len() != right.rows.len()
    {
        return Err(Error::Unknown);
    }
    for ((left_family, left_rows), (right_family, right_rows)) in left.rows.iter().zip(&right.rows)
    {
        if Instant::now() >= deadline
            || left_family != right_family
            || left_rows.len() != right_rows.len()
        {
            return Err(Error::Unknown);
        }
        for ((left_key, left_value), (right_key, right_value)) in left_rows.iter().zip(right_rows) {
            if Instant::now() >= deadline
                || left_key != right_key
                || left_value.len() != right_value.len()
            {
                return Err(Error::Unknown);
            }
            for (a, b) in left_value
                .chunks(64 * 1024)
                .zip(right_value.chunks(64 * 1024))
            {
                if Instant::now() >= deadline || a != b {
                    return Err(Error::Unknown);
                }
            }
        }
    }
    if Instant::now() >= deadline || !mirror.is_current(&local) {
        return Err(Error::Unknown);
    }
    Ok(ContentMatchObservation {
        local,
        writer: *snapshot.snapshot().writer_fingerprint(),
        governance_key: *snapshot.governance_key(),
        checked_scopes: snapshot.checked_scopes(),
        checked_sdk_mappings: snapshot.checked_sdk_mappings(),
        deadline,
    })
}

/// Bind the exact current mirror root to a checked snapshot that was already
/// installed by the recovery owner. This avoids an immediate second full
/// database capture during the same recovery pass.
pub fn observe_current_publication_checked_content(
    mirror: &ContentMirror,
    writer: [u8; 32],
    governance_key: [u8; 32],
    timeout: Duration,
) -> Result<ContentMatchObservation, ContentComparisonError> {
    use ContentComparisonError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let local = mirror.observe();
    let image = local.image().ok_or(Error::Unknown)?;
    let checked = image.checked.ok_or(Error::Unknown)?;
    if checked.writer != writer || checked.key != governance_key {
        return Err(Error::Unknown);
    }
    let checked_scopes = image
        .rows
        .get(&super::ContentFamily::PublicationHeads)
        .ok_or(Error::Unknown)?
        .len();
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::Invalid)?
        .min(local.version.expires_at.ok_or(Error::Unknown)?)
        .min(image.source_deadline.ok_or(Error::Unknown)?);
    if Instant::now() >= deadline || !mirror.is_current(&local) {
        return Err(Error::Unknown);
    }
    Ok(ContentMatchObservation {
        local,
        writer,
        governance_key,
        checked_scopes,
        checked_sdk_mappings: checked.sdk,
        deadline,
    })
}

/// Recheck only the signed scopes changed by a governance batch after installing
/// a verified scope delta. The base and delta are checked independently.
/// This comparison verifies that the newly installed heads still
/// match the current signed history and source. Concurrent changes to other
/// scopes remain behind those scopes' own distributed fences until applied.
pub struct VerifiedPublicationScopeCheck<'a> {
    pub checked: &'a [crate::unified_atomic_commit::AtomicScopeCurrentObservation],
    pub writer: [u8; 32],
    pub governance_key: [u8; 32],
    pub snapshot_scope_count: usize,
    pub checked_sdk_mappings: usize,
    pub timeout: Duration,
}

pub fn compare_verified_publication_scopes(
    mirror: &ContentMirror,
    local: super::ContentObservation,
    check: VerifiedPublicationScopeCheck<'_>,
) -> Result<ContentMatchObservation, ContentComparisonError> {
    use ContentComparisonError as Error;
    if check.timeout.is_zero()
        || check.timeout > Duration::from_secs(30)
        || check.checked.is_empty()
        || check.checked.len() > 64
        || check.snapshot_scope_count < check.checked.len()
        || check.snapshot_scope_count > 4096
        || check.checked_sdk_mappings > 1_000_000
    {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now()
        .checked_add(check.timeout)
        .ok_or(Error::Invalid)?;
    if !mirror.is_current(&local) {
        return Err(Error::Unknown);
    }
    let image = local.image().ok_or(Error::Unknown)?;
    let mut seen = BTreeSet::new();
    for current in check.checked {
        let scope = current.scope();
        if Instant::now() >= deadline
            || !seen.insert((
                *scope.tenant_id.as_bytes(),
                scope.kind as u8,
                *scope.aggregate_id.as_bytes(),
            ))
        {
            return Err(Error::Invalid);
        }
        let (head, _) = super::core_relations::read_publication_head(image, scope)
            .map_err(|_| Error::Unknown)?;
        if head.source_generation.get() != current.generation()
            || head.artifact_hash != *current.artifact_hash()
            || head.commitment_hash != *current.commitment_hash()
        {
            return Err(Error::Unknown);
        }
    }
    if Instant::now() >= deadline || !mirror.is_current(&local) {
        return Err(Error::Unknown);
    }
    Ok(ContentMatchObservation {
        local,
        writer: check.writer,
        governance_key: check.governance_key,
        checked_scopes: check.snapshot_scope_count,
        checked_sdk_mappings: check.checked_sdk_mappings,
        deadline,
    })
}
