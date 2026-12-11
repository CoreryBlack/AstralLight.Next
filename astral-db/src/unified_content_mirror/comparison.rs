//! Bounded comparison of local candidate bytes and one checked DB observation.

use sha2::{Digest, Sha256};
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
