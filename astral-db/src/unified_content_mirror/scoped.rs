//! Local scoped version stamps; selecting the complete dependency set is the
//! caller's responsibility. These stamps never establish authorization.
use super::{ContentFamily, ContentMirror, ContentMirrorError, ContentObservation};
use std::{collections::BTreeSet, sync::Arc, time::Instant};

const MAX_SCOPE_KEYS: usize = 16_384;
const MAX_SCOPE_KEY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ContentCollection {
    CardBindings,
    BindingConfirmations,
    RuleSetConfirmations,
    CardPublication,
    RuleSetPublication,
    Registry,
    TenantTree,
}
impl ContentCollection {
    fn tag(self) -> u8 {
        match self {
            Self::CardBindings => 1,
            Self::BindingConfirmations => 2,
            Self::RuleSetConfirmations => 3,
            Self::CardPublication => 4,
            Self::RuleSetPublication => 5,
            Self::Registry => 6,
            Self::TenantTree => 7,
        }
    }
}

/// A process-local observation of explicitly supplied keys. It is not proof
/// that those keys contain every policy dependency or that any writer is fenced.
pub struct ScopedContentStamp {
    owner: Arc<()>,
    original: ContentObservation,
    rows: Vec<(ContentFamily, Vec<u8>, u64)>,
    groups: Vec<(ContentCollection, [u8; 16], u64)>,
    deadline: Option<Instant>,
}

/// Owns the exact mirror and scope stamp for the lifetime of an engine
/// decision. It is an additional deny-only guard, never a source authority.
pub struct ScopedPolicyGuard {
    mirror: Arc<ContentMirror>,
    stamp: ScopedContentStamp,
}
impl ScopedPolicyGuard {
    pub fn new(
        mirror: Arc<ContentMirror>,
        stamp: ScopedContentStamp,
    ) -> Result<Self, ContentMirrorError> {
        if !mirror.scoped_content_is_current(&stamp) {
            return Err(ContentMirrorError::Changed);
        }
        Ok(Self { mirror, stamp })
    }
    pub fn is_current(&self) -> bool {
        self.mirror.scoped_content_is_current(&self.stamp)
    }
}
impl policy_engine::UnifiedSnapshotGuard for ScopedPolicyGuard {
    fn is_current(&self) -> bool {
        ScopedPolicyGuard::is_current(self)
    }
}
impl ScopedContentStamp {
    pub(super) fn limit_deadline(&mut self, deadline: Instant) {
        self.deadline = Some(
            self.deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
    }
}

impl ContentMirror {
    /// Capture row and collection versions against one still-current root.
    /// Missing keys are tracked too, so an insertion changes their version.
    pub fn observe_scoped_content(
        &self,
        original: ContentObservation,
        rows: &[(ContentFamily, Vec<u8>)],
        groups: &[(ContentCollection, [u8; 16])],
    ) -> Result<ScopedContentStamp, ContentMirrorError> {
        use ContentMirrorError as Error;
        if !Arc::ptr_eq(&self.owner, &original.owner)
            || original.image().is_none()
            || rows.len().saturating_add(groups.len()) > MAX_SCOPE_KEYS
        {
            return Err(Error::Changed);
        }
        if !groups.is_empty()
            && original
                .image()
                .and_then(|image| image.policy_index.as_ref())
                .is_none()
        {
            return Err(Error::Invalid);
        }
        let mut bytes = 0usize;
        let mut unique_rows = BTreeSet::new();
        for (family, key) in rows {
            bytes = bytes.checked_add(key.len()).ok_or(Error::Capacity)?;
            if key.is_empty()
                || key.len() > super::MAX_KEY_BYTES
                || bytes > MAX_SCOPE_KEY_BYTES
                || !unique_rows.insert((*family, key.clone()))
            {
                return Err(Error::Invalid);
            }
        }
        let mut unique_groups = BTreeSet::new();
        for &(kind, id) in groups {
            if id == [0; 16] || !unique_groups.insert((kind, id)) {
                return Err(Error::Invalid);
            }
        }
        let row_stamps = unique_rows
            .into_iter()
            .map(|(family, key)| {
                let revision = original.version.revisions.row(family, &key);
                (family, key, revision)
            })
            .collect();
        let group_stamps = unique_groups
            .into_iter()
            .map(|(kind, id)| {
                let revision = original.version.revisions.group(kind.tag(), &id);
                (kind, id, revision)
            })
            .collect();
        let stamp = ScopedContentStamp {
            owner: Arc::clone(&self.owner),
            original,
            rows: row_stamps,
            groups: group_stamps,
            deadline: None,
        };
        if !self.scoped_content_is_current(&stamp) {
            return Err(Error::Changed);
        }
        Ok(stamp)
    }

    /// Recheck only the explicitly captured keys. A different root is allowed
    /// when none of those keys or collections changed. Concurrent publication,
    /// expiry, clear, overflow or any changed generation fails closed.
    pub fn scoped_content_is_current(&self, stamp: &ScopedContentStamp) -> bool {
        self.scoped_contents_are_current(&[stamp])
    }

    /// Recheck several independently captured scopes against one exact root.
    /// This is still only a local invalidation observation; the caller must
    /// retain the request fence and prove the source and writer coverage.
    pub fn scoped_contents_are_current(&self, stamps: &[&ScopedContentStamp]) -> bool {
        if stamps.is_empty() || stamps.len() > 64 {
            return false;
        }
        let Some(keys) = stamps.iter().try_fold(0usize, |total, stamp| {
            total
                .checked_add(stamp.rows.len())?
                .checked_add(stamp.groups.len())
        }) else {
            return false;
        };
        if keys > 65_536 {
            return false;
        }
        let current = self.current.load_full();
        if stamps
            .iter()
            .any(|stamp| !self.stamp_is_current_in(stamp, &current))
        {
            return false;
        }
        Arc::ptr_eq(&self.current.load_full(), &current)
            && stamps.iter().all(|stamp| {
                stamp.original.image().is_some()
                    && stamp
                        .deadline
                        .is_none_or(|deadline| Instant::now() < deadline)
            })
            && current
                .expires_at
                .is_some_and(|deadline| Instant::now() < deadline)
    }

    fn stamp_is_current_in(&self, stamp: &ScopedContentStamp, current: &super::Version) -> bool {
        if !Arc::ptr_eq(&self.owner, &stamp.owner)
            || stamp.original.image().is_none()
            || stamp
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return false;
        }
        if current.image.is_none()
            || current
                .expires_at
                .is_none_or(|deadline| Instant::now() >= deadline)
            || (!stamp.groups.is_empty()
                && current
                    .image
                    .as_ref()
                    .is_none_or(|image| image.policy_index.is_none()))
            || (!stamp.groups.is_empty()
                && current.revisions.index_epoch()
                    != stamp.original.version.revisions.index_epoch())
        {
            return false;
        }
        if stamp
            .rows
            .iter()
            .any(|(family, key, generation)| current.revisions.row(*family, key) != *generation)
            || stamp.groups.iter().any(|(kind, id, generation)| {
                current.revisions.group(kind.tag(), id) != *generation
            })
        {
            return false;
        }
        true
    }
}
