//! Untrusted, immutable local content mirror for the distributed main path.
//!
//! This owner stores full candidate row bytes, not just generations or
//! digests. Its bounded database capture remains a candidate and does not prove
//! its input is complete, authorized, current or safe to serve. No decision or
//! recovery release may depend on it until independently verified encoders,
//! complete writer capture and the distributed fence owner are integrated.
//! Never put password hashes, bearer tokens or other secrets into these rows.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;

mod binding_capture;
mod capture_util;
mod commitment;
mod comparison;
mod core_relations;
mod delta;
mod full_capture;
mod identity_capture;
mod policy_index;
mod policy_publication_scope;
mod policy_registry;
mod policy_rules_scope;
mod policy_scope;
mod policy_snapshot;
mod policy_source;
mod policy_tenant_scope;
mod publication_capture;
mod publication_proof;
mod registry_capture;
mod revisions;
mod rule_capture;
mod scoped;
mod sdk_mapping_capture;
mod session_capture;
mod session_content;
pub use binding_capture::{
    capture_binding_content_in_transaction, BindingContentCapture, BindingContentCaptureError,
};
pub use comparison::{
    compare_publication_checked_content, compare_verified_publication_scopes,
    observe_current_publication_checked_content, ContentComparisonError, ContentMatchObservation,
    VerifiedPublicationScopeCheck,
};
pub use core_relations::{
    compare_policy_identity, compare_policy_registry, compare_policy_rules, compare_policy_session,
    validate_core_content_relations, CoreContentRelationError, LocalIdentityCandidate,
};
pub use delta::{GovernanceDelta, GovernanceDeltaRequest};
pub use full_capture::{
    capture_content_snapshot, capture_content_snapshot_with_publications,
    capture_content_snapshot_with_signed_dynamic_publications, CapturedContentSnapshot,
    FullContentCaptureError, PublicationCheckedContentSnapshot,
};
pub use identity_capture::{
    capture_identity_content_in_transaction, IdentityContentCapture, IdentityContentCaptureError,
};
pub use policy_rules_scope::{LocalRulesCandidate, LocalRulesReadLimits};
pub use policy_scope::{LocalBindingCandidates, LocalRegistryCandidate};
pub use policy_snapshot::compare_policy_snapshot_content;
pub use policy_source::{LocalPolicySourceInput, LocalPolicySourceObservation};
pub use publication_capture::{
    capture_publication_content_in_transaction, PublicationContentCapture,
    PublicationContentCaptureError,
};
pub use publication_proof::ContentPublicationBudget;
pub use registry_capture::{
    capture_registry_content_in_transaction, RegistryContentCapture, RegistryContentCaptureError,
};
pub use rule_capture::{
    capture_rule_content_in_transaction, RuleContentCapture, RuleContentCaptureError,
};
pub use scoped::{ContentCollection, ScopedContentStamp, ScopedPolicyGuard};
pub use sdk_mapping_capture::{
    capture_sdk_mapping_content_in_transaction, SdkMappingContentCapture,
    SdkMappingContentCaptureError,
};
pub use session_capture::{
    capture_session_cache_miss, capture_session_content_in_transaction,
    capture_session_plan_content_in_transaction, SessionCacheMissCapture, SessionContentCapture,
    SessionContentCaptureError,
};
pub use session_content::{
    capture_session_plan_content, SessionPlanContentError, SessionPlanContentObservation,
};

/// Stable wire-family tags, not a claim that every owner or input is covered.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum ContentFamily {
    Users = 1,
    IdentityCards = 2,
    Tenants = 3,
    UserCards = 4,
    RuleSets = 5,
    RuleSetVersions = 6,
    Bindings = 7,
    BindingConfirmations = 8,
    RuleSetConfirmations = 9,
    TenantTreeHead = 10,
    RegistryHead = 11,
    Resources = 12,
    ResourceActions = 13,
    CredentialStates = 14,
    SessionFamilies = 15,
    Sessions = 16,
    AccessTokenStates = 17,
    PublicationAnchors = 18,
    PublicationHeads = 19,
    PublicationRecords = 20,
    PublicationEvents = 21,
    RefreshTokenStates = 22,
    SdkMappingApplications = 23,
    SdkMappingSubjects = 24,
    SdkMappingTenants = 25,
    SdkMappingChanges = 26,
    SdkMappingHistory = 27,
}

const FAMILIES: [ContentFamily; 27] = [
    ContentFamily::Users,
    ContentFamily::IdentityCards,
    ContentFamily::Tenants,
    ContentFamily::UserCards,
    ContentFamily::RuleSets,
    ContentFamily::RuleSetVersions,
    ContentFamily::Bindings,
    ContentFamily::BindingConfirmations,
    ContentFamily::RuleSetConfirmations,
    ContentFamily::TenantTreeHead,
    ContentFamily::RegistryHead,
    ContentFamily::Resources,
    ContentFamily::ResourceActions,
    ContentFamily::CredentialStates,
    ContentFamily::SessionFamilies,
    ContentFamily::Sessions,
    ContentFamily::AccessTokenStates,
    ContentFamily::PublicationAnchors,
    ContentFamily::PublicationHeads,
    ContentFamily::PublicationRecords,
    ContentFamily::PublicationEvents,
    ContentFamily::RefreshTokenStates,
    ContentFamily::SdkMappingApplications,
    ContentFamily::SdkMappingSubjects,
    ContentFamily::SdkMappingTenants,
    ContentFamily::SdkMappingChanges,
    ContentFamily::SdkMappingHistory,
];
const MAX_KEY_BYTES: usize = 4096;
const MAX_ROW_BYTES: usize = 34 * 1024 * 1024;
const HARD_MAX_ROWS: usize = 1_000_000;
const HARD_MAX_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ContentMirrorError {
    #[error("invalid or duplicate content family or row identity")]
    Invalid,
    #[error("content mirror exceeds its configured bounds")]
    Capacity,
    #[error("the content mirror changed or belongs to another owner")]
    Changed,
    #[error("the content image preparation exceeded its deadline")]
    Timeout,
}

#[derive(Clone, Copy)]
pub struct ContentMirrorLimits {
    max_rows: usize,
    max_bytes: usize,
    ttl: Duration,
}
impl ContentMirrorLimits {
    pub fn max_rows(&self) -> usize {
        self.max_rows
    }
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn new(
        max_rows: usize,
        max_bytes: usize,
        ttl: Duration,
    ) -> Result<Self, ContentMirrorError> {
        if max_rows == 0
            || max_rows > HARD_MAX_ROWS
            || max_bytes == 0
            || max_bytes > HARD_MAX_BYTES
            || ttl.is_zero()
            || ttl > Duration::from_secs(3600)
        {
            return Err(ContentMirrorError::Invalid);
        }
        Ok(Self {
            max_rows,
            max_bytes,
            ttl,
        })
    }
}

/// Caller-provided encoding; it is not a verified database row.
pub struct CandidateContentRow {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}
type Rows = BTreeMap<ContentFamily, im::OrdMap<Vec<u8>, Arc<[u8]>>>;

/// All listed families must be supplied exactly once, even when empty.
/// The representation retains exact values so comparison does not trust a hash
/// alone. Domain-specific completeness and row encoders are separate owners.
#[derive(Clone)]
pub struct CandidateContentImage {
    commitment: commitment::Commitment,
    checked: Option<delta::CheckedBase>,
    rows: Rows,
    row_count: usize,
    byte_count: usize,
    digest: [u8; 32],
    ttl: Duration,
    source_deadline: Option<Instant>,
    policy_index: Option<policy_index::PolicyIndex>,
}
impl CandidateContentImage {
    pub fn prepare(
        families: impl IntoIterator<Item = (ContentFamily, Vec<CandidateContentRow>)>,
        limits: ContentMirrorLimits,
    ) -> Result<Self, ContentMirrorError> {
        Self::prepare_until(families, limits, None)
    }

    fn prepare_until(
        families: impl IntoIterator<Item = (ContentFamily, Vec<CandidateContentRow>)>,
        limits: ContentMirrorLimits,
        deadline: Option<Instant>,
    ) -> Result<Self, ContentMirrorError> {
        let check_deadline = || {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                Err(ContentMirrorError::Timeout)
            } else {
                Ok(())
            }
        };
        check_deadline()?;
        let mut seen = BTreeSet::new();
        let mut rows: Rows = BTreeMap::new();
        let mut bytes = 0_usize;
        let mut row_count = 0_usize;
        for (family, items) in families {
            check_deadline()?;
            if !seen.insert(family) {
                return Err(ContentMirrorError::Invalid);
            }
            let mut family_rows: im::OrdMap<Vec<u8>, Arc<[u8]>> = im::OrdMap::new();
            for item in items {
                check_deadline()?;
                if item.key.is_empty()
                    || item.key.len() > MAX_KEY_BYTES
                    || item.value.len() > MAX_ROW_BYTES
                {
                    return Err(ContentMirrorError::Invalid);
                }
                bytes = bytes
                    .checked_add(item.key.len())
                    .and_then(|n| n.checked_add(item.value.len()))
                    .ok_or(ContentMirrorError::Capacity)?;
                if bytes > limits.max_bytes || row_count >= limits.max_rows {
                    return Err(ContentMirrorError::Capacity);
                }
                if family_rows
                    .insert(item.key, Arc::from(item.value))
                    .is_some()
                {
                    return Err(ContentMirrorError::Invalid);
                }
                row_count += 1;
            }
            rows.insert(family, family_rows);
        }
        if seen.len() != FAMILIES.len() || FAMILIES.iter().any(|family| !seen.contains(family)) {
            return Err(ContentMirrorError::Invalid);
        }
        let mut commitment = commitment::Commitment::default();
        for (family, family_rows) in &rows {
            for (key, value) in family_rows {
                check_deadline()?;
                commitment.put(*family, key, value, false)?;
            }
        }
        check_deadline()?;
        Ok(Self {
            rows,
            row_count,
            byte_count: bytes,
            digest: commitment.digest(),
            commitment,
            checked: None,
            ttl: limits.ttl,
            source_deadline: None,
            policy_index: None,
        })
    }
    pub fn families() -> &'static [ContentFamily] {
        &FAMILIES
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn row_count(&self) -> usize {
        self.row_count
    }
    pub fn byte_count(&self) -> usize {
        self.byte_count
    }
    pub fn get(&self, family: ContentFamily, key: &[u8]) -> Option<&[u8]> {
        self.rows.get(&family)?.get(key).map(AsRef::as_ref)
    }
    /// Both images are candidates. Exact bytes still do not prove capture
    /// completeness, authoritative origin, freshness or service eligibility.
    pub fn exactly_matches(&self, other: &Self) -> bool {
        self.row_count == other.row_count
            && self.byte_count == other.byte_count
            && self.digest == other.digest
            && self.rows == other.rows
    }
}

struct Version {
    generation: u64,
    image: Option<Arc<CandidateContentImage>>,
    expires_at: Option<Instant>,
    revisions: revisions::Revisions,
}
pub struct ContentMirror {
    owner: Arc<()>,
    current: ArcSwap<Version>,
}
#[derive(Clone)]
pub struct ContentObservation {
    owner: Arc<()>,
    version: Arc<Version>,
}
impl ContentObservation {
    pub fn generation(&self) -> u64 {
        self.version.generation
    }
    pub fn image(&self) -> Option<&CandidateContentImage> {
        if self
            .version
            .expires_at
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            return None;
        }
        self.version.image.as_deref()
    }
}
impl Default for ContentMirror {
    fn default() -> Self {
        Self::new()
    }
}
impl ContentMirror {
    /// Empty and unavailable until explicitly populated by its owner.
    pub fn new() -> Self {
        Self {
            owner: Arc::new(()),
            current: ArcSwap::from_pointee(Version {
                generation: 0,
                image: None,
                expires_at: None,
                revisions: revisions::Revisions::default(),
            }),
        }
    }
    /// A single immutable root read; it does not acquire a writer mutex.
    pub fn observe(&self) -> ContentObservation {
        ContentObservation {
            owner: Arc::clone(&self.owner),
            version: self.current.load_full(),
        }
    }
    pub fn is_current(&self, observation: &ContentObservation) -> bool {
        Arc::ptr_eq(&self.owner, &observation.owner)
            && Arc::ptr_eq(&self.current.load_full(), &observation.version)
            && observation
                .version
                .expires_at
                .is_none_or(|deadline| Instant::now() < deadline)
    }
    /// CAS publishes all candidate rows at once. A stale observation cannot
    /// overwrite another publication, including an equal-content ABA update.
    pub fn publish(
        &self,
        expected: &ContentObservation,
        candidate: CandidateContentImage,
    ) -> Result<ContentObservation, ContentMirrorError> {
        if !Arc::ptr_eq(&self.owner, &expected.owner)
            || expected
                .version
                .expires_at
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(ContentMirrorError::Changed);
        }
        let generation = expected
            .version
            .generation
            .checked_add(1)
            .ok_or(ContentMirrorError::Capacity)?;
        let now = Instant::now();
        let local_deadline = now
            .checked_add(candidate.ttl)
            .ok_or(ContentMirrorError::Capacity)?;
        let expires_at = candidate
            .source_deadline
            .map_or(local_deadline, |source| source.min(local_deadline));
        if expires_at <= now {
            return Err(ContentMirrorError::Changed);
        }
        let tracking_deadline = now
            .checked_add(Duration::from_secs(5))
            .ok_or(ContentMirrorError::Capacity)?
            .min(expires_at)
            .min(expected.version.expires_at.unwrap_or(expires_at));
        let revisions = revisions::advance(
            &expected.version.revisions,
            expected.version.image.as_deref(),
            &candidate,
            tracking_deadline,
        )?;
        self.install(
            expected,
            candidate,
            revisions,
            generation,
            expires_at,
            tracking_deadline,
        )
    }

    fn install(
        &self,
        expected: &ContentObservation,
        candidate: CandidateContentImage,
        revisions: revisions::Revisions,
        generation: u64,
        expires_at: Instant,
        tracking_deadline: Instant,
    ) -> Result<ContentObservation, ContentMirrorError> {
        if !self.is_current(expected) {
            return Err(ContentMirrorError::Changed);
        }
        if Instant::now() >= tracking_deadline {
            return Err(ContentMirrorError::Timeout);
        }
        let next = Arc::new(Version {
            generation,
            image: Some(Arc::new(candidate)),
            expires_at: Some(expires_at),
            revisions,
        });
        let prior = self
            .current
            .compare_and_swap(&expected.version, Arc::clone(&next));
        if !Arc::ptr_eq(&*prior, &expected.version) {
            return Err(ContentMirrorError::Changed);
        }
        Ok(ContentObservation {
            owner: Arc::clone(&self.owner),
            version: next,
        })
    }

    /// Bounded single-attempt cleanup; old observations retain their own Arc
    /// until dropped and remain unavailable after their monotonic deadline.
    pub fn clear_expired(&self) -> Result<bool, ContentMirrorError> {
        let current = self.current.load_full();
        if current
            .expires_at
            .is_none_or(|deadline| Instant::now() < deadline)
        {
            return Ok(false);
        }
        let generation = current
            .generation
            .checked_add(1)
            .ok_or(ContentMirrorError::Capacity)?;
        let next = Arc::new(Version {
            generation,
            image: None,
            expires_at: None,
            revisions: revisions::Revisions::default(),
        });
        let prior = self.current.compare_and_swap(&current, next);
        if !Arc::ptr_eq(&*prior, &current) {
            return Err(ContentMirrorError::Changed);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
