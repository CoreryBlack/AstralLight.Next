//! Compose the available candidate families in one consistent read snapshot.
//!
//! The family inventory is not independently proven complete. These bytes do
//! do not by themselves prove all source writers, topology, identity secrets or
//! node admission. Optional publication verification requires independent pins.
//! This module cannot release an isolated node or replace authoritative rechecks.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::PublicationBootstrapAnchor;
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use super::publication_proof::ContentPublicationBudget;
use super::{
    capture_binding_content_in_transaction, capture_identity_content_in_transaction,
    capture_publication_content_in_transaction, capture_registry_content_in_transaction,
    capture_rule_content_in_transaction, capture_sdk_mapping_content_in_transaction,
    capture_session_content_in_transaction, validate_core_content_relations,
    BindingContentCaptureError, CandidateContentImage, CandidateContentRow, ContentFamily,
    ContentMirrorError, ContentMirrorLimits, IdentityContentCaptureError,
    PublicationContentCaptureError, RegistryContentCaptureError, RuleContentCaptureError,
    SdkMappingContentCaptureError, SessionContentCaptureError,
};
use crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FullContentCaptureError {
    #[error("invalid content capture request")]
    Invalid,
    #[error("content capture exceeded its total bounds")]
    Capacity,
    #[error("content capture or writer observation is unavailable")]
    Unknown,
}

/// One read-only candidate from the configured writer; not a publication,
/// freshness proof, recovery approval, or complete authorization proof.
pub struct CapturedContentSnapshot {
    image: CandidateContentImage,
    writer_fingerprint: [u8; 32],
    observed_at: i64,
    deadline: Instant,
}
impl CapturedContentSnapshot {
    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub fn image(&self) -> Option<&CandidateContentImage> {
        (Instant::now() < self.deadline).then_some(&self.image)
    }
    pub fn into_image(self) -> Result<CandidateContentImage, FullContentCaptureError> {
        if Instant::now() >= self.deadline {
            return Err(FullContentCaptureError::Unknown);
        }
        Ok(self.image)
    }
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer_fingerprint
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

/// Candidate plus publication and SDK-mapping history checks under the same
/// caller-pinned key. External anchors, topology, writers and remaining
/// identity facts still need independent proof.
pub struct PublicationCheckedContentSnapshot {
    snapshot: CapturedContentSnapshot,
    governance_key: [u8; 32],
    checked_scopes: usize,
    checked_sdk_mappings: usize,
}
impl PublicationCheckedContentSnapshot {
    pub fn snapshot(&self) -> &CapturedContentSnapshot {
        &self.snapshot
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
    pub fn into_snapshot(self) -> CapturedContentSnapshot {
        self.snapshot
    }
}

#[derive(Clone, Copy)]
pub(super) struct PublicationChecks<'a> {
    pub(super) anchors: &'a [PublicationBootstrapAnchor],
    pub(super) verifier: &'a UnifiedGovernanceAdmissionVerifier,
    pub(super) budget: ContentPublicationBudget,
    pub(super) resolve_signed_dynamic: bool,
    pub(super) base_image: Option<&'a CandidateContentImage>,
}

pub(super) struct AggregateBudget {
    rows: usize,
    bytes: usize,
    limits: ContentMirrorLimits,
}
impl AggregateBudget {
    pub(super) fn new(limits: ContentMirrorLimits) -> Self {
        Self {
            rows: 0,
            bytes: 0,
            limits,
        }
    }
    pub(super) fn remaining(&self) -> Result<ContentMirrorLimits, FullContentCaptureError> {
        Ok(ContentMirrorLimits {
            max_rows: self
                .limits
                .max_rows
                .checked_sub(self.rows)
                .ok_or(FullContentCaptureError::Capacity)?,
            max_bytes: self
                .limits
                .max_bytes
                .checked_sub(self.bytes)
                .ok_or(FullContentCaptureError::Capacity)?,
            ttl: self.limits.ttl,
        })
    }
    pub(super) fn record(
        &mut self,
        rows: usize,
        bytes: usize,
    ) -> Result<(), FullContentCaptureError> {
        self.rows = self
            .rows
            .checked_add(rows)
            .ok_or(FullContentCaptureError::Capacity)?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(FullContentCaptureError::Capacity)?;
        if self.rows > self.limits.max_rows || self.bytes > self.limits.max_bytes {
            return Err(FullContentCaptureError::Capacity);
        }
        Ok(())
    }
}

/// Own a repeatable-read, read-only transaction and close its connection after
/// use. One total timeout includes acquisition, all category scans and rollback;
/// a timed-out or uncertain read never yields a usable candidate or retry.
pub async fn capture_content_snapshot(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<CapturedContentSnapshot, FullContentCaptureError> {
    capture_internal(pool, authority, limits, timeout, None)
        .await
        .map(|(snapshot, _)| snapshot)
}

/// All anchors and the verifier key must be independently supplied by the
/// trusted deployment owner. This profile also requires SDK mapping admissions
/// to use that same key. This remains a candidate, not an ALLOW proof.
pub async fn capture_content_snapshot_with_publications(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
    anchors: &[PublicationBootstrapAnchor],
    verifier: &UnifiedGovernanceAdmissionVerifier,
    publication_budget: ContentPublicationBudget,
) -> Result<PublicationCheckedContentSnapshot, FullContentCaptureError> {
    capture_with_publications(
        pool,
        authority,
        limits,
        timeout,
        PublicationChecks {
            anchors,
            verifier,
            budget: publication_budget,
            resolve_signed_dynamic: false,
            base_image: None,
        },
    )
    .await
}

/// Independently pinned anchors remain mandatory when configured. Other scope
/// anchors are accepted only when their dynamic creation evidence verifies
/// against the same pinned key and writer within this snapshot.
pub async fn capture_content_snapshot_with_signed_dynamic_publications(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
    anchors: &[PublicationBootstrapAnchor],
    verifier: &UnifiedGovernanceAdmissionVerifier,
    publication_budget: ContentPublicationBudget,
) -> Result<PublicationCheckedContentSnapshot, FullContentCaptureError> {
    capture_with_publications(
        pool,
        authority,
        limits,
        timeout,
        PublicationChecks {
            anchors,
            verifier,
            budget: publication_budget,
            resolve_signed_dynamic: true,
            base_image: None,
        },
    )
    .await
}

async fn capture_with_publications(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
    checks: PublicationChecks<'_>,
) -> Result<PublicationCheckedContentSnapshot, FullContentCaptureError> {
    let (snapshot, count) =
        capture_internal(pool, authority, limits, timeout, Some(checks)).await?;
    let (checked_scopes, checked_sdk_mappings) = count.ok_or(FullContentCaptureError::Unknown)?;
    Ok(PublicationCheckedContentSnapshot {
        snapshot,
        governance_key: checks.verifier.pinned_key(),
        checked_scopes,
        checked_sdk_mappings,
    })
}

async fn capture_internal(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
    checks: Option<PublicationChecks<'_>>,
) -> Result<(CapturedContentSnapshot, Option<(usize, usize)>), FullContentCaptureError> {
    use FullContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let deadline = started.checked_add(limits.ttl).ok_or(Error::Invalid)?;
    let validation_deadline = started
        .checked_add(timeout)
        .ok_or(Error::Invalid)?
        .min(deadline);
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| Error::Unknown)?;
        let observed = async {
            let mut snapshot = collect(
                &mut tx,
                authority,
                limits,
                timeout,
                deadline,
                validation_deadline,
            )
            .await?;
            let checked = if let Some(checks) = checks.as_ref() {
                let checked_scopes = super::publication_proof::verify(
                    &mut tx,
                    authority,
                    &snapshot.image,
                    checks,
                    snapshot.observed_at,
                    timeout,
                    validation_deadline,
                )
                .await?;
                let image = &snapshot.image;
                let count = |family| {
                    image
                        .rows
                        .get(&family)
                        .map(|rows| rows.len())
                        .ok_or(Error::Unknown)
                };
                let applications = count(ContentFamily::SdkMappingApplications)?;
                let subjects = count(ContentFamily::SdkMappingSubjects)?;
                let tenants = count(ContentFamily::SdkMappingTenants)?;
                let source_count = applications
                    .checked_add(subjects)
                    .and_then(|value| value.checked_add(tenants))
                    .ok_or(Error::Capacity)?;
                let checked_sdk = crate::unified_sdk_mapping::verify_sdk_mapping_recovery_snapshot(
                    &mut tx,
                    authority,
                    checks.verifier.pinned_key(),
                    snapshot.observed_at,
                    crate::unified_sdk_mapping::MappingRecoveryCounts {
                        source: source_count,
                        history: count(ContentFamily::SdkMappingHistory)?,
                        changes: count(ContentFamily::SdkMappingChanges)?,
                    },
                    validation_deadline,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                snapshot.image.checked = Some(super::delta::CheckedBase {
                    writer: authority.fingerprint(),
                    key: checks.verifier.pinned_key(),
                    sdk: checked_sdk,
                });
                Some((checked_scopes, checked_sdk))
            } else {
                None
            };
            Ok::<_, Error>((snapshot, checked))
        }
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        let result = observed?;
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok(result)
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_content_snapshot_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_content_snapshot_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

async fn collect(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
    deadline: Instant,
    validation_deadline: Instant,
) -> Result<CapturedContentSnapshot, FullContentCaptureError> {
    use FullContentCaptureError as Error;
    let mut budget = AggregateBudget {
        rows: 0,
        bytes: 0,
        limits,
    };
    let mut families: Vec<(ContentFamily, Vec<CandidateContentRow>)> = Vec::new();
    macro_rules! capture_group {
        ($function:ident, $error:ident) => {{
            let group = $function(tx, authority, budget.remaining()?, timeout)
                .await
                .map_err(|error| match error {
                    $error::Capacity => Error::Capacity,
                    _ => Error::Unknown,
                })?;
            if group.writer_fingerprint() != &authority.fingerprint() {
                return Err(Error::Unknown);
            }
            budget.record(group.row_count(), group.byte_count())?;
            families.extend(group.into_families());
        }};
    }
    capture_group!(
        capture_identity_content_in_transaction,
        IdentityContentCaptureError
    );
    capture_group!(capture_rule_content_in_transaction, RuleContentCaptureError);
    capture_group!(
        capture_binding_content_in_transaction,
        BindingContentCaptureError
    );
    capture_group!(
        capture_registry_content_in_transaction,
        RegistryContentCaptureError
    );
    capture_group!(
        capture_session_content_in_transaction,
        SessionContentCaptureError
    );
    capture_group!(
        capture_sdk_mapping_content_in_transaction,
        SdkMappingContentCaptureError
    );
    capture_group!(
        capture_publication_content_in_transaction,
        PublicationContentCaptureError
    );
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let observed_at = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if observed_at <= 0 || Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    let mut image =
        CandidateContentImage::prepare_until(families, limits, Some(validation_deadline)).map_err(
            |error| match error {
                ContentMirrorError::Capacity => Error::Capacity,
                _ => Error::Unknown,
            },
        )?;
    if image.row_count() != budget.rows || image.byte_count() != budget.bytes {
        return Err(Error::Unknown);
    }
    validate_core_content_relations(&image, validation_deadline).map_err(|_| Error::Unknown)?;
    image.policy_index = Some(
        super::policy_index::build(&image, limits.max_bytes, validation_deadline).map_err(
            |error| match error {
                ContentMirrorError::Capacity => Error::Capacity,
                _ => Error::Unknown,
            },
        )?,
    );
    image.source_deadline = Some(deadline);
    Ok(CapturedContentSnapshot {
        image,
        writer_fingerprint: authority.fingerprint(),
        observed_at,
        deadline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_content_mirror::{
        compare_publication_checked_content, ContentComparisonError, ContentMirror,
    };

    fn candidate(value: &[u8]) -> CandidateContentImage {
        let families = CandidateContentImage::families()
            .iter()
            .copied()
            .map(|family| {
                let rows = if family == ContentFamily::Bindings {
                    vec![CandidateContentRow {
                        key: b"binding".to_vec(),
                        value: value.to_vec(),
                    }]
                } else {
                    vec![]
                };
                (family, rows)
            });
        CandidateContentImage::prepare(
            families,
            ContentMirrorLimits::new(5, 100, Duration::from_secs(30)).unwrap(),
        )
        .unwrap()
    }

    fn checked(value: &[u8], deadline: Instant) -> PublicationCheckedContentSnapshot {
        PublicationCheckedContentSnapshot {
            snapshot: CapturedContentSnapshot {
                image: candidate(value),
                writer_fingerprint: [1; 32],
                observed_at: 100,
                deadline,
            },
            governance_key: [2; 32],
            checked_scopes: 1,
            checked_sdk_mappings: 0,
        }
    }

    #[test]
    fn content_match_is_bounded_to_original_root_and_snapshot() {
        let mirror = ContentMirror::new();
        let local = mirror
            .publish(&mirror.observe(), candidate(b"first"))
            .unwrap();
        let future = Instant::now() + Duration::from_secs(10);
        let snapshot = checked(b"first", future);
        let matched =
            compare_publication_checked_content(&mirror, &snapshot, Duration::from_secs(1))
                .unwrap();
        assert!(matched.is_current(&mirror));
        assert!(!matched.is_current(&ContentMirror::new()));
        assert_eq!(matched.writer_fingerprint(), &[1; 32]);
        assert_eq!(matched.governance_key(), &[2; 32]);
        assert_eq!(matched.checked_scopes(), 1);
        let commitment = matched.commitment(&mirror).unwrap();
        assert_ne!(commitment, [0; 32]);
        assert_eq!(matched.commitment(&mirror), Some(commitment));
        assert_eq!(matched.commitment(&ContentMirror::new()), None);
        mirror.publish(&local, candidate(b"first")).unwrap();
        assert!(!matched.is_current(&mirror));
        assert_eq!(matched.commitment(&mirror), None);
        assert!(matches!(
            compare_publication_checked_content(
                &mirror,
                &checked(b"other", future),
                Duration::from_secs(1)
            ),
            Err(ContentComparisonError::Unknown)
        ));
        assert!(matches!(
            compare_publication_checked_content(
                &mirror,
                &checked(b"first", Instant::now()),
                Duration::from_secs(1)
            ),
            Err(ContentComparisonError::Unknown)
        ));
        assert!(matches!(
            compare_publication_checked_content(&mirror, &snapshot, Duration::ZERO),
            Err(ContentComparisonError::Invalid)
        ));
    }

    #[test]
    fn budget_is_shared_across_categories_and_zero_remaining_is_not_unbounded() {
        let limits = ContentMirrorLimits::new(3, 10, Duration::from_secs(1)).unwrap();
        let mut budget = AggregateBudget {
            rows: 0,
            bytes: 0,
            limits,
        };
        budget.record(2, 7).unwrap();
        let remaining = budget.remaining().unwrap();
        assert_eq!(remaining.max_rows, 1);
        assert_eq!(remaining.max_bytes, 3);
        budget.record(1, 3).unwrap();
        let remaining = budget.remaining().unwrap();
        assert_eq!(remaining.max_rows, 0);
        assert_eq!(remaining.max_bytes, 0);
        assert_eq!(budget.record(1, 0), Err(FullContentCaptureError::Capacity));
    }
}
