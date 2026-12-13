//! Session-plan checks on an independently compared candidate image.
//!
//! The outer comparison still proves only that these exact bytes matched. It
//! does not prove every writer was fenced, that all scope effects are complete,
//! or that the node may serve; those remain protocol and owner responsibilities.

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool};
use std::time::{Duration, Instant};

use astral_types::unified_authorization::{SessionFenceKind, SessionFenceScopeKind};

use super::{
    CandidateContentImage, ContentComparisonError, ContentFamily, ContentMirrorLimits, FAMILIES,
};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionPlanContentError {
    #[error("invalid session-plan content request")]
    Invalid,
    #[error("session-plan content exceeded its configured limits")]
    Capacity,
    #[error("session-plan content could not be verified")]
    Unknown,
}

/// Short-lived commitment to the session rows selected by one authenticated
/// fence plan. It carries no token digest and does not depend on a full policy
/// mirror being resident in memory.
pub struct SessionPlanContentObservation {
    writer: [u8; 32],
    plan: [u8; 32],
    digest: [u8; 32],
    rows: usize,
    bytes: usize,
    observed_at: i64,
    deadline: Instant,
}

impl SessionPlanContentObservation {
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer
    }

    pub fn is_current(
        &self,
        plan: &astral_types::unified_authorization::SessionFenceMaterial,
    ) -> bool {
        Instant::now() < self.deadline && plan.digest().is_ok_and(|digest| digest == self.plan)
    }

    pub fn commitment(
        &self,
        plan: &astral_types::unified_authorization::SessionFenceMaterial,
    ) -> Option<[u8; 32]> {
        if !self.is_current(plan) || plan.database_fingerprint() != &self.writer {
            return None;
        }
        let rows = u64::try_from(self.rows).ok()?;
        let bytes = u64::try_from(self.bytes).ok()?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-plan-content/1\0");
        hash.update(self.writer);
        hash.update(self.plan);
        hash.update(self.digest);
        hash.update(rows.to_be_bytes());
        hash.update(bytes.to_be_bytes());
        hash.update(self.observed_at.to_be_bytes());
        let result = hash.finalize().into();
        self.is_current(plan).then_some(result)
    }
}

fn id(value: &[u8]) -> Result<[u8; 16], ContentComparisonError> {
    let value: [u8; 16] = value
        .try_into()
        .map_err(|_| ContentComparisonError::Unknown)?;
    if value == [0; 16] {
        return Err(ContentComparisonError::Unknown);
    }
    Ok(value)
}

fn generation(value: &[u8]) -> Result<u64, ContentComparisonError> {
    let value = u64::from_be_bytes(
        value
            .try_into()
            .map_err(|_| ContentComparisonError::Unknown)?,
    );
    if value == 0 || value == u64::MAX {
        return Err(ContentComparisonError::Unknown);
    }
    Ok(value)
}

pub(super) fn validate_session_plan(
    image: &super::CandidateContentImage,
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
) -> Result<(), ContentComparisonError> {
    use ContentComparisonError::Unknown;
    let session = image
        .get(ContentFamily::Sessions, plan.session_id().as_bytes())
        .ok_or(Unknown)?;
    let revoked = matches!(
        plan.kind(),
        SessionFenceKind::Logout | SessionFenceKind::CredentialRevoke
    );
    let state = if revoked { 2 } else { 1 };
    // Match the canonical rows emitted by session_capture. Expiry is checked
    // against trusted time when serving, not when applying a revocation.
    if session.len() != 131
        || session[..2] != [1, ContentFamily::Sessions as u8]
        || session[2..18] != *plan.user_id().as_bytes()
        || session[18..34] != *plan.identity_card_id().as_bytes()
        || session[34..50] != *plan.target_user_card_id().as_bytes()
        || session[50..66] != *plan.target_tenant_id().as_bytes()
        || session[66..82] != *plan.family_id().as_bytes()
        || generation(&session[106..114])? != plan.session_version().get()
        || generation(&session[114..122])? != plan.session_epoch().get()
        || session[122] != state
        || generation(&session[123..])? > i64::MAX as u64
    {
        return Err(Unknown);
    }
    let credential = id(&session[82..98])?;
    let previous = generation(&session[98..106])?;
    let (credential_state, current) = match plan.kind() {
        SessionFenceKind::CredentialRevoke => {
            if *plan.credential_id().ok_or(Unknown)?.as_bytes() != credential
                || plan.previous_credential_generation().ok_or(Unknown)?.get() != previous
            {
                return Err(Unknown);
            }
            (2, plan.credential_generation().ok_or(Unknown)?.get())
        }
        _ => (1, previous),
    };
    let row = image
        .get(ContentFamily::CredentialStates, &credential)
        .ok_or(Unknown)?;
    if row.len() != 28
        || row[..2] != [1, ContentFamily::CredentialStates as u8]
        || row[2..18] != *plan.user_id().as_bytes()
        || row[18] != credential_state
        || generation(&row[19..27])? != current
        || row[27] > 1
    {
        return Err(Unknown);
    }
    for family_id in
        std::iter::once(plan.family_id()).chain(plan.affected_families().iter().copied())
    {
        let family = image
            .get(ContentFamily::SessionFamilies, family_id.as_bytes())
            .ok_or(Unknown)?;
        if family.len() != 35
            || family[..2] != [1, ContentFamily::SessionFamilies as u8]
            || family[2..18] != *plan.user_id().as_bytes()
            || family[26] != state
            || generation(&family[27..])? > i64::MAX as u64
        {
            return Err(Unknown);
        }
        generation(&family[18..26])?;
    }
    for scope in plan.scopes().map_err(|_| ContentComparisonError::Unknown)? {
        match scope.kind() {
            SessionFenceScopeKind::Session if scope.id() != plan.session_id() => {
                return Err(ContentComparisonError::Unknown);
            }
            SessionFenceScopeKind::SessionFamily
                if scope.id() != plan.family_id()
                    && !plan.affected_families().contains(&scope.id()) =>
            {
                return Err(ContentComparisonError::Unknown);
            }
            SessionFenceScopeKind::Session | SessionFenceScopeKind::SessionFamily => {}
            SessionFenceScopeKind::PrincipalSessions => {
                return Err(ContentComparisonError::Unknown);
            }
        }
    }
    if plan.kind() == SessionFenceKind::CredentialRevoke {
        let expected_scopes: std::collections::BTreeSet<_> =
            plan.affected_families().iter().copied().collect();
        let actual_scopes: std::collections::BTreeSet<_> = plan
            .scopes()
            .map_err(|_| ContentComparisonError::Unknown)?
            .iter()
            .filter(|scope| scope.kind() == SessionFenceScopeKind::SessionFamily)
            .map(|scope| scope.id())
            .collect();
        if expected_scopes != actual_scopes {
            return Err(ContentComparisonError::Unknown);
        }
    }
    Ok(())
}

/// Capture and validate only the session, credential, family and token rows
/// selected by the verified fence plan. This observation is not APPLIED and
/// never releases a fence.
pub async fn capture_session_plan_content(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<SessionPlanContentObservation, SessionPlanContentError> {
    use SessionPlanContentError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || plan.validate().is_err()
        || plan.database_fingerprint() != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let expires = started
        .checked_add(timeout.min(limits.ttl))
        .ok_or(Error::Invalid)?;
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
            authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            let observed_at = crate::unified_authority::database_time(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if observed_at <= 0 {
                return Err(Error::Unknown);
            }
            let capture = super::capture_session_plan_content_in_transaction(
                &mut tx, authority, limits, plan,
            )
            .await
            .map_err(|error| match error {
                super::SessionContentCaptureError::Invalid => Error::Invalid,
                super::SessionContentCaptureError::Capacity => Error::Capacity,
                super::SessionContentCaptureError::Unknown => Error::Unknown,
            })?;
            let mut groups: std::collections::BTreeMap<_, _> =
                capture.into_families().into_iter().collect();
            let families = FAMILIES
                .iter()
                .map(|family| (*family, groups.remove(family).unwrap_or_default()));
            let image = CandidateContentImage::prepare_until(families, limits, Some(expires))
                .map_err(|error| match error {
                    super::ContentMirrorError::Capacity => Error::Capacity,
                    super::ContentMirrorError::Invalid => Error::Invalid,
                    _ => Error::Unknown,
                })?;
            validate_session_plan(&image, plan).map_err(|_| Error::Unknown)?;
            authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if crate::unified_authority::database_time(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?
                < observed_at
            {
                return Err(Error::Unknown);
            }
            let plan = plan.digest().map_err(|_| Error::Invalid)?;
            Ok::<_, Error>(SessionPlanContentObservation {
                writer: authority.fingerprint(),
                plan,
                digest: *image.digest(),
                rows: image.row_count(),
                bytes: image.byte_count(),
                observed_at,
                deadline: expires,
            })
        }
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        drop(connection);
        observed
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_session_plan_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_plan_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}
