//! Consistent writer observations for external SDK identity and tenant maps.

use std::time::Duration;

use astral_common::unified_gateway::{UnifiedSdkMappedTarget, VerifiedUnifiedSdkEnvelope};
use astral_sdk_contracts::MAX_REQUEST_CLOCK_SKEW_MS;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use crate::{
    unified_authority::database_time,
    unified_tenant_tree::{capture_in_tx as tenant_relation, UnifiedTenantRelationError},
};

use super::{
    rows, SdkMappingAdmissionVerifier, SdkMappingRecord, SdkMappingValue, VerifiedSdkMapping,
};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingCaptureError {
    #[error("invalid SDK mapping capture input")]
    Invalid,
    #[error("SDK mapping or identity is missing, inactive or expired")]
    Incomplete,
    #[error("SDK mapping, scope or signed audit conflicts")]
    Conflict,
    #[error("SDK mapping writer or snapshot is unavailable")]
    Unknown,
}

pub struct SdkMappingCaptureInput<'a> {
    pub envelope: &'a VerifiedUnifiedSdkEnvelope,
    /// Digest of the independently configured app, manifest and owner pins.
    pub registration_digest: [u8; 32],
}

/// A coherent, signature-checked mapping observation, not a policy decision.
/// All mappings and target ownership must be re-observed for every capture.
pub struct SdkMappingCapture {
    candidate: UnifiedSdkMappedTarget,
    observed_at: i64,
    pub(super) source_records: Vec<SdkMappingRecord>,
    pub(super) actor_identity: rows::IdentityObservation,
    pub(super) owner_identity: Option<rows::IdentityObservation>,
    pub(super) tree_generation: std::num::NonZeroU64,
}

impl SdkMappingCapture {
    pub fn candidate(&self) -> UnifiedSdkMappedTarget {
        self.candidate
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

/// Create a consistent, read-only writer transaction for one observation.
/// Deployment must independently fence writers and establish schema/clock trust.
pub async fn capture_unified_sdk_mappings(
    pool: &MySqlPool,
    verifier: &SdkMappingAdmissionVerifier,
    input: SdkMappingCaptureInput<'_>,
    timeout: Duration,
) -> Result<SdkMappingCapture, SdkMappingCaptureError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(SdkMappingCaptureError::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| SdkMappingCaptureError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| SdkMappingCaptureError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| SdkMappingCaptureError::Unknown)?;
        let capture = capture_unified_sdk_mappings_in_transaction(&mut tx, verifier, input).await?;
        tx.rollback()
            .await
            .map_err(|_| SdkMappingCaptureError::Unknown)?;
        Ok(capture)
    })
    .await
    .unwrap_or(Err(SdkMappingCaptureError::Unknown))
}

/// Read mapping and tenant relationships in the caller's same consistent
/// transaction as its policy snapshot. The caller controls isolation and
/// timeout and must roll back on failure; this API cannot prove either.
pub async fn capture_unified_sdk_mappings_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    input: SdkMappingCaptureInput<'_>,
) -> Result<SdkMappingCapture, SdkMappingCaptureError> {
    use SdkMappingCaptureError as Error;
    if input.registration_digest == [0; 32] {
        return Err(Error::Invalid);
    }
    verifier
        .authority()
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let started_at = database_time(tx).await.map_err(|_| Error::Unknown)?;
    check_time(input.envelope, started_at)?;
    let signed = input.envelope.signed_request();
    let request = &signed.request;
    let identity = input.envelope.gateway().context().identity;
    let app = rows::application(tx, verifier, &request.app_id, started_at).await?;
    match &app.record().value {
        SdkMappingValue::Application {
            registration_digest,
        } if *registration_digest == input.registration_digest => {}
        _ => return Err(Error::Conflict),
    }
    let actor = rows::subject(
        tx,
        verifier,
        &request.app_id,
        identity.tenant_id,
        &request.subject.issuer,
        &request.subject.subject,
        started_at,
    )
    .await?;
    let (subject_user, subject_card) = match &actor.record().value {
        SdkMappingValue::Subject {
            user_id,
            identity_card_id,
            ..
        } => (*user_id, *identity_card_id),
        _ => return Err(Error::Conflict),
    };
    if subject_user != identity.user_id || subject_card != identity.identity_card_id {
        return Err(Error::Conflict);
    }
    let replica = verifier
        .replica
        .as_ref()
        .map(|f| f(input.envelope.gateway()).ok_or(Error::Incomplete))
        .transpose()?;
    let actor_identity = match &replica {
        Some(r) => rows::IdentityObservation::from_replica(r, subject_user, subject_card)?,
        None => rows::identity(tx, subject_user, subject_card).await?,
    };
    if !actor_identity.active_at(started_at) {
        return Err(Error::Incomplete);
    }
    let tenant = rows::tenant(
        tx,
        verifier,
        &request.app_id,
        &request.facts.external_tenant_id,
        started_at,
    )
    .await?;
    let target_tenant = match &tenant.record().value {
        SdkMappingValue::Tenant { tenant_id, .. } => *tenant_id,
        _ => return Err(Error::Conflict),
    };
    let relation = match &replica {
        Some(r) => r
            .root()
            .tenant_relation(identity.tenant_id, target_tenant)
            .map_err(|_| Error::Incomplete)?,
        None => tenant_relation(tx, identity.tenant_id, target_tenant)
            .await
            .map_err(relation_error)?,
    };
    let (owner, owner_identity) = if let Some(external_owner) = &request.facts.owner {
        let owner = rows::subject(
            tx,
            verifier,
            &request.app_id,
            target_tenant,
            &external_owner.issuer,
            &external_owner.subject,
            started_at,
        )
        .await?;
        let (user_id, card_id) = match &owner.record().value {
            SdkMappingValue::Subject {
                user_id,
                identity_card_id,
                ..
            } => (*user_id, *identity_card_id),
            _ => return Err(Error::Conflict),
        };
        // Ownership remains attributable even if that user's login is disabled;
        // only the requesting actor needs an active identity for this capture.
        let source_identity = match &replica {
            Some(r) => rows::IdentityObservation::from_replica(r, user_id, card_id)?,
            None => rows::identity(tx, user_id, card_id).await?,
        };
        (Some(owner), Some(source_identity))
    } else {
        (None, None)
    };

    let mut valid_until = app
        .record()
        .valid_until
        .min(actor.record().valid_until)
        .min(tenant.record().valid_until);
    if let Some(owner) = &owner {
        valid_until = valid_until.min(owner.record().valid_until);
    }
    if let Some(until) = actor_identity.valid_until {
        valid_until = valid_until.min(until);
    }
    let completed_at = database_time(tx).await.map_err(|_| Error::Unknown)?;
    if completed_at < started_at {
        return Err(Error::Unknown);
    }
    check_time(input.envelope, completed_at)?;
    if completed_at >= valid_until || !actor_identity.active_at(completed_at) {
        return Err(Error::Incomplete);
    }
    verifier
        .authority()
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;

    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/mapping-snapshot/1\0");
    for mapping in [&app, &actor, &tenant] {
        hash_mapping(&mut hash, mapping);
    }
    match &owner {
        Some(mapping) => {
            hash.update([1]);
            hash_mapping(&mut hash, mapping);
        }
        None => hash.update([0]),
    }
    actor_identity.hash_into(&mut hash);
    match &owner_identity {
        Some(owner) => {
            hash.update([1]);
            owner.hash_into(&mut hash);
        }
        None => hash.update([0]),
    }
    hash.update(relation.tree_generation().get().to_be_bytes());
    hash.update(relation.path_hash());
    let mapping_digest: [u8; 32] = hash.finalize().into();
    if mapping_digest == [0; 32] {
        return Err(Error::Conflict);
    }
    let mut source_records = vec![
        app.record().clone(),
        actor.record().clone(),
        tenant.record().clone(),
    ];
    if let Some(owner) = &owner {
        source_records.push(owner.record().clone());
    }
    Ok(SdkMappingCapture {
        candidate: UnifiedSdkMappedTarget {
            subject_user,
            subject_identity_card: subject_card,
            tenant: target_tenant,
            owner: owner_identity.as_ref().map(|value| value.user_id),
            relation: relation.candidate_relation(),
            mapping_digest,
            valid_until,
        },
        observed_at: completed_at,
        source_records,
        actor_identity,
        owner_identity,
        tree_generation: relation.tree_generation(),
    })
}

fn hash_mapping(hash: &mut Sha256, mapping: &VerifiedSdkMapping) {
    hash.update(mapping.record_digest());
    hash.update(mapping.admission_digest());
}

pub(super) fn check_time(
    envelope: &VerifiedUnifiedSdkEnvelope,
    at: i64,
) -> Result<(), SdkMappingCaptureError> {
    let now_ms = u64::try_from(at)
        .ok()
        .and_then(|value| value.checked_mul(1_000))
        .ok_or(SdkMappingCaptureError::Unknown)?;
    let context = envelope.gateway().context();
    let issued_at =
        u64::try_from(context.issued_at_ms).map_err(|_| SdkMappingCaptureError::Conflict)?;
    if at <= 0
        || at >= context.token_expires_at
        || now_ms.abs_diff(issued_at) > 30_999
        || now_ms.abs_diff(envelope.signed_request().request.timestamp_ms)
            > MAX_REQUEST_CLOCK_SKEW_MS - 1_000
    {
        return Err(SdkMappingCaptureError::Incomplete);
    }
    Ok(())
}

fn relation_error(error: UnifiedTenantRelationError) -> SdkMappingCaptureError {
    match error {
        UnifiedTenantRelationError::InvalidRequest => SdkMappingCaptureError::Invalid,
        UnifiedTenantRelationError::Incomplete | UnifiedTenantRelationError::BudgetExceeded => {
            SdkMappingCaptureError::Incomplete
        }
        UnifiedTenantRelationError::Conflict => SdkMappingCaptureError::Conflict,
        UnifiedTenantRelationError::Unknown => SdkMappingCaptureError::Unknown,
    }
}
