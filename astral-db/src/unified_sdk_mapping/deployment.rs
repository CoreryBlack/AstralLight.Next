//! Deployment-reviewed, bounded binding for SDK mapping governance.
//!
//! A valid signature states what the deployment reviewer approved; it is not
//! itself a DDL fence, single-writer proof, authorization decision, or proof
//! that the external evidence actually exists. Those conditions must remain
//! enforced independently throughout the attestation lifetime.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use astral_types::unified_authorization::AuthorizationId;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{
    verify_sdk_mapping_writer_privileges_in_tx, SdkMappingTriggerObservation,
    SdkMappingWriterPrincipal,
};

pub const MAX_SDK_MAPPING_DEPLOYMENT_BYTES: usize = 16 * 1024;
const MAX_VALIDITY_SECONDS: i64 = 86_400;
const MAX_CLOCK_SKEW_SECONDS: u64 = 30;
const BASE_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261207000001_unified_authorization.sql");
const MAPPING_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261209000006_unified_sdk_mapping.sql");
const HISTORY_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261209000007_unified_sdk_mapping_history.sql");

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingDeploymentError {
    #[error("invalid SDK mapping deployment evidence")]
    Invalid,
    #[error("SDK mapping deployment evidence does not match")]
    Mismatch,
    #[error("SDK mapping deployment state is unknown")]
    Unknown,
}

/// External review references are digests, not proof that the corresponding
/// DDL, writer and topology fences were actually established or maintained.
pub struct SdkMappingDeploymentScope {
    pub run_id: AuthorizationId,
    pub global_registration_tenant: AuthorizationId,
    pub valid_for_seconds: u32,
    pub ddl_fence_digest: [u8; 32],
    pub writer_topology_fence_digest: [u8; 32],
    pub review_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkMappingDeploymentPlan {
    schema_version: u16,
    run_id: AuthorizationId,
    global_registration_tenant: AuthorizationId,
    database_fingerprint: String,
    writer_fingerprint: String,
    inspector_fingerprint: String,
    schema_artifact_digest: String,
    ddl_fence_digest: String,
    writer_topology_fence_digest: String,
    review_digest: String,
    observation_started_at: i64,
    observed_at: i64,
    expires_at: i64,
}

impl SdkMappingDeploymentPlan {
    /// Construct a reviewable plan from a separate, privilege-checked
    /// observation. The referenced fences still require independent review.
    pub fn prepare(
        observation: &SdkMappingTriggerObservation,
        scope: SdkMappingDeploymentScope,
    ) -> Result<Self, SdkMappingDeploymentError> {
        let expires_at = observation
            .observed_at()
            .checked_add(i64::from(scope.valid_for_seconds))
            .ok_or(SdkMappingDeploymentError::Invalid)?;
        let plan = Self {
            schema_version: 1,
            run_id: scope.run_id,
            global_registration_tenant: scope.global_registration_tenant,
            database_fingerprint: hex::encode(observation.authority_fingerprint()),
            writer_fingerprint: hex::encode(observation.writer_fingerprint()),
            inspector_fingerprint: hex::encode(observation.inspector_fingerprint()),
            schema_artifact_digest: hex::encode(artifact_digest()),
            ddl_fence_digest: hex::encode(scope.ddl_fence_digest),
            writer_topology_fence_digest: hex::encode(scope.writer_topology_fence_digest),
            review_digest: hex::encode(scope.review_digest),
            observation_started_at: observation.started_at(),
            observed_at: observation.observed_at(),
            expires_at,
        };
        plan.signature_message()?;
        Ok(plan)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, SdkMappingDeploymentError> {
        if bytes.is_empty() || bytes.len() > MAX_SDK_MAPPING_DEPLOYMENT_BYTES {
            return Err(SdkMappingDeploymentError::Invalid);
        }
        let plan: Self =
            serde_json::from_slice(bytes).map_err(|_| SdkMappingDeploymentError::Invalid)?;
        plan.signature_message()?;
        Ok(plan)
    }

    /// Hash of canonical fields, suitable for an independent review and
    /// domain-separated Ed25519 signature. JSON formatting is not significant.
    pub fn signature_message(&self) -> Result<[u8; 32], SdkMappingDeploymentError> {
        use SdkMappingDeploymentError as Error;
        let database = parse_digest(&self.database_fingerprint)?;
        let writer = parse_digest(&self.writer_fingerprint)?;
        let inspector = parse_digest(&self.inspector_fingerprint)?;
        let artifact = parse_digest(&self.schema_artifact_digest)?;
        let ddl = parse_digest(&self.ddl_fence_digest)?;
        let topology = parse_digest(&self.writer_topology_fence_digest)?;
        let review = parse_digest(&self.review_digest)?;
        if self.schema_version != 1
            || self.run_id.as_bytes() == &[0; 16]
            || self.global_registration_tenant.as_bytes() == &[0; 16]
            || [database, writer, inspector, ddl, topology, review].contains(&[0; 32])
            || artifact != artifact_digest()
            || self.observation_started_at <= 0
            || self.observed_at < self.observation_started_at
            || self.observed_at - self.observation_started_at > 30
            || self.expires_at <= self.observed_at
            || self.expires_at - self.observed_at > MAX_VALIDITY_SECONDS
        {
            return Err(Error::Invalid);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-sdk/mapping-deployment/1\0");
        hash.update(self.schema_version.to_be_bytes());
        hash.update(self.run_id.as_bytes());
        hash.update(self.global_registration_tenant.as_bytes());
        for value in [database, writer, inspector, artifact, ddl, topology, review] {
            hash.update(value);
        }
        hash.update(self.observation_started_at.to_be_bytes());
        hash.update(self.observed_at.to_be_bytes());
        hash.update(self.expires_at.to_be_bytes());
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkMappingSignedDeployment {
    plan: SdkMappingDeploymentPlan,
    signature: String,
}

impl SdkMappingSignedDeployment {
    /// Only an independently controlled deployment key should sign a plan
    /// after a reviewer has checked its exact signature_message digest.
    pub fn sign(
        plan: SdkMappingDeploymentPlan,
        key: &SigningKey,
    ) -> Result<Self, SdkMappingDeploymentError> {
        let message = plan.signature_message()?;
        if key.verifying_key().is_weak() {
            return Err(SdkMappingDeploymentError::Invalid);
        }
        Ok(Self {
            plan,
            signature: hex::encode(key.sign(&message).to_bytes()),
        })
    }
}

/// Verified at one startup boundary, then checked on each writing connection.
/// The monotonic deadline prevents a live process from extending an approval
/// after a local or database clock rollback; it cannot fence later restarts.
pub struct VerifiedSdkMappingDeployment {
    plan: SdkMappingDeploymentPlan,
    writer: SdkMappingWriterPrincipal,
    monotonic_deadline: Instant,
}

impl VerifiedSdkMappingDeployment {
    pub fn run_id(&self) -> AuthorizationId {
        self.plan.run_id
    }

    pub fn expires_at(&self) -> i64 {
        self.plan.expires_at
    }

    /// Check the actual connection's account/grants and database clock again.
    /// The caller owns the transaction and must roll it back on any error.
    pub async fn check_in_tx(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authority: &UnifiedDatabaseAuthority,
    ) -> Result<(), SdkMappingDeploymentError> {
        use SdkMappingDeploymentError as Error;
        let writer = verify_sdk_mapping_writer_privileges_in_tx(tx, authority)
            .await
            .map_err(|_| Error::Unknown)?;
        if writer != self.writer
            || authority.fingerprint() != parse_digest(&self.plan.database_fingerprint)?
        {
            return Err(Error::Mismatch);
        }
        let database_now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        self.check_time(database_now, wall_time()?, Instant::now())
    }

    /// Recheck a time just read from the same already-verified transaction.
    /// This is only an admission-time check, not a commit-time DB fence.
    pub fn check_observed_database_time(
        &self,
        database_now: i64,
    ) -> Result<(), SdkMappingDeploymentError> {
        self.check_time(database_now, wall_time()?, Instant::now())
    }

    fn check_time(
        &self,
        database_now: i64,
        local_now: i64,
        monotonic_now: Instant,
    ) -> Result<(), SdkMappingDeploymentError> {
        use SdkMappingDeploymentError as Error;
        if database_now <= 0
            || local_now <= 0
            || database_now.abs_diff(local_now) > MAX_CLOCK_SKEW_SECONDS
            || database_now < self.plan.observed_at
            || database_now >= self.plan.expires_at
            || local_now >= self.plan.expires_at
            || monotonic_now >= self.monotonic_deadline
        {
            return Err(Error::Mismatch);
        }
        Ok(())
    }
}

/// Verify the deployment key and pins against a real writer connection.
/// This does not query the privileged inspector or prove external fencing.
pub async fn verify_sdk_mapping_deployment(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    global_registration_tenant: AuthorizationId,
    pinned_public_key: [u8; 32],
    signed_json: &[u8],
    timeout: Duration,
) -> Result<VerifiedSdkMappingDeployment, SdkMappingDeploymentError> {
    use SdkMappingDeploymentError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let writer = verify_sdk_mapping_writer_privileges_in_tx(&mut tx, authority)
            .await
            .map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let verified = verify_document(
            signed_json,
            pinned_public_key,
            VerificationContext {
                authority_fingerprint: authority.fingerprint(),
                writer,
                root: global_registration_tenant,
                database_now: now,
                local_now: wall_time()?,
                monotonic_now: Instant::now(),
            },
        )?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(verified)
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}

struct VerificationContext {
    authority_fingerprint: [u8; 32],
    writer: SdkMappingWriterPrincipal,
    root: AuthorizationId,
    database_now: i64,
    local_now: i64,
    monotonic_now: Instant,
}

fn verify_document(
    bytes: &[u8],
    pinned_public_key: [u8; 32],
    context: VerificationContext,
) -> Result<VerifiedSdkMappingDeployment, SdkMappingDeploymentError> {
    use SdkMappingDeploymentError as Error;
    if bytes.is_empty()
        || bytes.len() > MAX_SDK_MAPPING_DEPLOYMENT_BYTES
        || context.root.as_bytes() == &[0; 16]
    {
        return Err(Error::Invalid);
    }
    let signed: SdkMappingSignedDeployment =
        serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let message = signed.plan.signature_message()?;
    let public_key = VerifyingKey::from_bytes(&pinned_public_key).map_err(|_| Error::Invalid)?;
    if public_key.is_weak() {
        return Err(Error::Invalid);
    }
    let signature = parse_signature(&signed.signature)?;
    public_key
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| Error::Mismatch)?;
    if parse_digest(&signed.plan.database_fingerprint)? != context.authority_fingerprint
        || parse_digest(&signed.plan.writer_fingerprint)? != context.writer.fingerprint()
        || signed.plan.global_registration_tenant != context.root
    {
        return Err(Error::Mismatch);
    }
    // Subtract one second because DB timestamps have only second precision.
    let remaining = signed
        .plan
        .expires_at
        .checked_sub(context.database_now.max(context.local_now))
        .and_then(|seconds| seconds.checked_sub(1))
        .and_then(|seconds| u64::try_from(seconds).ok())
        .filter(|seconds| *seconds > 0)
        .ok_or(Error::Mismatch)?;
    let monotonic_deadline = context
        .monotonic_now
        .checked_add(Duration::from_secs(remaining))
        .ok_or(Error::Unknown)?;
    let verified = VerifiedSdkMappingDeployment {
        plan: signed.plan,
        writer: context.writer,
        monotonic_deadline,
    };
    verified.check_time(
        context.database_now,
        context.local_now,
        context.monotonic_now,
    )?;
    Ok(verified)
}

fn parse_digest(value: &str) -> Result<[u8; 32], SdkMappingDeploymentError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SdkMappingDeploymentError::Invalid);
    }
    let mut result = [0; 32];
    hex::decode_to_slice(value, &mut result).map_err(|_| SdkMappingDeploymentError::Invalid)?;
    Ok(result)
}

fn parse_signature(value: &str) -> Result<[u8; 64], SdkMappingDeploymentError> {
    if value.len() != 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SdkMappingDeploymentError::Invalid);
    }
    let mut result = [0; 64];
    hex::decode_to_slice(value, &mut result).map_err(|_| SdkMappingDeploymentError::Invalid)?;
    Ok(result)
}

fn artifact_digest() -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/mapping-schema-artifacts/1\0");
    for artifact in [BASE_SQL, MAPPING_SQL, HISTORY_SQL] {
        hash.update(Sha256::digest(artifact));
    }
    hash.finalize().into()
}

fn wall_time() -> Result<i64, SdkMappingDeploymentError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .ok_or(SdkMappingDeploymentError::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_sdk_mapping::privileges::test_principal;

    fn plan() -> SdkMappingDeploymentPlan {
        SdkMappingDeploymentPlan {
            schema_version: 1,
            run_id: AuthorizationId::from_bytes([1; 16]),
            global_registration_tenant: AuthorizationId::from_bytes([2; 16]),
            database_fingerprint: hex::encode([3; 32]),
            writer_fingerprint: hex::encode([4; 32]),
            inspector_fingerprint: hex::encode([5; 32]),
            schema_artifact_digest: hex::encode(artifact_digest()),
            ddl_fence_digest: hex::encode([6; 32]),
            writer_topology_fence_digest: hex::encode([7; 32]),
            review_digest: hex::encode([8; 32]),
            observation_started_at: 1_000,
            observed_at: 1_001,
            expires_at: 1_301,
        }
    }

    fn context(monotonic_now: Instant) -> VerificationContext {
        VerificationContext {
            authority_fingerprint: [3; 32],
            writer: test_principal([4; 32]),
            root: AuthorizationId::from_bytes([2; 16]),
            database_now: 1_010,
            local_now: 1_010,
            monotonic_now,
        }
    }

    #[test]
    fn signed_plan_binds_writer_root_fences_and_all_schema_artifacts() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let signed = SdkMappingSignedDeployment::sign(plan(), &key).unwrap();
        let bytes = serde_json::to_vec(&signed).unwrap();
        let now = Instant::now();
        let verified =
            verify_document(&bytes, key.verifying_key().to_bytes(), context(now)).unwrap();
        assert_eq!(verified.run_id(), AuthorizationId::from_bytes([1; 16]));
        assert_eq!(verified.expires_at(), 1_301);
        let mut wrong_writer = context(now);
        wrong_writer.writer = test_principal([12; 32]);
        let mut wrong_database = context(now);
        wrong_database.authority_fingerprint = [13; 32];
        let mut wrong_root = context(now);
        wrong_root.root = AuthorizationId::from_bytes([14; 16]);
        for changed in [wrong_writer, wrong_database, wrong_root] {
            assert!(matches!(
                verify_document(&bytes, key.verifying_key().to_bytes(), changed),
                Err(SdkMappingDeploymentError::Mismatch)
            ));
        }
        assert!(verify_document(
            &bytes,
            SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes(),
            context(now)
        )
        .is_err());
        let mut altered = serde_json::to_value(signed).unwrap();
        altered["plan"]["ddlFenceDigest"] = hex::encode([16; 32]).into();
        assert!(verify_document(
            &serde_json::to_vec(&altered).unwrap(),
            key.verifying_key().to_bytes(),
            context(now)
        )
        .is_err());
        altered["plan"]["schemaArtifactDigest"] = hex::encode([17; 32]).into();
        assert!(SdkMappingDeploymentPlan::from_json(
            &serde_json::to_vec(&altered["plan"]).unwrap()
        )
        .is_err());
        altered["plan"]["schemaArtifactDigest"] = hex::encode(artifact_digest()).into();
        altered["plan"]["unexpected"] = true.into();
        assert!(SdkMappingDeploymentPlan::from_json(
            &serde_json::to_vec(&altered["plan"]).unwrap()
        )
        .is_err());
    }

    #[test]
    fn expired_future_skewed_and_rolled_back_time_is_not_accepted() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let bytes =
            serde_json::to_vec(&SdkMappingSignedDeployment::sign(plan(), &key).unwrap()).unwrap();
        let now = Instant::now();
        let key = key.verifying_key().to_bytes();
        let verified = verify_document(&bytes, key, context(now)).unwrap();
        assert!(verified
            .check_time(1_001, 1_001, now + Duration::from_secs(290))
            .is_err());
        assert!(verified.check_time(1_000, 1_000, now).is_err());
        assert!(verified.check_time(1_301, 1_301, now).is_err());
        assert!(verified.check_time(1_300, 1_301, now).is_err());
        assert!(verified.check_time(1_010, 1_041, now).is_err());
        let mut too_late = context(now);
        too_late.database_now = 1_300;
        too_late.local_now = 1_300;
        assert!(verify_document(&bytes, key, too_late).is_err());
        let mut bad_plan = plan();
        bad_plan.expires_at = bad_plan.observed_at + MAX_VALIDITY_SECONDS + 1;
        assert!(bad_plan.signature_message().is_err());
    }
}
