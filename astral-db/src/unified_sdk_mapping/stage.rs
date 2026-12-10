//! Stage one signed mapping change inside its already held candidate scope.
//!
//! This module does not authorize or commit. The transaction owner must call
//! PolicyEngine for all old/new targets, recheck under the same locks, roll
//! back on any failure, and reconcile a potentially unknown COMMIT separately.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::AuthorizationId;
use sqlx::{MySql, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{
    LockedSdkMappingScope, SdkMappingAdmissionVerifier, SdkMappingRecord, SdkMappingValue,
    SdkMappingWriteError, SignedSdkMappingAdmission,
};

/// Pending source, history and audit rows; this is not a commit receipt.
pub struct StagedSdkMapping {
    operation_id: AuthorizationId,
    record_digest: [u8; 32],
}

impl StagedSdkMapping {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn record_digest(&self) -> [u8; 32] {
        self.record_digest
    }
}

pub async fn stage_sdk_mapping(
    scope: &mut LockedSdkMappingScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SdkMappingAdmissionVerifier,
    signed: &SignedSdkMappingAdmission,
    timeout: Duration,
) -> Result<StagedSdkMapping, SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || verifier.authority().fingerprint() != authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let material = &signed.material;
    if material.record != *scope.transition().record()
        || material.actor != scope.actor()
        || material.scope_id != scope.scope_id()
        || material.scope_digest != scope.scope_digest()
        || material.database_fingerprint != authority.fingerprint()
        || material.request_digest != scope.context().body_digest
        || material.record.operation_id != scope.context().operation_id.ok_or(Error::Invalid)?
        || material.recorded_at < scope.observed_at()
        || !super::locked::scope_matches_admission(scope.scope_bytes(), material)
    {
        return Err(Error::Conflict);
    }
    let now = scope.database_time(authority, timeout).await?;
    if now >= material.valid_until || material.recorded_at > now {
        return Err(Error::Conflict);
    }
    verifier
        .verify_committed(signed, now)
        .map_err(|_| Error::Conflict)?;
    let previous = scope.previous().cloned();
    let record = material.record.clone();
    let digest = record.digest().map_err(|_| Error::Invalid)?;
    let key = record.key_digest().map_err(|_| Error::Invalid)?;
    let scope_bytes = scope.scope_bytes().to_vec();
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        stage_inner(
            scope.transaction(),
            signed,
            previous.as_ref(),
            key,
            digest,
            &scope_bytes,
        ),
    )
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_stage_total", "outcome" => match &result {
        Ok(()) => "staged",
        Err(Error::Invalid) => "invalid",
        Err(Error::Conflict) => "conflict",
        Err(Error::Unknown) => "unknown",
    })
    .increment(1);
    result?;
    Ok(StagedSdkMapping {
        operation_id: record.operation_id,
        record_digest: digest,
    })
}

async fn stage_inner(
    tx: &mut Transaction<'_, MySql>,
    signed: &SignedSdkMappingAdmission,
    previous: Option<&SdkMappingRecord>,
    key_digest: [u8; 32],
    digest: [u8; 32],
    scope_bytes: &[u8],
) -> Result<(), SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    let material = &signed.material;
    let record = &material.record;
    let record_bytes = record.canonical_bytes().map_err(|_| Error::Invalid)?;
    let audit = sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes())
        .bind(record.value.kind().as_str()).bind(record_bytes).bind(digest.as_slice())
        .bind(material.actor.user_id.as_bytes().as_slice()).bind(material.actor.identity_card_id.as_bytes().as_slice())
        .bind(material.actor.user_card_id.as_bytes().as_slice()).bind(material.actor.tenant_id.as_bytes().as_slice())
        .bind(material.target_tenant_id.as_bytes().as_slice()).bind(material.scope_id.as_bytes().as_slice())
        .bind(material.database_fingerprint.as_slice()).bind(material.scope_digest.as_slice())
        .bind(material.request_digest.as_slice()).bind(material.decisions_digest.as_slice())
        .bind(material.issued_at).bind(material.valid_until).bind(material.recorded_at).bind(signed.signature.as_slice())
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if audit.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    let history = sqlx::query("INSERT INTO unified_auth_sdk_mapping_history (key_digest,generation,operation_id,record_digest,scope_bytes) VALUES (?,?,?,?,?)")
        .bind(key_digest.as_slice()).bind(record.generation.get())
        .bind(record.operation_id.as_bytes().as_slice()).bind(digest.as_slice())
        .bind(scope_bytes)
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if history.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    let rows = write_source(tx, record, previous).await?;
    if rows != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

async fn write_source(
    tx: &mut Transaction<'_, MySql>,
    record: &SdkMappingRecord,
    previous: Option<&SdkMappingRecord>,
) -> Result<u64, SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    let result = match (&record.value, previous) {
        (SdkMappingValue::Application { registration_digest }, None) => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_application (app_id,registration_digest,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(registration_digest.as_slice())
                .bind(record.generation.get()).bind(record.state.as_str()).bind(record.valid_until)
                .bind(record.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
        (SdkMappingValue::Application { registration_digest }, Some(old)) => {
            sqlx::query("UPDATE unified_auth_sdk_mapping_application SET registration_digest=?,generation=?,mapping_state=?,valid_until=?,operation_id=? WHERE app_id=? AND generation=? AND operation_id=?")
                .bind(registration_digest.as_slice()).bind(record.generation.get()).bind(record.state.as_str())
                .bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes())
                .bind(old.generation.get()).bind(old.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
        (SdkMappingValue::Subject { scope_tenant_id, issuer, subject, user_id, identity_card_id }, None) => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_subject (app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(scope_tenant_id.as_bytes().as_slice())
                .bind(issuer.as_bytes()).bind(subject.as_bytes()).bind(user_id.as_bytes().as_slice())
                .bind(identity_card_id.as_bytes().as_slice()).bind(record.generation.get()).bind(record.state.as_str())
                .bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
        (SdkMappingValue::Subject { scope_tenant_id, issuer, subject, user_id, identity_card_id }, Some(old)) => {
            sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET user_id=?,identity_card_id=?,generation=?,mapping_state=?,valid_until=?,operation_id=? WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=? AND generation=? AND operation_id=?")
                .bind(user_id.as_bytes().as_slice()).bind(identity_card_id.as_bytes().as_slice())
                .bind(record.generation.get()).bind(record.state.as_str()).bind(record.valid_until)
                .bind(record.operation_id.as_bytes().as_slice()).bind(record.app_id.as_bytes())
                .bind(scope_tenant_id.as_bytes().as_slice()).bind(issuer.as_bytes()).bind(subject.as_bytes())
                .bind(old.generation.get()).bind(old.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
        (SdkMappingValue::Tenant { external_tenant_id, tenant_id }, None) => {
            sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,?)")
                .bind(record.app_id.as_bytes()).bind(external_tenant_id.as_bytes()).bind(tenant_id.as_bytes().as_slice())
                .bind(record.generation.get()).bind(record.state.as_str()).bind(record.valid_until)
                .bind(record.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
        (SdkMappingValue::Tenant { external_tenant_id, tenant_id }, Some(old)) => {
            sqlx::query("UPDATE unified_auth_sdk_mapping_tenant SET tenant_id=?,generation=?,mapping_state=?,valid_until=?,operation_id=? WHERE app_id=? AND external_tenant_id=? AND generation=? AND operation_id=?")
                .bind(tenant_id.as_bytes().as_slice()).bind(record.generation.get()).bind(record.state.as_str())
                .bind(record.valid_until).bind(record.operation_id.as_bytes().as_slice())
                .bind(record.app_id.as_bytes()).bind(external_tenant_id.as_bytes())
                .bind(old.generation.get()).bind(old.operation_id.as_bytes().as_slice()).execute(&mut **tx).await
        }
    }
    .map_err(|_| Error::Unknown)?;
    Ok(result.rows_affected())
}
