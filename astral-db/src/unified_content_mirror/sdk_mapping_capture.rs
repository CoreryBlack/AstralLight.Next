//! Bounded raw SDK mapping, signed-change and generation-history capture.
//!
//! This captures exact bytes in the caller's consistent writer snapshot. It
//! does not verify signatures, all cross-row relationships, external owners,
//! deployment pins, or authorize use of any mapping.

use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SdkMappingContentCaptureError {
    #[error("invalid SDK mapping capture request")]
    Invalid,
    #[error("SDK mapping content exceeded its bounds")]
    Capacity,
    #[error("SDK mapping content or writer is unavailable or malformed")]
    Unknown,
}
type Error = SdkMappingContentCaptureError;

pub struct SdkMappingContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl SdkMappingContentCapture {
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

#[derive(Clone, Copy)]
enum Kind {
    App,
    External,
    Bytes(usize),
    Id,
    Hash32,
    Signature,
    Generation,
    Time,
    State,
    MappingCategory,
}
#[derive(Clone, Copy)]
struct Field(&'static str, Kind);
use Kind::*;
const APPLICATION: &[Field] = &[
    Field("app_id", App),
    Field("registration_digest", Hash32),
    Field("generation", Generation),
    Field("mapping_state", State),
    Field("valid_until", Time),
    Field("operation_id", Id),
];
const SUBJECT: &[Field] = &[
    Field("app_id", App),
    Field("scope_tenant_id", Id),
    Field("issuer", External),
    Field("subject", External),
    Field("user_id", Id),
    Field("identity_card_id", Id),
    Field("generation", Generation),
    Field("mapping_state", State),
    Field("valid_until", Time),
    Field("operation_id", Id),
];
const TENANT: &[Field] = &[
    Field("app_id", App),
    Field("external_tenant_id", External),
    Field("tenant_id", Id),
    Field("generation", Generation),
    Field("mapping_state", State),
    Field("valid_until", Time),
    Field("operation_id", Id),
];
const CHANGE: &[Field] = &[
    Field("operation_id", Id),
    Field("app_id", App),
    Field("kind", MappingCategory),
    Field("record_bytes", Bytes(2048)),
    Field("record_digest", Hash32),
    Field("actor_user_id", Id),
    Field("actor_identity_card_id", Id),
    Field("actor_user_card_id", Id),
    Field("actor_tenant_id", Id),
    Field("target_tenant_id", Id),
    Field("scope_id", Id),
    Field("database_fingerprint", Hash32),
    Field("scope_digest", Hash32),
    Field("request_digest", Hash32),
    Field("decisions_digest", Hash32),
    Field("issued_at", Time),
    Field("valid_until", Time),
    Field("recorded_at", Time),
    Field("signature", Signature),
];
const HISTORY: &[Field] = &[
    Field("key_digest", Hash32),
    Field("generation", Generation),
    Field("operation_id", Id),
    Field("record_digest", Hash32),
    Field("scope_bytes", Bytes(1024)),
];

fn field(row: &MySqlRow, spec: Field) -> Result<Vec<u8>, Error> {
    let Field(name, kind) = spec;
    match kind {
        Generation => {
            let value: u64 = row.try_get(name).map_err(|_| Error::Unknown)?;
            if value == 0 || value == u64::MAX {
                return Err(Error::Unknown);
            }
            Ok(value.to_be_bytes().to_vec())
        }
        Time => {
            let value: i64 = row.try_get(name).map_err(|_| Error::Unknown)?;
            if value <= 0 {
                return Err(Error::Unknown);
            }
            Ok(value.to_be_bytes().to_vec())
        }
        _ => {
            let value: Vec<u8> = row.try_get(name).map_err(|_| Error::Unknown)?;
            let valid = match kind {
                App => std::str::from_utf8(&value)
                    .ok()
                    .is_some_and(|s| s.len() <= 64 && astral_sdk_contracts::identifier(s).is_ok()),
                External => std::str::from_utf8(&value).ok().is_some_and(|s| {
                    s.len() <= 256 && astral_sdk_contracts::opaque_identifier(s).is_ok()
                }),
                Bytes(max) => !value.is_empty() && value.len() <= max,
                Id => value.len() == 16 && value.iter().any(|v| *v != 0),
                Hash32 => value.len() == 32 && value.iter().any(|v| *v != 0),
                Signature => value.len() == 64 && value.iter().any(|v| *v != 0),
                State => matches!(value.as_slice(), b"ACTIVE" | b"DISABLED" | b"REVOKED"),
                MappingCategory => {
                    matches!(value.as_slice(), b"APPLICATION" | b"SUBJECT" | b"TENANT")
                }
                Generation | Time => unreachable!(),
            };
            if !valid {
                return Err(Error::Unknown);
            }
            Ok(value)
        }
    }
}

fn append(target: &mut Vec<u8>, value: &[u8]) {
    target.extend_from_slice(&(value.len() as u32).to_be_bytes());
    target.extend_from_slice(value);
}

fn encode(
    row: &MySqlRow,
    family: ContentFamily,
    columns: &[Field],
    key_fields: usize,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut key = Vec::new();
    let mut value = vec![1, family as u8];
    for (index, spec) in columns.iter().enumerate() {
        let bytes = field(row, *spec)?;
        append(
            if index < key_fields {
                &mut key
            } else {
                &mut value
            },
            &bytes,
        );
    }
    if family == ContentFamily::SdkMappingChanges {
        let record: Vec<u8> = row.try_get("record_bytes").map_err(|_| Error::Unknown)?;
        let digest: Vec<u8> = row.try_get("record_digest").map_err(|_| Error::Unknown)?;
        let computed: [u8; 32] = Sha256::digest(&record).into();
        let issued: i64 = row.try_get("issued_at").map_err(|_| Error::Unknown)?;
        let recorded: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        let until: i64 = row.try_get("valid_until").map_err(|_| Error::Unknown)?;
        if digest.as_slice() != computed.as_slice() || recorded < issued || recorded >= until {
            return Err(Error::Unknown);
        }
    }
    Ok((key, value))
}

/// All five families are required, even if empty. Missing SDK migrations are
/// UNKNOWN, not evidence that no mappings exist. The caller owns the snapshot.
pub async fn capture_sdk_mapping_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<SdkMappingContentCapture, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
) -> Result<SdkMappingContentCapture, Error> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let mut families = Vec::new();
    let queries = [
        (
            ContentFamily::SdkMappingApplications,
            "SELECT LEFT(app_id,65) AS app_id,LEFT(registration_digest,33) AS registration_digest,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_application ORDER BY app_id LIMIT ?",
            APPLICATION,
            1,
        ),
        (
            ContentFamily::SdkMappingSubjects,
            "SELECT LEFT(app_id,65) AS app_id,LEFT(scope_tenant_id,17) AS scope_tenant_id,LEFT(issuer,257) AS issuer,LEFT(subject,257) AS subject,LEFT(user_id,17) AS user_id,LEFT(identity_card_id,17) AS identity_card_id,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_subject ORDER BY app_id,scope_tenant_id,issuer,subject LIMIT ?",
            SUBJECT,
            4,
        ),
        (
            ContentFamily::SdkMappingTenants,
            "SELECT LEFT(app_id,65) AS app_id,LEFT(external_tenant_id,257) AS external_tenant_id,LEFT(tenant_id,17) AS tenant_id,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_tenant ORDER BY app_id,external_tenant_id LIMIT ?",
            TENANT,
            2,
        ),
        (
            ContentFamily::SdkMappingChanges,
            "SELECT LEFT(operation_id,17) AS operation_id,LEFT(app_id,65) AS app_id,LEFT(kind,17) AS kind,LEFT(record_bytes,2049) AS record_bytes,LEFT(record_digest,33) AS record_digest,LEFT(actor_user_id,17) AS actor_user_id,LEFT(actor_identity_card_id,17) AS actor_identity_card_id,LEFT(actor_user_card_id,17) AS actor_user_card_id,LEFT(actor_tenant_id,17) AS actor_tenant_id,LEFT(target_tenant_id,17) AS target_tenant_id,LEFT(scope_id,17) AS scope_id,LEFT(database_fingerprint,33) AS database_fingerprint,LEFT(scope_digest,33) AS scope_digest,LEFT(request_digest,33) AS request_digest,LEFT(decisions_digest,33) AS decisions_digest,issued_at,valid_until,recorded_at,LEFT(signature,65) AS signature FROM unified_auth_sdk_mapping_change ORDER BY operation_id LIMIT ?",
            CHANGE,
            1,
        ),
        (
            ContentFamily::SdkMappingHistory,
            "SELECT LEFT(key_digest,33) AS key_digest,generation,LEFT(operation_id,17) AS operation_id,LEFT(record_digest,33) AS record_digest,LEFT(scope_bytes,1025) AS scope_bytes FROM unified_auth_sdk_mapping_history ORDER BY key_digest,generation LIMIT ?",
            HISTORY,
            2,
        ),
    ];
    for (family, query, columns, key_fields) in queries {
        let mut captured = Vec::new();
        {
            let mut rows = sqlx::query(query).bind(budget.sql_limit()).fetch(&mut **tx);
            while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
                let (key, value) = encode(&row, family, columns, key_fields)?;
                captured.push(budget.add(key, value).map_err(|_| Error::Capacity)?);
            }
        }
        families.push((family, captured));
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(SdkMappingContentCapture {
        families,
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::append;

    #[test]
    fn mapping_key_components_remain_unambiguous() {
        let mut first = Vec::new();
        append(&mut first, b"a");
        append(&mut first, b"bc");
        let mut second = Vec::new();
        append(&mut second, b"ab");
        append(&mut second, b"c");
        assert_ne!(first, second);
    }
}
