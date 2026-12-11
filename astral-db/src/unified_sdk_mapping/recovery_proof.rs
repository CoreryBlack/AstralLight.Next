//! Same-snapshot verification of current and historical SDK mapping records.
//! External anchors and writer exclusion remain separate requirements.

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use futures_util::TryStreamExt;
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use super::{
    rows, SdkMappingAdmission, SdkMappingAdmissionVerifier, SdkMappingRecord, SdkMappingState,
    SdkMappingValue, SignedSdkMappingAdmission,
};
use crate::UnifiedDatabaseAuthority;

const MAX_CURRENT: usize = 4096;
const MAX_HISTORY: usize = 65_536;

#[derive(Clone, Copy)]
enum Source {
    Application,
    Subject,
    Tenant,
}

fn text(value: Vec<u8>) -> Result<String, ()> {
    String::from_utf8(value).map_err(|_| ())
}
fn bytes<const N: usize>(value: Vec<u8>) -> Result<[u8; N], ()> {
    let array: [u8; N] = value.try_into().map_err(|_| ())?;
    if array.iter().all(|byte| *byte == 0) {
        return Err(());
    }
    Ok(array)
}
fn id(value: Vec<u8>) -> Result<AuthorizationId, ()> {
    Ok(AuthorizationId::from_bytes(bytes(value)?))
}

struct CanonicalReader<'a> {
    remaining: &'a [u8],
}
impl<'a> CanonicalReader<'a> {
    fn field(&mut self, max: usize) -> Result<&'a [u8], ()> {
        let (size, rest) = self.remaining.split_at_checked(8).ok_or(())?;
        let len = usize::try_from(u64::from_be_bytes(size.try_into().map_err(|_| ())?))
            .map_err(|_| ())?;
        if len == 0 || len > max {
            return Err(());
        }
        let (value, rest) = rest.split_at_checked(len).ok_or(())?;
        self.remaining = rest;
        Ok(value)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ()> {
        self.field(N)?.try_into().map_err(|_| ())
    }
    fn text(&mut self, max: usize) -> Result<String, ()> {
        std::str::from_utf8(self.field(max)?)
            .map(str::to_owned)
            .map_err(|_| ())
    }
    fn id(&mut self) -> Result<AuthorizationId, ()> {
        let value = self.fixed::<16>()?;
        if value == [0; 16] {
            return Err(());
        }
        Ok(AuthorizationId::from_bytes(value))
    }
}

fn decode_record(canonical: &[u8]) -> Result<SdkMappingRecord, ()> {
    if canonical.len() > 2048 {
        return Err(());
    }
    let remaining = canonical
        .strip_prefix(b"astrallight/unified-sdk/mapping-record/1\0")
        .ok_or(())?;
    let mut r = CanonicalReader { remaining };
    let app_id = r.text(64)?;
    let kind = r.field(16)?;
    let state = match r.field(16)? {
        b"ACTIVE" => SdkMappingState::Active,
        b"DISABLED" => SdkMappingState::Disabled,
        b"REVOKED" => SdkMappingState::Revoked,
        _ => return Err(()),
    };
    let generation = std::num::NonZeroU64::new(u64::from_be_bytes(r.fixed()?)).ok_or(())?;
    let valid_until = i64::from_be_bytes(r.fixed()?);
    let operation_id = r.id()?;
    let value = match kind {
        b"APPLICATION" => SdkMappingValue::Application {
            registration_digest: r.fixed()?,
        },
        b"SUBJECT" => SdkMappingValue::Subject {
            scope_tenant_id: r.id()?,
            issuer: r.text(256)?,
            subject: r.text(256)?,
            user_id: r.id()?,
            identity_card_id: r.id()?,
        },
        b"TENANT" => SdkMappingValue::Tenant {
            external_tenant_id: r.text(256)?,
            tenant_id: r.id()?,
        },
        _ => return Err(()),
    };
    let result = SdkMappingRecord {
        app_id,
        generation,
        state,
        valid_until,
        operation_id,
        value,
    };
    if !r.remaining.is_empty() || result.canonical_bytes().map_err(|_| ())? != canonical {
        return Err(());
    }
    Ok(result)
}

struct HistoryLink {
    key: [u8; 32],
    generation: u64,
    operation: AuthorizationId,
    digest: [u8; 32],
    previous: Option<[u8; 32]>,
}

fn verify_historical_row(
    row: &MySqlRow,
    verifier: &SdkMappingAdmissionVerifier,
    observed_at: i64,
    link: HistoryLink,
) -> Result<(), ()> {
    let HistoryLink {
        key,
        generation,
        operation,
        digest,
        previous,
    } = link;
    let canonical: Vec<u8> = row.try_get("record_bytes").map_err(|_| ())?;
    let record = decode_record(&canonical)?;
    let app: Vec<u8> = row.try_get("app_id").map_err(|_| ())?;
    let kind: Vec<u8> = row.try_get("kind").map_err(|_| ())?;
    let stored_digest = bytes::<32>(row.try_get("change_digest").map_err(|_| ())?)?;
    if record.operation_id != operation
        || record.generation.get() != generation
        || record.key_digest().map_err(|_| ())? != key
        || record.digest().map_err(|_| ())? != digest
        || digest != stored_digest
        || app != record.app_id.as_bytes()
        || kind != record.value.kind().as_str().as_bytes()
    {
        return Err(());
    }
    let material = SdkMappingAdmission {
        record,
        actor: CandidateIdentity {
            user_id: id(row.try_get("actor_user_id").map_err(|_| ())?)?,
            identity_card_id: id(row.try_get("actor_identity_card_id").map_err(|_| ())?)?,
            user_card_id: id(row.try_get("actor_user_card_id").map_err(|_| ())?)?,
            tenant_id: id(row.try_get("actor_tenant_id").map_err(|_| ())?)?,
        },
        target_tenant_id: id(row.try_get("target_tenant_id").map_err(|_| ())?)?,
        scope_id: id(row.try_get("scope_id").map_err(|_| ())?)?,
        database_fingerprint: bytes(row.try_get("database_fingerprint").map_err(|_| ())?)?,
        scope_digest: bytes(row.try_get("scope_digest").map_err(|_| ())?)?,
        request_digest: bytes(row.try_get("request_digest").map_err(|_| ())?)?,
        decisions_digest: bytes(row.try_get("decisions_digest").map_err(|_| ())?)?,
        issued_at: row.try_get("issued_at").map_err(|_| ())?,
        valid_until: row.try_get("valid_until").map_err(|_| ())?,
        recorded_at: row.try_get("recorded_at").map_err(|_| ())?,
    };
    let scope: Vec<u8> = row.try_get("scope_bytes").map_err(|_| ())?;
    if scope.is_empty()
        || scope.len() > 1024
        || !super::locked::scope_matches_admission(&scope, &material)
    {
        return Err(());
    }
    match previous {
        None if scope.last() == Some(&0) => {}
        Some(expected)
            if scope.len() >= 33
                && scope[scope.len() - 33] == 1
                && &scope[scope.len() - 32..] == expected.as_slice() => {}
        _ => return Err(()),
    }
    let signature = bytes::<64>(row.try_get("signature").map_err(|_| ())?)?;
    verifier
        .verify_committed(
            &SignedSdkMappingAdmission {
                material,
                signature,
            },
            observed_at,
        )
        .map_err(|_| ())?;
    Ok(())
}

async fn collect_source(
    tx: &mut Transaction<'_, MySql>,
    query: &'static str,
    source: Source,
    records: &mut Vec<SdkMappingRecord>,
    deadline: Instant,
) -> Result<(), ()> {
    let remaining = MAX_CURRENT.checked_sub(records.len()).ok_or(())?;
    let mut rows = sqlx::query(query)
        .bind((remaining + 1) as u64)
        .fetch(&mut **tx);
    while let Some(row) = rows.try_next().await.map_err(|_| ())? {
        if records.len() >= MAX_CURRENT || Instant::now() >= deadline {
            return Err(());
        }
        let app = text(row.try_get("app_id").map_err(|_| ())?)?;
        let record = match source {
            Source::Application => rows::decode_application(&row, &app),
            Source::Subject => {
                let tenant = id(row.try_get("scope_tenant_id").map_err(|_| ())?)?;
                let issuer = text(row.try_get("issuer").map_err(|_| ())?)?;
                let subject = text(row.try_get("subject").map_err(|_| ())?)?;
                rows::decode_subject(&row, &app, tenant, &issuer, &subject)
            }
            Source::Tenant => {
                let external = text(row.try_get("external_tenant_id").map_err(|_| ())?)?;
                rows::decode_tenant(&row, &app, &external)
            }
        }
        .map_err(|_| ())?;
        record.validate().map_err(|_| ())?;
        records.push(record);
    }
    Ok(())
}

/// Re-read all bounded source keys in the caller's same consistent snapshot,
/// verify each current signed admission and all signed history, and reject
/// missing, discontinuous or unpaired history. Caller owns timeout and rollback.
pub(crate) struct MappingRecoveryCounts {
    pub(crate) source: usize,
    pub(crate) history: usize,
    pub(crate) changes: usize,
}

pub(crate) async fn verify_sdk_mapping_recovery_snapshot(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    pinned_key: [u8; 32],
    observed_at: i64,
    counts: MappingRecoveryCounts,
    deadline: Instant,
) -> Result<usize, ()> {
    let MappingRecoveryCounts {
        source: source_count,
        history: history_count,
        changes: change_count,
    } = counts;
    if source_count > MAX_CURRENT
        || history_count > MAX_HISTORY
        || change_count != history_count
        || observed_at <= 0
        || Instant::now() >= deadline
    {
        return Err(());
    }
    authority.verify_in_tx(tx).await.map_err(|_| ())?;
    let verifier =
        SdkMappingAdmissionVerifier::new(authority.clone(), pinned_key).map_err(|_| ())?;
    let mut records = Vec::new();
    collect_source(tx, "SELECT LEFT(app_id,65) AS app_id,LEFT(registration_digest,33) AS registration_digest,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_application ORDER BY app_id LIMIT ?", Source::Application, &mut records, deadline).await?;
    collect_source(tx, "SELECT LEFT(app_id,65) AS app_id,LEFT(scope_tenant_id,17) AS scope_tenant_id,LEFT(issuer,257) AS issuer,LEFT(subject,257) AS subject,LEFT(user_id,17) AS user_id,LEFT(identity_card_id,17) AS identity_card_id,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_subject ORDER BY app_id,scope_tenant_id,issuer,subject LIMIT ?", Source::Subject, &mut records, deadline).await?;
    collect_source(tx, "SELECT LEFT(app_id,65) AS app_id,LEFT(external_tenant_id,257) AS external_tenant_id,LEFT(tenant_id,17) AS tenant_id,generation,LEFT(mapping_state,17) AS mapping_state,valid_until,LEFT(operation_id,17) AS operation_id FROM unified_auth_sdk_mapping_tenant ORDER BY app_id,external_tenant_id LIMIT ?", Source::Tenant, &mut records, deadline).await?;
    if records.len() != source_count {
        return Err(());
    }
    let mut current = BTreeMap::new();
    for record in records {
        if Instant::now() >= deadline {
            return Err(());
        }
        let key = record.key_digest().map_err(|_| ())?;
        let expected = (
            record.generation.get(),
            record.operation_id,
            record.digest().map_err(|_| ())?,
        );
        if current.insert(key, expected).is_some() {
            return Err(());
        }
        // Includes inactive and expired before-images but never permits them.
        rows::committed_in_snapshot(tx, &verifier, record, observed_at)
            .await
            .map_err(|_| ())?;
    }
    let mut latest = BTreeMap::<[u8; 32], (u64, AuthorizationId, [u8; 32])>::new();
    let mut operations = BTreeSet::new();
    let mut seen = 0usize;
    {
        let mut rows = sqlx::query("SELECT LEFT(h.key_digest,33) AS key_digest,h.generation,LEFT(h.operation_id,17) AS operation_id,LEFT(h.record_digest,33) AS record_digest,LEFT(h.scope_bytes,1025) AS scope_bytes,LEFT(c.app_id,65) AS app_id,LEFT(c.kind,17) AS kind,LEFT(c.record_bytes,2049) AS record_bytes,LEFT(c.record_digest,33) AS change_digest,LEFT(c.actor_user_id,17) AS actor_user_id,LEFT(c.actor_identity_card_id,17) AS actor_identity_card_id,LEFT(c.actor_user_card_id,17) AS actor_user_card_id,LEFT(c.actor_tenant_id,17) AS actor_tenant_id,LEFT(c.target_tenant_id,17) AS target_tenant_id,LEFT(c.scope_id,17) AS scope_id,LEFT(c.database_fingerprint,33) AS database_fingerprint,LEFT(c.scope_digest,33) AS scope_digest,LEFT(c.request_digest,33) AS request_digest,LEFT(c.decisions_digest,33) AS decisions_digest,c.issued_at,c.valid_until,c.recorded_at,LEFT(c.signature,65) AS signature FROM unified_auth_sdk_mapping_history h JOIN unified_auth_sdk_mapping_change c ON c.operation_id=h.operation_id ORDER BY h.key_digest,h.generation LIMIT ?")
            .bind((history_count + 1) as u64).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| ())? {
            seen = seen.checked_add(1).ok_or(())?;
            if seen > history_count || Instant::now() >= deadline {
                return Err(());
            }
            let key = bytes::<32>(row.try_get("key_digest").map_err(|_| ())?)?;
            let generation: u64 = row.try_get("generation").map_err(|_| ())?;
            let operation = id(row.try_get("operation_id").map_err(|_| ())?)?;
            let digest = bytes::<32>(row.try_get("record_digest").map_err(|_| ())?)?;
            if !current.contains_key(&key) || !operations.insert(operation) {
                return Err(());
            }
            let previous = latest.get(&key);
            if previous.map_or(0, |v| v.0).checked_add(1) != Some(generation) {
                return Err(());
            }
            verify_historical_row(
                &row,
                &verifier,
                observed_at,
                HistoryLink {
                    key,
                    generation,
                    operation,
                    digest,
                    previous: previous.map(|v| v.2),
                },
            )?;
            latest.insert(key, (generation, operation, digest));
        }
    }
    if seen != history_count
        || latest != current
        || operations.len() != change_count
        || Instant::now() >= deadline
    {
        return Err(());
    }
    authority.verify_in_tx(tx).await.map_err(|_| ())?;
    Ok(source_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    #[test]
    fn canonical_history_decoder_roundtrips_all_kinds_and_rejects_truncation() {
        let values = [
            SdkMappingValue::Application {
                registration_digest: [1; 32],
            },
            SdkMappingValue::Subject {
                scope_tenant_id: id(2),
                issuer: "issuer".into(),
                subject: "subject".into(),
                user_id: id(3),
                identity_card_id: id(4),
            },
            SdkMappingValue::Tenant {
                external_tenant_id: "external".into(),
                tenant_id: id(5),
            },
        ];
        for value in values {
            let record = SdkMappingRecord {
                app_id: "example".into(),
                generation: NonZeroU64::MIN,
                state: SdkMappingState::Revoked,
                valid_until: 200,
                operation_id: id(6),
                value,
            };
            let encoded = record.canonical_bytes().unwrap();
            assert_eq!(decode_record(&encoded), Ok(record));
            for end in 0..encoded.len() {
                assert!(decode_record(&encoded[..end]).is_err());
            }
            let mut appended = encoded.clone();
            appended.push(0);
            assert!(decode_record(&appended).is_err());
            let mut wrong_domain = encoded;
            wrong_domain[0] ^= 1;
            assert!(decode_record(&wrong_domain).is_err());
        }
    }
}
