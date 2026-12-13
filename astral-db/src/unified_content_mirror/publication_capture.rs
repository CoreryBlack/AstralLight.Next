//! Bounded raw publication facts, without any authority or chain assertion.

use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PublicationContentCaptureError {
    #[error("invalid publication-content capture request")]
    Invalid,
    #[error("publication-content capture exceeded its bounds")]
    Capacity,
    #[error("publication-content capture is unavailable or malformed")]
    Unknown,
}
pub struct PublicationContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl PublicationContentCapture {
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

type Error = PublicationContentCaptureError;
fn id(value: Vec<u8>) -> Result<[u8; 16], Error> {
    let id: [u8; 16] = value.try_into().map_err(|_| Error::Unknown)?;
    if id == [0; 16] {
        return Err(Error::Unknown);
    }
    Ok(id)
}
fn hash(value: Vec<u8>, allow_zero: bool) -> Result<[u8; 32], Error> {
    let hash: [u8; 32] = value.try_into().map_err(|_| Error::Unknown)?;
    if !allow_zero && hash == [0; 32] {
        return Err(Error::Unknown);
    }
    Ok(hash)
}
fn generation(value: u64) -> Result<u64, Error> {
    if value == 0 || value == u64::MAX {
        return Err(Error::Unknown);
    }
    Ok(value)
}
fn time(value: i64) -> Result<i64, Error> {
    if value <= 0 {
        return Err(Error::Unknown);
    }
    Ok(value)
}
fn kind(value: &[u8]) -> Result<u8, Error> {
    match value {
        b"CARD_BINDING_CHANGED" => Ok(1),
        b"RULE_SET_VERSION_CHANGED" => Ok(2),
        _ => Err(Error::Unknown),
    }
}
fn optional_id(value: Option<Vec<u8>>) -> Result<Option<[u8; 16]>, Error> {
    value.map(id).transpose()
}
fn emit_optional_id(output: &mut Vec<u8>, value: Option<[u8; 16]>) {
    match value {
        None => output.push(0),
        Some(value) => {
            output.push(1);
            output.extend_from_slice(&value);
        }
    }
}
fn row_scope(row: &MySqlRow) -> Result<Vec<u8>, Error> {
    let tenant = id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?;
    let event: Vec<u8> = row.try_get("event_kind").map_err(|_| Error::Unknown)?;
    let aggregate = id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?;
    let mut key = tenant.to_vec();
    key.push(kind(&event)?);
    key.extend_from_slice(&aggregate);
    Ok(key)
}
fn digest(row: &MySqlRow, name: &str, allow_zero: bool) -> Result<[u8; 32], Error> {
    hash(row.try_get(name).map_err(|_| Error::Unknown)?, allow_zero)
}

/// Caller supplies one consistent, fixed-writer transaction for all families,
/// with bounded time and independent schema, source-writer and topology proof.
/// Hashes, foreign keys and these candidate bytes do not prove publication.
pub async fn capture_publication_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<PublicationContentCapture, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits, None, None))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_publication_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_publication_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

// Each SELECT, including both arms of the history UNION, is restricted
// before sorting and limiting. Only static fragments enter QueryBuilder.
fn restrict(
    query: &mut sqlx::QueryBuilder<'_, MySql>,
    scope: Option<astral_types::unified_authorization::PublicationScope>,
    commit: bool,
    after_revision: Option<u64>,
) {
    use astral_types::unified_authorization::PublicationScopeKind;
    if let Some(scope) = scope {
        let event = match scope.kind {
            PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
            PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
        };
        query
            .push(if commit {
                " WHERE c.tenant_id="
            } else {
                " WHERE tenant_id="
            })
            .push_bind(scope.tenant_id.as_bytes().to_vec())
            .push(if commit {
                " AND c.event_kind="
            } else {
                " AND event_kind="
            })
            .push_bind(event)
            .push(if commit {
                " AND c.aggregate_id="
            } else {
                " AND aggregate_id="
            })
            .push_bind(scope.aggregate_id.as_bytes().to_vec());
    }
    if let Some(revision) = after_revision {
        query
            .push(if commit {
                " AND c.publication_revision>"
            } else {
                " AND publication_revision>"
            })
            .push_bind(revision);
    }
}

pub(super) async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    scope: Option<astral_types::unified_authorization::PublicationScope>,
    after_revision: Option<u64>,
) -> Result<PublicationContentCapture, Error> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let mut anchors = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(bootstrap_id,17) AS bootstrap_id,LEFT(tenant_id,17) AS tenant_id,LEFT(event_kind,33) AS event_kind,LEFT(aggregate_id,17) AS aggregate_id,initial_source_generation,LEFT(artifact_hash,33) AS artifact_hash,LEFT(approval_digest,33) AS approval_digest,LEFT(evidence_reference,256) AS evidence_reference,created_at FROM unified_auth_publication_bootstrap",
        );
        restrict(&mut query, scope, false, None);
        query.push(" ORDER BY bootstrap_id LIMIT ");
        let mut rows = query.push_bind(budget.sql_limit()).build().fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("bootstrap_id").map_err(|_| Error::Unknown)?)?;
            let scope = row_scope(&row)?;
            let source: u64 = row
                .try_get("initial_source_generation")
                .map_err(|_| Error::Unknown)?;
            if source != 1 {
                return Err(Error::Unknown);
            }
            let artifact = digest(&row, "artifact_hash", true)?;
            let approval = digest(&row, "approval_digest", false)?;
            let reference: Vec<u8> = row
                .try_get("evidence_reference")
                .map_err(|_| Error::Unknown)?;
            if reference.is_empty() || reference.len() > 255 {
                return Err(Error::Unknown);
            }
            let at = time(row.try_get("created_at").map_err(|_| Error::Unknown)?)?;
            let mut value = vec![1, ContentFamily::PublicationAnchors as u8];
            value.extend_from_slice(&scope);
            value.extend_from_slice(&source.to_be_bytes());
            value.extend_from_slice(&artifact);
            value.extend_from_slice(&approval);
            value.extend_from_slice(&(reference.len() as u32).to_be_bytes());
            value.extend_from_slice(&reference);
            value.extend_from_slice(&at.to_be_bytes());
            anchors.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let mut records = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new("");
        if after_revision.is_some() {
            query.push("SELECT c.tenant_id,c.event_kind,c.aggregate_id,c.publication_revision,
                 c.previous_generation AS previous_source_generation,c.source_generation,
                 c.event_count,c.previous_commitment_hash,c.artifact_hash,b.batch_digest AS events_hash,c.commitment_hash,
                 NULL AS bootstrap_id,o.operation_id AS last_operation_id,
                 o.message_id AS last_message_id,c.recorded_at AS committed_at
                 FROM unified_auth_atomic_scope_commit c JOIN unified_auth_governance_batch b ON b.batch_id=c.batch_id JOIN unified_auth_operation o
                 ON o.batch_id=c.batch_id AND o.target_tenant_id=c.tenant_id AND o.aggregate_id=c.aggregate_id
                 AND o.event_kind=c.event_kind AND o.next_generation=c.source_generation");
            restrict(&mut query, scope, true, after_revision);
        } else {
            query.push("SELECT tenant_id,event_kind,aggregate_id,CAST(1 AS UNSIGNED) AS publication_revision,
                 CAST(0 AS UNSIGNED) AS previous_source_generation,initial_source_generation AS source_generation,
                 CAST(0 AS UNSIGNED) AS event_count,UNHEX(REPEAT('00',32)) AS previous_commitment_hash,
                 artifact_hash,UNHEX(REPEAT('00',32)) AS events_hash,initial_commitment AS commitment_hash,
                 bootstrap_id,NULL AS last_operation_id,NULL AS last_message_id,created_at AS committed_at
                 FROM unified_auth_publication_bootstrap");
            restrict(&mut query, scope, false, None);
            query.push(" UNION ALL
                 SELECT c.tenant_id,c.event_kind,c.aggregate_id,c.publication_revision,
                 c.previous_generation AS previous_source_generation,c.source_generation,
                 c.event_count,c.previous_commitment_hash,c.artifact_hash,b.batch_digest AS events_hash,c.commitment_hash,
                 NULL,o.operation_id,o.message_id,c.recorded_at
                 FROM unified_auth_atomic_scope_commit c JOIN unified_auth_governance_batch b ON b.batch_id=c.batch_id JOIN unified_auth_operation o
                 ON o.batch_id=c.batch_id AND o.target_tenant_id=c.tenant_id AND o.aggregate_id=c.aggregate_id
                 AND o.event_kind=c.event_kind AND o.next_generation=c.source_generation");
            restrict(&mut query, scope, true, None);
        }
        query.push(
            "
             ORDER BY tenant_id,event_kind,aggregate_id,publication_revision LIMIT ",
        );
        let mut rows = query.push_bind(budget.sql_limit()).build().fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let mut key = row_scope(&row)?;
            let revision = generation(
                row.try_get("publication_revision")
                    .map_err(|_| Error::Unknown)?,
            )?;
            key.extend_from_slice(&revision.to_be_bytes());
            let previous: u64 = row
                .try_get("previous_source_generation")
                .map_err(|_| Error::Unknown)?;
            let source = generation(
                row.try_get("source_generation")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let count = u16::try_from(
                row.try_get::<u64, _>("event_count")
                    .map_err(|_| Error::Unknown)?,
            )
            .map_err(|_| Error::Unknown)?;
            let bootstrap = optional_id(row.try_get("bootstrap_id").map_err(|_| Error::Unknown)?)?;
            let operation = optional_id(
                row.try_get("last_operation_id")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let message = optional_id(row.try_get("last_message_id").map_err(|_| Error::Unknown)?)?;
            let genesis = revision == 1
                && previous == 0
                && source == 1
                && count == 0
                && bootstrap.is_some()
                && operation.is_none()
                && message.is_none();
            let next = revision > 1
                && previous > 0
                && count > 0
                && count <= 4096
                && previous.checked_add(u64::from(count)) == Some(source)
                && bootstrap.is_none()
                && operation.is_some()
                && message.is_some();
            if !genesis && !next {
                return Err(Error::Unknown);
            }
            let mut value = vec![1, ContentFamily::PublicationRecords as u8];
            value.extend_from_slice(&previous.to_be_bytes());
            value.extend_from_slice(&source.to_be_bytes());
            value.extend_from_slice(&count.to_be_bytes());
            let prior = digest(&row, "previous_commitment_hash", true)?;
            let events_digest = digest(&row, "events_hash", true)?;
            if genesis && (prior != [0; 32] || events_digest != [0; 32]) {
                return Err(Error::Unknown);
            }
            value.extend_from_slice(&prior);
            value.extend_from_slice(&digest(&row, "artifact_hash", true)?);
            value.extend_from_slice(&events_digest);
            value.extend_from_slice(&digest(&row, "commitment_hash", true)?);
            emit_optional_id(&mut value, bootstrap);
            emit_optional_id(&mut value, operation);
            emit_optional_id(&mut value, message);
            value.extend_from_slice(
                &time(row.try_get("committed_at").map_err(|_| Error::Unknown)?)?.to_be_bytes(),
            );
            records.push(budget.add(key, value).map_err(|_| Error::Capacity)?);
        }
    }
    let mut events = Vec::new();
    {
        let mut query=sqlx::QueryBuilder::<MySql>::new("SELECT c.tenant_id,c.event_kind,c.aggregate_id,c.publication_revision,
            CAST(o.previous_generation-c.previous_generation AS UNSIGNED) AS event_ordinal,
            o.operation_id,o.message_id,o.previous_generation,o.next_generation,o.change_digest
            FROM unified_auth_atomic_scope_commit c JOIN unified_auth_operation o
            ON o.batch_id=c.batch_id AND o.target_tenant_id=c.tenant_id AND o.aggregate_id=c.aggregate_id
            AND o.event_kind=c.event_kind");
        restrict(&mut query, scope, true, after_revision);
        query.push(" ORDER BY c.tenant_id,c.event_kind,c.aggregate_id,c.publication_revision,event_ordinal LIMIT ");
        let mut rows = query.push_bind(budget.sql_limit()).build().fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let mut key = row_scope(&row)?;
            let revision = generation(
                row.try_get("publication_revision")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let ordinal = u16::try_from(
                row.try_get::<u64, _>("event_ordinal")
                    .map_err(|_| Error::Unknown)?,
            )
            .map_err(|_| Error::Unknown)?;
            if ordinal >= 4096 {
                return Err(Error::Unknown);
            }
            key.extend_from_slice(&revision.to_be_bytes());
            key.extend_from_slice(&ordinal.to_be_bytes());
            let operation = id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?;
            let message = id(row.try_get("message_id").map_err(|_| Error::Unknown)?)?;
            let previous = generation(
                row.try_get("previous_generation")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let next = generation(row.try_get("next_generation").map_err(|_| Error::Unknown)?)?;
            if previous.checked_add(1) != Some(next) {
                return Err(Error::Unknown);
            }
            let mut value = vec![1, ContentFamily::PublicationEvents as u8];
            value.extend_from_slice(&operation);
            value.extend_from_slice(&message);
            value.extend_from_slice(&previous.to_be_bytes());
            value.extend_from_slice(&next.to_be_bytes());
            value.extend_from_slice(&digest(&row, "change_digest", true)?);
            events.push(budget.add(key, value).map_err(|_| Error::Capacity)?);
        }
    }
    let mut heads = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(tenant_id,17) AS tenant_id,LEFT(event_kind,33) AS event_kind,LEFT(aggregate_id,17) AS aggregate_id,publication_revision,source_generation,LEFT(artifact_hash,33) AS artifact_hash,LEFT(commitment_hash,33) AS commitment_hash FROM unified_auth_atomic_scope_head",
        );
        restrict(&mut query, scope, false, None);
        query.push(" ORDER BY tenant_id,event_kind,aggregate_id LIMIT ");
        let mut rows = query.push_bind(budget.sql_limit()).build().fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = row_scope(&row)?;
            let revision = generation(
                row.try_get("publication_revision")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let source = generation(
                row.try_get("source_generation")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let mut value = vec![1, ContentFamily::PublicationHeads as u8];
            value.extend_from_slice(&revision.to_be_bytes());
            value.extend_from_slice(&source.to_be_bytes());
            value.extend_from_slice(&digest(&row, "artifact_hash", true)?);
            value.extend_from_slice(&digest(&row, "commitment_hash", true)?);
            heads.push(budget.add(key, value).map_err(|_| Error::Capacity)?);
        }
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(PublicationContentCapture {
        families: vec![
            (ContentFamily::PublicationAnchors, anchors),
            (ContentFamily::PublicationRecords, records),
            (ContentFamily::PublicationEvents, events),
            (ContentFamily::PublicationHeads, heads),
        ],
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_invalid_publication_identifiers_and_states() {
        assert_ne!(
            kind(b"CARD_BINDING_CHANGED").unwrap(),
            kind(b"RULE_SET_VERSION_CHANGED").unwrap()
        );
        assert_eq!(kind(b"UNKNOWN"), Err(Error::Unknown));
        assert_eq!(id(vec![0; 16]), Err(Error::Unknown));
        assert_eq!(hash(vec![0; 32], false), Err(Error::Unknown));
        assert!(hash(vec![0; 32], true).is_ok());
        assert_eq!(generation(u64::MAX), Err(Error::Unknown));
    }
}
