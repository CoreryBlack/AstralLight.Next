//! Candidate encoding of identity, tenant and card rows in one transaction.
//!
//! This is only four families, not a complete authorization image. The caller
//! owns a consistent read transaction, enforces all source-writer/DDL fences,
//! combines all other independently captured families in the same snapshot,
//! and rolls back and discards the connection on any error or cancellation.

use std::time::{Duration, Instant};

use sqlx::{MySql, Row, Transaction};

use super::capture_util::CaptureBudget;
use super::{CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdentityContentCaptureError {
    #[error("invalid identity-content capture request")]
    Invalid,
    #[error("identity-content capture exceeded its bounds")]
    Capacity,
    #[error("identity-content capture failed or returned invalid data")]
    Unknown,
}

/// Four candidate families observed on one connection. This does not assert
/// authorization, source completeness, freshness or recovery eligibility.
pub struct IdentityContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl IdentityContentCapture {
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

fn id(bytes: Vec<u8>) -> Result<[u8; 16], IdentityContentCaptureError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| IdentityContentCaptureError::Unknown)?;
    if bytes == [0; 16] {
        return Err(IdentityContentCaptureError::Unknown);
    }
    Ok(bytes)
}
fn state(value: &str, allow_revoked: bool) -> Result<u8, IdentityContentCaptureError> {
    match value {
        "ACTIVE" => Ok(1),
        "DISABLED" => Ok(2),
        "REVOKED" if allow_revoked => Ok(3),
        _ => Err(IdentityContentCaptureError::Unknown),
    }
}
fn generation(value: u64) -> Result<u64, IdentityContentCaptureError> {
    if value == 0 || value == u64::MAX {
        return Err(IdentityContentCaptureError::Unknown);
    }
    Ok(value)
}
fn optional_i64(output: &mut Vec<u8>, value: Option<i64>) {
    match value {
        Some(value) => {
            output.push(1);
            output.extend_from_slice(&value.to_be_bytes());
        }
        None => output.push(0),
    }
}
fn window(
    output: &mut Vec<u8>,
    from: Option<i64>,
    until: Option<i64>,
) -> Result<(), IdentityContentCaptureError> {
    if matches!((from, until), (Some(from), Some(until)) if from >= until) {
        return Err(IdentityContentCaptureError::Unknown);
    }
    optional_i64(output, from);
    optional_i64(output, until);
    Ok(())
}
fn prefix(family: ContentFamily) -> Vec<u8> {
    vec![1, family as u8]
}

/// Fixed writer verification and bounded family reads only. The caller must
/// establish one consistent transaction before calling this method; neither
/// this observation nor its hashes can safely release an isolated node.
pub async fn capture_identity_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<IdentityContentCapture, IdentityContentCaptureError> {
    use IdentityContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_identity_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_identity_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

pub(super) async fn cards(
    tx: &mut Transaction<'_, MySql>,
    budget: &mut CaptureBudget,
    card: Option<&[u8]>,
) -> Result<Vec<CandidateContentRow>, IdentityContentCaptureError> {
    use IdentityContentCaptureError as Error;
    let rows = super::capture_util::target_query!(card,"SELECT user_card_id,user_id,tenant_id,CAST(card_state AS CHAR) AS card_state,binding_set_generation,valid_from,valid_until FROM unified_auth_user_card", " ORDER BY user_card_id", " WHERE user_card_id=?").bind(budget.sql_limit()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut output = Vec::with_capacity(rows.len());
    for row in rows {
        let key = id(row.try_get("user_card_id").map_err(|_| Error::Unknown)?)?;
        let user = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?;
        let tenant = id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?;
        let g = generation(
            row.try_get("binding_set_generation")
                .map_err(|_| Error::Unknown)?,
        )?;
        let s: String = row.try_get("card_state").map_err(|_| Error::Unknown)?;
        let mut value = prefix(ContentFamily::UserCards);
        value.extend_from_slice(&user);
        value.extend_from_slice(&tenant);
        value.push(state(&s, true)?);
        value.extend_from_slice(&g.to_be_bytes());
        window(
            &mut value,
            row.try_get("valid_from").map_err(|_| Error::Unknown)?,
            row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        )?;
        output.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    Ok(output)
}

async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
) -> Result<IdentityContentCapture, IdentityContentCaptureError> {
    use IdentityContentCaptureError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let mut families = Vec::with_capacity(4);
    let rows = sqlx::query("SELECT user_id,CAST(user_state AS CHAR) AS user_state FROM unified_auth_user ORDER BY user_id LIMIT ?")
        .bind(budget.sql_limit()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut output = Vec::with_capacity(rows.len());
    for row in rows {
        let key = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?;
        let s: String = row.try_get("user_state").map_err(|_| Error::Unknown)?;
        let mut value = prefix(ContentFamily::Users);
        value.push(state(&s, false)?);
        output.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    families.push((ContentFamily::Users, output));
    let rows = sqlx::query("SELECT identity_card_id,user_id,generation,CAST(identity_state AS CHAR) AS identity_state,valid_from,valid_until FROM unified_auth_identity_card ORDER BY identity_card_id LIMIT ?")
        .bind(budget.sql_limit()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut output = Vec::with_capacity(rows.len());
    for row in rows {
        let key = id(row
            .try_get("identity_card_id")
            .map_err(|_| Error::Unknown)?)?;
        let user = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?;
        let g = generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?;
        let s: String = row.try_get("identity_state").map_err(|_| Error::Unknown)?;
        let mut value = prefix(ContentFamily::IdentityCards);
        value.extend_from_slice(&user);
        value.extend_from_slice(&g.to_be_bytes());
        value.push(state(&s, true)?);
        window(
            &mut value,
            row.try_get("valid_from").map_err(|_| Error::Unknown)?,
            row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        )?;
        output.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    families.push((ContentFamily::IdentityCards, output));
    let rows = sqlx::query("SELECT tenant_id,parent_tenant_id,CAST(tenant_state AS CHAR) AS tenant_state FROM unified_auth_tenant ORDER BY tenant_id LIMIT ?")
        .bind(budget.sql_limit()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut output = Vec::with_capacity(rows.len());
    for row in rows {
        let key = id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?;
        let parent: Option<Vec<u8>> = row
            .try_get("parent_tenant_id")
            .map_err(|_| Error::Unknown)?;
        let s: String = row.try_get("tenant_state").map_err(|_| Error::Unknown)?;
        let mut value = prefix(ContentFamily::Tenants);
        match parent {
            Some(parent) => {
                let parent = id(parent)?;
                if parent == key {
                    return Err(Error::Unknown);
                }
                value.push(1);
                value.extend_from_slice(&parent);
            }
            None => value.push(0),
        }
        value.push(state(&s, false)?);
        output.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    families.push((ContentFamily::Tenants, output));
    families.push((
        ContentFamily::UserCards,
        cards(tx, &mut budget, None).await?,
    ));
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(IdentityContentCapture {
        families,
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_option_and_state_encodings_preserve_distinctions() {
        let mut absent = prefix(ContentFamily::IdentityCards);
        let mut present = absent.clone();
        window(&mut absent, None, None).unwrap();
        window(&mut present, Some(0), None).unwrap();
        assert_ne!(absent, present);
        assert_eq!(
            window(&mut vec![], Some(3), Some(3)),
            Err(IdentityContentCaptureError::Unknown)
        );
        assert_ne!(
            state("ACTIVE", true).unwrap(),
            state("DISABLED", true).unwrap()
        );
        assert_eq!(
            state("REVOKED", false),
            Err(IdentityContentCaptureError::Unknown)
        );
        assert_eq!(generation(0), Err(IdentityContentCaptureError::Unknown));
        assert_eq!(id(vec![0; 16]), Err(IdentityContentCaptureError::Unknown));
    }
}
