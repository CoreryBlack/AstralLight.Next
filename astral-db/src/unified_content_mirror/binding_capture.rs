//! Bounded capture of binding and confirmation history, never an admission.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::parse_confirmation_time;
use futures_util::TryStreamExt;
use sqlx::{MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

const MAX_SCOPE: usize = 64 * 1024;
const MAX_FIELD: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BindingContentCaptureError {
    #[error("invalid binding-content capture request")]
    Invalid,
    #[error("binding-content capture exceeded its bounds")]
    Capacity,
    #[error("binding-content capture failed or contains malformed facts")]
    Unknown,
}

pub struct BindingContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl BindingContentCapture {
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

fn id(value: Vec<u8>) -> Result<[u8; 16], BindingContentCaptureError> {
    let id: [u8; 16] = value
        .try_into()
        .map_err(|_| BindingContentCaptureError::Unknown)?;
    if id == [0; 16] {
        return Err(BindingContentCaptureError::Unknown);
    }
    Ok(id)
}
fn field(value: Vec<u8>, limit: usize) -> Result<Vec<u8>, BindingContentCaptureError> {
    if value.is_empty() || value.len() > limit {
        return Err(BindingContentCaptureError::Unknown);
    }
    Ok(value)
}
fn append(output: &mut Vec<u8>, field: &[u8]) {
    output.extend_from_slice(&(field.len() as u32).to_be_bytes());
    output.extend_from_slice(field);
}
fn optional_time(output: &mut Vec<u8>, value: Option<i64>) {
    match value {
        Some(value) => {
            output.push(1);
            output.extend_from_slice(&value.to_be_bytes());
        }
        None => output.push(0),
    }
}
fn removal(
    output: &mut Vec<u8>,
    at: Option<i64>,
    by: Option<Vec<u8>>,
    confirmed: Option<i64>,
) -> Result<(), BindingContentCaptureError> {
    match (at, by) {
        (None, None) => output.push(0),
        (Some(at), Some(by)) if at > 0 && confirmed.is_none_or(|time| at >= time) => {
            output.push(1);
            output.extend_from_slice(&at.to_be_bytes());
            output.extend_from_slice(&id(by)?);
        }
        _ => return Err(BindingContentCaptureError::Unknown),
    }
    Ok(())
}

/// Caller owns the consistent transaction and must roll it back and discard
/// the connection on failure or cancellation. Other families, source-writer
/// constraints, completeness and actual authorization remain independent.
pub async fn capture_binding_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<BindingContentCapture, BindingContentCaptureError> {
    use BindingContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits, None))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_binding_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_binding_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

pub(super) async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    scope: Option<astral_types::unified_authorization::PublicationScope>,
) -> Result<BindingContentCapture, BindingContentCaptureError> {
    use BindingContentCaptureError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    use astral_types::unified_authorization::PublicationScopeKind;
    let target = scope.as_ref().map(|s| s.aggregate_id.as_bytes().as_slice());
    let include_cards = scope.is_none_or(|s| s.kind == PublicationScopeKind::CardBindings);
    let include_rules = scope.is_none_or(|s| s.kind == PublicationScopeKind::SharedRuleSet);
    let mut bindings = Vec::new();
    if include_cards {
        let mut rows = super::capture_util::target_query!(target,"SELECT LEFT(binding_id,17) AS binding_id,LEFT(user_card_id,17) AS user_card_id,LEFT(rule_set_id,17) AS rule_set_id,CAST(binding_layer AS CHAR) AS binding_layer,valid_from,valid_until,CAST(owner_scope AS CHAR) AS owner_scope,CAST(tenant_scope AS CHAR) AS tenant_scope,removed_at,LEFT(removed_by,17) AS removed_by FROM unified_auth_card_rule_set_binding", " ORDER BY binding_id", " FORCE INDEX (ix_unified_binding_card) WHERE user_card_id=?").bind(budget.sql_limit()).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("binding_id").map_err(|_| Error::Unknown)?)?;
            let card = id(row.try_get("user_card_id").map_err(|_| Error::Unknown)?)?;
            let rule = id(row.try_get("rule_set_id").map_err(|_| Error::Unknown)?)?;
            let layer: String = row.try_get("binding_layer").map_err(|_| Error::Unknown)?;
            let owner: String = row.try_get("owner_scope").map_err(|_| Error::Unknown)?;
            let tenant: String = row.try_get("tenant_scope").map_err(|_| Error::Unknown)?;
            let from: Option<i64> = row.try_get("valid_from").map_err(|_| Error::Unknown)?;
            let until: Option<i64> = row.try_get("valid_until").map_err(|_| Error::Unknown)?;
            if matches!((from, until), (Some(from),Some(until)) if from >= until) {
                return Err(Error::Unknown);
            }
            let mut value = vec![1, ContentFamily::Bindings as u8];
            value.extend_from_slice(&card);
            value.extend_from_slice(&rule);
            value.push(match layer.as_str() {
                "BASE" => 1,
                "OVERLAY" => 2,
                _ => return Err(Error::Unknown),
            });
            optional_time(&mut value, from);
            optional_time(&mut value, until);
            value.push(match owner.as_str() {
                "self" => 1,
                "all" => 2,
                _ => return Err(Error::Unknown),
            });
            value.push(match tenant.as_str() {
                "self" => 1,
                "self+descendants" => 2,
                _ => return Err(Error::Unknown),
            });
            removal(
                &mut value,
                row.try_get("removed_at").map_err(|_| Error::Unknown)?,
                row.try_get("removed_by").map_err(|_| Error::Unknown)?,
                None,
            )?;
            bindings.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let binding_confirmations = if include_cards {
        confirmations(
            tx,
            &mut budget,
            limits,
            ContentFamily::BindingConfirmations,
            target,
        )
        .await?
    } else {
        vec![]
    };
    let rule_confirmations = if include_rules {
        confirmations(
            tx,
            &mut budget,
            limits,
            ContentFamily::RuleSetConfirmations,
            target,
        )
        .await?
    } else {
        vec![]
    };
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(BindingContentCapture {
        families: vec![
            (ContentFamily::Bindings, bindings),
            (ContentFamily::BindingConfirmations, binding_confirmations),
            (ContentFamily::RuleSetConfirmations, rule_confirmations),
        ],
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

async fn confirmations(
    tx: &mut Transaction<'_, MySql>,
    budget: &mut CaptureBudget,
    limits: ContentMirrorLimits,
    family: ContentFamily,
    target: Option<&[u8]>,
) -> Result<Vec<CandidateContentRow>, BindingContentCaptureError> {
    use BindingContentCaptureError as Error;
    let mut result = Vec::new();
    let scope_limit = limits.max_bytes.min(MAX_SCOPE) + 1;
    let query = match family {
        ContentFamily::BindingConfirmations => super::capture_util::target_query!(
            target,
            "SELECT LEFT(confirmation_id,17) AS confirmation_id,LEFT(c.binding_id,17) AS binding_id,LEFT(c.rule_set_id,17) AS rule_set_id,LEFT(observed_version,256) AS version_bytes,LEFT(confirmer_user_id,17) AS confirmer_user_id,LEFT(scope_bytes,?) AS scope_bytes,LEFT(operation_id,256) AS operation_id,LEFT(confirmed_at_bytes,256) AS confirmed_at_bytes,revoked_at,LEFT(revoked_by,17) AS revoked_by",
            " FROM unified_auth_binding_confirmation c ORDER BY confirmation_id",
            " FROM unified_auth_card_rule_set_binding b FORCE INDEX (ix_unified_binding_card) STRAIGHT_JOIN unified_auth_binding_confirmation c FORCE INDEX (ix_unified_binding_confirmation_binding) ON c.binding_id=b.binding_id AND c.rule_set_id=b.rule_set_id WHERE b.user_card_id=?",
            scope_limit as u64
        ),
        ContentFamily::RuleSetConfirmations => super::capture_util::target_query!(
            target,
            "SELECT LEFT(confirmation_id,17) AS confirmation_id,LEFT(rule_set_id,17) AS rule_set_id,LEFT(version_bytes,256) AS version_bytes,LEFT(confirmer_user_id,17) AS confirmer_user_id,LEFT(affected_scope_bytes,?) AS scope_bytes,LEFT(operation_id,256) AS operation_id,LEFT(confirmed_at_bytes,256) AS confirmed_at_bytes,revoked_at,LEFT(revoked_by,17) AS revoked_by FROM unified_auth_rule_set_change_confirmation",
            " ORDER BY confirmation_id",
            " FORCE INDEX (ix_unified_change_confirmation_version) WHERE rule_set_id=?",
            scope_limit as u64
        ),
        _ => return Err(Error::Invalid),
    };
    let mut rows = query.bind(budget.sql_limit()).fetch(&mut **tx);
    while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
        let key = id(row.try_get("confirmation_id").map_err(|_| Error::Unknown)?)?;
        let rule = id(row.try_get("rule_set_id").map_err(|_| Error::Unknown)?)?;
        let confirmer = id(row
            .try_get("confirmer_user_id")
            .map_err(|_| Error::Unknown)?)?;
        let version = field(
            row.try_get("version_bytes").map_err(|_| Error::Unknown)?,
            MAX_FIELD,
        )?;
        let scope = field(
            row.try_get("scope_bytes").map_err(|_| Error::Unknown)?,
            MAX_SCOPE,
        )?;
        if scope.len() > limits.max_bytes {
            return Err(Error::Capacity);
        }
        let operation = field(
            row.try_get("operation_id").map_err(|_| Error::Unknown)?,
            MAX_FIELD,
        )?;
        let confirmed_bytes = field(
            row.try_get("confirmed_at_bytes")
                .map_err(|_| Error::Unknown)?,
            MAX_FIELD,
        )?;
        let confirmed = parse_confirmation_time(&confirmed_bytes).ok_or(Error::Unknown)?;
        let mut value = vec![1, family as u8];
        if family == ContentFamily::BindingConfirmations {
            value.extend_from_slice(&id(row
                .try_get("binding_id")
                .map_err(|_| Error::Unknown)?)?);
        } else if family != ContentFamily::RuleSetConfirmations {
            return Err(Error::Invalid);
        }
        value.extend_from_slice(&rule);
        value.extend_from_slice(&confirmer);
        append(&mut value, &version);
        append(&mut value, &scope);
        append(&mut value, &operation);
        append(&mut value, &confirmed_bytes);
        removal(
            &mut value,
            row.try_get("revoked_at").map_err(|_| Error::Unknown)?,
            row.try_get("revoked_by").map_err(|_| Error::Unknown)?,
            Some(confirmed),
        )?;
        result.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_partial_or_impossible_removal_and_preserves_identity() {
        let mut absent = vec![];
        removal(&mut absent, None, None, None).unwrap();
        let mut present = vec![];
        removal(&mut present, Some(5), Some(vec![1; 16]), Some(4)).unwrap();
        assert_ne!(absent, present);
        assert_eq!(
            removal(&mut vec![], Some(5), None, None),
            Err(BindingContentCaptureError::Unknown)
        );
        assert_eq!(
            removal(&mut vec![], Some(3), Some(vec![1; 16]), Some(4)),
            Err(BindingContentCaptureError::Unknown)
        );
    }
}
