//! Bounded rule and confirmation capture inside the caller's read-only snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationRecord, BindingRecord, RuleSetChangeConfirmationRecord,
    RuleSetRecord, RuleSetState, RuleSetVersionMetadata, RuleSetVersionRecord, RuleVersionRead,
};
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{generation, id, removal, CaptureError};

const MAX_CONFIRMATIONS_PER_TARGET: usize = 64;
const MAX_SCOPE_BYTES: usize = 64 * 1024;
const MAX_CONTENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_HASH_INPUT_BYTES: usize = MAX_CONTENT_BYTES + 1024;
pub(super) const MAX_VARIABLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 255;
const MAX_HASH_BYTES: usize = 32;

/// Source rows for one rule set. These are not published evidence.
#[derive(Debug)]
pub struct RuleSetCandidateCapture {
    pub rule_set: Option<RuleSetRecord>,
    pub generation: Option<NonZeroU64>,
    pub current_version: Option<RuleSetVersionRecord>,
    pub metadata: Option<RuleSetVersionMetadata>,
    pub change_confirmations: Vec<RuleSetChangeConfirmationRecord>,
}

/// Collected source rows, without a completeness or authority assertion.
#[derive(Debug)]
pub struct SourceRulesCapture {
    pub binding_confirmations: BTreeMap<AuthorizationId, Vec<BindingConfirmationRecord>>,
    pub rule_sets: BTreeMap<AuthorizationId, RuleSetCandidateCapture>,
}

fn consume_bytes(remaining: &mut usize, size: usize) -> Result<(), CaptureError> {
    *remaining = remaining
        .checked_sub(size)
        .ok_or(CaptureError::TooManyBytes)?;
    Ok(())
}

/// `LEFT(field, max + 1)` supplies a sentinel when a field is oversized.
fn bounded_bytes(
    row: &MySqlRow,
    column: &str,
    max: usize,
    remaining: &mut usize,
) -> Result<Vec<u8>, CaptureError> {
    let bytes: Vec<u8> = row.try_get(column)?;
    if bytes.len() > max {
        return Err(CaptureError::TooManyBytes);
    }
    consume_bytes(remaining, bytes.len())?;
    Ok(bytes)
}

fn rule_set_state(value: &[u8]) -> Result<RuleSetState, CaptureError> {
    match value {
        b"ACTIVE" => Ok(RuleSetState::Active),
        b"RETIRED" => Ok(RuleSetState::Retired),
        _ => Err(CaptureError::InvalidField),
    }
}

pub(super) async fn capture(
    tx: &mut Transaction<'_, MySql>,
    tenant_id: AuthorizationId,
    bindings: &[BindingRecord],
    read: policy_engine::UnifiedRuleReadPlan,
) -> Result<SourceRulesCapture, CaptureError> {
    let mut remaining = MAX_VARIABLE_BYTES;
    let mut binding_confirmations = BTreeMap::new();
    let mut rule_set_ids = BTreeSet::new();

    for binding in bindings.iter().filter(|binding| binding.removal.is_none()) {
        rule_set_ids.insert(binding.rule_set_id);
        let rows = sqlx::query(
            "SELECT LEFT(confirmation_id, 17) AS confirmation_id, LEFT(binding_id, 17) AS binding_id, \
             LEFT(rule_set_id, 17) AS rule_set_id, LEFT(observed_version, 256) AS observed_version, \
             LEFT(confirmer_user_id, 17) AS confirmer_user_id, LEFT(scope_bytes, 65537) AS scope_bytes, \
             LEFT(operation_id, 256) AS operation_id, LEFT(confirmed_at_bytes, 256) AS confirmed_at_bytes, \
             revoked_at, LEFT(revoked_by, 17) AS revoked_by \
             FROM unified_auth_binding_confirmation WHERE binding_id = ? \
             ORDER BY confirmation_id LIMIT ?",
        )
        .bind(binding.binding_id.as_bytes().as_slice())
        .bind((MAX_CONFIRMATIONS_PER_TARGET + 1) as i64)
        .fetch_all(&mut **tx)
        .await?;
        if rows.len() > MAX_CONFIRMATIONS_PER_TARGET {
            return Err(CaptureError::TooManyConfirmations);
        }
        let mut confirmations = Vec::with_capacity(rows.len());
        for row in rows {
            confirmations.push(BindingConfirmationRecord {
                confirmation_id: id(row.try_get("confirmation_id")?)?,
                binding_id: id(row.try_get("binding_id")?)?,
                rule_set_id: id(row.try_get("rule_set_id")?)?,
                observed_version: bounded_bytes(
                    &row,
                    "observed_version",
                    MAX_VERSION_BYTES,
                    &mut remaining,
                )?,
                confirmer_user_id: id(row.try_get("confirmer_user_id")?)?,
                scope: bounded_bytes(&row, "scope_bytes", MAX_SCOPE_BYTES, &mut remaining)?,
                operation_id: bounded_bytes(
                    &row,
                    "operation_id",
                    MAX_VERSION_BYTES,
                    &mut remaining,
                )?,
                confirmed_at: bounded_bytes(
                    &row,
                    "confirmed_at_bytes",
                    MAX_VERSION_BYTES,
                    &mut remaining,
                )?,
                revocation: removal(row.try_get("revoked_at")?, row.try_get("revoked_by")?)?,
            });
        }
        if binding_confirmations
            .insert(binding.binding_id, confirmations)
            .is_some()
        {
            return Err(CaptureError::InvalidField);
        }
    }

    let rule_sets = capture_rule_sets(tx, tenant_id, rule_set_ids, &mut remaining, read).await?;
    Ok(SourceRulesCapture {
        binding_confirmations,
        rule_sets,
    })
}

fn version_sql(read: RuleVersionRead) -> &'static str {
    match read {
        RuleVersionRead::Full => "SELECT LEFT(rule_set_id, 17) AS rule_set_id, LEFT(version_bytes, 256) AS version_bytes, \
                 LEFT(content_bytes, 16777217) AS content_bytes, LEFT(timestamp_bytes, 256) AS timestamp_bytes, \
                 LEFT(hash_input_bytes, 16778241) AS hash_input_bytes, LEFT(hash_bytes, 33) AS hash_bytes \
                 FROM unified_auth_rule_set_version WHERE rule_set_id = ? AND version_bytes = ?",
        RuleVersionRead::Metadata => "SELECT LEFT(rule_set_id, 17) AS rule_set_id, LEFT(version_bytes, 256) AS version_bytes, LEFT(timestamp_bytes, 256) AS timestamp_bytes, LEFT(hash_bytes, 33) AS hash_bytes FROM unified_auth_rule_set_version WHERE rule_set_id = ? AND version_bytes = ?",
    }
}

/// Capture explicit rule sets using the caller's shared byte budget. Publication
/// must be able to materialize a rule set before it is bound to any card.
pub(super) async fn capture_rule_sets(
    tx: &mut Transaction<'_, MySql>,
    tenant_id: AuthorizationId,
    rule_set_ids: BTreeSet<AuthorizationId>,
    remaining: &mut usize,
    read: impl Into<policy_engine::UnifiedRuleReadPlan>,
) -> Result<BTreeMap<AuthorizationId, RuleSetCandidateCapture>, CaptureError> {
    let mut rule_sets = BTreeMap::new();
    let plan = read.into();
    for rule_set_id in rule_set_ids {
        let row = sqlx::query(
            "SELECT LEFT(rule_set_id, 17) AS rule_set_id, LEFT(owner_tenant_id, 17) AS owner_tenant_id, \
             LEFT(current_version, 256) AS current_version, LEFT(rule_set_state, 17) AS rule_set_state, generation \
             FROM unified_auth_rule_set WHERE rule_set_id = ? AND owner_tenant_id = ?",
        )
        .bind(rule_set_id.as_bytes().as_slice())
        .bind(tenant_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?;
        let rule_set = row
            .map(|row| {
                Ok::<_, CaptureError>((
                    RuleSetRecord {
                        rule_set_id: id(row.try_get("rule_set_id")?)?,
                        owner_tenant_id: id(row.try_get("owner_tenant_id")?)?,
                        current_version: bounded_bytes(
                            &row,
                            "current_version",
                            MAX_VERSION_BYTES,
                            remaining,
                        )?,
                        state: rule_set_state(&row.try_get::<Vec<u8>, _>("rule_set_state")?)?,
                    },
                    generation(row.try_get("generation")?)?,
                ))
            })
            .transpose()?
            .unzip();
        let mut current_version = None;
        let mut metadata = None;
        let mut change_confirmations = Vec::new();
        let generation = rule_set.1;
        if let Some(rule_set) = &rule_set.0 {
            let read = plan.for_set(
                tenant_id,
                rule_set_id,
                generation.ok_or(CaptureError::InvalidField)?.get(),
                &rule_set.current_version,
            );
            let row = sqlx::query(version_sql(read))
                .bind(rule_set_id.as_bytes().as_slice())
                .bind(&rule_set.current_version)
                .fetch_optional(&mut **tx)
                .await?;
            if let Some(row) = row {
                let row_id = id(row.try_get("rule_set_id")?)?;
                let version = bounded_bytes(&row, "version_bytes", MAX_VERSION_BYTES, remaining)?;
                let timestamp =
                    bounded_bytes(&row, "timestamp_bytes", MAX_VERSION_BYTES, remaining)?;
                let hash = bounded_bytes(&row, "hash_bytes", MAX_HASH_BYTES, remaining)?;
                if row_id != rule_set_id
                    || version != rule_set.current_version
                    || version.is_empty()
                    || timestamp.is_empty()
                    || hash.len() != MAX_HASH_BYTES
                {
                    return Err(CaptureError::InvalidField);
                }
                match read {
                    RuleVersionRead::Metadata => {
                        metadata = Some(RuleSetVersionMetadata {
                            rule_set_id,
                            version,
                            timestamp,
                            hash: hash.try_into().map_err(|_| CaptureError::InvalidField)?,
                        });
                    }
                    RuleVersionRead::Full => {
                        current_version = Some(RuleSetVersionRecord {
                            rule_set_id,
                            version,
                            timestamp,
                            hash,
                            content: bounded_bytes(
                                &row,
                                "content_bytes",
                                MAX_CONTENT_BYTES,
                                remaining,
                            )?,
                            hash_input: bounded_bytes(
                                &row,
                                "hash_input_bytes",
                                MAX_HASH_INPUT_BYTES,
                                remaining,
                            )?,
                        });
                    }
                }
            }
            let rows = sqlx::query(
                "SELECT LEFT(confirmation_id, 17) AS confirmation_id, LEFT(rule_set_id, 17) AS rule_set_id, \
                 LEFT(version_bytes, 256) AS version_bytes, LEFT(confirmer_user_id, 17) AS confirmer_user_id, \
                 LEFT(affected_scope_bytes, 65537) AS affected_scope_bytes, LEFT(operation_id, 256) AS operation_id, \
                 LEFT(confirmed_at_bytes, 256) AS confirmed_at_bytes, revoked_at, LEFT(revoked_by, 17) AS revoked_by \
                 FROM unified_auth_rule_set_change_confirmation WHERE rule_set_id = ? \
                 ORDER BY confirmation_id LIMIT ?",
            )
            .bind(rule_set_id.as_bytes().as_slice())
            .bind((MAX_CONFIRMATIONS_PER_TARGET + 1) as i64)
            .fetch_all(&mut **tx)
            .await?;
            if rows.len() > MAX_CONFIRMATIONS_PER_TARGET {
                return Err(CaptureError::TooManyConfirmations);
            }
            for row in rows {
                change_confirmations.push(RuleSetChangeConfirmationRecord {
                    confirmation_id: id(row.try_get("confirmation_id")?)?,
                    rule_set_id: id(row.try_get("rule_set_id")?)?,
                    version: bounded_bytes(&row, "version_bytes", MAX_VERSION_BYTES, remaining)?,
                    confirmer_user_id: id(row.try_get("confirmer_user_id")?)?,
                    affected_scope: bounded_bytes(
                        &row,
                        "affected_scope_bytes",
                        MAX_SCOPE_BYTES,
                        remaining,
                    )?,
                    operation_id: bounded_bytes(
                        &row,
                        "operation_id",
                        MAX_VERSION_BYTES,
                        remaining,
                    )?,
                    confirmed_at: bounded_bytes(
                        &row,
                        "confirmed_at_bytes",
                        MAX_VERSION_BYTES,
                        remaining,
                    )?,
                    revocation: removal(row.try_get("revoked_at")?, row.try_get("revoked_by")?)?,
                });
            }
        }
        rule_sets.insert(
            rule_set_id,
            RuleSetCandidateCapture {
                rule_set: rule_set.0,
                generation: rule_set.1,
                current_version,
                metadata,
                change_confirmations,
            },
        );
    }
    Ok(rule_sets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_sql_projects_only_the_bounded_version_header() {
        let sql = version_sql(RuleVersionRead::Metadata);
        assert_eq!(sql.split_whitespace().collect::<Vec<_>>().join(" "),
            "SELECT LEFT(rule_set_id, 17) AS rule_set_id, LEFT(version_bytes, 256) AS version_bytes, LEFT(timestamp_bytes, 256) AS timestamp_bytes, LEFT(hash_bytes, 33) AS hash_bytes FROM unified_auth_rule_set_version WHERE rule_set_id = ? AND version_bytes = ?");
        let full = version_sql(RuleVersionRead::Full);
        assert!(full.contains("content_bytes") && full.contains("hash_input_bytes"));
    }

    #[test]
    fn variable_byte_budget_rejects_overflow_instead_of_truncating() {
        let mut remaining = 5;
        assert!(consume_bytes(&mut remaining, 3).is_ok());
        assert_eq!(remaining, 2);
        assert!(matches!(
            consume_bytes(&mut remaining, 3),
            Err(CaptureError::TooManyBytes)
        ));
        assert_eq!(remaining, 2);
    }
}
