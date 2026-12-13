//! Source artifacts for the unified publication owner.
//!
//! These hashes describe rows in the caller's database snapshot. They do not
//! prove source admission, publication, or that all writers follow the fence.

use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    validate_card_binding_rows, CandidateIdentity, IntegrityCheckedRuleSetVersion,
    PublicationScope, PublicationScopeKind, RuleVersionRead,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    capture_card_for_observation, dependency_digest, id, rule_rows, CaptureBudget, CaptureError,
};

pub(crate) struct PublicationSource {
    pub rules: Option<astral_types::unified_authorization::RuleSetContent>,
    pub generation: NonZeroU64,
    pub artifact_hash: [u8; 32],
}

/// Read a card relationship or a shared rule set directly in the caller's
/// consistent snapshot. A card need not be active and a rule set need not
/// have any bindings: publishing a revocation must not depend on eligibility.
pub(crate) async fn capture_publication_source_in_tx(
    tx: &mut Transaction<'_, MySql>,
    scope: PublicationScope,
    observed_at: i64,
    max_bindings: usize,
    timeout: Duration,
    read: RuleVersionRead,
) -> Result<PublicationSource, CaptureError> {
    if observed_at <= 0
        || scope.tenant_id.as_bytes() == &[0; 16]
        || scope.aggregate_id.as_bytes() == &[0; 16]
    {
        return Err(CaptureError::InvalidField);
    }
    match scope.kind {
        PublicationScopeKind::CardBindings => {
            let row = sqlx::query(
                "SELECT LEFT(c.user_id,17) AS user_id, LEFT(i.identity_card_id,17) AS identity_card_id \
                 FROM unified_auth_user_card c JOIN unified_auth_identity_card i ON i.user_id=c.user_id \
                 WHERE c.user_card_id=? AND c.tenant_id=?",
            )
            .bind(scope.aggregate_id.as_bytes().as_slice())
            .bind(scope.tenant_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(CaptureError::InvalidField)?;
            let requested = CandidateIdentity {
                user_id: id(row.try_get("user_id")?)?,
                identity_card_id: id(row.try_get("identity_card_id")?)?,
                user_card_id: scope.aggregate_id,
                tenant_id: scope.tenant_id,
            };
            if requested.user_id.as_bytes() == &[0; 16]
                || requested.identity_card_id.as_bytes() == &[0; 16]
            {
                return Err(CaptureError::InvalidField);
            }
            let capture = capture_card_for_observation(
                tx,
                requested,
                CaptureBudget::new(max_bindings, timeout)?,
                observed_at,
                read,
            )
            .await?;
            let (Some(user), Some(identity), Some(card), Some(tenant), Some(generation)) = (
                &capture.user,
                &capture.identity_card,
                &capture.user_card,
                &capture.tenant,
                capture.generations.binding_set,
            ) else {
                return Err(CaptureError::InvalidField);
            };
            if user.user_id != requested.user_id
                || identity.user_id != requested.user_id
                || identity.identity_card_id != requested.identity_card_id
                || card.user_card_id != requested.user_card_id
                || card.user_id != requested.user_id
                || card.tenant_id != requested.tenant_id
                || tenant.tenant_id != requested.tenant_id
                || validate_card_binding_rows(requested.user_card_id, &capture.bindings).is_err()
            {
                return Err(CaptureError::InvalidField);
            }
            Ok(PublicationSource {
                rules: None,
                generation,
                artifact_hash: dependency_digest::card_relation_hash(&capture, card),
            })
        }
        PublicationScopeKind::SharedRuleSet => {
            let mut remaining = rule_rows::MAX_VARIABLE_BYTES;
            let mut sets = rule_rows::capture_rule_sets(
                tx,
                scope.tenant_id,
                BTreeSet::from([scope.aggregate_id]),
                &mut remaining,
                read,
            )
            .await?;
            let source = sets
                .remove(&scope.aggregate_id)
                .ok_or(CaptureError::InvalidField)?;
            let (Some(rule_set), Some(generation)) = (&source.rule_set, source.generation) else {
                return Err(CaptureError::InvalidField);
            };
            if rule_set.rule_set_id != scope.aggregate_id
                || rule_set.owner_tenant_id != scope.tenant_id
            {
                return Err(CaptureError::InvalidField);
            }
            let rules = match (read, &source.current_version, &source.metadata) {
                (RuleVersionRead::Metadata, None, Some(header))
                    if header.rule_set_id == scope.aggregate_id
                        && header.version == rule_set.current_version =>
                {
                    None
                }
                (RuleVersionRead::Full, Some(version), None)
                    if version.rule_set_id == scope.aggregate_id
                        && version.version == rule_set.current_version =>
                {
                    let checked = IntegrityCheckedRuleSetVersion::verify(
                        &version.version,
                        &version.content,
                        &version.timestamp,
                        &version.hash_input,
                        &version.hash,
                    )
                    .map_err(|_| CaptureError::InvalidField)?;
                    Some(checked.rules().clone())
                }
                _ => return Err(CaptureError::InvalidField),
            };
            Ok(PublicationSource {
                rules,
                generation,
                artifact_hash: dependency_digest::shared_rule_set_hash(scope.aggregate_id, &source),
            })
        }
    }
}
