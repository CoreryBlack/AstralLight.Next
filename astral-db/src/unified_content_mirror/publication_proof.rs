//! Recheck selected publication chains against independent pins in one snapshot.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, Transaction};

use super::{CandidateContentImage, ContentFamily, FullContentCaptureError as Error};
use crate::{
    unified_candidate::capture_publication_source_in_tx,
    unified_publication::{
        read_committed_publication_chain_in_tx, resolve_dynamic_card_bootstrap_in_transaction,
        resolve_dynamic_rule_set_bootstrap_in_transaction, PublicationReadBudget,
        PublicationReadError,
    },
    UnifiedDatabaseAuthority,
};

/// Total bounds across all supplied scopes; single-chain limits still apply.
#[derive(Clone, Copy)]
pub struct ContentPublicationBudget {
    max_scopes: usize,
    max_revisions: usize,
    max_events: usize,
    max_batches: usize,
    max_batch_items: usize,
    max_audit_bytes: usize,
    max_source_bindings: usize,
}
impl ContentPublicationBudget {
    pub fn new(
        max_scopes: usize,
        max_revisions: usize,
        max_events: usize,
        max_batches: usize,
        max_batch_items: usize,
        max_audit_bytes: usize,
    ) -> Result<Self, Error> {
        if max_scopes == 0
            || max_scopes > 4096
            || max_revisions == 0
            || max_revisions > 100_000
            || max_events > 100_000
            || max_batches > 65_536
            || max_batch_items > 1_000_000
            || max_audit_bytes > 64 * 1024 * 1024
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            max_scopes,
            max_revisions,
            max_events,
            max_batches,
            max_batch_items,
            max_audit_bytes,
            max_source_bindings: 64,
        })
    }

    /// Per-card source read bound; the outer snapshot deadline and total
    /// content budget still apply across every scope.
    pub fn with_max_source_bindings(mut self, max: usize) -> Result<Self, Error> {
        if max == 0 || max > 4096 {
            return Err(Error::Invalid);
        }
        self.max_source_bindings = max;
        Ok(self)
    }
}

/// The caller must provision the anchors and key independently; values copied
/// from the database alone do not establish provenance. All checks here are
/// observations in the caller's existing transaction and never authorize.
pub(super) async fn verify(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    image: &CandidateContentImage,
    checks: &super::full_capture::PublicationChecks<'_>,
    observed_at: i64,
    timeout: Duration,
    deadline: Instant,
) -> Result<usize, Error> {
    let super::full_capture::PublicationChecks {
        anchors,
        verifier,
        budget,
        resolve_signed_dynamic,
        base_image,
    } = *checks;
    let heads = image
        .rows
        .get(&ContentFamily::PublicationHeads)
        .ok_or(Error::Unknown)?;
    if observed_at <= 0 {
        return Err(Error::Unknown);
    }
    require_all_source_scopes(image, deadline)?;
    if verifier.database_fingerprint() != authority.fingerprint()
        || heads.len() > budget.max_scopes
        || anchors.len() > heads.len()
        || (!resolve_signed_dynamic && anchors.len() != heads.len())
    {
        return Err(Error::Unknown);
    }
    let mut pins = BTreeMap::new();
    for anchor in anchors {
        if pins.insert(scope_key(anchor.scope()), anchor).is_some() {
            return Err(Error::Unknown);
        }
    }
    let (mut revisions, mut events, mut batches, mut items, mut audit) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for key in heads.keys() {
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        let scope = decode_scope(key)?;
        let anchor = match pins.remove(key) {
            Some(anchor) if anchor.scope() == scope => (*anchor).clone(),
            Some(_) => return Err(Error::Unknown),
            None if resolve_signed_dynamic && scope.kind == PublicationScopeKind::CardBindings => {
                resolve_dynamic_card_bootstrap_in_transaction(
                    tx,
                    authority,
                    scope,
                    verifier.pinned_key(),
                )
                .await
                .map_err(|_| Error::Unknown)?
            }
            None if resolve_signed_dynamic => resolve_dynamic_rule_set_bootstrap_in_transaction(
                tx,
                authority,
                scope,
                verifier.pinned_key(),
            )
            .await
            .map_err(|_| Error::Unknown)?,
            None => return Err(Error::Unknown),
        };
        let remaining_revisions = budget
            .max_revisions
            .checked_sub(revisions)
            .ok_or(Error::Capacity)?;
        let remaining_events = budget
            .max_events
            .checked_sub(events)
            .ok_or(Error::Capacity)?;
        let remaining_batches = budget
            .max_batches
            .checked_sub(batches)
            .ok_or(Error::Capacity)?;
        let remaining_items = budget
            .max_batch_items
            .checked_sub(items)
            .ok_or(Error::Capacity)?;
        let remaining_audit = budget
            .max_audit_bytes
            .checked_sub(audit)
            .ok_or(Error::Capacity)?;
        if remaining_revisions == 0 {
            return Err(Error::Capacity);
        }
        let read_budget = PublicationReadBudget::new(
            remaining_revisions.min(4096),
            remaining_events.clamp(1, 4096),
            remaining_batches.clamp(1, 256),
            remaining_items.clamp(1, 4096),
            timeout,
        )
        .map_err(|_| Error::Invalid)?
        .with_max_audit_change_bytes(remaining_audit)
        .map_err(|_| Error::Invalid)?;
        let chain = if let Some(base) = base_image {
            let (checkpoint, _) = super::core_relations::read_publication_head(base, scope)
                .map_err(|_| Error::Unknown)?;
            let checkpoint_time = super::core_relations::publication_checkpoint_time(base, scope)
                .map_err(|_| Error::Unknown)?;
            crate::unified_publication::read_committed_publication_suffix_in_tx(
                tx,
                &anchor,
                &checkpoint,
                checkpoint_time,
                read_budget,
            )
            .await
        } else {
            read_committed_publication_chain_in_tx(tx, &anchor, read_budget).await
        }
        .map_err(|error| match error {
            PublicationReadError::BudgetExceeded => Error::Capacity,
            _ => Error::Unknown,
        })?;
        chain
            .verify_governance_admissions(verifier)
            .map_err(|_| Error::Unknown)?;
        revisions = revisions
            .checked_add(chain.revision_count())
            .ok_or(Error::Capacity)?;
        events = events
            .checked_add(chain.event_count())
            .ok_or(Error::Capacity)?;
        batches = batches
            .checked_add(chain.batch_count())
            .ok_or(Error::Capacity)?;
        items = items
            .checked_add(chain.batch_item_count())
            .ok_or(Error::Capacity)?;
        audit = audit
            .checked_add(chain.audit_change_bytes())
            .ok_or(Error::Capacity)?;
        if revisions > budget.max_revisions
            || events > budget.max_events
            || batches > budget.max_batches
            || items > budget.max_batch_items
            || audit > budget.max_audit_bytes
        {
            return Err(Error::Capacity);
        }
        let head = chain.head();
        let source = capture_publication_source_in_tx(
            tx,
            scope,
            observed_at,
            budget.max_source_bindings,
            timeout,
            astral_types::unified_authorization::RuleVersionRead::Full,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if source.generation != head.source_generation || source.artifact_hash != head.artifact_hash
        {
            return Err(Error::Unknown);
        }
        let mut expected = vec![1, ContentFamily::PublicationHeads as u8];
        expected.extend_from_slice(&head.publication_revision.get().to_be_bytes());
        expected.extend_from_slice(&head.source_generation.get().to_be_bytes());
        expected.extend_from_slice(&head.artifact_hash);
        expected.extend_from_slice(&head.commitment_hash);
        if image.get(ContentFamily::PublicationHeads, key) != Some(expected.as_slice()) {
            return Err(Error::Unknown);
        }
    }
    if !pins.is_empty() {
        return Err(Error::Unknown);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?
        < observed_at
    {
        return Err(Error::Unknown);
    }
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(heads.len())
}

/// Every candidate card and rule set must have exactly its own scoped head.
/// The inventory itself remains subject to independent writer/schema proof.
fn require_all_source_scopes(
    image: &CandidateContentImage,
    deadline: Instant,
) -> Result<(), Error> {
    let heads = image
        .rows
        .get(&ContentFamily::PublicationHeads)
        .ok_or(Error::Unknown)?;
    let cards = image
        .rows
        .get(&ContentFamily::UserCards)
        .ok_or(Error::Unknown)?;
    let rules = image
        .rows
        .get(&ContentFamily::RuleSets)
        .ok_or(Error::Unknown)?;
    if cards.len().checked_add(rules.len()) != Some(heads.len()) {
        return Err(Error::Unknown);
    }
    for (family, rows, tenant_offset, kind) in [
        (
            ContentFamily::UserCards,
            cards,
            18usize,
            PublicationScopeKind::CardBindings,
        ),
        (
            ContentFamily::RuleSets,
            rules,
            2usize,
            PublicationScopeKind::SharedRuleSet,
        ),
    ] {
        for (key, value) in rows {
            if Instant::now() >= deadline || value.get(..2) != Some(&[1, family as u8]) {
                return Err(Error::Unknown);
            }
            let aggregate: [u8; 16] = key.as_slice().try_into().map_err(|_| Error::Unknown)?;
            let tenant: [u8; 16] = value
                .get(tenant_offset..tenant_offset + 16)
                .ok_or(Error::Unknown)?
                .try_into()
                .map_err(|_| Error::Unknown)?;
            if aggregate == [0; 16] || tenant == [0; 16] {
                return Err(Error::Unknown);
            }
            let scope = PublicationScope {
                tenant_id: AuthorizationId::from_bytes(tenant),
                aggregate_id: AuthorizationId::from_bytes(aggregate),
                kind,
            };
            if !heads.contains_key(&scope_key(scope)) {
                return Err(Error::Unknown);
            }
        }
    }
    Ok(())
}

pub(super) fn scope_key(scope: PublicationScope) -> Vec<u8> {
    let mut key = scope.tenant_id.as_bytes().to_vec();
    key.push(match scope.kind {
        PublicationScopeKind::CardBindings => 1,
        PublicationScopeKind::SharedRuleSet => 2,
    });
    key.extend_from_slice(scope.aggregate_id.as_bytes());
    key
}

fn decode_scope(key: &[u8]) -> Result<PublicationScope, Error> {
    if key.len() != 33 {
        return Err(Error::Unknown);
    }
    let tenant: [u8; 16] = key[..16].try_into().map_err(|_| Error::Unknown)?;
    let aggregate: [u8; 16] = key[17..].try_into().map_err(|_| Error::Unknown)?;
    let kind = match key[16] {
        1 => PublicationScopeKind::CardBindings,
        2 => PublicationScopeKind::SharedRuleSet,
        _ => return Err(Error::Unknown),
    };
    if tenant == [0; 16] || aggregate == [0; 16] {
        return Err(Error::Unknown);
    }
    Ok(PublicationScope {
        tenant_id: AuthorizationId::from_bytes(tenant),
        aggregate_id: AuthorizationId::from_bytes(aggregate),
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_content_mirror::{CandidateContentRow, ContentMirrorLimits};

    fn image_with_head(head_tenant: Option<u8>) -> CandidateContentImage {
        let scope = PublicationScope {
            tenant_id: AuthorizationId::from_bytes([head_tenant.unwrap_or(1); 16]),
            aggregate_id: AuthorizationId::from_bytes([3; 16]),
            kind: PublicationScopeKind::CardBindings,
        };
        let mut card = vec![1, ContentFamily::UserCards as u8];
        card.extend_from_slice(&[2; 16]);
        card.extend_from_slice(&[1; 16]);
        let families = CandidateContentImage::families()
            .iter()
            .copied()
            .map(|family| {
                let rows = match family {
                    ContentFamily::UserCards => vec![CandidateContentRow {
                        key: vec![3; 16],
                        value: card.clone(),
                    }],
                    ContentFamily::PublicationHeads if head_tenant.is_some() => {
                        vec![CandidateContentRow {
                            key: scope_key(scope),
                            value: vec![1],
                        }]
                    }
                    _ => vec![],
                };
                (family, rows)
            });
        CandidateContentImage::prepare(
            families,
            ContentMirrorLimits::new(8, 512, Duration::from_secs(5)).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn every_candidate_object_requires_its_own_tenant_scoped_head() {
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(require_all_source_scopes(&image_with_head(Some(1)), deadline).is_ok());
        assert!(require_all_source_scopes(&image_with_head(None), deadline).is_err());
        assert!(require_all_source_scopes(&image_with_head(Some(9)), deadline).is_err());
        assert!(require_all_source_scopes(&image_with_head(Some(1)), Instant::now()).is_err());
    }

    #[test]
    fn publication_budget_requires_bounded_scope_and_revision_limits() {
        assert!(ContentPublicationBudget::new(0, 1, 0, 0, 0, 0).is_err());
        assert!(ContentPublicationBudget::new(4097, 1, 0, 0, 0, 0).is_err());
        assert!(ContentPublicationBudget::new(1, 0, 0, 0, 0, 0).is_err());
        assert!(ContentPublicationBudget::new(1, 100_001, 0, 0, 0, 0).is_err());
        assert!(ContentPublicationBudget::new(1, 1, 0, 0, 0, 0).is_ok());
        assert!(ContentPublicationBudget::new(1, 1, 0, 0, 0, 64 * 1024 * 1024 + 1).is_err());
        let budget = ContentPublicationBudget::new(1, 1, 0, 0, 0, 0).unwrap();
        assert!(budget.with_max_source_bindings(0).is_err());
        assert!(budget.with_max_source_bindings(4097).is_err());
        assert!(budget.with_max_source_bindings(4096).is_ok());
    }

    #[test]
    fn publication_scope_key_is_exact_and_rejects_invalid_ids_or_kinds() {
        let scope = PublicationScope {
            tenant_id: AuthorizationId::from_bytes([1; 16]),
            aggregate_id: AuthorizationId::from_bytes([2; 16]),
            kind: PublicationScopeKind::CardBindings,
        };
        let key = scope_key(scope);
        assert_eq!(decode_scope(&key), Ok(scope));
        assert!(decode_scope(&key[..32]).is_err());
        let mut invalid = key.clone();
        invalid[16] = 3;
        assert!(decode_scope(&invalid).is_err());
        invalid = key;
        invalid[..16].fill(0);
        assert!(decode_scope(&invalid).is_err());
    }
}
