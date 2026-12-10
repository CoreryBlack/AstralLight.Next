//! Lock target identity and card facts for a candidate session switch.

use std::{collections::BTreeSet, num::NonZeroU64};

use astral_types::unified_authorization::{
    CandidateIdentity, IdentityCardRecord, TenantRecord, UserCardRecord, UserRecord, ValidityWindow,
};
use sqlx::{MySql, Transaction};

use crate::unified_candidate::CaptureCoverage;

use super::{
    identity_lock::{lock_identity_rows, lock_tenant_row, lock_user_card_row},
    RefreshSessionCandidate, SessionCandidateError,
};

/// Exact target rows locked in a transaction; not an eligibility or admission
/// proof. The values may only be used with the same still-open transaction.
pub struct LockedTargetCardCandidate {
    pub(super) requested: CandidateIdentity,
    pub(super) user: UserRecord,
    pub(super) identity_card: IdentityCardRecord,
    pub(super) card: UserCardRecord,
    pub(super) tenant: TenantRecord,
    pub(super) identity_generation: NonZeroU64,
    pub(super) card_generation: NonZeroU64,
    pub(super) source_card_validity: Option<ValidityWindow>,
    pub(super) coverage: CaptureCoverage,
}

/// Lock user and identity first, then both tenants and both cards in ID order.
/// Called after the refresh lock in the same caller-owned transaction;
/// the combined order is family → session → credential → refresh → user → identity card →
/// sorted tenants → sorted cards. All participating writers must adopt an audited lock
/// order before use in production. Roll back on error, bound the transaction,
/// recheck trusted time and prove identity/organization eligibility through the
/// proper authorities before a commit. A row lock does not prove any of those.
pub(super) async fn lock_target_card_candidate(
    tx: &mut Transaction<'_, MySql>,
    source: &RefreshSessionCandidate,
    requested: CandidateIdentity,
    observed_at: i64,
) -> Result<LockedTargetCardCandidate, SessionCandidateError> {
    if requested.user_id != source.identity.user_id
        || requested.identity_card_id != source.identity.identity_card_id
        || requested.user_card_id == source.identity.user_card_id
        || observed_at <= 0
        || observed_at >= source.valid_until
        || [
            requested.user_id,
            requested.identity_card_id,
            requested.user_card_id,
            requested.tenant_id,
        ]
        .iter()
        .any(|value| value.as_bytes() == &[0; 16])
    {
        return Err(SessionCandidateError::Invalid);
    }

    let identity = lock_identity_rows(tx, requested).await?;
    let tenants: BTreeSet<_> = [source.identity.tenant_id, requested.tenant_id]
        .into_iter()
        .collect();
    let mut target_tenant = None;
    for tenant_id in tenants {
        let tenant = lock_tenant_row(tx, tenant_id).await?;
        if tenant_id == requested.tenant_id {
            target_tenant = Some(tenant);
        }
    }
    let mut cards = [source.identity, requested];
    cards.sort_unstable_by_key(|identity| identity.user_card_id);
    let mut target_card = None;
    let mut source_card_validity = None;
    for card_identity in cards {
        let (card, generation) =
            lock_user_card_row(tx, card_identity, &identity.identity_card, observed_at).await?;
        if card_identity.user_card_id == requested.user_card_id {
            target_card = Some((card, generation));
        } else {
            source_card_validity = Some(card.validity);
        }
    }
    let tenant = target_tenant.ok_or(SessionCandidateError::Missing)?;
    let (card, card_generation) = target_card.ok_or(SessionCandidateError::Missing)?;
    let source_card_validity = source_card_validity.ok_or(SessionCandidateError::Missing)?;
    Ok(LockedTargetCardCandidate {
        requested,
        user: identity.user,
        identity_card: identity.identity_card,
        card,
        tenant,
        identity_generation: identity.generation,
        card_generation,
        source_card_validity,
        coverage: CaptureCoverage::Unknown,
    })
}
