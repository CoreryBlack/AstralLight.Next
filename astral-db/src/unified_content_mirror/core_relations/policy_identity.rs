//! Compare the policy reader's actual identity facts with one local image.
//!
//! This checks only identity/card/tenant facts and generations. It does not
//! establish complete authorization, rule equality, source freshness or ALLOW.

use super::{policy_identity_read::read_policy_identity_candidate, CandidateContentImage, Error};
use crate::unified_candidate::CardCandidateCapture;
use astral_types::unified_authorization::ValidityWindow;

/// Match all identity fields the policy capture actually uses, including both
/// source generations. Caller must keep the exact image current separately.
pub fn compare_policy_identity(
    image: &CandidateContentImage,
    source: &CardCandidateCapture,
) -> Result<(), Error> {
    let local = read_policy_identity_candidate(image, source.requested)?;
    let mut identity = source.identity_card.clone().ok_or(Error::Inconsistent)?;
    let mut card = source.user_card.clone().ok_or(Error::Inconsistent)?;
    identity.validity = ValidityWindow::normalize_optional(identity.validity);
    card.validity = ValidityWindow::normalize_optional(card.validity);
    if source.user.as_ref() != Some(&local.user)
        || identity != local.identity_card
        || card != local.user_card
        || source.tenant.as_ref() != Some(&local.tenant)
        || source.generations.identity != Some(local.identity_generation)
        || source.generations.binding_set != Some(local.binding_set_generation)
    {
        return Err(Error::Inconsistent);
    }
    Ok(())
}
