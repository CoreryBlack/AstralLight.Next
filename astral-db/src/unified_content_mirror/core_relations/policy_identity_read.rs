//! Decode represented identity facts without a database request.
//! These facts do not establish origin, complete policy or permission.

use std::num::NonZeroU64;

use super::{CandidateContentImage, ContentFamily as F, Error, Reader};
use crate::unified_candidate::CaptureCoverage;
use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, IdentityCardRecord, LifecycleState, TenantRecord,
    UserCardRecord, UserCardState, UserRecord, ValidityWindow,
};

/// Local records and their source generations, with unknown coverage.
#[derive(Debug)]
pub struct LocalIdentityCandidate {
    pub user: UserRecord,
    pub identity_card: IdentityCardRecord,
    pub user_card: UserCardRecord,
    pub tenant: TenantRecord,
    pub identity_generation: NonZeroU64,
    pub binding_set_generation: NonZeroU64,
    pub coverage: CaptureCoverage,
}

fn lifecycle(byte: u8, allow_revoked: bool) -> Result<LifecycleState, Error> {
    match byte {
        1 => Ok(LifecycleState::Active),
        2 => Ok(LifecycleState::Disabled),
        3 if allow_revoked => Ok(LifecycleState::Revoked),
        _ => Err(Error::Inconsistent),
    }
}

fn card_state(byte: u8) -> Result<UserCardState, Error> {
    match byte {
        1 => Ok(UserCardState::Active),
        2 => Ok(UserCardState::Disabled),
        3 => Ok(UserCardState::Revoked),
        _ => Err(Error::Inconsistent),
    }
}

fn window(reader: &mut Reader<'_>) -> Result<Option<ValidityWindow>, Error> {
    let value = ValidityWindow {
        from: reader.optional_time()?,
        until: reader.optional_time()?,
    };
    if !value.is_valid() {
        return Err(Error::Inconsistent);
    }
    Ok(ValidityWindow::normalize_optional(Some(value)))
}

pub(in crate::unified_content_mirror) fn read_policy_identity_candidate(
    image: &CandidateContentImage,
    requested: CandidateIdentity,
) -> Result<LocalIdentityCandidate, Error> {
    if [
        requested.user_id,
        requested.identity_card_id,
        requested.user_card_id,
        requested.tenant_id,
    ]
    .iter()
    .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(Error::Inconsistent);
    }
    let mut r = Reader::new(
        image
            .get(F::Users, requested.user_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::Users,
    )?;
    let user = UserRecord {
        user_id: requested.user_id,
        state: lifecycle(r.byte()?, false)?,
    };
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::IdentityCards, requested.identity_card_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::IdentityCards,
    )?;
    if r.id()? != *requested.user_id.as_bytes() {
        return Err(Error::Inconsistent);
    }
    let identity_generation = NonZeroU64::new(r.generation()?).ok_or(Error::Inconsistent)?;
    let identity_card = IdentityCardRecord {
        identity_card_id: requested.identity_card_id,
        user_id: requested.user_id,
        state: lifecycle(r.byte()?, true)?,
        validity: window(&mut r)?,
    };
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::Tenants, requested.tenant_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::Tenants,
    )?;
    let parent_tenant_id = match r.byte()? {
        0 => None,
        1 => Some(AuthorizationId::from_bytes(r.id()?)),
        _ => return Err(Error::Inconsistent),
    };
    if parent_tenant_id == Some(requested.tenant_id) {
        return Err(Error::Inconsistent);
    }
    let tenant = TenantRecord {
        tenant_id: requested.tenant_id,
        parent_tenant_id,
        state: lifecycle(r.byte()?, false)?,
    };
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::UserCards, requested.user_card_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::UserCards,
    )?;
    if r.id()? != *requested.user_id.as_bytes() || r.id()? != *requested.tenant_id.as_bytes() {
        return Err(Error::Inconsistent);
    }
    let state = card_state(r.byte()?)?;
    let binding_set_generation = NonZeroU64::new(r.generation()?).ok_or(Error::Inconsistent)?;
    let user_card = UserCardRecord {
        user_card_id: requested.user_card_id,
        user_id: requested.user_id,
        tenant_id: requested.tenant_id,
        state,
        validity: window(&mut r)?,
    };
    r.end()?;
    Ok(LocalIdentityCandidate {
        user,
        identity_card,
        user_card,
        tenant,
        identity_generation,
        binding_set_generation,
        coverage: CaptureCoverage::Unknown,
    })
}
