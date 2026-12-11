//! Structural session ownership only; no token verification or ALLOW proof.
use std::{collections::BTreeSet, time::Instant};

use super::{
    contains, family, parse_id, tick, CandidateContentImage, ContentFamily as F, Error, Id, Reader,
};

fn positive_time(r: &mut Reader<'_>) -> Result<(), Error> {
    let at = i64::from_be_bytes(r.take(8)?.try_into().map_err(|_| Error::Inconsistent)?);
    if at <= 0 {
        return Err(Error::Inconsistent);
    }
    Ok(())
}
fn binary_state(r: &mut Reader<'_>) -> Result<u8, Error> {
    let state = r.byte()?;
    if !matches!(state, 1 | 2) {
        return Err(Error::Inconsistent);
    }
    Ok(state)
}
fn owner(image: &CandidateContentImage, family: F, key: &Id) -> Result<Id, Error> {
    let bytes = image.get(family, key).ok_or(Error::Inconsistent)?;
    Reader::new(bytes, family)?.id()
}
fn session_family(image: &CandidateContentImage, key: &Id) -> Result<Id, Error> {
    let bytes = image.get(F::Sessions, key).ok_or(Error::Inconsistent)?;
    let mut r = Reader::new(bytes, F::Sessions)?;
    for _ in 0..4 {
        r.id()?;
    }
    r.id()
}

pub(super) fn validate(image: &CandidateContentImage, deadline: Instant) -> Result<(), Error> {
    for (key, value) in family(image, F::CredentialStates)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::CredentialStates)?;
        let user = r.id()?;
        if !matches!(r.byte()?, 1..=3) {
            return Err(Error::Inconsistent);
        }
        r.generation()?;
        if !matches!(r.byte()?, 0 | 1) {
            return Err(Error::Inconsistent);
        }
        r.end()?;
        if !contains(image, F::Users, &user) {
            return Err(Error::Inconsistent);
        }
    }
    for (key, value) in family(image, F::SessionFamilies)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::SessionFamilies)?;
        let user = r.id()?;
        r.generation()?;
        binary_state(&mut r)?;
        positive_time(&mut r)?;
        r.end()?;
        if !contains(image, F::Users, &user) {
            return Err(Error::Inconsistent);
        }
    }
    for (key, value) in family(image, F::Sessions)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::Sessions)?;
        let user = r.id()?;
        let identity = r.id()?;
        let card = r.id()?;
        let tenant = r.id()?;
        let session_family = r.id()?;
        let credential = r.id()?;
        r.generation()?;
        r.generation()?;
        r.generation()?;
        binary_state(&mut r)?;
        positive_time(&mut r)?;
        r.end()?;
        let card_bytes = image.get(F::UserCards, &card).ok_or(Error::Inconsistent)?;
        let mut card_reader = Reader::new(card_bytes, F::UserCards)?;
        let card_user = card_reader.id()?;
        let card_tenant = card_reader.id()?;
        if !contains(image, F::Users, &user)
            || !contains(image, F::Tenants, &tenant)
            || owner(image, F::IdentityCards, &identity)? != user
            || card_user != user
            || card_tenant != tenant
            || owner(image, F::SessionFamilies, &session_family)? != user
            || owner(image, F::CredentialStates, &credential)? != user
        {
            return Err(Error::Inconsistent);
        }
        // A historical session's credential generation may legitimately lag
        // a revoked or rotated credential. That session remains unusable until
        // the separate current-session authority verifies it.
    }
    let mut active_refresh_sessions = BTreeSet::<Id>::new();
    for kind in [F::AccessTokenStates, F::RefreshTokenStates] {
        for (key, value) in family(image, kind)? {
            tick(deadline)?;
            parse_id(key)?;
            let mut r = Reader::new(value, kind)?;
            let session = r.id()?;
            let token_family = r.id()?;
            r.take(32)?; // Commitment, not token digest.
            r.generation()?;
            let state = binary_state(&mut r)?;
            positive_time(&mut r)?;
            r.end()?;
            if session_family(image, &session)? != token_family {
                return Err(Error::Inconsistent);
            }
            if kind == F::RefreshTokenStates
                && state == 1
                && !active_refresh_sessions.insert(session)
            {
                return Err(Error::Inconsistent);
            }
        }
    }
    Ok(())
}
