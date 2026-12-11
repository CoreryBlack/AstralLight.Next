//! Compare the session facts used by policy with their immutable local rows.
//! The token verifier is only handled as a domain-bound commitment and is
//! never written to the mirror or included in diagnostics.
use super::{CandidateContentImage, ContentFamily as F, Error, Reader};
use crate::{
    unified_candidate::CaptureCoverage, unified_session_candidate::SessionDependencyCandidate,
};
use astral_types::unified_authorization::CandidateIdentity;
use policy_engine::unified_rules::{CandidateSessionDependency, CandidateTokenSession};
use sha2::{Digest, Sha256};

fn time(reader: &mut Reader<'_>) -> Result<i64, Error> {
    let value = i64::from_be_bytes(
        reader
            .take(8)?
            .try_into()
            .map_err(|_| Error::Inconsistent)?,
    );
    if value <= 0 {
        return Err(Error::Inconsistent);
    }
    Ok(value)
}
fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

/// All mirrored rows must match the validated dependency from the actual DB
/// capture. The caller must separately verify image ownership and currentness.
pub fn compare_policy_session(
    image: &CandidateContentImage,
    source: &SessionDependencyCandidate,
    observed_at: i64,
) -> Result<(), Error> {
    let (actual, _) = read_policy_session_candidate(
        image,
        source.identity,
        source.dependency.token,
        observed_at,
    )?;
    if actual.dependency != source.dependency {
        return Err(Error::Inconsistent);
    }
    Ok(())
}

/// Derive session dependencies from an immutable local image without acquiring
/// a database connection or lock. The token must come from verified transport;
/// this candidate retains unknown coverage and grants no authority. Callers
/// must independently bind the image to the owning node, writer continuity,
/// trusted time and the request-lifetime invalidation fence.
pub(in crate::unified_content_mirror) fn read_policy_session_candidate(
    image: &CandidateContentImage,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    observed_at: i64,
) -> Result<(SessionDependencyCandidate, [u8; 16]), Error> {
    if observed_at <= 0 {
        return Err(Error::Inconsistent);
    }
    let binding = token.binding;
    if token.token_digest == [0; 32]
        || [binding.session_id, binding.token_id, binding.family_id]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(Error::Inconsistent);
    }
    let mut r = Reader::new(
        image
            .get(F::Sessions, binding.session_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::Sessions,
    )?;
    for id in [
        identity.user_id,
        identity.identity_card_id,
        identity.user_card_id,
        identity.tenant_id,
        binding.family_id,
    ] {
        if r.id()? != *id.as_bytes() {
            return Err(Error::Inconsistent);
        }
    }
    let credential_id = r.id()?;
    let credential_generation = r.generation()?;
    let session_generation = r.generation()?;
    let session_epoch = r.generation()?;
    if session_generation != binding.generation.get()
        || session_epoch != binding.epoch.get()
        || r.byte()? != 1
    {
        return Err(Error::Inconsistent);
    }
    let session_until = time(&mut r)?;
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::CredentialStates, &credential_id)
            .ok_or(Error::Inconsistent)?,
        F::CredentialStates,
    )?;
    if r.id()? != *identity.user_id.as_bytes()
        || r.byte()? != 1
        || r.generation()? != credential_generation
        || r.byte()? != 0
    {
        return Err(Error::Inconsistent);
    }
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::SessionFamilies, binding.family_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::SessionFamilies,
    )?;
    if r.id()? != *identity.user_id.as_bytes() {
        return Err(Error::Inconsistent);
    }
    let family_generation = r.generation()?;
    if r.byte()? != 1 {
        return Err(Error::Inconsistent);
    }
    let family_until = time(&mut r)?;
    r.end()?;

    let mut r = Reader::new(
        image
            .get(F::AccessTokenStates, binding.token_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::AccessTokenStates,
    )?;
    if r.id()? != *binding.session_id.as_bytes() || r.id()? != *binding.family_id.as_bytes() {
        return Err(Error::Inconsistent);
    }
    let commitment = r.take(32)?;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/content-mirror/token-digest-commitment/1\0");
    hash.update([F::AccessTokenStates as u8]);
    hash.update(token.token_digest);
    if !constant_eq(commitment, hash.finalize().as_slice()) {
        return Err(Error::Inconsistent);
    }
    let token_generation = r.generation()?;
    if r.byte()? != 1 {
        return Err(Error::Inconsistent);
    }
    let token_until = time(&mut r)?;
    r.end()?;
    let valid_until = session_until.min(family_until).min(token_until);
    if token_until != token.token_expires_at || observed_at >= valid_until {
        return Err(Error::Inconsistent);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/session-facts/2\0");
    for id in [
        identity.user_id,
        identity.identity_card_id,
        identity.user_card_id,
        identity.tenant_id,
        binding.session_id,
        binding.token_id,
        binding.family_id,
    ] {
        hash.update(id.as_bytes());
    }
    hash.update(credential_id);
    for generation in [
        session_generation,
        session_epoch,
        credential_generation,
        family_generation,
        token_generation,
    ] {
        hash.update(generation.to_be_bytes());
    }
    for until in [session_until, family_until, token_until] {
        hash.update(until.to_be_bytes());
    }
    hash.update(token.token_digest);
    Ok((
        SessionDependencyCandidate {
            identity,
            dependency: CandidateSessionDependency {
                token,
                source_facts_hash: hash.finalize().into(),
                valid_until,
            },
            coverage: CaptureCoverage::Unknown,
        },
        credential_id,
    ))
}
