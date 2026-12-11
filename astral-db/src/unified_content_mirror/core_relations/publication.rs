//! Structural publication closure only; not durable governance proof.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use super::{
    contains, family, parse_id, tick, CandidateContentImage, ContentFamily as F, Error, Id, Reader,
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};

#[derive(Clone)]
struct Boundary {
    revision: u64,
    source: u64,
    artifact: [u8; 32],
    commitment: [u8; 32],
    committed_at: i64,
}

fn number(r: &mut Reader<'_>) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(
        r.take(8)?.try_into().map_err(|_| Error::Inconsistent)?,
    ))
}
fn hash(r: &mut Reader<'_>) -> Result<[u8; 32], Error> {
    r.take(32)?.try_into().map_err(|_| Error::Inconsistent)
}
fn optional_id(r: &mut Reader<'_>) -> Result<Option<Id>, Error> {
    match r.byte()? {
        0 => Ok(None),
        1 => Ok(Some(r.id()?)),
        _ => Err(Error::Inconsistent),
    }
}
fn positive_time(r: &mut Reader<'_>) -> Result<i64, Error> {
    let value = i64::from_be_bytes(r.take(8)?.try_into().map_err(|_| Error::Inconsistent)?);
    if value <= 0 {
        return Err(Error::Inconsistent);
    }
    Ok(value)
}
fn scope(image: &CandidateContentImage, key: &[u8]) -> Result<PublicationScope, Error> {
    if key.len() != 33 {
        return Err(Error::Inconsistent);
    }
    let tenant = parse_id(&key[..16])?;
    let aggregate = parse_id(&key[17..])?;
    let (kind, family) = match key[16] {
        1 => (PublicationScopeKind::CardBindings, F::UserCards),
        2 => (PublicationScopeKind::SharedRuleSet, F::RuleSets),
        _ => return Err(Error::Inconsistent),
    };
    if !contains(image, F::Tenants, &tenant) || !contains(image, family, &aggregate) {
        return Err(Error::Inconsistent);
    }
    Ok(PublicationScope {
        tenant_id: AuthorizationId::from_bytes(tenant),
        aggregate_id: AuthorizationId::from_bytes(aggregate),
        kind,
    })
}
fn genesis_anchor(
    image: &CandidateContentImage,
    anchor_id: Id,
    scope_key: &[u8],
    artifact: [u8; 32],
) -> Result<([u8; 32], i64), Error> {
    let value = image
        .get(F::PublicationAnchors, &anchor_id)
        .ok_or(Error::Inconsistent)?;
    let mut r = Reader::new(value, F::PublicationAnchors)?;
    if r.take(33)? != scope_key || r.generation()? != 1 || hash(&mut r)? != artifact {
        return Err(Error::Inconsistent);
    }
    let approval = hash(&mut r)?;
    let reference = r.field(255)?.to_vec();
    let created = positive_time(&mut r)?;
    r.end()?;
    let anchor = PublicationBootstrapAnchor::prepare(
        scope(image, scope_key)?,
        AuthorizationId::from_bytes(anchor_id),
        artifact,
        approval,
        reference,
        created,
    )
    .map_err(|_| Error::Inconsistent)?;
    Ok((anchor.boundary().commitment_hash, created))
}

pub(super) fn validate(image: &CandidateContentImage, deadline: Instant) -> Result<(), Error> {
    let mut last = BTreeMap::<Vec<u8>, Boundary>::new();
    let mut used_anchors = BTreeSet::<Id>::new();
    let mut consumed_events = 0usize;
    for (key, value) in family(image, F::PublicationRecords)? {
        tick(deadline)?;
        if key.len() != 41 {
            return Err(Error::Inconsistent);
        }
        let scope_key = &key[..33];
        scope(image, scope_key)?;
        let revision = u64::from_be_bytes(key[33..].try_into().map_err(|_| Error::Inconsistent)?);
        if revision == 0 || revision == u64::MAX {
            return Err(Error::Inconsistent);
        }
        let mut r = Reader::new(value, F::PublicationRecords)?;
        let previous = number(&mut r)?;
        let source = r.generation()?;
        let count = u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| Error::Inconsistent)?);
        let prior_hash = hash(&mut r)?;
        let artifact = hash(&mut r)?;
        let events_hash = hash(&mut r)?;
        let commitment = hash(&mut r)?;
        let anchor = optional_id(&mut r)?;
        let operation = optional_id(&mut r)?;
        let message = optional_id(&mut r)?;
        let committed_at = positive_time(&mut r)?;
        r.end()?;
        if revision == 1 {
            let anchor = anchor.ok_or(Error::Inconsistent)?;
            if previous != 0
                || source != 1
                || count != 0
                || prior_hash != [0; 32]
                || events_hash != [0; 32]
                || operation.is_some()
                || message.is_some()
                || !used_anchors.insert(anchor)
                || genesis_anchor(image, anchor, scope_key, artifact)? != (commitment, committed_at)
                || last.contains_key(scope_key)
            {
                return Err(Error::Inconsistent);
            }
        } else {
            let prior = last.get(scope_key).ok_or(Error::Inconsistent)?;
            if prior.revision.checked_add(1) != Some(revision)
                || previous != prior.source
                || prior_hash != prior.commitment
                || committed_at < prior.committed_at
                || count == 0
                || count > 4096
                || previous.checked_add(u64::from(count)) != Some(source)
                || anchor.is_some()
            {
                return Err(Error::Inconsistent);
            }
            let mut last_event = None;
            for ordinal in 0..count {
                tick(deadline)?;
                let mut event_key = key.clone();
                event_key.extend_from_slice(&ordinal.to_be_bytes());
                let bytes = image
                    .get(F::PublicationEvents, &event_key)
                    .ok_or(Error::Inconsistent)?;
                let mut event = Reader::new(bytes, F::PublicationEvents)?;
                let op = event.id()?;
                let msg = event.id()?;
                let before = event.generation()?;
                let after = event.generation()?;
                hash(&mut event)?;
                event.end()?;
                if previous.checked_add(u64::from(ordinal)) != Some(before)
                    || before.checked_add(1) != Some(after)
                {
                    return Err(Error::Inconsistent);
                }
                last_event = Some((op, msg));
                consumed_events = consumed_events.checked_add(1).ok_or(Error::Inconsistent)?;
            }
            if last_event != operation.zip(message) {
                return Err(Error::Inconsistent);
            }
        }
        last.insert(
            scope_key.to_vec(),
            Boundary {
                revision,
                source,
                artifact,
                commitment,
                committed_at,
            },
        );
    }
    if used_anchors.len() != family(image, F::PublicationAnchors)?.len()
        || consumed_events != family(image, F::PublicationEvents)?.len()
        || last.len() != family(image, F::PublicationHeads)?.len()
    {
        return Err(Error::Inconsistent);
    }
    for (key, value) in family(image, F::PublicationHeads)? {
        tick(deadline)?;
        scope(image, key)?;
        let expected = last.get(key.as_slice()).ok_or(Error::Inconsistent)?;
        let mut head = Reader::new(value, F::PublicationHeads)?;
        let revision = head.generation()?;
        let source = head.generation()?;
        let artifact = hash(&mut head)?;
        let commitment = hash(&mut head)?;
        head.end()?;
        if revision != expected.revision
            || source != expected.source
            || artifact != expected.artifact
            || commitment != expected.commitment
        {
            return Err(Error::Inconsistent);
        }
    }
    Ok(())
}
