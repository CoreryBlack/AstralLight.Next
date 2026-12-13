//! Structural publication closure only; not durable governance proof.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use super::{
    contains, family, parse_id, read_publication_head, tick, CandidateContentImage,
    ContentFamily as F, Error, Id, Reader,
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

pub(super) fn checkpoint_time(
    image: &CandidateContentImage,
    scope: PublicationScope,
) -> Result<i64, Error> {
    let (head, mut key) = read_publication_head(image, scope).map_err(|_| Error::Inconsistent)?;
    key.extend_from_slice(&head.publication_revision.get().to_be_bytes());
    let value = image
        .get(F::PublicationRecords, &key)
        .ok_or(Error::Inconsistent)?;
    let mut reader = Reader::new(value, F::PublicationRecords)?;
    let previous = u64::from_be_bytes(
        reader
            .take(8)?
            .try_into()
            .map_err(|_| Error::Inconsistent)?,
    );
    let source = reader.generation()?;
    let count = u16::from_be_bytes(
        reader
            .take(2)?
            .try_into()
            .map_err(|_| Error::Inconsistent)?,
    );
    let prior_commitment = hash(&mut reader)?;
    let artifact = hash(&mut reader)?;
    hash(&mut reader)?;
    let commitment = hash(&mut reader)?;
    for _ in 0..3 {
        match reader.byte()? {
            0 => {}
            1 => {
                reader.take(16)?;
            }
            _ => return Err(Error::Inconsistent),
        }
    }
    let committed_at = positive_time(&mut reader)?;
    reader.end()?;
    if source != head.source_generation.get()
        || artifact != head.artifact_hash
        || commitment != head.commitment_hash
        || (head.publication_revision.get() == 1
            && (previous != 0 || count != 0 || prior_commitment != [0; 32]))
        || (head.publication_revision.get() > 1 && (previous == 0 || count == 0))
    {
        return Err(Error::Inconsistent);
    }
    Ok(committed_at)
}

pub(super) fn validate(
    image: &CandidateContentImage,
    merged: &CandidateContentImage,
    deadline: Instant,
) -> Result<(), Error> {
    let mut last = BTreeMap::<Vec<u8>, Boundary>::new();
    let mut used_anchors = BTreeSet::<Id>::new();
    let mut consumed_events = 0usize;
    for (key, value) in family(image, F::PublicationRecords)? {
        tick(deadline)?;
        if key.len() != 41 {
            return Err(Error::Inconsistent);
        }
        let scope_key = &key[..33];
        scope(merged, scope_key)?;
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
                || genesis_anchor(merged, anchor, scope_key, artifact)?
                    != (commitment, committed_at)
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
        scope(merged, key)?;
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

/// Validate only appended publication records against the previous trusted
/// checkpoint. Historical rows remain in the immutable base image and are not
/// scanned again for each governance change.
pub(super) fn validate_incremental(
    old: &CandidateContentImage,
    changes: &CandidateContentImage,
    merged: &CandidateContentImage,
    scopes: &[PublicationScope],
    deadline: Instant,
) -> Result<(), Error> {
    let mut selected = BTreeSet::new();
    for scope_id in scopes {
        tick(deadline)?;
        let mut scope_key = scope_id.tenant_id.as_bytes().to_vec();
        scope_key.push(match scope_id.kind {
            PublicationScopeKind::CardBindings => 1,
            PublicationScopeKind::SharedRuleSet => 2,
        });
        scope_key.extend_from_slice(scope_id.aggregate_id.as_bytes());
        if !selected.insert(scope_key.clone()) {
            return Err(Error::Inconsistent);
        }
        scope(merged, &scope_key)?;
        let (before, _) = read_publication_head(old, *scope_id).map_err(|_| Error::Inconsistent)?;
        let (after, _) =
            read_publication_head(changes, *scope_id).map_err(|_| Error::Inconsistent)?;
        let mut last = Boundary {
            revision: before.publication_revision.get(),
            source: before.source_generation.get(),
            artifact: before.artifact_hash,
            commitment: before.commitment_hash,
            committed_at: checkpoint_time(old, *scope_id)?,
        };
        let mut consumed = BTreeSet::new();
        let mut record_count = 0u64;
        for (key, value) in family(changes, F::PublicationRecords)? {
            tick(deadline)?;
            if key.get(..33) != Some(scope_key.as_slice()) {
                continue;
            }
            if key.len() != 41 {
                return Err(Error::Inconsistent);
            }
            let revision =
                u64::from_be_bytes(key[33..].try_into().map_err(|_| Error::Inconsistent)?);
            if revision != last.revision.checked_add(1).ok_or(Error::Inconsistent)? {
                return Err(Error::Inconsistent);
            }
            let mut reader = Reader::new(value, F::PublicationRecords)?;
            let previous = number(&mut reader)?;
            let source = reader.generation()?;
            let count = u16::from_be_bytes(
                reader
                    .take(2)?
                    .try_into()
                    .map_err(|_| Error::Inconsistent)?,
            );
            let prior_hash = hash(&mut reader)?;
            let artifact = hash(&mut reader)?;
            hash(&mut reader)?;
            let commitment = hash(&mut reader)?;
            let anchor = optional_id(&mut reader)?;
            let operation = optional_id(&mut reader)?;
            let message = optional_id(&mut reader)?;
            let committed_at = positive_time(&mut reader)?;
            reader.end()?;
            if previous != last.source
                || prior_hash != last.commitment
                || committed_at < last.committed_at
                || count == 0
                || count > 4096
                || previous.checked_add(u64::from(count)) != Some(source)
                || anchor.is_some()
            {
                return Err(Error::Inconsistent);
            }
            let operation = operation.ok_or(Error::Inconsistent)?;
            let message = message.ok_or(Error::Inconsistent)?;
            let mut last_event = None;
            for ordinal in 0..count {
                tick(deadline)?;
                let mut event_key = key.clone();
                event_key.extend_from_slice(&ordinal.to_be_bytes());
                let bytes = changes
                    .get(F::PublicationEvents, &event_key)
                    .ok_or(Error::Inconsistent)?;
                if !consumed.insert(event_key) {
                    return Err(Error::Inconsistent);
                }
                let mut event = Reader::new(bytes, F::PublicationEvents)?;
                let event_operation = event.id()?;
                let event_message = event.id()?;
                let before_generation = event.generation()?;
                let after_generation = event.generation()?;
                hash(&mut event)?;
                event.end()?;
                if previous.checked_add(u64::from(ordinal)) != Some(before_generation)
                    || before_generation.checked_add(1) != Some(after_generation)
                {
                    return Err(Error::Inconsistent);
                }
                last_event = Some((event_operation, event_message));
            }
            if last_event != Some((operation, message)) {
                return Err(Error::Inconsistent);
            }
            last = Boundary {
                revision,
                source,
                artifact,
                commitment,
                committed_at,
            };
            record_count = record_count.checked_add(1).ok_or(Error::Inconsistent)?;
        }
        let mut scope_event_count = 0usize;
        for (key, _) in family(changes, F::PublicationEvents)? {
            tick(deadline)?;
            if key.get(..33) == Some(scope_key.as_slice()) {
                if key.len() != 43 || !consumed.contains(key) {
                    return Err(Error::Inconsistent);
                }
                scope_event_count += 1;
            }
        }
        let expected_records = after
            .publication_revision
            .get()
            .checked_sub(before.publication_revision.get())
            .ok_or(Error::Inconsistent)?;
        if scope_event_count != consumed.len()
            || record_count != expected_records
            || last.revision != after.publication_revision.get()
            || last.source != after.source_generation.get()
            || last.artifact != after.artifact_hash
            || last.commitment != after.commitment_hash
            || (record_count == 0 && before != after)
        {
            return Err(Error::Inconsistent);
        }
    }
    for (key, _) in family(changes, F::PublicationRecords)? {
        tick(deadline)?;
        if key.len() != 41 || !selected.contains(&key[..33]) {
            return Err(Error::Inconsistent);
        }
    }
    for (key, _) in family(changes, F::PublicationEvents)? {
        tick(deadline)?;
        if key.len() != 43 || !selected.contains(&key[..33]) {
            return Err(Error::Inconsistent);
        }
    }
    Ok(())
}
