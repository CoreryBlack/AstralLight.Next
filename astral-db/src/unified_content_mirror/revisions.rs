//! Bounded per-row and per-collection generations for scoped observations.
//!
//! Tombstones persist until the entire root expires, so deletion and an ABA
//! re-insertion cannot be mistaken for an unchanged live observation.
use super::{CandidateContentImage, ContentFamily, ContentMirrorError as Error};
use im::OrdMap;
use std::time::Instant;

type RowKey = (ContentFamily, Vec<u8>);
type GroupKey = (u8, [u8; 16]);
const MAX_TRACKED_KEYS: usize = 1_000_000;
const MAX_TRACKED_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Default)]
pub(super) struct Revisions {
    rows: OrdMap<RowKey, u64>,
    groups: OrdMap<GroupKey, u64>,
    tracked_bytes: usize,
    index_epoch: u64,
}
impl Revisions {
    pub(super) fn row(&self, family: ContentFamily, key: &[u8]) -> u64 {
        self.rows.get(&(family, key.to_vec())).copied().unwrap_or(0)
    }
    pub(super) fn group(&self, kind: u8, target: &[u8; 16]) -> u64 {
        self.groups.get(&(kind, *target)).copied().unwrap_or(0)
    }
    pub(super) fn index_epoch(&self) -> u64 {
        self.index_epoch
    }
}
fn check(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
fn equal(a: &[u8], b: &[u8], deadline: Instant) -> Result<bool, Error> {
    if a.len() != b.len() {
        return Ok(false);
    }
    for (left, right) in a.chunks(64 * 1024).zip(b.chunks(64 * 1024)) {
        check(deadline)?;
        if left != right {
            return Ok(false);
        }
    }
    Ok(true)
}
fn increment_row(result: &mut Revisions, family: ContentFamily, key: &[u8]) -> Result<(), Error> {
    let owned = (family, key.to_vec());
    if let Some(current) = result.rows.get_mut(&owned) {
        *current = current.checked_add(1).ok_or(Error::Capacity)?;
    } else {
        let bytes = key.len().checked_add(128).ok_or(Error::Capacity)?;
        result.tracked_bytes = result
            .tracked_bytes
            .checked_add(bytes)
            .ok_or(Error::Capacity)?;
        if result.rows.len() + result.groups.len() >= MAX_TRACKED_KEYS
            || result.tracked_bytes > MAX_TRACKED_BYTES
        {
            return Err(Error::Capacity);
        }
        result.rows.insert(owned, 1);
    }
    Ok(())
}
fn increment_group(result: &mut Revisions, kind: u8, key: [u8; 16]) -> Result<(), Error> {
    if let Some(current) = result.groups.get_mut(&(kind, key)) {
        *current = current.checked_add(1).ok_or(Error::Capacity)?;
    } else {
        result.tracked_bytes = result
            .tracked_bytes
            .checked_add(128)
            .ok_or(Error::Capacity)?;
        if result.rows.len() + result.groups.len() >= MAX_TRACKED_KEYS
            || result.tracked_bytes > MAX_TRACKED_BYTES
        {
            return Err(Error::Capacity);
        }
        result.groups.insert((kind, key), 1);
    }
    Ok(())
}
fn groups(
    image: Option<&CandidateContentImage>,
    kind: u8,
) -> Option<&OrdMap<[u8; 16], Vec<[u8; 16]>>> {
    let index = image?.policy_index.as_ref()?;
    match kind {
        1 => Some(&index.bindings),
        2 => Some(&index.binding_confirmations),
        3 => Some(&index.rule_confirmations),
        _ => None,
    }
}

fn mark_dependent_groups(
    result: &mut Revisions,
    family: ContentFamily,
    key: &[u8],
    value: &[u8],
    indexed: bool,
) -> Result<(), Error> {
    use ContentFamily as F;
    match family {
        F::Bindings | F::BindingConfirmations | F::RuleSetConfirmations if indexed => {
            if value.get(..2) != Some(&[1, family as u8]) {
                return Err(Error::Invalid);
            }
            let target: [u8; 16] = value
                .get(2..18)
                .ok_or(Error::Invalid)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            if target == [0; 16] {
                return Err(Error::Invalid);
            }
            let kind = match family {
                F::Bindings => 1,
                F::BindingConfirmations => 2,
                F::RuleSetConfirmations => 3,
                _ => unreachable!(),
            };
            increment_group(result, kind, target)
        }
        F::RegistryHead | F::Resources | F::ResourceActions => increment_group(result, 6, [1; 16]),
        F::TenantTreeHead | F::Tenants => increment_group(result, 7, [1; 16]),
        F::PublicationAnchors
        | F::PublicationHeads
        | F::PublicationRecords
        | F::PublicationEvents
            if indexed =>
        {
            let scope = if family == F::PublicationAnchors {
                if value.get(..2) != Some(&[1, F::PublicationAnchors as u8]) {
                    return Err(Error::Invalid);
                }
                value.get(2..35).ok_or(Error::Invalid)?
            } else {
                key.get(..33).ok_or(Error::Invalid)?
            };
            let id: [u8; 16] = scope[17..33].try_into().map_err(|_| Error::Invalid)?;
            if id == [0; 16] || scope[..16] == [0; 16] {
                return Err(Error::Invalid);
            }
            let kind = match scope[16] {
                1 => 4,
                2 => 5,
                _ => return Err(Error::Invalid),
            };
            increment_group(result, kind, id)
        }
        _ => Ok(()),
    }
}

pub(super) fn advance(
    previous: &Revisions,
    old: Option<&CandidateContentImage>,
    new: &CandidateContentImage,
    deadline: Instant,
) -> Result<Revisions, Error> {
    check(deadline)?;
    // Clone only bounded metadata; image bytes stay shared and immutable.
    let mut result = Revisions {
        rows: previous.rows.clone(),
        groups: previous.groups.clone(),
        tracked_bytes: previous.tracked_bytes,
        index_epoch: previous.index_epoch,
    };
    let had_index = old.is_some_and(|image| image.policy_index.is_some());
    let has_index = new.policy_index.is_some();
    if had_index != has_index {
        result.index_epoch = result.index_epoch.checked_add(1).ok_or(Error::Capacity)?;
    }
    if let Some(old) = old {
        for (family, entries) in &old.rows {
            let next = new.rows.get(family).ok_or(Error::Invalid)?;
            for (key, before) in entries {
                check(deadline)?;
                let changed = match next.get(key) {
                    Some(after) => !equal(before, after, deadline)?,
                    None => true,
                };
                if changed {
                    increment_row(&mut result, *family, key)?;
                    mark_dependent_groups(&mut result, *family, key, before, had_index)?;
                    if let Some(after) = next.get(key) {
                        mark_dependent_groups(&mut result, *family, key, after, has_index)?;
                    }
                }
            }
        }
    }
    for (family, entries) in &new.rows {
        let old_entries = old.and_then(|image| image.rows.get(family));
        for (key, value) in entries {
            check(deadline)?;
            if old_entries.is_none_or(|entries| !entries.contains_key(key)) {
                increment_row(&mut result, *family, key)?;
                mark_dependent_groups(&mut result, *family, key, value, has_index)?;
            }
        }
    }
    for kind in 1..=3 {
        let before = groups(old, kind);
        let after = groups(Some(new), kind);
        if let Some(before) = before {
            for (key, prior) in before {
                check(deadline)?;
                if after.and_then(|map| map.get(key)) != Some(prior) {
                    increment_group(&mut result, kind, *key)?;
                }
            }
        }
        if let Some(after) = after {
            for key in after.keys() {
                check(deadline)?;
                if before.is_none_or(|map| !map.contains_key(key)) {
                    increment_group(&mut result, kind, *key)?;
                }
            }
        }
    }
    check(deadline)?;
    Ok(result)
}

pub(super) fn changed(
    result: &mut Revisions,
    family: ContentFamily,
    key: &[u8],
    value: &[u8],
) -> Result<(), Error> {
    increment_row(result, family, key)?;
    mark_dependent_groups(result, family, key, value, true)
}
