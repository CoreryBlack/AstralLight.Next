//! Rebuild the registry once per immutable image, with bounded total work.
use super::{CandidateContentImage, ContentFamily as F, ContentMirrorError as Error};
use astral_types::unified_authorization::{RegistrationState, RegistryEntry, RegistrySnapshot};
use std::{collections::BTreeMap, num::NonZeroU64, time::Instant};

fn head(image: &CandidateContentImage, family: F) -> Result<NonZeroU64, Error> {
    let rows = image.rows.get(&family).ok_or(Error::Invalid)?;
    if rows.len() != 1 {
        return Err(Error::Invalid);
    }
    let value = rows.get(&[1][..]).ok_or(Error::Invalid)?;
    if value.len() != 10 || value[..2] != [1, family as u8] {
        return Err(Error::Invalid);
    }
    let generation = u64::from_be_bytes(value[2..].try_into().map_err(|_| Error::Invalid)?);
    if generation == u64::MAX {
        return Err(Error::Invalid);
    }
    NonZeroU64::new(generation).ok_or(Error::Invalid)
}
fn field<'a>(bytes: &'a [u8], pos: &mut usize, max: usize) -> Result<&'a str, Error> {
    let end = pos.checked_add(4).ok_or(Error::Invalid)?;
    let len = u32::from_be_bytes(
        bytes
            .get(*pos..end)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ) as usize;
    if len == 0 || len > max {
        return Err(Error::Invalid);
    }
    let next = end.checked_add(len).ok_or(Error::Invalid)?;
    let value = std::str::from_utf8(bytes.get(end..next).ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    *pos = next;
    Ok(value)
}
fn charge(bytes: &mut usize, amount: usize, limit: usize) -> Result<(), Error> {
    *bytes = bytes.checked_add(amount).ok_or(Error::Capacity)?;
    if *bytes > limit {
        Err(Error::Capacity)
    } else {
        Ok(())
    }
}

pub(super) fn build(
    image: &CandidateContentImage,
    bytes: &mut usize,
    limit: usize,
    deadline: Instant,
) -> Result<(RegistrySnapshot, NonZeroU64), Error> {
    let generation = head(image, F::RegistryHead)?;
    let tenant_tree = head(image, F::TenantTreeHead)?;
    let mut entries = BTreeMap::<String, RegistryEntry>::new();
    let resources = image.rows.get(&F::Resources).ok_or(Error::Invalid)?;
    if resources.len() > 4096 {
        return Err(Error::Capacity);
    }
    for (key, value) in resources {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let name = std::str::from_utf8(key).map_err(|_| Error::Invalid)?;
        let state = match value.as_ref() {
            [1, tag, 1] if *tag == F::Resources as u8 => RegistrationState::Active,
            [1, tag, 2] if *tag == F::Resources as u8 => RegistrationState::RetireRequested,
            [1, tag, 3] if *tag == F::Resources as u8 => RegistrationState::Retired,
            _ => return Err(Error::Invalid),
        };
        charge(
            bytes,
            256usize
                .checked_add(name.len() * 2)
                .ok_or(Error::Capacity)?,
            limit,
        )?;
        if entries
            .insert(
                name.to_owned(),
                RegistryEntry {
                    resource: name.to_owned(),
                    actions: Vec::new(),
                    state,
                },
            )
            .is_some()
        {
            return Err(Error::Invalid);
        }
    }
    let actions = image.rows.get(&F::ResourceActions).ok_or(Error::Invalid)?;
    if actions.len() > 32768 {
        return Err(Error::Capacity);
    }
    for (key, value) in actions {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        if value.as_ref() != [1, F::ResourceActions as u8] {
            return Err(Error::Invalid);
        }
        let mut pos = 0;
        let resource = field(key, &mut pos, 128)?;
        let action = field(key, &mut pos, 64)?;
        if pos != key.len() {
            return Err(Error::Invalid);
        }
        let entry = entries.get_mut(resource).ok_or(Error::Invalid)?;
        if entry.actions.len() >= 64 {
            return Err(Error::Capacity);
        }
        charge(
            bytes,
            64usize.checked_add(action.len()).ok_or(Error::Capacity)?,
            limit,
        )?;
        entry.actions.push(action.to_owned());
    }
    let registry =
        RegistrySnapshot::new(generation, entries.into_values()).map_err(|_| Error::Invalid)?;
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    Ok((registry, tenant_tree))
}
