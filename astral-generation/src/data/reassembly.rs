//! Only incomplete, unacknowledged transfers can expire. Original offsets
//! are part of the authenticated envelope. Each transfer has a fixed byte
//! reservation, a bitmap and a non-extensible local deadline.
use super::{Address, Error, Instance};
use crate::book::PART;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SLOTS: usize = 256;
const LIMIT: usize = 80 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(60);

struct Partial {
    key: Address,
    from: Instance,
    deadline: Instant,
    bytes: Vec<u8>,
    seen: Vec<bool>,
    first_missing: usize,
    reported_gap: bool,
    remaining: usize,
}
#[derive(Default)]
pub(super) struct Pending {
    bytes: usize,
    slots: HashMap<Uuid, Partial>,
    operation: HashMap<crate::Id, Uuid>,
    expiry: BTreeMap<(Instant, Uuid), ()>,
}
impl Pending {
    pub(super) fn remaining(&self, id: Uuid) -> Option<usize> {
        self.slots.get(&id).map(|p| p.remaining)
    }
    /// Report the first hole as soon as a later signed frame arrives.
    /// Never request the untransmitted suffix. Later holes are handled
    /// by the bounded probe rounds. This observation never proves storage.
    pub fn gap(&mut self, id: Uuid, end: usize) -> Option<Vec<u16>> {
        let item = self.slots.get_mut(&id)?;
        let through = end.div_ceil(PART);
        if item.reported_gap || through > item.seen.len() || item.first_missing >= through {
            return None;
        }
        item.reported_gap = true;
        Some(
            (item.first_missing..through)
                .filter(|&part| !item.seen[part])
                .map(|part| part as u16)
                .collect(),
        )
    }
    /// Only the local receiver can rebind an unfinished push (or failed
    /// pull) to a live pull from a proven custodian of this exact OPEN.
    /// Preserve the original reservation, bytes, bitmap and expiry.
    pub fn resume(
        &mut self,
        id: Uuid,
        from: Instance,
        key: Address,
        now: Instant,
    ) -> Result<Vec<u16>, Error> {
        self.collect(now);
        let Some(&old) = self.operation.get(&key.op) else {
            return Ok(Vec::new());
        };
        let prior = self.slots.get(&old).ok_or(Error::Isolated)?;
        if prior.key != key || self.slots.contains_key(&id) {
            return Err(Error::Conflict);
        }
        let mut prior = self.slots.remove(&old).ok_or(Error::Isolated)?;
        self.expiry.remove(&(prior.deadline, old));
        prior.from = from;
        self.expiry.insert((prior.deadline, id), ());
        self.operation.insert(key.op, id);
        self.slots.insert(id, prior);
        self.missing(id, from, key)?.ok_or(Error::Isolated)
    }
    /// A bitmap is a repair hint only, never an acknowledgement. Do not
    /// extend the original deadline by observing a gap.
    pub fn missing(
        &self,
        id: Uuid,
        from: Instance,
        key: Address,
    ) -> Result<Option<Vec<u16>>, Error> {
        let Some(item) = self.slots.get(&id) else {
            return Ok(None);
        };
        if key != item.key || from != item.from {
            return Err(Error::Conflict);
        }
        Ok(Some(
            item.seen
                .iter()
                .enumerate()
                .filter_map(|(i, seen)| (!seen).then_some(i as u16))
                .collect(),
        ))
    }
    pub fn collect(&mut self, now: Instant) {
        while let Some((&(at, id), _)) = self.expiry.first_key_value() {
            if at > now {
                break;
            }
            self.expiry.pop_first();
            if let Some(part) = self.slots.remove(&id) {
                self.operation.remove(&part.key.op);
                self.bytes -= part.bytes.len();
            }
        }
    }
    pub fn accept(
        &mut self,
        id: Uuid,
        from: Instance,
        key: Address,
        offset: u32,
        data: impl AsRef<[u8]>,
        now: Instant,
    ) -> Result<Option<Arc<Vec<u8>>>, Error> {
        let data = data.as_ref();
        let len = key.size as usize;
        let offset = offset as usize;
        if !key.valid()
            || !offset.is_multiple_of(PART)
            || offset >= len
            || data.len() != (len - offset).min(PART)
        {
            return Err(Error::Invalid);
        }
        self.collect(now);
        let slots = self.slots.len();
        let part = match self.slots.entry(id) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                if self.operation.contains_key(&key.op) {
                    return Err(Error::Capacity);
                }
                let (max, limit) = if key.restriction {
                    (SLOTS, LIMIT)
                } else {
                    (SLOTS - 32, LIMIT - 16 * 1024 * 1024)
                };
                if slots >= max || self.bytes.saturating_add(len) > limit {
                    return Err(Error::Capacity);
                }
                // A complete single frame needs no intermediate copy.
                if len <= PART {
                    return Ok(Some(Arc::new(data.to_vec())));
                }
                let deadline = now + TTL;
                self.bytes += len;
                self.operation.insert(key.op, id);
                self.expiry.insert((deadline, id), ());
                e.insert(Partial {
                    key,
                    from,
                    deadline,
                    bytes: vec![0; len],
                    seen: vec![false; len.div_ceil(PART)],
                    first_missing: 0,
                    reported_gap: false,
                    remaining: len,
                })
            }
        };
        if part.key != key || part.from != from {
            return Err(Error::Conflict);
        }
        let received = &mut part.seen[offset / PART];
        let range = &mut part.bytes[offset..offset + data.len()];
        if *received {
            return if range == data {
                Ok(None)
            } else {
                Err(Error::Conflict)
            };
        }
        range.copy_from_slice(data);
        *received = true;
        while part.seen.get(part.first_missing) == Some(&true) {
            part.first_missing += 1;
        }
        part.remaining -= data.len();
        if part.remaining != 0 {
            return Ok(None);
        }
        self.bytes -= len;
        self.operation.remove(&key.op);
        self.expiry.remove(&(part.deadline, id));
        let verified = self.slots.remove(&id).ok_or(Error::Isolated)?;
        Ok(Some(Arc::new(verified.bytes)))
    }
}
