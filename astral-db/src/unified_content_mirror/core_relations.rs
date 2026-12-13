//! Structural cross-family checks on an untrusted candidate image.
//!
//! These checks do not establish origin, all-row completeness, governance,
//! session validity, publication, trusted time or permission to serve.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use super::{CandidateContentImage, ContentFamily};

mod confirmations;
mod policy_identity;
mod policy_identity_read;
mod policy_publication_read;
mod policy_registry;
mod policy_rules;
mod policy_rules_read;
mod policy_session;
mod policy_tenant_read;
mod publication;
mod sessions;

pub use policy_identity::compare_policy_identity;
pub(super) use policy_identity_read::read_policy_identity_candidate;
pub use policy_identity_read::LocalIdentityCandidate;
pub(super) use policy_publication_read::read_publication_head;
pub use policy_registry::compare_policy_registry;
pub(super) use policy_rules::binding as read_policy_binding;
pub use policy_rules::compare_policy_rules;
pub(super) use policy_rules_read::read_rules as read_policy_rules;
pub use policy_session::compare_policy_session;
pub(super) use policy_session::read_policy_session_candidate;
pub(super) use policy_tenant_read::read_tenant_relation;

pub(super) fn publication_checkpoint_time(
    image: &CandidateContentImage,
    scope: astral_types::unified_authorization::PublicationScope,
) -> Result<i64, CoreContentRelationError> {
    publication::checkpoint_time(image, scope)
}

pub(super) fn validate_incremental_publication(
    old: &CandidateContentImage,
    changes: &CandidateContentImage,
    merged: &CandidateContentImage,
    scopes: &[astral_types::unified_authorization::PublicationScope],
    deadline: Instant,
) -> Result<(), CoreContentRelationError> {
    publication::validate_incremental(old, changes, merged, scopes, deadline)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CoreContentRelationError {
    #[error("candidate content is malformed or references missing facts")]
    Inconsistent,
    #[error("candidate content relationship validation exceeded its deadline")]
    Timeout,
}
type Error = CoreContentRelationError;
type Id = [u8; 16];

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], family: ContentFamily) -> Result<Self, Error> {
        if bytes.get(..2) != Some(&[1, family as u8]) {
            return Err(Error::Inconsistent);
        }
        Ok(Self { bytes, position: 2 })
    }
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(size).ok_or(Error::Inconsistent)?;
        let result = self
            .bytes
            .get(self.position..end)
            .ok_or(Error::Inconsistent)?;
        self.position = end;
        Ok(result)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn id(&mut self) -> Result<Id, Error> {
        parse_id(self.take(16)?)
    }
    fn generation(&mut self) -> Result<u64, Error> {
        let value = u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::Inconsistent)?);
        if value == 0 || value == u64::MAX {
            return Err(Error::Inconsistent);
        }
        Ok(value)
    }
    fn field(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Inconsistent)?) as usize;
        if len == 0 || len > max {
            return Err(Error::Inconsistent);
        }
        self.take(len)
    }
    fn optional_time(&mut self) -> Result<Option<i64>, Error> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(i64::from_be_bytes(
                self.take(8)?.try_into().map_err(|_| Error::Inconsistent)?,
            ))),
            _ => Err(Error::Inconsistent),
        }
    }
    fn window(&mut self) -> Result<(), Error> {
        let from = self.optional_time()?;
        let until = self.optional_time()?;
        if matches!((from,until),(Some(from),Some(until)) if from>=until) {
            return Err(Error::Inconsistent);
        }
        Ok(())
    }
    fn removal(&mut self) -> Result<Option<Id>, Error> {
        match self.byte()? {
            0 => Ok(None),
            1 => {
                let at =
                    i64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::Inconsistent)?);
                if at <= 0 {
                    return Err(Error::Inconsistent);
                }
                Ok(Some(self.id()?))
            }
            _ => Err(Error::Inconsistent),
        }
    }
    fn end(&self) -> Result<(), Error> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Inconsistent)
        }
    }
}
fn parse_id(bytes: &[u8]) -> Result<Id, Error> {
    let id: Id = bytes.try_into().map_err(|_| Error::Inconsistent)?;
    if id == [0; 16] {
        return Err(Error::Inconsistent);
    }
    Ok(id)
}
fn tick(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
fn contains(image: &CandidateContentImage, family: ContentFamily, id: &Id) -> bool {
    image.get(family, id).is_some()
}
fn version_key(id: &Id, version: &[u8]) -> Vec<u8> {
    let mut key = id.to_vec();
    key.extend_from_slice(&(version.len() as u32).to_be_bytes());
    key.extend_from_slice(version);
    key
}
fn family(
    image: &CandidateContentImage,
    family: ContentFamily,
) -> Result<&im::OrdMap<Vec<u8>, std::sync::Arc<[u8]>>, Error> {
    image.rows.get(&family).ok_or(Error::Inconsistent)
}

/// Validate selected identity, tenant and grant relationships, including
/// tenant acyclicity and current version references. The bounded deadline is
/// checked throughout; no result proves data was captured from a writer.
pub fn validate_core_content_relations(
    image: &CandidateContentImage,
    deadline: Instant,
) -> Result<(), Error> {
    use ContentFamily as F;
    tick(deadline)?;
    for (key, value) in family(image, F::Users)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::Users)?;
        if !matches!(r.byte()?, 1 | 2) {
            return Err(Error::Inconsistent);
        }
        r.end()?;
    }
    let mut identity_users = BTreeSet::new();
    for (key, value) in family(image, F::IdentityCards)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::IdentityCards)?;
        let user = r.id()?;
        r.generation()?;
        if !matches!(r.byte()?, 1..=3) {
            return Err(Error::Inconsistent);
        }
        r.window()?;
        r.end()?;
        if !contains(image, F::Users, &user) || !identity_users.insert(user) {
            return Err(Error::Inconsistent);
        }
    }
    let mut parents = BTreeMap::<Id, Option<Id>>::new();
    for (key, value) in family(image, F::Tenants)? {
        tick(deadline)?;
        let tenant = parse_id(key)?;
        let mut r = Reader::new(value, F::Tenants)?;
        let parent = match r.byte()? {
            0 => None,
            1 => Some(r.id()?),
            _ => return Err(Error::Inconsistent),
        };
        if !matches!(r.byte()?, 1 | 2) {
            return Err(Error::Inconsistent);
        }
        r.end()?;
        if parent == Some(tenant) {
            return Err(Error::Inconsistent);
        }
        parents.insert(tenant, parent);
    }
    let mut complete = BTreeSet::<Id>::new();
    for start in parents.keys() {
        tick(deadline)?;
        let mut path = Vec::new();
        let mut path_set = BTreeSet::new();
        let mut cursor = Some(*start);
        while let Some(node) = cursor {
            tick(deadline)?;
            if complete.contains(&node) {
                break;
            }
            if !path_set.insert(node) {
                return Err(Error::Inconsistent);
            }
            path.push(node);
            cursor = *parents.get(&node).ok_or(Error::Inconsistent)?;
        }
        complete.extend(path);
    }
    validate_governance_rows(image, image, deadline)?;
    publication::validate(image, image, deadline)?;
    sessions::validate(image, deadline)?;
    tick(deadline)
}

/// Only iterate complete affected groups. Resolve their references against
/// the merged root, including unchanged users, tenants and rule versions.
pub(super) fn validate_governance_rows(
    image: &CandidateContentImage,
    changes: &CandidateContentImage,
    deadline: Instant,
) -> Result<(), Error> {
    use ContentFamily as F;
    for (key, value) in family(changes, F::UserCards)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::UserCards)?;
        let user = r.id()?;
        let tenant = r.id()?;
        if !matches!(r.byte()?, 1..=3) {
            return Err(Error::Inconsistent);
        }
        r.generation()?;
        r.window()?;
        r.end()?;
        if !contains(image, F::Users, &user) || !contains(image, F::Tenants, &tenant) {
            return Err(Error::Inconsistent);
        }
    }
    for (key, value) in family(changes, F::RuleSets)? {
        tick(deadline)?;
        let set = parse_id(key)?;
        let mut r = Reader::new(value, F::RuleSets)?;
        let tenant = r.id()?;
        let version = r.field(255)?;
        if !matches!(r.byte()?, 1 | 2) {
            return Err(Error::Inconsistent);
        }
        r.generation()?;
        r.end()?;
        if !contains(image, F::Tenants, &tenant)
            || image
                .get(F::RuleSetVersions, &version_key(&set, version))
                .is_none()
        {
            return Err(Error::Inconsistent);
        }
    }
    for (key, value) in family(changes, F::RuleSetVersions)? {
        tick(deadline)?;
        let set = parse_id(key.get(..16).ok_or(Error::Inconsistent)?)?;
        let raw = key.get(16..).ok_or(Error::Inconsistent)?;
        let mut r = Reader {
            bytes: raw,
            position: 0,
        };
        r.field(255)?;
        r.end()?;
        if !contains(image, F::RuleSets, &set)
            || value.get(..2) != Some(&[1, F::RuleSetVersions as u8])
        {
            return Err(Error::Inconsistent);
        }
    }
    let mut active = BTreeSet::<(Id, Id)>::new();
    let mut overlays = BTreeSet::<Id>::new();
    for (key, value) in family(changes, F::Bindings)? {
        tick(deadline)?;
        parse_id(key)?;
        let mut r = Reader::new(value, F::Bindings)?;
        let card = r.id()?;
        let set = r.id()?;
        let layer = r.byte()?;
        if !matches!(layer, 1 | 2) {
            return Err(Error::Inconsistent);
        }
        r.window()?;
        if !matches!(r.byte()?, 1 | 2) || !matches!(r.byte()?, 1 | 2) {
            return Err(Error::Inconsistent);
        }
        let removed_by = r.removal()?;
        r.end()?;
        if !contains(image, F::UserCards, &card)
            || !contains(image, F::RuleSets, &set)
            || removed_by.is_some_and(|user| !contains(image, F::Users, &user))
        {
            return Err(Error::Inconsistent);
        }
        if removed_by.is_none()
            && (!active.insert((card, set)) || (layer == 2 && !overlays.insert(card)))
        {
            return Err(Error::Inconsistent);
        }
    }
    confirmations::validate(image, changes, deadline)?;
    tick(deadline)
}

#[cfg(test)]
mod tests;
