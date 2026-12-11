//! Bounded local tenant paths; source authority is established elsewhere.
use std::{collections::BTreeSet, num::NonZeroU64, time::Instant};

use super::super::ContentMirrorError as Error;
use super::{CandidateContentImage, ContentFamily as F, Reader};
use crate::unified_tenant_tree::{
    observation_from_paths, Edge, UnifiedTenantRelationError, UnifiedTenantRelationObservation,
    MAX_DEPTH,
};
use astral_types::unified_authorization::AuthorizationId;

fn path(
    image: &CandidateContentImage,
    start: AuthorizationId,
    keys: &mut BTreeSet<Vec<u8>>,
    deadline: Instant,
) -> Result<Vec<Edge>, Error> {
    if start.as_bytes() == &[0; 16] {
        return Err(Error::Invalid);
    }
    let mut current = Some(start);
    let mut seen = BTreeSet::new();
    let mut edges = Vec::new();
    while let Some(id) = current {
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        if edges.len() == MAX_DEPTH {
            return Err(Error::Capacity);
        }
        if !seen.insert(id) {
            return Err(Error::Changed);
        }
        let bytes = image.get(F::Tenants, id.as_bytes()).ok_or(Error::Changed)?;
        let mut r = Reader::new(bytes, F::Tenants).map_err(|_| Error::Changed)?;
        let parent = match r.byte().map_err(|_| Error::Changed)? {
            0 => None,
            1 => Some(AuthorizationId::from_bytes(
                r.id().map_err(|_| Error::Changed)?,
            )),
            _ => return Err(Error::Changed),
        };
        if r.byte().map_err(|_| Error::Changed)? != 1 {
            return Err(Error::Changed);
        }
        r.end().map_err(|_| Error::Changed)?;
        keys.insert(id.as_bytes().to_vec());
        edges.push((id, parent));
        current = parent;
    }
    Ok(edges)
}

pub(in crate::unified_content_mirror) fn read_tenant_relation(
    image: &CandidateContentImage,
    actor: AuthorizationId,
    target: AuthorizationId,
    generation: NonZeroU64,
    deadline: Instant,
) -> Result<(UnifiedTenantRelationObservation, BTreeSet<Vec<u8>>), Error> {
    let mut keys = BTreeSet::new();
    let actor_path = path(image, actor, &mut keys, deadline)?;
    let target_path = path(image, target, &mut keys, deadline)?;
    let observed = observation_from_paths(actor, target, generation, &actor_path, &target_path)
        .map_err(|error| match error {
            UnifiedTenantRelationError::BudgetExceeded => Error::Capacity,
            _ => Error::Changed,
        })?;
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    Ok((observed, keys))
}
