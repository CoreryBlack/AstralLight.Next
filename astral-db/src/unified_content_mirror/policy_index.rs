//! Bounded immutable indexes for request-scoped candidate comparisons.
use super::{CandidateContentImage, ContentFamily, ContentMirrorError};
use astral_types::unified_authorization::RegistrySnapshot;
use std::num::NonZeroU64;
use std::{sync::Arc, time::Instant};

type Id = [u8; 16];
type Index = im::OrdMap<Id, Vec<Id>>;
const MAX_BINDINGS_PER_CARD: usize = 4096;
const MAX_CONFIRMATIONS_PER_TARGET: usize = 64;
const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;

/// At most one sentinel beyond each per-target limit is kept. A request for
/// an overflowing target must fail rather than use a truncated collection.
#[derive(Clone)]
pub(super) struct PolicyIndex {
    pub(super) bytes: usize,
    pub(super) bindings: Index,
    pub(super) binding_confirmations: Index,
    pub(super) rule_confirmations: Index,
    pub(super) registry: Option<Arc<RegistrySnapshot>>,
    pub(super) tenant_tree_generation: Option<NonZeroU64>,
}

fn insert(
    index: &mut Index,
    target: Id,
    row: Id,
    cap: usize,
    bytes: &mut usize,
    limit: usize,
) -> Result<(), ContentMirrorError> {
    use im::ordmap::Entry;
    match index.entry(target) {
        Entry::Vacant(entry) => {
            *bytes = bytes.checked_add(128).ok_or(ContentMirrorError::Capacity)?;
            if *bytes > limit {
                return Err(ContentMirrorError::Capacity);
            }
            entry.insert(vec![row]);
        }
        Entry::Occupied(mut entry) => {
            if entry.get().len() <= cap {
                *bytes = bytes.checked_add(32).ok_or(ContentMirrorError::Capacity)?;
                if *bytes > limit {
                    return Err(ContentMirrorError::Capacity);
                }
                entry.get_mut().push(row);
            }
        }
    }
    Ok(())
}

fn index_family(
    image: &CandidateContentImage,
    family: ContentFamily,
    cap: usize,
    out: &mut Index,
    bytes: &mut usize,
    limit: usize,
    deadline: Instant,
) -> Result<(), ContentMirrorError> {
    let rows = image.rows.get(&family).ok_or(ContentMirrorError::Invalid)?;
    for (key, value) in rows {
        if Instant::now() >= deadline {
            return Err(ContentMirrorError::Timeout);
        }
        let row: Id = key
            .as_slice()
            .try_into()
            .map_err(|_| ContentMirrorError::Invalid)?;
        if row == [0; 16] || value.get(..2) != Some(&[1, family as u8]) {
            return Err(ContentMirrorError::Invalid);
        }
        let target: Id = value
            .get(2..18)
            .ok_or(ContentMirrorError::Invalid)?
            .try_into()
            .map_err(|_| ContentMirrorError::Invalid)?;
        if target == [0; 16] {
            return Err(ContentMirrorError::Invalid);
        }
        insert(out, target, row, cap, bytes, limit)?;
    }
    Ok(())
}

pub(super) fn build(
    image: &CandidateContentImage,
    max_bytes: usize,
    deadline: Instant,
) -> Result<PolicyIndex, ContentMirrorError> {
    let limit = max_bytes.min(MAX_INDEX_BYTES);
    let mut bytes = 0;
    let mut index = PolicyIndex {
        bytes: 0,
        bindings: Index::new(),
        binding_confirmations: Index::new(),
        rule_confirmations: Index::new(),
        registry: None,
        tenant_tree_generation: None,
    };
    index_family(
        image,
        ContentFamily::Bindings,
        MAX_BINDINGS_PER_CARD,
        &mut index.bindings,
        &mut bytes,
        limit,
        deadline,
    )?;
    index_family(
        image,
        ContentFamily::BindingConfirmations,
        MAX_CONFIRMATIONS_PER_TARGET,
        &mut index.binding_confirmations,
        &mut bytes,
        limit,
        deadline,
    )?;
    index_family(
        image,
        ContentFamily::RuleSetConfirmations,
        MAX_CONFIRMATIONS_PER_TARGET,
        &mut index.rule_confirmations,
        &mut bytes,
        limit,
        deadline,
    )?;
    let (registry, tenant_tree) =
        super::policy_registry::build(image, &mut bytes, limit, deadline)?;
    index.registry = Some(Arc::new(registry));
    index.tenant_tree_generation = Some(tenant_tree);
    index.bytes = bytes;
    Ok(index)
}

pub(super) fn binding_ids<'a>(index: &'a PolicyIndex, target: &Id) -> Option<&'a [Id]> {
    let values = index.bindings.get(target).map_or(&[][..], Vec::as_slice);
    (values.len() <= MAX_BINDINGS_PER_CARD).then_some(values)
}
pub(super) fn binding_confirmation_ids<'a>(
    index: &'a PolicyIndex,
    target: &Id,
) -> Option<&'a [Id]> {
    let values = index
        .binding_confirmations
        .get(target)
        .map_or(&[][..], Vec::as_slice);
    (values.len() <= MAX_CONFIRMATIONS_PER_TARGET).then_some(values)
}
pub(super) fn rule_confirmation_ids<'a>(index: &'a PolicyIndex, target: &Id) -> Option<&'a [Id]> {
    let values = index
        .rule_confirmations
        .get(target)
        .map_or(&[][..], Vec::as_slice);
    (values.len() <= MAX_CONFIRMATIONS_PER_TARGET).then_some(values)
}

/// A governance removal keeps its original row and target. Only new ids
/// change index membership. Keep the same canonical order as a cold build.
impl PolicyIndex {
    pub(super) fn add(
        &mut self,
        family: ContentFamily,
        key: &[u8],
        value: &[u8],
        limit: usize,
    ) -> Result<(), ContentMirrorError> {
        use ContentFamily as F;
        let (index, cap) = match family {
            F::Bindings => (&mut self.bindings, MAX_BINDINGS_PER_CARD),
            F::BindingConfirmations => (
                &mut self.binding_confirmations,
                MAX_CONFIRMATIONS_PER_TARGET,
            ),
            F::RuleSetConfirmations => (&mut self.rule_confirmations, MAX_CONFIRMATIONS_PER_TARGET),
            _ => return Ok(()),
        };
        let row: Id = key.try_into().map_err(|_| ContentMirrorError::Invalid)?;
        let target: Id = value
            .get(2..18)
            .ok_or(ContentMirrorError::Invalid)?
            .try_into()
            .map_err(|_| ContentMirrorError::Invalid)?;
        insert(
            index,
            target,
            row,
            cap,
            &mut self.bytes,
            limit.min(MAX_INDEX_BYTES),
        )?;
        let entries = index.get_mut(&target).ok_or(ContentMirrorError::Invalid)?;
        if entries.len() > cap {
            return Err(ContentMirrorError::Capacity);
        }
        entries.sort_unstable();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_is_scoped_and_never_returns_a_truncated_confirmation_set() {
        let mut index = PolicyIndex {
            bytes: 0,
            bindings: Index::new(),
            binding_confirmations: Index::new(),
            rule_confirmations: Index::new(),
            registry: None,
            tenant_tree_generation: None,
        };
        let mut bytes = 0;
        let noisy = [1; 16];
        let other = [2; 16];
        for i in 0..(MAX_CONFIRMATIONS_PER_TARGET + 5) {
            let mut id = [3; 16];
            id[0] = i as u8;
            insert(
                &mut index.binding_confirmations,
                noisy,
                id,
                MAX_CONFIRMATIONS_PER_TARGET,
                &mut bytes,
                MAX_INDEX_BYTES,
            )
            .unwrap();
        }
        insert(
            &mut index.binding_confirmations,
            other,
            [4; 16],
            MAX_CONFIRMATIONS_PER_TARGET,
            &mut bytes,
            MAX_INDEX_BYTES,
        )
        .unwrap();
        assert!(binding_confirmation_ids(&index, &noisy).is_none());
        assert_eq!(
            binding_confirmation_ids(&index, &other).unwrap(),
            &[[4; 16]]
        );
    }
}
