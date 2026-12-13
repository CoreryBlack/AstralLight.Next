//! Decode represented rule and confirmation rows from one immutable image.
//! The result is not publication, approval, writer coverage or authorization.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::Instant,
};

use super::super::{policy_index, ContentCollection as C, ContentMirrorError as Error};
use super::{version_key, CandidateContentImage, ContentFamily as F, Reader};
use crate::unified_candidate::{RuleSetCandidateCapture, SourceRulesCapture};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, parse_confirmation_time, AuthorizationId,
    BindingConfirmationRecord, BindingRecord, Removal, RuleSetChangeConfirmationRecord,
    RuleSetRecord, RuleSetState, RuleSetVersionRecord,
};
use sha2::{Digest, Sha256};

type Rows = BTreeSet<(F, Vec<u8>)>;
type Groups = BTreeSet<(C, [u8; 16])>;

pub(in crate::unified_content_mirror) struct RulesRead {
    pub(in crate::unified_content_mirror) rules: SourceRulesCapture,
    pub(in crate::unified_content_mirror) rows: Rows,
    pub(in crate::unified_content_mirror) groups: Groups,
}

struct Budget {
    remaining: usize,
    keys: usize,
    deadline: Instant,
}
impl Budget {
    fn tick(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            Err(Error::Timeout)
        } else {
            Ok(())
        }
    }
    fn bytes(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        self.tick()?;
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or(Error::Capacity)?;
        let value = bytes.to_vec();
        self.tick()?;
        Ok(value)
    }
    fn key(&mut self) -> Result<(), Error> {
        self.keys = self.keys.checked_add(1).ok_or(Error::Capacity)?;
        if self.keys > 16_000 {
            Err(Error::Capacity)
        } else {
            self.tick()
        }
    }
}

fn row(rows: &mut Rows, budget: &mut Budget, family: F, key: Vec<u8>) -> Result<(), Error> {
    if rows.insert((family, key)) {
        budget.key()?;
    }
    Ok(())
}
fn group(groups: &mut Groups, budget: &mut Budget, kind: C, id: [u8; 16]) -> Result<(), Error> {
    if groups.insert((kind, id)) {
        budget.key()?;
    }
    Ok(())
}
fn read_removal(r: &mut Reader<'_>, confirmed: i64) -> Result<Option<Removal>, Error> {
    match r.byte().map_err(|_| Error::Changed)? {
        0 => Ok(None),
        1 => {
            let at = i64::from_be_bytes(
                r.take(8)
                    .map_err(|_| Error::Changed)?
                    .try_into()
                    .map_err(|_| Error::Changed)?,
            );
            let removed_by = AuthorizationId::from_bytes(r.id().map_err(|_| Error::Changed)?);
            if at < confirmed {
                return Err(Error::Changed);
            }
            Ok(Some(Removal {
                removed_at: at,
                removed_by,
            }))
        }
        _ => Err(Error::Changed),
    }
}
fn referenced_user(
    image: &CandidateContentImage,
    rows: &mut Rows,
    budget: &mut Budget,
    id: AuthorizationId,
) -> Result<(), Error> {
    if image.get(F::Users, id.as_bytes()).is_none() {
        return Err(Error::Changed);
    }
    row(rows, budget, F::Users, id.as_bytes().to_vec())
}
fn historical_version(
    image: &CandidateContentImage,
    rows: &mut Rows,
    budget: &mut Budget,
    rule: AuthorizationId,
    version: &[u8],
) -> Result<(), Error> {
    let key = version_key(rule.as_bytes(), version);
    if image.get(F::RuleSetVersions, &key).is_none() {
        return Err(Error::Changed);
    }
    row(rows, budget, F::RuleSetVersions, key)
}

fn binding_confirmation(
    image: &CandidateContentImage,
    binding: &BindingRecord,
    id: &[u8; 16],
    rows: &mut Rows,
    budget: &mut Budget,
) -> Result<BindingConfirmationRecord, Error> {
    budget.tick()?;
    let mut r = Reader::new(
        image
            .get(F::BindingConfirmations, id)
            .ok_or(Error::Changed)?,
        F::BindingConfirmations,
    )
    .map_err(|_| Error::Changed)?;
    if r.id().map_err(|_| Error::Changed)? != *binding.binding_id.as_bytes()
        || r.id().map_err(|_| Error::Changed)? != *binding.rule_set_id.as_bytes()
    {
        return Err(Error::Changed);
    }
    let confirmer = AuthorizationId::from_bytes(r.id().map_err(|_| Error::Changed)?);
    let version = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let scope = budget.bytes(r.field(64 * 1024).map_err(|_| Error::Changed)?)?;
    let operation_id = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let confirmed_at = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let confirmed = parse_confirmation_time(&confirmed_at).ok_or(Error::Changed)?;
    let revocation = read_removal(&mut r, confirmed)?;
    r.end().map_err(|_| Error::Changed)?;
    referenced_user(image, rows, budget, confirmer)?;
    if let Some(revocation) = revocation {
        referenced_user(image, rows, budget, revocation.removed_by)?;
    }
    historical_version(image, rows, budget, binding.rule_set_id, &version)?;
    row(rows, budget, F::BindingConfirmations, id.to_vec())?;
    Ok(BindingConfirmationRecord {
        confirmation_id: AuthorizationId::from_bytes(*id),
        binding_id: binding.binding_id,
        rule_set_id: binding.rule_set_id,
        observed_version: version,
        confirmer_user_id: confirmer,
        scope,
        operation_id,
        confirmed_at,
        revocation,
    })
}

fn rule_confirmation(
    image: &CandidateContentImage,
    rule: AuthorizationId,
    id: &[u8; 16],
    rows: &mut Rows,
    budget: &mut Budget,
) -> Result<RuleSetChangeConfirmationRecord, Error> {
    budget.tick()?;
    let mut r = Reader::new(
        image
            .get(F::RuleSetConfirmations, id)
            .ok_or(Error::Changed)?,
        F::RuleSetConfirmations,
    )
    .map_err(|_| Error::Changed)?;
    if r.id().map_err(|_| Error::Changed)? != *rule.as_bytes() {
        return Err(Error::Changed);
    }
    let confirmer = AuthorizationId::from_bytes(r.id().map_err(|_| Error::Changed)?);
    let version = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let affected_scope = budget.bytes(r.field(64 * 1024).map_err(|_| Error::Changed)?)?;
    let operation_id = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let confirmed_at = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
    let confirmed = parse_confirmation_time(&confirmed_at).ok_or(Error::Changed)?;
    let revocation = read_removal(&mut r, confirmed)?;
    r.end().map_err(|_| Error::Changed)?;
    referenced_user(image, rows, budget, confirmer)?;
    if let Some(revocation) = revocation {
        referenced_user(image, rows, budget, revocation.removed_by)?;
    }
    historical_version(image, rows, budget, rule, &version)?;
    row(rows, budget, F::RuleSetConfirmations, id.to_vec())?;
    Ok(RuleSetChangeConfirmationRecord {
        confirmation_id: AuthorizationId::from_bytes(*id),
        rule_set_id: rule,
        version,
        confirmer_user_id: confirmer,
        affected_scope,
        operation_id,
        confirmed_at,
        revocation,
    })
}

pub(in crate::unified_content_mirror) fn read_rules(
    image: &CandidateContentImage,
    tenant: AuthorizationId,
    bindings: &[BindingRecord],
    max_sets: usize,
    max_bytes: usize,
    deadline: Instant,
) -> Result<RulesRead, Error> {
    if tenant.as_bytes() == &[0; 16]
        || !(1..=64).contains(&max_sets)
        || !(1..=64 * 1024 * 1024).contains(&max_bytes)
    {
        return Err(Error::Invalid);
    }
    let index = image.policy_index.as_ref().ok_or(Error::Changed)?;
    let mut budget = Budget {
        remaining: max_bytes,
        keys: 0,
        deadline,
    };
    let mut rows = Rows::new();
    let mut groups = Groups::new();
    let mut sets = BTreeSet::new();
    let mut binding_confirmations = BTreeMap::new();
    for binding in bindings {
        budget.tick()?;
        if binding.removal.is_some() {
            return Err(Error::Changed);
        }
        sets.insert(binding.rule_set_id);
        if sets.len() > max_sets {
            return Err(Error::Capacity);
        }
        group(
            &mut groups,
            &mut budget,
            C::BindingConfirmations,
            *binding.binding_id.as_bytes(),
        )?;
        let ids = policy_index::binding_confirmation_ids(index, binding.binding_id.as_bytes())
            .ok_or(Error::Capacity)?;
        let mut confirmations = Vec::with_capacity(ids.len());
        for id in ids {
            confirmations.push(binding_confirmation(
                image,
                binding,
                id,
                &mut rows,
                &mut budget,
            )?);
        }
        if binding_confirmations
            .insert(binding.binding_id, confirmations)
            .is_some()
        {
            return Err(Error::Changed);
        }
    }
    let mut rule_sets = BTreeMap::new();
    for id in sets {
        budget.tick()?;
        let mut r = Reader::new(
            image
                .get(F::RuleSets, id.as_bytes())
                .ok_or(Error::Changed)?,
            F::RuleSets,
        )
        .map_err(|_| Error::Changed)?;
        if r.id().map_err(|_| Error::Changed)? != *tenant.as_bytes() {
            return Err(Error::Changed);
        }
        let current_version = budget.bytes(r.field(255).map_err(|_| Error::Changed)?)?;
        let state = match r.byte().map_err(|_| Error::Changed)? {
            1 => RuleSetState::Active,
            2 => RuleSetState::Retired,
            _ => return Err(Error::Changed),
        };
        let generation =
            NonZeroU64::new(r.generation().map_err(|_| Error::Changed)?).ok_or(Error::Changed)?;
        r.end().map_err(|_| Error::Changed)?;
        let key = version_key(id.as_bytes(), &current_version);
        let mut v = Reader::new(
            image.get(F::RuleSetVersions, &key).ok_or(Error::Changed)?,
            F::RuleSetVersions,
        )
        .map_err(|_| Error::Changed)?;
        let content = budget.bytes(v.field(16 * 1024 * 1024).map_err(|_| Error::Changed)?)?;
        let timestamp = budget.bytes(v.field(255).map_err(|_| Error::Changed)?)?;
        let hash_input = budget.bytes(
            v.field(16 * 1024 * 1024 + 1024)
                .map_err(|_| Error::Changed)?,
        )?;
        let hash = budget.bytes(v.field(32).map_err(|_| Error::Changed)?)?;
        v.end().map_err(|_| Error::Changed)?;
        budget.tick()?;
        let canonical = canonical_rule_set_version_bytes(&current_version, &content, &timestamp);
        if hash_input != canonical
            || hash.len() != 32
            || hash.as_slice() != Sha256::digest(&canonical).as_slice()
        {
            return Err(Error::Changed);
        }
        budget.tick()?;
        row(&mut rows, &mut budget, F::RuleSets, id.as_bytes().to_vec())?;
        row(&mut rows, &mut budget, F::RuleSetVersions, key)?;
        group(
            &mut groups,
            &mut budget,
            C::RuleSetConfirmations,
            *id.as_bytes(),
        )?;
        let ids =
            policy_index::rule_confirmation_ids(index, id.as_bytes()).ok_or(Error::Capacity)?;
        let mut confirmations = Vec::with_capacity(ids.len());
        for confirmation in ids {
            confirmations.push(rule_confirmation(
                image,
                id,
                confirmation,
                &mut rows,
                &mut budget,
            )?);
        }
        let version = RuleSetVersionRecord {
            rule_set_id: id,
            version: budget.bytes(&current_version)?,
            content,
            timestamp,
            hash_input,
            hash,
        };
        let set = RuleSetRecord {
            rule_set_id: id,
            owner_tenant_id: tenant,
            current_version,
            state,
        };
        rule_sets.insert(
            id,
            RuleSetCandidateCapture {
                metadata: None,
                rule_set: Some(set),
                generation: Some(generation),
                current_version: Some(version),
                change_confirmations: confirmations,
            },
        );
    }
    budget.tick()?;
    Ok(RulesRead {
        rules: SourceRulesCapture {
            binding_confirmations,
            rule_sets,
        },
        rows,
        groups,
    })
}
