//! Compare request-scoped policy rows against a bounded indexed local image.
//! Matching is only a deny-only consistency check, never authorization proof.

use super::super::policy_index;
use super::{version_key, CandidateContentImage, ContentFamily as F, Error, Reader};
use crate::unified_candidate::CardCandidateCapture;
use astral_types::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, OwnerScope, Removal,
    RuleSetChangeConfirmationRecord, RuleSetState, TenantScope,
};
use std::{collections::BTreeSet, time::Instant};

fn tick(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
fn bytes_equal(a: &[u8], b: &[u8], deadline: Instant) -> Result<(), Error> {
    if a.len() != b.len() {
        return Err(Error::Inconsistent);
    }
    for (left, right) in a.chunks(64 * 1024).zip(b.chunks(64 * 1024)) {
        tick(deadline)?;
        if left != right {
            return Err(Error::Inconsistent);
        }
    }
    tick(deadline)
}
fn removal(reader: &mut Reader<'_>) -> Result<Option<Removal>, Error> {
    match reader.byte()? {
        0 => Ok(None),
        1 => {
            let at = i64::from_be_bytes(
                reader
                    .take(8)?
                    .try_into()
                    .map_err(|_| Error::Inconsistent)?,
            );
            let by = astral_types::unified_authorization::AuthorizationId::from_bytes(reader.id()?);
            let value = Removal {
                removed_at: at,
                removed_by: by,
            };
            if !value.is_valid() {
                return Err(Error::Inconsistent);
            }
            Ok(Some(value))
        }
        _ => Err(Error::Inconsistent),
    }
}
pub(in crate::unified_content_mirror) fn binding(
    image: &CandidateContentImage,
    id: &[u8; 16],
    deadline: Instant,
) -> Result<BindingRecord, Error> {
    use astral_types::unified_authorization::AuthorizationId;
    tick(deadline)?;
    let mut r = Reader::new(
        image.get(F::Bindings, id).ok_or(Error::Inconsistent)?,
        F::Bindings,
    )?;
    let card = AuthorizationId::from_bytes(r.id()?);
    let rule = AuthorizationId::from_bytes(r.id()?);
    let layer = match r.byte()? {
        1 => BindingLayer::Base,
        2 => BindingLayer::Overlay,
        _ => return Err(Error::Inconsistent),
    };
    let from = r.optional_time()?;
    let until = r.optional_time()?;
    let validity = astral_types::unified_authorization::ValidityWindow::normalize_optional(Some(
        astral_types::unified_authorization::ValidityWindow { from, until },
    ));
    if validity.is_some_and(|v| !v.is_valid()) {
        return Err(Error::Inconsistent);
    }
    let owner_scope = match r.byte()? {
        1 => OwnerScope::SelfUser,
        2 => OwnerScope::AllUsers,
        _ => return Err(Error::Inconsistent),
    };
    let tenant_scope = match r.byte()? {
        1 => TenantScope::SelfTenant,
        2 => TenantScope::SelfAndDescendants,
        _ => return Err(Error::Inconsistent),
    };
    let removal = removal(&mut r)?;
    r.end()?;
    Ok(BindingRecord {
        binding_id: AuthorizationId::from_bytes(*id),
        user_card_id: card,
        rule_set_id: rule,
        layer,
        validity,
        owner_scope,
        tenant_scope,
        removal,
    })
}

fn binding_confirmation(
    image: &CandidateContentImage,
    expected: &BindingConfirmationRecord,
    deadline: Instant,
) -> Result<(), Error> {
    tick(deadline)?;
    let mut r = Reader::new(
        image
            .get(F::BindingConfirmations, expected.confirmation_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::BindingConfirmations,
    )?;
    if r.id()? != *expected.binding_id.as_bytes()
        || r.id()? != *expected.rule_set_id.as_bytes()
        || r.id()? != *expected.confirmer_user_id.as_bytes()
    {
        return Err(Error::Inconsistent);
    }
    bytes_equal(r.field(255)?, &expected.observed_version, deadline)?;
    bytes_equal(r.field(64 * 1024)?, &expected.scope, deadline)?;
    bytes_equal(r.field(255)?, &expected.operation_id, deadline)?;
    bytes_equal(r.field(255)?, &expected.confirmed_at, deadline)?;
    if removal(&mut r)? != expected.revocation {
        return Err(Error::Inconsistent);
    }
    r.end()
}
fn rule_confirmation(
    image: &CandidateContentImage,
    expected: &RuleSetChangeConfirmationRecord,
    deadline: Instant,
) -> Result<(), Error> {
    tick(deadline)?;
    let mut r = Reader::new(
        image
            .get(F::RuleSetConfirmations, expected.confirmation_id.as_bytes())
            .ok_or(Error::Inconsistent)?,
        F::RuleSetConfirmations,
    )?;
    if r.id()? != *expected.rule_set_id.as_bytes()
        || r.id()? != *expected.confirmer_user_id.as_bytes()
    {
        return Err(Error::Inconsistent);
    }
    bytes_equal(r.field(255)?, &expected.version, deadline)?;
    bytes_equal(r.field(64 * 1024)?, &expected.affected_scope, deadline)?;
    bytes_equal(r.field(255)?, &expected.operation_id, deadline)?;
    bytes_equal(r.field(255)?, &expected.confirmed_at, deadline)?;
    if removal(&mut r)? != expected.revocation {
        return Err(Error::Inconsistent);
    }
    r.end()
}

/// Verify exact applicable binding and confirmation sets and current rule
/// versions without scanning other cards. Missing/oversized indexes fail closed.
pub fn compare_policy_rules(
    image: &CandidateContentImage,
    source: &CardCandidateCapture,
    deadline: Instant,
) -> Result<(), Error> {
    tick(deadline)?;
    if source.observed_at <= 0 {
        return Err(Error::Inconsistent);
    }
    let index = image.policy_index.as_ref().ok_or(Error::Inconsistent)?;
    let card = *source.requested.user_card_id.as_bytes();
    let ids = policy_index::binding_ids(index, &card).ok_or(Error::Inconsistent)?;
    let mut actual = Vec::new();
    for id in ids {
        let candidate = binding(image, id, deadline)?;
        if candidate.user_card_id != source.requested.user_card_id {
            return Err(Error::Inconsistent);
        }
        match candidate.removal {
            None => actual.push(candidate),
            Some(value) if value.is_effective_at(source.observed_at) => {}
            Some(_) => return Err(Error::Inconsistent),
        }
    }
    if actual != source.bindings {
        return Err(Error::Inconsistent);
    }
    let mut sets = BTreeSet::new();
    for binding in &source.bindings {
        tick(deadline)?;
        sets.insert(binding.rule_set_id);
        let expected = source
            .rules
            .binding_confirmations
            .get(&binding.binding_id)
            .ok_or(Error::Inconsistent)?;
        let ids = policy_index::binding_confirmation_ids(index, binding.binding_id.as_bytes())
            .ok_or(Error::Inconsistent)?;
        if ids.len() != expected.len() {
            return Err(Error::Inconsistent);
        }
        for (id, record) in ids.iter().zip(expected) {
            if id != record.confirmation_id.as_bytes() || record.binding_id != binding.binding_id {
                return Err(Error::Inconsistent);
            }
            binding_confirmation(image, record, deadline)?;
        }
    }
    if source.rules.binding_confirmations.len() != source.bindings.len()
        || source.rules.rule_sets.len() != sets.len()
    {
        return Err(Error::Inconsistent);
    }
    for id in sets {
        tick(deadline)?;
        let captured = source.rules.rule_sets.get(&id).ok_or(Error::Inconsistent)?;
        let set = captured.rule_set.as_ref().ok_or(Error::Inconsistent)?;
        let generation = captured.generation.ok_or(Error::Inconsistent)?;
        let version = captured
            .current_version
            .as_ref()
            .ok_or(Error::Inconsistent)?;
        if set.rule_set_id != id
            || set.owner_tenant_id != source.requested.tenant_id
            || version.rule_set_id != id
            || version.version != set.current_version
        {
            return Err(Error::Inconsistent);
        }
        let mut r = Reader::new(
            image
                .get(F::RuleSets, id.as_bytes())
                .ok_or(Error::Inconsistent)?,
            F::RuleSets,
        )?;
        if r.id()? != *set.owner_tenant_id.as_bytes() {
            return Err(Error::Inconsistent);
        }
        bytes_equal(r.field(255)?, &set.current_version, deadline)?;
        let tag = match set.state {
            RuleSetState::Active => 1,
            RuleSetState::Retired => 2,
        };
        if r.byte()? != tag || r.generation()? != generation.get() {
            return Err(Error::Inconsistent);
        }
        r.end()?;
        let key = version_key(id.as_bytes(), &set.current_version);
        let mut r = Reader::new(
            image
                .get(F::RuleSetVersions, &key)
                .ok_or(Error::Inconsistent)?,
            F::RuleSetVersions,
        )?;
        bytes_equal(r.field(16 * 1024 * 1024)?, &version.content, deadline)?;
        bytes_equal(r.field(255)?, &version.timestamp, deadline)?;
        bytes_equal(
            r.field(16 * 1024 * 1024 + 1024)?,
            &version.hash_input,
            deadline,
        )?;
        bytes_equal(r.field(32)?, &version.hash, deadline)?;
        r.end()?;
        let ids =
            policy_index::rule_confirmation_ids(index, id.as_bytes()).ok_or(Error::Inconsistent)?;
        if ids.len() != captured.change_confirmations.len() {
            return Err(Error::Inconsistent);
        }
        for (confirmation_id, record) in ids.iter().zip(&captured.change_confirmations) {
            if confirmation_id != record.confirmation_id.as_bytes() || record.rule_set_id != id {
                return Err(Error::Inconsistent);
            }
            rule_confirmation(image, record, deadline)?;
        }
    }
    tick(deadline)
}
