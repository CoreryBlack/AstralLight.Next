//! Canonical digest of captured source facts, not provenance or coverage proof.

use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, IdentityCardRecord,
    LifecycleState, OwnerScope, Removal, RuleSetChangeConfirmationRecord, RuleSetState,
    TenantRecord, TenantScope, UserCardRecord, UserCardState, UserRecord, ValidityWindow,
};
use sha2::{Digest, Sha256};

use super::{CardCandidateCapture, RuleSetCandidateCapture};

fn part(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn id(hash: &mut Sha256, value: AuthorizationId) {
    part(hash, value.as_bytes());
}

fn option_id(hash: &mut Sha256, value: Option<AuthorizationId>) {
    match value {
        None => part(hash, &[0]),
        Some(value) => {
            part(hash, &[1]);
            id(hash, value);
        }
    }
}

fn option_i64(hash: &mut Sha256, value: Option<i64>) {
    match value {
        None => part(hash, &[0]),
        Some(value) => {
            part(hash, &[1]);
            part(hash, &value.to_be_bytes());
        }
    }
}

fn window(hash: &mut Sha256, value: Option<ValidityWindow>) {
    match value {
        None => part(hash, &[0]),
        Some(value) => {
            part(hash, &[1]);
            option_i64(hash, value.from);
            option_i64(hash, value.until);
        }
    }
}

fn removal(hash: &mut Sha256, value: Option<Removal>) {
    match value {
        None => part(hash, &[0]),
        Some(value) => {
            part(hash, &[1]);
            part(hash, &value.removed_at.to_be_bytes());
            id(hash, value.removed_by);
        }
    }
}

fn binding(hash: &mut Sha256, value: &BindingRecord) {
    for value in [value.binding_id, value.user_card_id, value.rule_set_id] {
        id(hash, value);
    }
    part(
        hash,
        &[match value.layer {
            BindingLayer::Base => 0,
            BindingLayer::Overlay => 1,
        }],
    );
    window(hash, value.validity);
    part(
        hash,
        &[match value.owner_scope {
            OwnerScope::SelfUser => 0,
            OwnerScope::AllUsers => 1,
        }],
    );
    part(
        hash,
        &[match value.tenant_scope {
            TenantScope::SelfTenant => 0,
            TenantScope::SelfAndDescendants => 1,
        }],
    );
    removal(hash, value.removal);
}

fn binding_confirmation(hash: &mut Sha256, value: &BindingConfirmationRecord) {
    for value in [
        value.confirmation_id,
        value.binding_id,
        value.rule_set_id,
        value.confirmer_user_id,
    ] {
        id(hash, value);
    }
    for value in [
        &value.observed_version,
        &value.scope,
        &value.operation_id,
        &value.confirmed_at,
    ] {
        part(hash, value);
    }
    removal(hash, value.revocation);
}

fn change_confirmation(hash: &mut Sha256, value: &RuleSetChangeConfirmationRecord) {
    for value in [
        value.confirmation_id,
        value.rule_set_id,
        value.confirmer_user_id,
    ] {
        id(hash, value);
    }
    for value in [
        &value.version,
        &value.affected_scope,
        &value.operation_id,
        &value.confirmed_at,
    ] {
        part(hash, value);
    }
    removal(hash, value.revocation);
}

pub(super) fn source_facts_hash(
    capture: &CardCandidateCapture,
    user: &UserRecord,
    identity: &IdentityCardRecord,
    card: &UserCardRecord,
    tenant: &TenantRecord,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/candidate-source-facts/2\0");
    for value in [
        user.user_id,
        identity.identity_card_id,
        identity.user_id,
        tenant.tenant_id,
    ] {
        id(&mut hash, value);
    }
    for state in [user.state, identity.state, tenant.state] {
        part(
            &mut hash,
            &[match state {
                LifecycleState::Active => 1,
                LifecycleState::Disabled => 2,
                LifecycleState::Revoked => 3,
            }],
        );
    }
    window(&mut hash, identity.validity);
    option_id(&mut hash, tenant.parent_tenant_id);
    part(&mut hash, &card_relation_hash(capture, card));

    part(
        &mut hash,
        &(capture.rules.rule_sets.len() as u64).to_be_bytes(),
    );
    for (rule_set_id, source) in &capture.rules.rule_sets {
        part(&mut hash, &shared_rule_set_hash(*rule_set_id, source));
    }
    hash.finalize().into()
}

/// Shared content and its change confirmations are separately committed from
/// card relationships so multiple cards can reference one rule-set artifact.
pub(crate) fn shared_rule_set_hash(
    rule_set_id: AuthorizationId,
    source: &RuleSetCandidateCapture,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/shared-rule-set-facts/1\0");
    id(&mut hash, rule_set_id);
    match &source.rule_set {
        None => part(&mut hash, &[0]),
        Some(rule_set) => {
            part(&mut hash, &[1]);
            id(&mut hash, rule_set.rule_set_id);
            id(&mut hash, rule_set.owner_tenant_id);
            part(&mut hash, &rule_set.current_version);
            part(
                &mut hash,
                &[match rule_set.state {
                    RuleSetState::Active => 0,
                    RuleSetState::Retired => 1,
                }],
            );
        }
    }
    match source.generation {
        None => part(&mut hash, &[0]),
        Some(generation) => {
            part(&mut hash, &[1]);
            part(&mut hash, &generation.get().to_be_bytes());
        }
    }
    match (&source.current_version, &source.metadata) {
        (None, None) => part(&mut hash, &[0]),
        (Some(_), Some(_)) => part(&mut hash, &[2]),
        (None, Some(header)) => {
            part(&mut hash, &[1]);
            id(&mut hash, header.rule_set_id);
            part(&mut hash, &header.version);
            part(&mut hash, &header.timestamp);
            part(&mut hash, &header.hash);
        }
        (Some(version), None) => {
            part(&mut hash, &[1]);
            id(&mut hash, version.rule_set_id);
            part(&mut hash, &version.version);
            part(&mut hash, &version.timestamp);
            part(&mut hash, &version.hash);
            // Hash verification is performed separately before this digest
            // can become a dependency candidate.
        }
    }
    let mut ordered: Vec<_> = source.change_confirmations.iter().collect();
    ordered.sort_unstable_by_key(|value| value.confirmation_id);
    part(&mut hash, &(ordered.len() as u64).to_be_bytes());
    for value in ordered {
        change_confirmation(&mut hash, value);
    }
    hash.finalize().into()
}

/// Relationship digest excludes the shared rule-set version/body; those are
/// independently referenced and checked at request time.
pub(super) fn card_relation_hash(
    capture: &CardCandidateCapture,
    card: &UserCardRecord,
) -> [u8; 32] {
    let mut hash = card_relation_prefix(card);

    let mut bindings: Vec<_> = capture.bindings.iter().collect();
    bindings.sort_unstable_by_key(|value| value.binding_id);
    part(&mut hash, &(bindings.len() as u64).to_be_bytes());
    for value in bindings {
        binding(&mut hash, value);
    }
    part(
        &mut hash,
        &(capture.rules.binding_confirmations.len() as u64).to_be_bytes(),
    );
    for (binding_id, confirmations) in &capture.rules.binding_confirmations {
        id(&mut hash, *binding_id);
        let mut ordered: Vec<_> = confirmations.iter().collect();
        ordered.sort_unstable_by_key(|value| value.confirmation_id);
        part(&mut hash, &(ordered.len() as u64).to_be_bytes());
        for value in ordered {
            binding_confirmation(&mut hash, value);
        }
    }

    hash.finalize().into()
}

fn card_relation_prefix(card: &UserCardRecord) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/card-relations/1\0");
    for value in [card.user_card_id, card.user_id, card.tenant_id] {
        id(&mut hash, value);
    }
    part(
        &mut hash,
        &[match card.state {
            UserCardState::Active => 0,
            UserCardState::Disabled => 1,
            UserCardState::Revoked => 2,
        }],
    );
    window(&mut hash, card.validity);
    hash
}

/// Canonical initial state for a dynamically created card: active, no validity
/// window, bindings or confirmations. It confers no permissions by itself.
pub(crate) fn empty_card_relation_hash(
    user_card_id: AuthorizationId,
    user_id: AuthorizationId,
    tenant_id: AuthorizationId,
) -> [u8; 32] {
    let card = UserCardRecord {
        user_card_id,
        user_id,
        tenant_id,
        state: UserCardState::Active,
        validity: None,
    };
    let mut hash = card_relation_prefix(&card);
    part(&mut hash, &0u64.to_be_bytes());
    part(&mut hash, &0u64.to_be_bytes());
    hash.finalize().into()
}
