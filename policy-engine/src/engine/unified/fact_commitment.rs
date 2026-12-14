//! Exact immutable rule-input commitment for a unified authority observation.

use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, LifecycleState,
    OwnerScope, Removal, RuleSetChangeConfirmationRecord, RuleSetState, TenantScope, UserCardState,
    ValidityWindow,
};
use sha2::{Digest, Sha256};

use super::{UnifiedLoadedRow, UnifiedPolicyEvidence};

fn field(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

fn id(hash: &mut Sha256, value: AuthorizationId) {
    field(hash, value.as_bytes());
}

fn optional_id(hash: &mut Sha256, value: Option<AuthorizationId>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            id(hash, value);
        }
    }
}

fn optional_time(hash: &mut Sha256, value: Option<i64>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            field(hash, &value.to_be_bytes());
        }
    }
}

fn window(hash: &mut Sha256, value: Option<ValidityWindow>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            optional_time(hash, value.from);
            optional_time(hash, value.until);
        }
    }
}

fn removal(hash: &mut Sha256, value: Option<Removal>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            field(hash, &value.removed_at.to_be_bytes());
            id(hash, value.removed_by);
        }
    }
}

fn binding(hash: &mut Sha256, value: &BindingRecord) {
    for value in [value.binding_id, value.user_card_id, value.rule_set_id] {
        id(hash, value);
    }
    field(
        hash,
        &[match value.layer {
            BindingLayer::Base => 1,
            BindingLayer::Overlay => 2,
        }],
    );
    window(hash, value.validity);
    field(
        hash,
        &[match value.owner_scope {
            OwnerScope::SelfUser => 1,
            OwnerScope::AllUsers => 2,
        }],
    );
    field(
        hash,
        &[match value.tenant_scope {
            TenantScope::SelfTenant => 1,
            TenantScope::SelfAndDescendants => 2,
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
        field(hash, value);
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
        field(hash, value);
    }
    removal(hash, value.revocation);
}

pub(super) fn hash(evidence: &UnifiedPolicyEvidence) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/policy-facts/2\0");
    for value in [
        evidence.user.user_id,
        evidence.identity_card.identity_card_id,
        evidence.identity_card.user_id,
        evidence.user_card.user_card_id,
        evidence.user_card.user_id,
        evidence.user_card.tenant_id,
        evidence.tenant.tenant_id,
    ] {
        id(&mut hash, value);
    }
    for state in [
        evidence.user.state,
        evidence.identity_card.state,
        evidence.tenant.state,
    ] {
        field(
            &mut hash,
            &[match state {
                LifecycleState::Active => 1,
                LifecycleState::Disabled => 2,
                LifecycleState::Revoked => 3,
            }],
        );
    }
    window(&mut hash, evidence.identity_card.validity);
    field(
        &mut hash,
        &[match evidence.user_card.state {
            UserCardState::Active => 1,
            UserCardState::Disabled => 2,
            UserCardState::Revoked => 3,
        }],
    );
    window(&mut hash, evidence.user_card.validity);
    optional_id(&mut hash, evidence.tenant.parent_tenant_id);
    field(
        &mut hash,
        &evidence.registry.generation().get().to_be_bytes(),
    );
    field(&mut hash, evidence.registry.content_hash());
    field(&mut hash, &(evidence.bindings.len() as u64).to_be_bytes());
    for row in &evidence.bindings {
        let UnifiedLoadedRow::Loaded(row) = row else {
            field(&mut hash, &[0]);
            continue;
        };
        field(&mut hash, &[1]);
        binding(&mut hash, &row.binding);
        match &row.rule_set {
            None => field(&mut hash, &[0]),
            Some(rule_set) => {
                field(&mut hash, &[1]);
                id(&mut hash, rule_set.rule_set_id);
                id(&mut hash, rule_set.owner_tenant_id);
                field(&mut hash, &rule_set.current_version);
                field(
                    &mut hash,
                    &[match rule_set.state {
                        RuleSetState::Active => 1,
                        RuleSetState::Retired => 2,
                    }],
                );
            }
        }
        optional_id(&mut hash, row.version_rule_set_id);
        // The signature commits the same triple for full and indexed reads.
        // A header alone cannot supply rules or a prior decision.
        match (&row.version, &row.metadata) {
            (None, None) => field(&mut hash, &[0]),
            (Some(_), Some(_)) => field(&mut hash, &[2]),
            (None, Some(header)) => {
                field(&mut hash, &[1]);
                field(&mut hash, &header.version);
                field(&mut hash, &header.timestamp);
                field(&mut hash, &header.hash);
            }
            (Some(version), None) => {
                field(&mut hash, &[1]);
                field(&mut hash, version.version());
                field(&mut hash, version.timestamp());
                field(&mut hash, version.hash());
            }
        }
        match &row.binding_confirmations {
            None => field(&mut hash, &[0]),
            Some(confirmations) => {
                field(&mut hash, &[1]);
                field(&mut hash, &(confirmations.len() as u64).to_be_bytes());
                for value in confirmations {
                    binding_confirmation(&mut hash, value);
                }
            }
        }
        match &row.change_confirmations {
            None => field(&mut hash, &[0]),
            Some(confirmations) => {
                field(&mut hash, &[1]);
                field(&mut hash, &(confirmations.len() as u64).to_be_bytes());
                for value in confirmations {
                    change_confirmation(&mut hash, value);
                }
            }
        }
    }
    hash.finalize().into()
}
