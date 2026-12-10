//! Construct a reviewable initial state and its exact publication anchors.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use astral_common::password_hash::bounded_argon2id_password_hash;
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, AuthorizationId,
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, IdentityCardRecord,
    LifecycleState, OwnerScope, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
    RegistrationState, RegistryEntry, RegistryLookup, RegistrySnapshot,
    RuleSetChangeConfirmationRecord, RuleSetContent, RuleSetRecord, RuleSetState,
    RuleSetVersionRecord, TenantRecord, TenantScope, UserCardRecord, UserCardState, UserRecord,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    unified_candidate::{
        CandidateSourceGenerations, CaptureCoverage, CardCandidateCapture, RuleSetCandidateCapture,
        SourceRulesCapture,
    },
    UnifiedDatabaseAuthority,
};

use super::{
    UnifiedInitialError as Error, UnifiedInitialResource, UnifiedInitialSpec, MAX_ACTIONS,
    MAX_INPUT_BYTES, MAX_RESOURCES, SCHEMA_SQL,
};

/// The private spec includes a password verifier; the preview never does.
pub struct UnifiedInitialPlan {
    pub(super) authority: UnifiedDatabaseAuthority,
    pub(super) spec: UnifiedInitialSpec,
    pub(super) digest: [u8; 32],
    pub(super) schema_hash: [u8; 32],
    pub(super) registry_hash: [u8; 32],
    pub(super) card_anchor: PublicationBootstrapAnchor,
    pub(super) rule_anchor: PublicationBootstrapAnchor,
}

#[derive(Serialize)]
pub struct UnifiedInitialManifest {
    database_server_id: AuthorizationId,
    database_name: String,
    registry_generation: u64,
    registry_hash: String,
    anchors: Vec<ManifestAnchor>,
}

#[derive(Serialize)]
struct ManifestAnchor {
    kind: &'static str,
    tenant_id: AuthorizationId,
    aggregate_id: AuthorizationId,
    bootstrap_id: AuthorizationId,
    artifact_hash: String,
    approval_digest: String,
    evidence_reference: String,
    created_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedInitialPreview {
    operation_id: AuthorizationId,
    admin_user_id: AuthorizationId,
    admin_identity_card_id: AuthorizationId,
    admin_user_card_id: AuthorizationId,
    tenant_id: AuthorizationId,
    confirmer_user_id: AuthorizationId,
    confirmer_identity_card_id: AuthorizationId,
    credential_id: AuthorizationId,
    login_name: String,
    rule_set_id: AuthorizationId,
    binding_id: AuthorizationId,
    binding_confirmation_id: AuthorizationId,
    change_confirmation_id: AuthorizationId,
    rule_version: String,
    rules: serde_json::Value,
    binding_owner_scope: OwnerScope,
    binding_tenant_scope: TenantScope,
    confirmed_at: i64,
    evidence_reference: String,
    resources: Vec<UnifiedInitialResource>,
    schema_sha256: String,
    plan_sha256: String,
    manifest: UnifiedInitialManifest,
}

fn part(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

pub(super) fn binding_scope(spec: &UnifiedInitialSpec) -> Vec<u8> {
    format!("initial:{}:{}", spec.tenant_id, spec.admin_user_card_id).into_bytes()
}

pub(super) fn change_scope(spec: &UnifiedInitialSpec) -> Vec<u8> {
    format!("initial:{}:{}", spec.tenant_id, spec.rule_set_id).into_bytes()
}

fn anchor_id(operation: AuthorizationId, kind: &[u8]) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-initialization/anchor-id/1\0");
    hash.update(operation.as_bytes());
    part(&mut hash, kind);
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    AuthorizationId::from_bytes(bytes)
}

fn manifest_anchor(anchor: &PublicationBootstrapAnchor) -> ManifestAnchor {
    let scope = anchor.scope();
    ManifestAnchor {
        kind: match scope.kind {
            PublicationScopeKind::CardBindings => "card_bindings",
            PublicationScopeKind::SharedRuleSet => "shared_rule_set",
        },
        tenant_id: scope.tenant_id,
        aggregate_id: scope.aggregate_id,
        bootstrap_id: anchor.bootstrap_id(),
        artifact_hash: hex::encode(anchor.boundary().artifact_hash),
        approval_digest: hex::encode(anchor.approval_digest()),
        evidence_reference: String::from_utf8(anchor.evidence_reference().to_vec())
            .expect("validated UTF-8 evidence reference"),
        created_at: anchor.created_at(),
    }
}

impl UnifiedInitialPlan {
    /// Build from explicit administrator facts. A digest, reference or preview
    /// does not prove external approval or grant authority to run the plan.
    pub fn prepare(
        authority: UnifiedDatabaseAuthority,
        mut spec: UnifiedInitialSpec,
    ) -> Result<Self, Error> {
        let ids = [
            spec.operation_id,
            spec.admin_user_id,
            spec.admin_identity_card_id,
            spec.admin_user_card_id,
            spec.tenant_id,
            spec.confirmer_user_id,
            spec.confirmer_identity_card_id,
            spec.credential_id,
            spec.rule_set_id,
            spec.binding_id,
            spec.binding_confirmation_id,
            spec.change_confirmation_id,
        ];
        if ids.iter().any(|id| id.as_bytes() == &[0; 16])
            || ids.iter().copied().collect::<BTreeSet<_>>().len() != ids.len()
            || spec.confirmed_at <= 0
            || spec.login_name.is_empty()
            || spec.login_name.len() > 255
            || spec.login_name.trim() != spec.login_name
            || spec.login_name.chars().any(char::is_control)
            || spec.password_hash.len() > 1024
            || !bounded_argon2id_password_hash(&spec.password_hash)
            || spec.rule_version.is_empty()
            || spec.rule_version.len() > 255
            || spec.rule_version.chars().any(char::is_control)
            || spec.rule_content.len() > MAX_INPUT_BYTES
            || spec.evidence_reference.is_empty()
            || spec.evidence_reference.len() > 255
            || spec.evidence_reference.trim() != spec.evidence_reference
            || spec.evidence_reference.chars().any(char::is_control)
            || spec.resources.is_empty()
            || spec.resources.len() > MAX_RESOURCES
        {
            return Err(Error::Invalid);
        }
        let action_count = spec
            .resources
            .iter()
            .try_fold(0usize, |count, entry| {
                count.checked_add(entry.actions.len())
            })
            .filter(|count| *count <= MAX_ACTIONS)
            .ok_or(Error::Invalid)?;
        if action_count == 0 {
            return Err(Error::Invalid);
        }
        spec.resources
            .sort_unstable_by(|a, b| a.resource.cmp(&b.resource));
        for entry in &mut spec.resources {
            entry.actions.sort_unstable();
        }
        let entries = spec.resources.iter().map(|entry| RegistryEntry {
            resource: entry.resource.clone(),
            actions: entry.actions.clone(),
            state: RegistrationState::Active,
        });
        let registry =
            RegistrySnapshot::new(NonZeroU64::MIN, entries).map_err(|_| Error::Invalid)?;
        for (resource, action) in [
            ("user_profile", "read"),
            ("user_card", "create"),
            ("user_card", "read"),
            ("binding", "create"),
            ("binding", "confirm"),
            ("binding", "remove"),
            ("binding", "create-overlay-only"),
            ("rule_set", "version-publish"),
            ("rule_set", "confirm-change"),
            ("rule_set", "create"),
            ("rule_set", "read"),
        ] {
            if registry.lookup(resource, action) != RegistryLookup::Active {
                return Err(Error::Invalid);
            }
        }
        RuleSetContent::parse(spec.rule_content.as_bytes()).map_err(|_| Error::Invalid)?;
        let timestamp = spec.confirmed_at.to_string().into_bytes();
        let version = spec.rule_version.as_bytes().to_vec();
        let content = spec.rule_content.as_bytes().to_vec();
        let hash_input = canonical_rule_set_version_bytes(&version, &content, &timestamp);
        let version_hash = rule_set_version_digest(&version, &content, &timestamp);
        let identity = CandidateIdentity {
            user_id: spec.admin_user_id,
            identity_card_id: spec.admin_identity_card_id,
            user_card_id: spec.admin_user_card_id,
            tenant_id: spec.tenant_id,
        };
        let binding = BindingRecord {
            binding_id: spec.binding_id,
            user_card_id: spec.admin_user_card_id,
            rule_set_id: spec.rule_set_id,
            layer: BindingLayer::Base,
            validity: None,
            owner_scope: spec.binding_owner_scope,
            tenant_scope: spec.binding_tenant_scope,
            removal: None,
        };
        let binding_confirmation = BindingConfirmationRecord {
            confirmation_id: spec.binding_confirmation_id,
            binding_id: spec.binding_id,
            rule_set_id: spec.rule_set_id,
            observed_version: version.clone(),
            confirmer_user_id: spec.confirmer_user_id,
            scope: binding_scope(&spec),
            operation_id: spec.operation_id.as_bytes().to_vec(),
            confirmed_at: timestamp.clone(),
            revocation: None,
        };
        let change_confirmation = RuleSetChangeConfirmationRecord {
            confirmation_id: spec.change_confirmation_id,
            rule_set_id: spec.rule_set_id,
            version: version.clone(),
            confirmer_user_id: spec.confirmer_user_id,
            affected_scope: change_scope(&spec),
            operation_id: spec.operation_id.as_bytes().to_vec(),
            confirmed_at: timestamp.clone(),
            revocation: None,
        };
        let card = UserCardRecord {
            user_card_id: spec.admin_user_card_id,
            user_id: spec.admin_user_id,
            tenant_id: spec.tenant_id,
            state: UserCardState::Active,
            validity: None,
        };
        let capture = CardCandidateCapture {
            observed_at: spec.confirmed_at,
            requested: identity,
            user: Some(UserRecord {
                user_id: spec.admin_user_id,
                state: LifecycleState::Active,
            }),
            identity_card: Some(IdentityCardRecord {
                identity_card_id: spec.admin_identity_card_id,
                user_id: spec.admin_user_id,
                state: LifecycleState::Active,
                validity: None,
            }),
            user_card: Some(card),
            tenant: Some(TenantRecord {
                tenant_id: spec.tenant_id,
                parent_tenant_id: None,
                state: LifecycleState::Active,
            }),
            bindings: vec![binding],
            rules: SourceRulesCapture {
                binding_confirmations: BTreeMap::from([(
                    spec.binding_id,
                    vec![binding_confirmation],
                )]),
                rule_sets: BTreeMap::from([(
                    spec.rule_set_id,
                    RuleSetCandidateCapture {
                        rule_set: Some(RuleSetRecord {
                            rule_set_id: spec.rule_set_id,
                            owner_tenant_id: spec.tenant_id,
                            current_version: version.clone(),
                            state: RuleSetState::Active,
                        }),
                        generation: Some(NonZeroU64::MIN),
                        current_version: Some(RuleSetVersionRecord {
                            rule_set_id: spec.rule_set_id,
                            version,
                            content,
                            timestamp,
                            hash_input,
                            hash: version_hash.to_vec(),
                        }),
                        change_confirmations: vec![change_confirmation],
                    },
                )]),
            },
            registry: Some(registry.clone()),
            generations: CandidateSourceGenerations {
                identity: Some(NonZeroU64::MIN),
                binding_set: Some(NonZeroU64::MIN),
                registry: Some(NonZeroU64::MIN),
                tenant_tree: Some(NonZeroU64::MIN),
            },
            coverage: CaptureCoverage::Unknown,
        };
        let projection = capture
            .projection_candidate(spec.confirmed_at)
            .map_err(|_| Error::Invalid)?;
        if projection.shared_rule_sets.len() != 1
            || projection.shared_rule_sets[0].rule_set_id != spec.rule_set_id
        {
            return Err(Error::Invalid);
        }
        let schema_hash: [u8; 32] = Sha256::digest(SCHEMA_SQL.as_bytes()).into();
        let mut digest = Sha256::new();
        digest.update(b"astrallight/unified-initialization/plan/1\0");
        digest.update(authority.fingerprint());
        digest.update(schema_hash);
        for id in ids {
            digest.update(id.as_bytes());
        }
        for value in [
            spec.login_name.as_bytes(),
            spec.rule_version.as_bytes(),
            spec.rule_content.as_bytes(),
            spec.evidence_reference.as_bytes(),
        ] {
            part(&mut digest, value);
        }
        digest.update(Sha256::digest(spec.password_hash.as_bytes()));
        digest.update(spec.confirmed_at.to_be_bytes());
        digest.update([match spec.binding_owner_scope {
            OwnerScope::SelfUser => 1,
            OwnerScope::AllUsers => 2,
        }]);
        digest.update([match spec.binding_tenant_scope {
            TenantScope::SelfTenant => 1,
            TenantScope::SelfAndDescendants => 2,
        }]);
        digest.update(registry.content_hash());
        digest.update(projection.relation_hash);
        digest.update(projection.shared_rule_sets[0].facts_hash);
        let digest: [u8; 32] = digest.finalize().into();
        let card_id = anchor_id(spec.operation_id, b"card");
        let rule_id = anchor_id(spec.operation_id, b"rule-set");
        if card_id == rule_id
            || card_id.as_bytes() == &[0; 16]
            || rule_id.as_bytes() == &[0; 16]
            || ids.contains(&card_id)
            || ids.contains(&rule_id)
        {
            return Err(Error::Invalid);
        }
        let card_anchor = PublicationBootstrapAnchor::prepare(
            PublicationScope {
                tenant_id: spec.tenant_id,
                aggregate_id: spec.admin_user_card_id,
                kind: PublicationScopeKind::CardBindings,
            },
            card_id,
            projection.relation_hash,
            digest,
            spec.evidence_reference.as_bytes().to_vec(),
            spec.confirmed_at,
        )
        .map_err(|_| Error::Invalid)?;
        let rule_anchor = PublicationBootstrapAnchor::prepare(
            PublicationScope {
                tenant_id: spec.tenant_id,
                aggregate_id: spec.rule_set_id,
                kind: PublicationScopeKind::SharedRuleSet,
            },
            rule_id,
            projection.shared_rule_sets[0].facts_hash,
            digest,
            spec.evidence_reference.as_bytes().to_vec(),
            spec.confirmed_at,
        )
        .map_err(|_| Error::Invalid)?;
        Ok(Self {
            authority,
            spec,
            digest,
            schema_hash,
            registry_hash: *registry.content_hash(),
            card_anchor,
            rule_anchor,
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Exact deployment-pinned anchors produced by this plan. They are not
    /// proof of approval or commit; use the independent receipt for that.
    pub fn anchors(&self) -> [PublicationBootstrapAnchor; 2] {
        [self.card_anchor.clone(), self.rule_anchor.clone()]
    }

    pub fn registry_hash(&self) -> [u8; 32] {
        self.registry_hash
    }

    pub fn manifest(&self) -> UnifiedInitialManifest {
        UnifiedInitialManifest {
            database_server_id: self.authority.server_id(),
            database_name: self.authority.database_name().to_owned(),
            registry_generation: 1,
            registry_hash: hex::encode(self.registry_hash),
            anchors: vec![
                manifest_anchor(&self.card_anchor),
                manifest_anchor(&self.rule_anchor),
            ],
        }
    }

    pub fn preview(&self) -> UnifiedInitialPreview {
        let spec = &self.spec;
        UnifiedInitialPreview {
            operation_id: spec.operation_id,
            admin_user_id: spec.admin_user_id,
            admin_identity_card_id: spec.admin_identity_card_id,
            admin_user_card_id: spec.admin_user_card_id,
            tenant_id: spec.tenant_id,
            confirmer_user_id: spec.confirmer_user_id,
            confirmer_identity_card_id: spec.confirmer_identity_card_id,
            credential_id: spec.credential_id,
            login_name: spec.login_name.clone(),
            rule_set_id: spec.rule_set_id,
            binding_id: spec.binding_id,
            binding_confirmation_id: spec.binding_confirmation_id,
            change_confirmation_id: spec.change_confirmation_id,
            rule_version: spec.rule_version.clone(),
            rules: serde_json::from_str(&spec.rule_content).expect("validated rule content"),
            binding_owner_scope: spec.binding_owner_scope,
            binding_tenant_scope: spec.binding_tenant_scope,
            confirmed_at: spec.confirmed_at,
            evidence_reference: spec.evidence_reference.clone(),
            resources: spec.resources.clone(),
            schema_sha256: hex::encode(self.schema_hash),
            plan_sha256: hex::encode(self.digest),
            manifest: self.manifest(),
        }
    }
}

#[cfg(test)]
mod tests;
