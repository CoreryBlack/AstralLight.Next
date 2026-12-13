//! Transactional source, audit and outbox writes for an admitted batch.
//!
//! A signed, pinned admission may be staged only on the same actor/target
//! scope that produced it. Staging does not commit, publish, or prove writer
//! coverage; the runtime owner still controls finalization and recovery.

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, confirmation_timeline_valid_at, AuthorizationId,
    BindingLayer, BindingRecord, GovernanceAction, GovernanceBatch, GovernanceEventKind,
    OwnerScope, SignedGovernanceAdmission, TenantScope,
};
use sqlx::{MySql, Transaction};

use crate::unified_candidate::LockedGovernanceImpactCandidates;

mod stage;
mod transaction;
pub(crate) use stage::stage_verified_governance;
pub use transaction::{AuthorizedGovernanceTransaction, GovernanceCommitError};

/// Private source writer; the public stage path validates the signed admission
/// and retains the same transaction and locked scope.
pub struct AuthorizedGovernanceWrite<'a, 'db> {
    guard: LockedGovernanceImpactCandidates<'a, 'db>,
    batch: &'a GovernanceBatch,
    admission_digest: [u8; 32],
    scope_digest: [u8; 32],
    confirmation_ids: &'a [Option<AuthorizationId>],
    observed_at: i64,
    recorded_at: i64,
    signed_admission: Option<&'a SignedGovernanceAdmission>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceWriteError {
    #[error("governance batch or proof binding conflicts")]
    Conflict,
    #[error("governance write outcome is unknown; roll back and reconcile")]
    Unknown,
}

/// Rows were written only inside the caller's still-open transaction. This is
/// not a commit, publication, authorization or response receipt.
pub struct UncommittedGovernanceWrite {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    recorded_at: i64,
}

impl UncommittedGovernanceWrite {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn batch_digest(&self) -> &[u8; 32] {
        &self.batch_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn layer(value: BindingLayer) -> &'static str {
    match value {
        BindingLayer::Base => "BASE",
        BindingLayer::Overlay => "OVERLAY",
    }
}
fn owner_scope(value: OwnerScope) -> &'static str {
    match value {
        OwnerScope::SelfUser => "self",
        OwnerScope::AllUsers => "all",
    }
}
fn tenant_scope(value: TenantScope) -> &'static str {
    match value {
        TenantScope::SelfTenant => "self",
        TenantScope::SelfAndDescendants => "self+descendants",
    }
}
fn unknown<T>(_: T) -> GovernanceWriteError {
    GovernanceWriteError::Unknown
}

impl AuthorizedGovernanceWrite<'_, '_> {
    /// Write all source facts, generation CAS operations, audit associations
    /// and outbox identities in the same caller-owned transaction. Any error,
    /// cancellation or timeout requires rollback and connection disposal; an
    /// ambiguous COMMIT is reconciled under the original stable identities.
    pub async fn apply(mut self) -> Result<UncommittedGovernanceWrite, GovernanceWriteError> {
        if self.recorded_at <= 0
            || self.observed_at != self.guard.observed_at()
            || self.recorded_at < self.observed_at
            || self.admission_digest == [0; 32]
            || self.scope_digest == [0; 32]
            || self.confirmation_ids.len() != self.batch.changes().len()
            || self.guard.steps().len() != self.batch.changes().len()
        {
            return Err(GovernanceWriteError::Conflict);
        }
        if let Some(signed) = self.signed_admission {
            let material = &signed.material;
            if material.validate().is_err()
                || !material.matches_batch(self.batch)
                || material.observed_at != self.observed_at
                || material.scope_digest != self.scope_digest
                || material.decisions_digest != self.admission_digest
                || self.recorded_at < material.issued_at
                || self.recorded_at >= material.valid_until
            {
                return Err(GovernanceWriteError::Conflict);
            }
        } else if self.recorded_at != self.observed_at {
            // The unsigned form remains reachable only from existing internal
            // tests; it must not acquire a formal admission or publication.
            return Err(GovernanceWriteError::Conflict);
        }
        for ((change, step), confirmation_id) in self
            .batch
            .changes()
            .iter()
            .zip(self.guard.steps())
            .zip(self.confirmation_ids)
        {
            if !step.matches_batch(self.batch)
                || step.operation_id() != change.event().operation_id
                || confirmation_id.is_some_and(|id| id.as_bytes() == &[0; 16])
            {
                return Err(GovernanceWriteError::Conflict);
            }
            let valid = match &change.draft().action {
                GovernanceAction::BindRuleSet { confirmation, .. } => {
                    *confirmation_id == Some(confirmation.confirmation_id)
                        && confirmation_timeline_valid_at(
                            &confirmation.confirmed_at,
                            confirmation.revocation,
                            self.recorded_at,
                        )
                }
                GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                    *confirmation_id == Some(confirmation.confirmation_id)
                        && confirmation_timeline_valid_at(
                            &confirmation.confirmed_at,
                            confirmation.revocation,
                            self.recorded_at,
                        )
                }
                GovernanceAction::UnbindRuleSet { removed_at, .. } => {
                    *removed_at <= self.recorded_at
                }
            };
            if !valid {
                return Err(GovernanceWriteError::Conflict);
            }
        }
        let actor = self.batch.actor();
        let tx = self.guard.transaction();
        sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
            .bind(self.batch.batch_id().as_bytes().as_slice())
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
            .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(self.batch.target_tenant_id().as_bytes().as_slice())
            .bind(self.batch.changes().len() as u16).bind(self.batch.digest().as_slice())
            .bind(self.admission_digest.as_slice()).bind(self.scope_digest.as_slice()).bind(self.recorded_at)
            .execute(&mut **tx).await.map_err(unknown)?;
        if let Some(signed) = self.signed_admission {
            let material = &signed.material;
            let written = sqlx::query("UPDATE unified_auth_governance_batch SET admission_scope_id=?,admission_database_fingerprint=?,admission_observed_at=?,admission_issued_at=?,admission_valid_until=?,admission_signature=? WHERE batch_id=?")
                .bind(material.scope_id.as_bytes().as_slice())
                .bind(material.database_fingerprint.as_slice())
                .bind(material.observed_at).bind(material.issued_at).bind(material.valid_until)
                .bind(signed.signature.as_slice()).bind(self.batch.batch_id().as_bytes().as_slice())
                .execute(&mut **tx).await.map_err(unknown)?;
            if written.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
        }
        for (ordinal, change) in self.batch.changes().iter().enumerate() {
            apply_source(tx, self.batch, change).await?;
            let event = change.event();
            let kind = match event.kind {
                GovernanceEventKind::CardBindingChanged => "CARD_BINDING_CHANGED",
                GovernanceEventKind::RuleSetVersionChanged => "RULE_SET_VERSION_CHANGED",
            };
            sqlx::query("INSERT INTO unified_auth_operation (operation_id,message_id,batch_id,batch_ordinal,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,event_schema_version,event_kind,aggregate_id,previous_generation,next_generation,change_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice())
                .bind(self.batch.batch_id().as_bytes().as_slice()).bind(ordinal as u16)
                .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
                .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
                .bind(event.tenant_id.as_bytes().as_slice()).bind(event.schema_version).bind(kind)
                .bind(event.aggregate_id.as_bytes().as_slice()).bind(event.previous_generation.get())
                .bind(event.next_generation.get()).bind(event.change_digest.as_slice()).bind(self.recorded_at)
                .execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes,confirmation_id) VALUES (?,?,?,?,?)")
                .bind(event.operation_id.as_bytes().as_slice()).bind(self.admission_digest.as_slice())
                .bind(self.scope_digest.as_slice()).bind(change.canonical_change_bytes())
                .bind(self.confirmation_ids[ordinal].as_ref().map(|id| id.as_bytes().as_slice()))
                .execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,?)")
                .bind(event.message_id.as_bytes().as_slice()).bind(event.operation_id.as_bytes().as_slice())
                .bind(self.recorded_at).execute(&mut **tx).await.map_err(unknown)?;
        }
        Ok(UncommittedGovernanceWrite {
            batch_id: self.batch.batch_id(),
            batch_digest: *self.batch.digest(),
            recorded_at: self.recorded_at,
        })
    }
}

async fn update_card_generation(
    tx: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
    binding: &BindingRecord,
    beneficiary: AuthorizationId,
    previous: u64,
    next: u64,
    allow_disabled: bool,
) -> Result<(), GovernanceWriteError> {
    let result = sqlx::query("UPDATE unified_auth_user_card SET binding_set_generation=? WHERE user_card_id=? AND user_id=? AND tenant_id=? AND (card_state='ACTIVE' OR (? AND card_state='DISABLED')) AND binding_set_generation=?")
        .bind(next).bind(binding.user_card_id.as_bytes().as_slice()).bind(beneficiary.as_bytes().as_slice())
        .bind(batch.target_tenant_id().as_bytes().as_slice()).bind(allow_disabled).bind(previous)
        .execute(&mut **tx).await.map_err(unknown)?;
    if result.rows_affected() != 1 {
        return Err(GovernanceWriteError::Conflict);
    }
    Ok(())
}

async fn apply_source(
    tx: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
    change: &astral_types::unified_authorization::PreparedGovernanceChange,
) -> Result<(), GovernanceWriteError> {
    let event = change.event();
    match &change.draft().action {
        GovernanceAction::BindRuleSet {
            beneficiary_user_id,
            binding,
            confirmation,
        } => {
            sqlx::query("INSERT INTO unified_auth_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,valid_from,valid_until,owner_scope,tenant_scope) VALUES (?,?,?,?,?,?,?,?)")
                .bind(binding.binding_id.as_bytes().as_slice()).bind(binding.user_card_id.as_bytes().as_slice())
                .bind(binding.rule_set_id.as_bytes().as_slice()).bind(layer(binding.layer))
                .bind(binding.validity.and_then(|window| window.from)).bind(binding.validity.and_then(|window| window.until))
                .bind(owner_scope(binding.owner_scope)).bind(tenant_scope(binding.tenant_scope))
                .execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO unified_auth_binding_confirmation (confirmation_id,binding_id,rule_set_id,observed_version,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
                .bind(confirmation.confirmation_id.as_bytes().as_slice()).bind(binding.binding_id.as_bytes().as_slice())
                .bind(binding.rule_set_id.as_bytes().as_slice()).bind(confirmation.observed_version.as_slice())
                .bind(confirmation.confirmer_user_id.as_bytes().as_slice()).bind(confirmation.scope.as_slice())
                .bind(confirmation.operation_id.as_slice()).bind(confirmation.confirmed_at.as_slice())
                .execute(&mut **tx).await.map_err(unknown)?;
            update_card_generation(
                tx,
                batch,
                binding,
                *beneficiary_user_id,
                event.previous_generation.get(),
                event.next_generation.get(),
                false,
            )
            .await?;
        }
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id,
            binding_before,
            removed_at,
            ..
        } => {
            let result = sqlx::query("UPDATE unified_auth_card_rule_set_binding SET removed_at=?,removed_by=? WHERE binding_id=? AND user_card_id=? AND rule_set_id=? AND binding_layer=? AND valid_from <=> ? AND valid_until <=> ? AND owner_scope=? AND tenant_scope=? AND removed_at IS NULL AND removed_by IS NULL")
                .bind(*removed_at).bind(batch.actor().user_id.as_bytes().as_slice())
                .bind(binding_before.binding_id.as_bytes().as_slice()).bind(binding_before.user_card_id.as_bytes().as_slice())
                .bind(binding_before.rule_set_id.as_bytes().as_slice()).bind(layer(binding_before.layer))
                .bind(binding_before.validity.and_then(|window| window.from)).bind(binding_before.validity.and_then(|window| window.until))
                .bind(owner_scope(binding_before.owner_scope)).bind(tenant_scope(binding_before.tenant_scope))
                .execute(&mut **tx).await.map_err(unknown)?;
            if result.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
            update_card_generation(
                tx,
                batch,
                binding_before,
                *beneficiary_user_id,
                event.previous_generation.get(),
                event.next_generation.get(),
                true,
            )
            .await?;
        }
        GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id,
            version,
            confirmation,
        } => {
            let canonical = canonical_rule_set_version_bytes(
                version.version(),
                version.content(),
                version.timestamp(),
            );
            sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
                .bind(rule_set_id.as_bytes().as_slice()).bind(version.version()).bind(version.content())
                .bind(version.timestamp()).bind(canonical.as_slice()).bind(version.hash().as_slice())
                .execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
                .bind(confirmation.confirmation_id.as_bytes().as_slice()).bind(rule_set_id.as_bytes().as_slice())
                .bind(confirmation.version.as_slice()).bind(confirmation.confirmer_user_id.as_bytes().as_slice())
                .bind(confirmation.affected_scope.as_slice()).bind(confirmation.operation_id.as_slice())
                .bind(confirmation.confirmed_at.as_slice()).execute(&mut **tx).await.map_err(unknown)?;
            let result = sqlx::query("UPDATE unified_auth_rule_set SET current_version=?,generation=? WHERE rule_set_id=? AND owner_tenant_id=? AND rule_set_state='ACTIVE' AND current_version=? AND generation=?")
                .bind(version.version()).bind(event.next_generation.get()).bind(rule_set_id.as_bytes().as_slice())
                .bind(batch.target_tenant_id().as_bytes().as_slice()).bind(change.draft().expected_rule_set.current_version.as_slice())
                .bind(event.previous_generation.get()).execute(&mut **tx).await.map_err(unknown)?;
            if result.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
