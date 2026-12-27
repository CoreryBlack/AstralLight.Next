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
    action_at: i64,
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
pub(crate) fn owner_scope(value: OwnerScope) -> &'static str {
    match value {
        OwnerScope::SelfUser => "SELF",
        OwnerScope::AllUsers => "ALL",
    }
}
pub(crate) fn tenant_scope(value: TenantScope) -> &'static str {
    match value {
        TenantScope::SelfTenant => "SELF",
        TenantScope::SelfAndDescendants => "SELF_AND_DESCENDANTS",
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
                || (!matches!(
                    change.draft().action,
                    GovernanceAction::UnbindRuleSet { .. }
                ) && *confirmation_id != change.draft().action.inserted_confirmation_id())
                || confirmation_id.is_some_and(|id| id.as_bytes() == &[0; 16])
            {
                return Err(GovernanceWriteError::Conflict);
            }
            let valid = match &change.draft().action {
                GovernanceAction::ConfirmBinding { confirmation, .. }
                | GovernanceAction::BindRuleSet { confirmation, .. } => {
                    confirmation_timeline_valid_at(
                        &confirmation.confirmed_at,
                        confirmation.revocation,
                        self.recorded_at,
                    )
                }
                GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                    confirmation_timeline_valid_at(
                        &confirmation.confirmed_at,
                        confirmation.revocation,
                        self.recorded_at,
                    )
                }
                GovernanceAction::SetUserCardState { .. } | GovernanceAction::RetireRuleSet => true,
                GovernanceAction::RevokeConfirmation {
                    revoked_at: removed_at,
                    ..
                }
                | GovernanceAction::UnbindRuleSet { removed_at, .. } => {
                    *removed_at <= self.recorded_at
                }
            };
            if !valid {
                return Err(GovernanceWriteError::Conflict);
            }
        }
        let action_at = self.action_at;
        if action_at <= 0 || action_at > self.recorded_at {
            return Err(GovernanceWriteError::Conflict);
        }
        let actor = self.batch.actor();
        let tx = self.guard.transaction();
        sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,action_at,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(self.batch.batch_id().as_bytes().as_slice())
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
            .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(self.batch.target_tenant_id().as_bytes().as_slice())
            .bind(self.batch.changes().len() as u16).bind(self.batch.digest().as_slice())
            .bind(self.admission_digest.as_slice()).bind(self.scope_digest.as_slice()).bind(action_at).bind(self.recorded_at)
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

// The card row is already locked. Only revoke sessions on this card, leaving
// other cards in the same family independent. Re-enabling never restores tokens.
async fn revoke_card_sessions(
    tx: &mut Transaction<'_, MySql>,
    card: AuthorizationId,
    user: AuthorizationId,
    tenant: AuthorizationId,
) -> Result<(), GovernanceWriteError> {
    const LIMIT: usize = 1024;
    let ids: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT session_id FROM unified_auth_session \
         WHERE user_card_id=? AND user_id=? AND tenant_id=? \
         AND session_state='ACTIVE' \
         ORDER BY session_id LIMIT ? FOR UPDATE",
    )
    .bind(card.as_bytes().as_slice())
    .bind(user.as_bytes().as_slice())
    .bind(tenant.as_bytes().as_slice())
    .bind((LIMIT + 1) as u64)
    .fetch_all(&mut **tx)
    .await
    .map_err(unknown)?;
    if ids.len() > LIMIT {
        return Err(GovernanceWriteError::Conflict);
    }
    if ids.is_empty() {
        return Ok(());
    }
    for query in [
        "UPDATE unified_auth_access_token t JOIN unified_auth_session s ON t.session_id=s.session_id AND t.family_id=s.family_id \
         SET t.token_state='REVOKED' \
         WHERE s.user_card_id=? AND s.user_id=? AND s.tenant_id=? AND s.session_state='ACTIVE' AND t.token_state='ACTIVE'",
        "UPDATE unified_auth_refresh_token t JOIN unified_auth_session s ON t.session_id=s.session_id AND t.family_id=s.family_id \
         SET t.token_state='REVOKED' \
         WHERE s.user_card_id=? AND s.user_id=? AND s.tenant_id=? AND s.session_state='ACTIVE' AND t.token_state='ACTIVE'",
    ] {
        sqlx::query(query)
            .bind(card.as_bytes().as_slice())
            .bind(user.as_bytes().as_slice())
            .bind(tenant.as_bytes().as_slice())
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
    }
    let result = sqlx::query(
        "UPDATE unified_auth_session \
         SET session_state='REVOKED',session_version=session_version+1,session_epoch=session_epoch+1 \
         WHERE user_card_id=? AND user_id=? AND tenant_id=? \
         AND session_state='ACTIVE'",
    )
    .bind(card.as_bytes().as_slice())
    .bind(user.as_bytes().as_slice())
    .bind(tenant.as_bytes().as_slice())
    .execute(&mut **tx)
    .await
    .map_err(unknown)?;
    if result.rows_affected() != ids.len() as u64 {
        return Err(GovernanceWriteError::Conflict);
    }
    Ok(())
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
    let result = sqlx::query("UPDATE memory_user_card SET binding_set_generation=? WHERE user_card_id=? AND user_id=? AND tenant_id=? AND (status='ACTIVE' OR (? AND status='DISABLED')) AND binding_set_generation=?")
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
        GovernanceAction::RetireRuleSet => {
            let head = change
                .draft()
                .expected_rule_set
                .as_ref()
                .ok_or(GovernanceWriteError::Conflict)?;
            // Recheck after earlier changes in this same batch. Keep disabled-card history.
            let active = sqlx::query(
                "SELECT b.binding_id FROM memory_card_rule_set_binding b \
                 JOIN memory_user_card c ON c.user_card_id=b.user_card_id \
                 WHERE b.rule_set_id=? AND b.removed_at IS NULL \
                 AND c.status='ACTIVE' LIMIT 1 FOR UPDATE",
            )
            .bind(head.rule_set_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?;
            if active.is_some() {
                return Err(GovernanceWriteError::Conflict);
            }
            let result = sqlx::query(
                "UPDATE memory_rule_set \
                 SET status='RETIRED',generation=? \
                 WHERE rule_set_id=? AND owner_tenant_id=? \
                 AND status='ACTIVE' AND current_version_bytes=? AND generation=?",
            )
            .bind(event.next_generation.get())
            .bind(head.rule_set_id.as_bytes().as_slice())
            .bind(batch.target_tenant_id().as_bytes().as_slice())
            .bind(head.current_version.as_slice())
            .bind(event.previous_generation.get())
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
            if result.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
        }
        GovernanceAction::SetUserCardState {
            user_card_id,
            beneficiary_user_id,
            enable,
            ..
        } => {
            let (before, after) = if *enable {
                ("DISABLED", "ACTIVE")
            } else {
                ("ACTIVE", "DISABLED")
            };
            let result = sqlx::query(
                "UPDATE memory_user_card \
                 SET status=?,binding_set_generation=? \
                 WHERE user_card_id=? AND user_id=? AND tenant_id=? \
                 AND status=? AND binding_set_generation=?",
            )
            .bind(after)
            .bind(event.next_generation.get())
            .bind(user_card_id.as_bytes().as_slice())
            .bind(beneficiary_user_id.as_bytes().as_slice())
            .bind(batch.target_tenant_id().as_bytes().as_slice())
            .bind(before)
            .bind(event.previous_generation.get())
            .execute(&mut **tx)
            .await
            .map_err(unknown)?;
            if result.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
            if !enable {
                revoke_card_sessions(
                    tx,
                    *user_card_id,
                    *beneficiary_user_id,
                    batch.target_tenant_id(),
                )
                .await?;
            }
        }
        GovernanceAction::RevokeConfirmation {
            binding_before: b,
            beneficiary_user_id,
            confirmation_id,
            revoked_at,
            ..
        } => {
            let result = sqlx::query(
    "UPDATE memory_binding_confirmation \
                 SET revoked_at=?,revoked_by=? \
                 WHERE confirmation_id=? AND binding_id=? AND rule_set_id=? AND revoked_at IS NULL AND revoked_by IS NULL",
)

.bind(*revoked_at)
.bind(batch.actor().user_id.as_bytes().as_slice())
.bind(confirmation_id.as_bytes().as_slice())
.bind(b.binding_id.as_bytes().as_slice())
.bind(b.rule_set_id.as_bytes().as_slice())
.execute(&mut **tx)
.await
.map_err(unknown)?;
            if result.rows_affected() != 1 {
                return Err(GovernanceWriteError::Conflict);
            }
            update_card_generation(
                tx,
                batch,
                b,
                *beneficiary_user_id,
                event.previous_generation.get(),
                event.next_generation.get(),
                true,
            )
            .await?;
        }
        GovernanceAction::ConfirmBinding {
            beneficiary_user_id,
            binding,
            confirmation,
            ..
        }
        | GovernanceAction::BindRuleSet {
            beneficiary_user_id,
            binding,
            confirmation,
        } => {
            if matches!(change.draft().action, GovernanceAction::BindRuleSet { .. }) {
                sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,valid_from,valid_until,owner_scope,tenant_scope) VALUES (?,?,?,?,?,?,?,?)")
                .bind(binding.binding_id.as_bytes().as_slice()).bind(binding.user_card_id.as_bytes().as_slice())
                .bind(binding.rule_set_id.as_bytes().as_slice()).bind(layer(binding.layer))
                .bind(binding.validity.and_then(|window| window.from)).bind(binding.validity.and_then(|window| window.until))
                .bind(owner_scope(binding.owner_scope)).bind(tenant_scope(binding.tenant_scope))
                .execute(&mut **tx).await.map_err(unknown)?;
            }
            sqlx::query("INSERT INTO memory_binding_confirmation (confirmation_id,binding_id,rule_set_id,version_bytes,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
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
            let result = sqlx::query("UPDATE memory_card_rule_set_binding SET removed_at=?,removed_by=? WHERE binding_id=? AND user_card_id=? AND rule_set_id=? AND binding_layer=? AND valid_from <=> ? AND valid_until <=> ? AND owner_scope=? AND tenant_scope=? AND removed_at IS NULL AND removed_by IS NULL")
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
            sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
                .bind(rule_set_id.as_bytes().as_slice()).bind(version.version()).bind(version.content())
                .bind(version.timestamp()).bind(canonical.as_slice()).bind(version.hash().as_slice())
                .execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
                .bind(confirmation.confirmation_id.as_bytes().as_slice()).bind(rule_set_id.as_bytes().as_slice())
                .bind(confirmation.version.as_slice()).bind(confirmation.confirmer_user_id.as_bytes().as_slice())
                .bind(confirmation.affected_scope.as_slice()).bind(confirmation.operation_id.as_slice())
                .bind(confirmation.confirmed_at.as_slice()).execute(&mut **tx).await.map_err(unknown)?;
            let result = sqlx::query("UPDATE memory_rule_set SET current_version_bytes=?,generation=? WHERE rule_set_id=? AND owner_tenant_id=? AND status='ACTIVE' AND current_version_bytes=? AND generation=?")
                .bind(version.version()).bind(event.next_generation.get()).bind(rule_set_id.as_bytes().as_slice())
                .bind(batch.target_tenant_id().as_bytes().as_slice()).bind(change.draft().expected_rule_set.as_ref().ok_or(GovernanceWriteError::Conflict)?.current_version.as_slice())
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
