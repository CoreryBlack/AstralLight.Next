//! Nominate an intact, tenant-local version replacement or retirement from
//! the immutable actor/target view. No SQL transaction is open across OPEN.
use super::super::{
    governance_coordinator::{edit_error, proposal_edit},
    governance_preflight::audit_id,
    TrustedUnifiedGovernanceRequest, UnifiedGovernanceCommitError as Error,
};
use super::{Authority, Stage};
use astral_common::unified_gateway::UnifiedTargetCandidate;
use astral_types::unified_authorization::{FencePlan, GovernanceAction};
use policy_engine::{
    unified_governance::{DelegationCoverageCandidate, GovernanceRequirementCondition},
    unified_request_fence::LocalGovernanceFencePlan,
    unified_rules::TenantRelation,
    UnifiedPolicyDecision,
};
use std::time::Instant;
impl Stage {
    pub(in super::super) fn local_set(&self, trusted: &TrustedUnifiedGovernanceRequest) -> bool {
        let batch = trusted.request().batch();
        batch.target_tenant_id() == batch.actor().tenant_id && !batch.changes().is_empty()
    }
    pub(in super::super) async fn nominate_set(
        &self,
        a: &Authority,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<(), Error> {
        let request = trusted.request();
        let batch = request.batch();
        let gateway = request.gateway();
        if trusted.instance_id != a.instance_id
            || trusted.authority_digest != a.authority_digest
            || batch.actor() != gateway.context().identity
            || !self.local_set(trusted)
            || !a
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
            || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
            || !request.requirements().matches_batch(batch)
            || request.requirements().requirements().is_empty()
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        let read = self.reads.acquire(gateway).ok_or(Error::Unknown)?;
        let now = read.window.now().ok_or(Error::Unknown)?;
        let (overlay, coverage) = read
            .image
            .root
            .rule_set_nomination(batch, now)
            .map_err(|_| Error::Unknown)?;
        if !matches!(
            coverage,
            DelegationCoverageCandidate::Covered | DelegationCoverageCandidate::NoExpansion
        ) {
            return Err(Error::Unknown);
        }
        use policy_engine::unified_governance::GovernanceTarget;
        let by_id = batch
            .changes()
            .iter()
            .map(|c| (c.event().operation_id, c.draft()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut bounds = Vec::new();
        let mut requests = Vec::new();
        for requirement in request.requirements().requirements() {
            if requirement.condition() == GovernanceRequirementCondition::OverlayOnly
                && !overlay.contains(&requirement.operation_id())
            {
                continue;
            }
            let change = by_id
                .get(&requirement.operation_id())
                .ok_or(Error::Conflict)?;
            let relation = TenantRelation::Unknown;
            let target = match requirement.target() {
                GovernanceTarget::RuleSet {
                    tenant_id,
                    rule_set_id,
                } => UnifiedTargetCandidate::TenantObject {
                    object_key: rule_set_id.as_bytes().to_vec(),
                    tenant: tenant_id,
                    relation,
                    revision: change
                        .expected_rule_set
                        .as_ref()
                        .ok_or(Error::Conflict)?
                        .generation,
                    valid_until: None,
                },
                GovernanceTarget::Binding {
                    tenant_id,
                    binding_id,
                    beneficiary_user_id,
                    ..
                }
                | GovernanceTarget::Confirmation {
                    tenant_id,
                    confirmation_id: binding_id,
                    beneficiary_user_id,
                }
                | GovernanceTarget::UserCard {
                    tenant_id,
                    user_card_id: binding_id,
                    beneficiary_user_id,
                } => UnifiedTargetCandidate::Object {
                    object_key: binding_id.as_bytes().to_vec(),
                    owner: beneficiary_user_id,
                    tenant: tenant_id,
                    relation,
                    revision: change
                        .expected_binding_set
                        .ok_or(Error::Conflict)?
                        .generation,
                    valid_until: None,
                },
            };
            let action = request
                .authorization_request_for(requirement, target.clone())
                .map_err(|_| Error::Conflict)?;
            requests.push(
                action
                    .request()
                    .policy_request(audit_id(batch.batch_id(), requirement), a.limits.timeout)
                    .map_err(|_| Error::Conflict)?,
            );
            bounds.push(action.request().clone());
        }
        let mut candidates = Vec::with_capacity(requests.len());
        let mut start = 0;
        while start < requests.len() {
            let mut end = start + 1;
            while end < requests.len()
                && requests[end].target() == requests[start].target()
                && requests[end].target_dependency() == requests[start].target_dependency()
            {
                end += 1
            }
            let group = self
                .reads
                .nominate(a, &read, &bounds[start..end], requests[start..end].to_vec())
                .await
                .map_err(|_| Error::Unknown)?
                .map_err(|decision| match *decision {
                    UnifiedPolicyDecision::Deny { .. }
                    | UnifiedPolicyDecision::WithheldDeny { .. } => Error::Denied(decision),
                    _ => Error::Unknown,
                })?;
            candidates.extend(group);
            start = end;
        }
        let actions = requests.iter().zip(candidates.iter());
        if candidates.len() != requests.len()
            || !policy_engine::UnifiedMutationCandidate::prepare_notice_current(
                actions.clone(),
                a.local_request_fence.as_deref().ok_or(Error::Unknown)?,
                read.window.now().ok_or(Error::Unknown)?,
            )
        {
            return Err(Error::Unknown);
        }
        let edit = proposal_edit(self, trusted, actions)?;
        let local = LocalGovernanceFencePlan::from_fence_plan(plan).map_err(|_| Error::Conflict)?;
        use astral_authorization_root::{
            memory_v1_db_rows::*, memory_v1_root::ManagementMutationV2 as M,
        };
        let confirmation = |c: &astral_types::unified_authorization::BindingConfirmationRecord| {
            BindingConfirmationRow {
                confirmation_id: *c.confirmation_id.as_bytes(),
                binding_id: *c.binding_id.as_bytes(),
                rule_set_id: *c.rule_set_id.as_bytes(),
                version_bytes: c.observed_version.clone(),
                confirmer_user_id: *c.confirmer_user_id.as_bytes(),
                scope_bytes: c.scope.clone(),
                operation_id: c.operation_id.clone(),
                confirmed_at_bytes: c.confirmed_at.clone(),
                revoked_at: None,
                revoked_by: None,
            }
        };
        let mut changes = Vec::with_capacity(batch.changes().len());
        for change in batch.changes() {
            let event = change.event();
            let rule_set_id = *event.aggregate_id.as_bytes();
            let mutation = match &change.draft().action {
                GovernanceAction::RetireRuleSet => M::RuleSetRetire { rule_set_id },
                GovernanceAction::ReplaceRuleSetVersion {
                    version,
                    confirmation: c,
                    ..
                } => {
                    let version_bytes = version.version().to_vec();
                    let timestamp_bytes = version.timestamp().to_vec();
                    let content_bytes = version.content().to_vec();
                    let hash_input_bytes =
                        astral_types::unified_authorization::canonical_rule_set_version_bytes(
                            &version_bytes,
                            &content_bytes,
                            &timestamp_bytes,
                        );
                    M::VersionPublish {
                        rule_set_id,
                        new_current_version: version_bytes.clone(),
                        version_row: RuleSetVersionRow {
                            rule_set_id,
                            version_bytes,
                            content_bytes,
                            timestamp_bytes,
                            hash_input_bytes,
                            hash_bytes: version.hash().to_vec(),
                        },
                        change_confirmation: RuleSetChangeConfirmationRow {
                            confirmation_id: *c.confirmation_id.as_bytes(),
                            rule_set_id,
                            version_bytes: c.version.clone(),
                            confirmer_user_id: *c.confirmer_user_id.as_bytes(),
                            affected_scope_bytes: c.affected_scope.clone(),
                            operation_id: c.operation_id.clone(),
                            confirmed_at_bytes: c.confirmed_at.clone(),
                            revoked_at: None,
                            revoked_by: None,
                        },
                    }
                }
                GovernanceAction::BindRuleSet {
                    binding: b,
                    confirmation: c,
                    ..
                } => M::BindingCreate {
                    row: BindingRow {
                        binding_id: *b.binding_id.as_bytes(),
                        user_card_id: *b.user_card_id.as_bytes(),
                        rule_set_id: *b.rule_set_id.as_bytes(),
                        binding_layer: b.layer,
                        valid_from: b.validity.and_then(|w| w.from),
                        valid_until: b.validity.and_then(|w| w.until),
                        owner_scope: b.owner_scope,
                        tenant_scope: b.tenant_scope,
                        removed_at: None,
                        removed_by: None,
                    },
                    confirmation: confirmation(c),
                },
                GovernanceAction::UnbindRuleSet {
                    binding_before,
                    removed_at,
                    ..
                } => M::BindingRemove {
                    binding_id: *binding_before.binding_id.as_bytes(),
                    removed_at: *removed_at,
                    removed_by: *batch.actor().user_id.as_bytes(),
                },
                GovernanceAction::ConfirmBinding {
                    confirmation: c, ..
                } => M::ConfirmationCreate {
                    row: confirmation(c),
                },
                GovernanceAction::RevokeConfirmation {
                    confirmation_id,
                    revoked_at,
                    ..
                } => M::ConfirmationRevoke {
                    confirmation_id: *confirmation_id.as_bytes(),
                    revoked_at: *revoked_at,
                    revoked_by: *batch.actor().user_id.as_bytes(),
                },
                GovernanceAction::SetUserCardState {
                    user_card_id,
                    enable,
                    ..
                } => M::UserCardStatus {
                    user_card_id: *user_card_id.as_bytes(),
                    status: if *enable {
                        UserCardStatus::Active
                    } else {
                        UserCardStatus::Disabled
                    },
                },
            };
            changes.push(
                astral_db::unified_rollback_request_guard::replica::RelationChange::Object {
                    aggregate: event.aggregate_id,
                    before: event.previous_generation.get(),
                    mutation: Box::new(mutation),
                },
            );
        }
        let digest = if edit.is_some() {
            *batch.digest()
        } else {
            super::operation_digest(gateway.context())
        };
        let delta = read
            .relation_delta(
                batch.batch_id(),
                digest,
                &candidates,
                local.scopes(),
                changes,
                Some(String::from_utf8(trusted.material.clone()).map_err(|_| Error::Conflict)?),
            )
            .map_err(|_| Error::Unknown)?;
        let body = read.validate_delta(&delta, true).map_err(|e| {
            tracing::warn!(%e,"governance delta rejected");
            Error::Conflict
        })?;
        let spec = astral_generation::mutation::ChangeRequest {
            id: batch.batch_id(),
            digest,
            actor: batch.actor().user_id,
            deadline: trusted.gateway_deadline,
            material: &body,
            scopes: local.scopes().to_vec(),
            kind: astral_generation::Change::Governance,
        };
        drop(read);
        self.control
            .decide_candidate(spec, candidates, edit)
            .await
            .map_err(edit_error)
    }
}
