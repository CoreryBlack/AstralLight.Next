//! Read-only impact planning on the same verified root as the actor.
//! This cannot issue a transaction permit, a confirmation or a publication.
use super::{window, Id, Incomplete, PublishedReplica, ReplicaError};
use crate::unified_candidate::GovernanceDelegationCaptureRequest;
use astral_types::unified_authorization::{CandidateIdentity, ExpectedRuleSet, RuleSetState};
use astral_types::unified_authorization::{GovernanceAction, GovernanceBatch};
use policy_engine::unified_governance::{
    plan_binding_confirmation_sequence, plan_binding_sequence, plan_governance_impact_sequence,
    plan_governance_rule_impacts, plan_rule_set_sequence, AffectedBindingCandidate,
    BindingConfirmationSetCandidate, BindingSetCandidate, DelegationCoverageCandidate,
    ImpactCoverageCandidate, OverlayClassificationCandidate, RuleSetConsumersCandidate,
    RuleSetHeadCandidate, RuleSetVersionCandidate,
};
use std::collections::{BTreeMap, BTreeSet};
impl PublishedReplica {
    pub fn rule_set_nomination(
        &self,
        batch: &GovernanceBatch,
        now: i64,
    ) -> Result<(BTreeSet<Id>, DelegationCoverageCandidate), ReplicaError> {
        let tenant = batch.target_tenant_id();
        if tenant != batch.actor().tenant_id {
            return Err(Incomplete);
        }
        let graph = self.root.relations.objects();
        let mut cards = BTreeMap::new();
        let mut sets = BTreeSet::new();
        let mut retire = BTreeSet::new();
        let mut confirmations = BTreeMap::new();
        let mut created = BTreeSet::new();
        for change in batch.changes() {
            let draft = change.draft();
            sets.extend(draft.rule_sets().iter().map(|e| e.rule_set_id));
            if matches!(draft.action, GovernanceAction::RetireRuleSet) {
                retire.insert(change.event().aggregate_id);
            }
            let Some(expect) = draft.expected_binding_set else {
                continue;
            };
            let key = expect.user_card_id;
            if let std::collections::btree_map::Entry::Vacant(slot) = cards.entry(key) {
                let card = graph.user_card(*key.as_bytes()).ok_or(Incomplete)?;
                let identity = graph.identity_for_user(card.user_id).ok_or(Incomplete)?;
                if card.tenant_id != *tenant.as_bytes() {
                    return Err(Incomplete);
                }
                let source = self.root.card_records(
                    CandidateIdentity {
                        user_id: Id::from_bytes(card.user_id),
                        user_card_id: key,
                        identity_card_id: Id::from_bytes(identity.identity_card_id),
                        tenant_id: tenant,
                    },
                    now,
                )?;
                slot.insert(source);
            }
            let source = cards.get(&key).ok_or(Incomplete)?;
            let binding = match &draft.action {
                GovernanceAction::BindRuleSet { binding, .. } => {
                    if !created.insert(binding.binding_id)
                        || graph
                            .binding(*binding.binding_id.as_bytes())
                            .map_err(|_| Incomplete)?
                            .is_some()
                    {
                        return Err(Incomplete);
                    }
                    continue;
                }
                GovernanceAction::SetUserCardState { rule_sets, .. } => {
                    if source
                        .bindings
                        .iter()
                        .map(|b| b.rule_set_id)
                        .collect::<BTreeSet<_>>()
                        != rule_sets.iter().map(|h| h.rule_set_id).collect()
                    {
                        return Err(Incomplete);
                    }
                    continue;
                }
                GovernanceAction::UnbindRuleSet { binding_before, .. }
                | GovernanceAction::RevokeConfirmation { binding_before, .. }
                | GovernanceAction::ConfirmBinding {
                    binding: binding_before,
                    ..
                } => binding_before,
                _ => return Err(Incomplete),
            };
            let binding_id = binding.binding_id;
            if !created.contains(&binding_id) {
                let rows = source
                    .rules
                    .binding_confirmations
                    .get(&binding_id)
                    .ok_or(Incomplete)?;
                confirmations.entry(binding_id).or_insert_with(|| {
                    BindingConfirmationSetCandidate {
                        binding_id,
                        rule_set_id: binding.rule_set_id,
                        confirmations: rows.clone(),
                    }
                });
            }
        }
        let bindings = cards
            .into_values()
            .map(|c| {
                Ok(BindingSetCandidate {
                    user_card_id: c.requested.user_card_id,
                    owner_user_id: c.requested.user_id,
                    tenant_id: tenant,
                    generation: c.generations.binding_set.ok_or(Incomplete)?,
                    bindings: c.bindings,
                })
            })
            .collect::<Result<Vec<_>, ReplicaError>>()?;
        let binding_steps = plan_binding_sequence(batch, &bindings).map_err(|_| Incomplete)?;
        let overlay = binding_steps
            .iter()
            .filter(|b| b.overlay() == OverlayClassificationCandidate::OverlayOnly)
            .map(|b| b.operation_id())
            .collect();
        plan_binding_confirmation_sequence(batch, &confirmations.into_values().collect::<Vec<_>>())
            .map_err(|_| Incomplete)?;
        let mut heads = Vec::new();
        let mut versions = Vec::new();
        let mut consumers = Vec::new();
        use astral_authorization_root::memory_v1_db_rows::{RuleSetStatus, UserCardStatus};
        for id in sets {
            let row = graph.rule_set(*id.as_bytes()).ok_or(Incomplete)?;
            if row.owner_tenant_id != *tenant.as_bytes() {
                return Err(Incomplete);
            }
            let version = self.versions.get(&id).ok_or(Incomplete)?;
            let generation = self
                .sets
                .get(&(tenant, id))
                .ok_or(Incomplete)?
                .source_generation;
            heads.push(RuleSetHeadCandidate {
                owner_tenant_id: tenant,
                state: if row.status == RuleSetStatus::Active {
                    RuleSetState::Active
                } else {
                    RuleSetState::Retired
                },
                expected: ExpectedRuleSet {
                    rule_set_id: id,
                    generation,
                    current_version: version.version().to_vec(),
                    current_hash: *version.hash(),
                },
            });
            versions.push(RuleSetVersionCandidate {
                rule_set_id: id,
                version: std::sync::Arc::new(version.clone()),
            });
            let retiring = retire.contains(&id);
            let affected = graph
                .rule_set_change_impact(*id.as_bytes())
                .map_err(|_| Incomplete)?;
            if affected.binding_ids.len() > 4096 {
                return Err(Incomplete);
            }
            let mut bindings = Vec::with_capacity(affected.binding_ids.len());
            for key in affected.binding_ids {
                let b = graph
                    .binding(key)
                    .map_err(|_| Incomplete)?
                    .ok_or(Incomplete)?;
                let card = graph.user_card(b.user_card_id).ok_or(Incomplete)?;
                if card.tenant_id != *tenant.as_bytes()
                    || (retiring && card.status != UserCardStatus::Disabled)
                {
                    return Err(Incomplete);
                }
                bindings.push(AffectedBindingCandidate {
                    binding_id: Id::from_bytes(key),
                    rule_set_id: id,
                    user_card_id: Id::from_bytes(b.user_card_id),
                    beneficiary_user_id: Id::from_bytes(card.user_id),
                    tenant_id: tenant,
                    validity: window(b.valid_from, b.valid_until),
                    owner_scope: b.owner_scope,
                    tenant_scope: b.tenant_scope,
                });
            }
            bindings.sort_unstable_by_key(|b| b.binding_id);
            consumers.push(RuleSetConsumersCandidate {
                rule_set_id: id,
                coverage: ImpactCoverageCandidate::FullRuleSet,
                bindings,
            });
        }
        plan_rule_set_sequence(batch, &heads).map_err(|_| Incomplete)?;
        let steps = plan_governance_impact_sequence(batch, &consumers).map_err(|_| Incomplete)?;
        let plan =
            plan_governance_rule_impacts(batch, &steps, &versions).map_err(|_| Incomplete)?;
        let actor = self.root.card_source(batch.actor(), now)?;
        let outcome =
            actor.assess_untrusted_governance_delegation(&GovernanceDelegationCaptureRequest {
                batch,
                steps: &steps,
                plan: &plan,
                target_relation: policy_engine::unified_rules::TenantRelation::Unknown,
                observed_at: now,
            });
        Ok((overlay, outcome.outcome))
    }
}
