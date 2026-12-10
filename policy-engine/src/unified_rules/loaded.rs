//! Assemble candidate matches from structurally checked source observations.
//!
//! This is intentionally not an authoritative reader or admission path. A
//! repository must still establish completeness, confirmation authority and
//! scope, published state, identity, target ownership and final freshness.

use std::collections::BTreeMap;

use astral_types::unified_authorization::{
    classify_binding_confirmations, classify_rule_set_change_confirmations,
    confirmation_timeline_valid_at, AuthorizationId, BindingConfirmationRecord,
    BindingConfirmationState, BindingLayer, BindingRecord, CandidateIdentity,
    IntegrityCheckedRuleSetVersion, RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState,
};

use super::{
    analyze_candidates, BindingInput, CandidateAnalysis, CandidateOutcome, CandidateRegistry,
    CandidateRequest,
};

/// Supplied rows for one binding. Optional fields distinguish unloaded data
/// from a complete, empty result. No field proves its own provenance.
pub struct LoadedBinding<'a> {
    pub binding: &'a BindingRecord,
    pub rule_set: Option<&'a RuleSetRecord>,
    pub version_rule_set_id: Option<AuthorizationId>,
    pub version: Option<&'a IntegrityCheckedRuleSetVersion>,
    pub binding_confirmations: Option<&'a [BindingConfirmationRecord]>,
    pub change_confirmations: Option<&'a [RuleSetChangeConfirmationRecord]>,
}

pub enum LoadedBindingRow<'a> {
    Unavailable,
    Loaded(LoadedBinding<'a>),
}

fn incomplete() -> CandidateAnalysis {
    CandidateAnalysis {
        outcome: CandidateOutcome::Incomplete,
        next_transition: None,
        owner_scope: None,
        tenant_scope: None,
    }
}

/// Assemble and evaluate candidate bindings without manufacturing an admission.
///
/// Duplicate active pairs, duplicate binding IDs and multiple active overlays
/// invalidate the affected rows. A separate structurally valid DENY can still
/// determine the candidate result. The caller must prove the supplied rows are
/// the complete authoritative set; an omitted row is not an empty row.
pub fn analyze_loaded_candidates(
    request: &CandidateRequest<'_>,
    identity: CandidateIdentity,
    registry: &impl CandidateRegistry,
    rows: &[LoadedBindingRow<'_>],
) -> CandidateAnalysis {
    if [
        identity.user_id,
        identity.identity_card_id,
        identity.user_card_id,
        identity.tenant_id,
    ]
    .iter()
    .any(|id| id.as_bytes() == &[0; 16])
        || request.user_id != identity.user_id
        || request.card_tenant_id != identity.tenant_id
    {
        return incomplete();
    }

    let candidates = candidate_bindings_from_loaded(identity, request.observed_at, rows);
    analyze_candidates(request, registry, &candidates)
}

/// Interpret the same loaded binding facts for candidate scope checks. This
/// performs structural and time checks, not authoritative coverage or admission.
pub fn candidate_bindings_from_loaded<'a>(
    identity: CandidateIdentity,
    observed_at: i64,
    rows: &[LoadedBindingRow<'a>],
) -> Vec<BindingInput<'a>> {
    if observed_at <= 0
        || [
            identity.user_id,
            identity.identity_card_id,
            identity.user_card_id,
            identity.tenant_id,
        ]
        .iter()
        .any(|id| id.as_bytes() == &[0; 16])
    {
        return vec![BindingInput::Incomplete];
    }

    let mut binding_counts = BTreeMap::new();
    let mut rule_set_counts = BTreeMap::new();
    let mut overlay_count = 0usize;
    for row in rows {
        if let LoadedBindingRow::Loaded(loaded) = row {
            *binding_counts
                .entry(loaded.binding.binding_id)
                .or_insert(0usize) += 1;
            if loaded.binding.removal.is_none() {
                *rule_set_counts
                    .entry(loaded.binding.rule_set_id)
                    .or_insert(0usize) += 1;
                if loaded.binding.layer == BindingLayer::Overlay {
                    overlay_count += 1;
                }
            }
        }
    }

    let mut candidates = Vec::with_capacity(rows.len());
    for row in rows {
        let LoadedBindingRow::Loaded(loaded) = row else {
            candidates.push(BindingInput::Incomplete);
            continue;
        };
        let binding = loaded.binding;
        let duplicate_binding = binding_counts.get(&binding.binding_id).copied() != Some(1);
        let duplicate_set = binding.removal.is_none()
            && rule_set_counts.get(&binding.rule_set_id).copied() != Some(1);
        let duplicate_overlay = binding.removal.is_none()
            && binding.layer == BindingLayer::Overlay
            && overlay_count > 1;
        if [
            binding.binding_id,
            binding.user_card_id,
            binding.rule_set_id,
        ]
        .iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || binding.user_card_id != identity.user_card_id
            || duplicate_binding
            || duplicate_set
            || duplicate_overlay
            || binding.validity.is_some_and(|window| !window.is_valid())
            || binding
                .removal
                .is_some_and(|removal| !removal.is_effective_at(observed_at))
        {
            candidates.push(BindingInput::Incomplete);
            continue;
        }
        if binding.removal.is_some() {
            candidates.push(BindingInput::Withdrawn);
            continue;
        }

        let (Some(rule_set), Some(version), Some(version_rule_set_id), Some(confirmations)) = (
            loaded.rule_set,
            loaded.version,
            loaded.version_rule_set_id,
            loaded.binding_confirmations,
        ) else {
            candidates.push(BindingInput::Incomplete);
            continue;
        };
        if confirmations.iter().any(|confirmation| {
            !confirmation_timeline_valid_at(
                &confirmation.confirmed_at,
                confirmation.revocation,
                observed_at,
            )
        }) {
            candidates.push(BindingInput::Incomplete);
            continue;
        }
        if rule_set.rule_set_id != binding.rule_set_id
            || version_rule_set_id != binding.rule_set_id
            || rule_set.owner_tenant_id != identity.tenant_id
            || rule_set.state != RuleSetState::Active
            || rule_set.current_version.as_slice() != version.version()
        {
            candidates.push(BindingInput::Incomplete);
            continue;
        }
        let binding_confirmation = classify_binding_confirmations(
            confirmations,
            binding.binding_id,
            binding.rule_set_id,
            identity.user_id,
        );
        if binding_confirmation == BindingConfirmationState::Withdrawn {
            candidates.push(BindingInput::Withdrawn);
            continue;
        }
        let Some(changes) = loaded.change_confirmations else {
            candidates.push(BindingInput::Incomplete);
            continue;
        };
        if changes.iter().any(|confirmation| {
            !confirmation_timeline_valid_at(
                &confirmation.confirmed_at,
                confirmation.revocation,
                observed_at,
            )
        }) {
            candidates.push(BindingInput::Incomplete);
            continue;
        }
        let change_confirmation = classify_rule_set_change_confirmations(
            changes,
            binding.rule_set_id,
            &rule_set.current_version,
        );
        candidates.push(BindingInput::Present {
            version,
            validity: binding.validity,
            owner_scope: binding.owner_scope,
            tenant_scope: binding.tenant_scope,
            binding_confirmation,
            change_confirmation,
        });
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_rules::{CandidateTarget, RegistryState};
    use astral_types::unified_authorization::{
        canonical_rule_set_version_bytes, rule_set_version_digest, BindingConfirmationRecord,
        OwnerScope, RuleSetChangeConfirmationRecord, TenantScope,
    };

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    struct Registry;

    impl CandidateRegistry for Registry {
        fn state(&self, resource: &str, action: &str) -> RegistryState {
            if resource == "invoice" && action == "read" {
                RegistryState::Active
            } else {
                RegistryState::Inactive
            }
        }
    }

    struct Fixture {
        binding: BindingRecord,
        rule_set: RuleSetRecord,
        version: IntegrityCheckedRuleSetVersion,
        binding_confirmations: Vec<BindingConfirmationRecord>,
        change_confirmations: Vec<RuleSetChangeConfirmationRecord>,
    }

    impl Fixture {
        fn new(binding: u8, rule_set: u8, content: &[u8]) -> Self {
            let input = canonical_rule_set_version_bytes(b"2", content, b"time");
            let hash = rule_set_version_digest(b"2", content, b"time");
            Self {
                binding: BindingRecord {
                    binding_id: id(binding),
                    user_card_id: id(3),
                    rule_set_id: id(rule_set),
                    layer: BindingLayer::Base,
                    validity: None,
                    owner_scope: OwnerScope::SelfUser,
                    tenant_scope: TenantScope::SelfTenant,
                    removal: None,
                },
                rule_set: RuleSetRecord {
                    rule_set_id: id(rule_set),
                    owner_tenant_id: id(2),
                    current_version: b"2".to_vec(),
                    state: RuleSetState::Active,
                },
                version: IntegrityCheckedRuleSetVersion::verify(
                    b"2", content, b"time", &input, &hash,
                )
                .unwrap(),
                binding_confirmations: vec![BindingConfirmationRecord {
                    confirmation_id: id(7),
                    binding_id: id(binding),
                    rule_set_id: id(rule_set),
                    observed_version: b"1".to_vec(),
                    confirmer_user_id: id(8),
                    scope: b"scope".to_vec(),
                    operation_id: b"op".to_vec(),
                    confirmed_at: b"1".to_vec(),
                    revocation: None,
                }],
                change_confirmations: vec![RuleSetChangeConfirmationRecord {
                    confirmation_id: id(9),
                    rule_set_id: id(rule_set),
                    version: b"2".to_vec(),
                    confirmer_user_id: id(8),
                    affected_scope: b"scope".to_vec(),
                    operation_id: b"op".to_vec(),
                    confirmed_at: b"1".to_vec(),
                    revocation: None,
                }],
            }
        }

        fn row(&self) -> LoadedBindingRow<'_> {
            LoadedBindingRow::Loaded(LoadedBinding {
                binding: &self.binding,
                rule_set: Some(&self.rule_set),
                version_rule_set_id: Some(self.rule_set.rule_set_id),
                version: Some(&self.version),
                binding_confirmations: Some(&self.binding_confirmations),
                change_confirmations: Some(&self.change_confirmations),
            })
        }
    }

    fn identity() -> CandidateIdentity {
        CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(4),
            user_card_id: id(3),
            tenant_id: id(2),
        }
    }

    fn request() -> CandidateRequest<'static> {
        CandidateRequest {
            user_id: id(1),
            card_tenant_id: id(2),
            resource: "invoice",
            action: "read",
            observed_at: 10,
            target: CandidateTarget::TypeOnly,
        }
    }

    const ALLOW: &[u8] =
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#;
    const DENY: &[u8] =
        br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#;

    #[test]
    fn current_version_and_both_confirmation_sets_are_required() {
        let mut fixture = Fixture::new(10, 20, ALLOW);
        assert_eq!(
            analyze_loaded_candidates(&request(), identity(), &Registry, &[fixture.row()]).outcome,
            CandidateOutcome::PossibleAllow
        );
        fixture.rule_set.current_version = b"3".to_vec();
        assert_eq!(
            analyze_loaded_candidates(&request(), identity(), &Registry, &[fixture.row()]).outcome,
            CandidateOutcome::Incomplete
        );
        fixture.rule_set.current_version = b"2".to_vec();
        fixture.change_confirmations.clear();
        assert_eq!(
            analyze_loaded_candidates(&request(), identity(), &Registry, &[fixture.row()]).outcome,
            CandidateOutcome::Incomplete
        );
    }

    #[test]
    fn self_confirmed_binding_is_incomplete_but_another_valid_deny_wins() {
        let mut bad = Fixture::new(10, 20, ALLOW);
        bad.binding_confirmations[0].confirmer_user_id = id(1);
        let deny = Fixture::new(11, 21, DENY);
        assert_eq!(
            analyze_loaded_candidates(&request(), identity(), &Registry, &[bad.row()]).outcome,
            CandidateOutcome::Incomplete
        );
        assert_eq!(
            analyze_loaded_candidates(&request(), identity(), &Registry, &[bad.row(), deny.row()])
                .outcome,
            CandidateOutcome::MatchingDeny
        );
    }

    #[test]
    fn future_or_malformed_confirmation_cannot_hide_a_deny() {
        let allow = Fixture::new(10, 20, ALLOW);
        let mut deny = Fixture::new(11, 21, DENY);
        deny.binding_confirmations[0].confirmed_at = b"11".to_vec();
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.binding_confirmations[0].confirmed_at = b"1".to_vec();
        deny.change_confirmations[0].confirmed_at = b"not-a-time".to_vec();
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.change_confirmations[0].confirmed_at = b"11".to_vec();
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.change_confirmations[0].confirmed_at = b"10".to_vec();
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::MatchingDeny
        );
    }

    #[test]
    fn duplicate_rule_set_bindings_cannot_be_used_as_an_allow() {
        let first = Fixture::new(10, 20, ALLOW);
        let second = Fixture::new(11, 20, ALLOW);
        let deny = Fixture::new(12, 21, DENY);
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[first.row(), second.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[first.row(), second.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::MatchingDeny
        );
    }

    #[test]
    fn malformed_removal_or_revocation_cannot_hide_a_deny() {
        use astral_types::unified_authorization::Removal;

        let allow = Fixture::new(10, 20, ALLOW);
        let mut deny = Fixture::new(11, 21, DENY);
        deny.binding_confirmations[0].revocation = Some(Removal {
            removed_at: 0,
            removed_by: id(8),
        });
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.binding_confirmations[0]
            .revocation
            .as_mut()
            .unwrap()
            .removed_at = 11;
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.binding_confirmations[0].revocation = None;
        deny.binding.removal = Some(Removal {
            removed_at: 11,
            removed_by: id(8),
        });
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
        deny.binding.removal.as_mut().unwrap().removed_at = 10;
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::PossibleAllow
        );
        deny.binding.removal = None;
        let mut later = deny.change_confirmations[0].clone();
        later.confirmation_id = id(13);
        later.revocation = Some(Removal {
            removed_at: 11,
            removed_by: id(8),
        });
        deny.change_confirmations.push(later);
        assert_eq!(
            analyze_loaded_candidates(
                &request(),
                identity(),
                &Registry,
                &[allow.row(), deny.row()]
            )
            .outcome,
            CandidateOutcome::Incomplete
        );
    }
}
