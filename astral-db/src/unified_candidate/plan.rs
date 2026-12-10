//! Connect untrusted captured rows to the pure candidate rule planner.

use std::collections::BTreeMap;

use astral_types::unified_authorization::{
    validate_card_references, IntegrityCheckedRuleSetVersion, LifecycleState,
};
use policy_engine::unified_rules::{
    analyze_loaded_candidates, CandidateAnalysis, CandidateOutcome, CandidateRequest,
    LoadedBinding, LoadedBindingRow,
};

use super::{CaptureCoverage, CardCandidateCapture};

/// Candidate analysis and its explicit source-coverage status; never admission.
#[derive(Debug)]
pub struct CardCandidatePlan {
    pub analysis: CandidateAnalysis,
    pub coverage: CaptureCoverage,
}

fn incomplete(coverage: CaptureCoverage) -> CardCandidatePlan {
    CardCandidatePlan {
        analysis: CandidateAnalysis {
            outcome: CandidateOutcome::Incomplete,
            next_transition: None,
            owner_scope: None,
            tenant_scope: None,
        },
        coverage,
    }
}

impl CardCandidateCapture {
    /// Share the checked version/loaded-row assembly with candidate planners.
    /// The closure cannot outlive the local checked versions.
    pub(super) fn with_loaded_bindings<T>(
        &self,
        evaluate: impl FnOnce(&[LoadedBindingRow<'_>]) -> T,
    ) -> T {
        let mut checked_versions = BTreeMap::new();
        for (rule_set_id, source) in &self.rules.rule_sets {
            let Some(version) = &source.current_version else {
                continue;
            };
            if let Ok(checked) = IntegrityCheckedRuleSetVersion::verify(
                &version.version,
                &version.content,
                &version.timestamp,
                &version.hash_input,
                &version.hash,
            ) {
                checked_versions.insert(*rule_set_id, checked);
            }
        }
        let rows: Vec<_> = self
            .bindings
            .iter()
            .map(|binding| {
                let source = self.rules.rule_sets.get(&binding.rule_set_id);
                LoadedBindingRow::Loaded(LoadedBinding {
                    binding,
                    rule_set: source.and_then(|source| source.rule_set.as_ref()),
                    version_rule_set_id: source
                        .and_then(|source| source.current_version.as_ref())
                        .map(|version| version.rule_set_id),
                    version: checked_versions.get(&binding.rule_set_id),
                    binding_confirmations: self
                        .rules
                        .binding_confirmations
                        .get(&binding.binding_id)
                        .map(Vec::as_slice),
                    change_confirmations: source
                        .filter(|source| source.rule_set.is_some())
                        .map(|source| source.change_confirmations.as_slice()),
                })
            })
            .collect();
        evaluate(&rows)
    }

    /// Analyze structurally captured facts without producing an authorization.
    ///
    /// The registry, observed time and every source row are still untrusted;
    /// confirmation authority, durable publication, target ownership, coverage
    /// and final freshness are not established here. The result must not be
    /// translated to an `ALLOW` or a durable `DENY` by a caller. Its time
    /// boundary covers captured card, binding and rule windows only; a caller
    /// must also include session, target and other external validity boundaries.
    pub fn analyze_untrusted_sources(&self, request: &CandidateRequest<'_>) -> CardCandidatePlan {
        if self.observed_at <= 0 || self.observed_at != request.observed_at {
            return incomplete(self.coverage);
        }
        let (Some(user), Some(identity), Some(card), Some(tenant)) = (
            &self.user,
            &self.identity_card,
            &self.user_card,
            &self.tenant,
        ) else {
            return incomplete(self.coverage);
        };
        let Some(registry) = self.registry.as_ref() else {
            return incomplete(self.coverage);
        };
        if self.generations.registry != Some(registry.generation()) {
            return incomplete(self.coverage);
        }
        if user.user_id != self.requested.user_id
            || user.state != LifecycleState::Active
            || tenant.tenant_id != self.requested.tenant_id
            || tenant.state != LifecycleState::Active
            || validate_card_references(self.requested, identity, card, request.observed_at)
                .is_err()
        {
            return incomplete(self.coverage);
        }

        let mut analysis = self.with_loaded_bindings(|rows| {
            analyze_loaded_candidates(request, self.requested, registry, rows)
        });
        for window in [card.validity, identity.validity].into_iter().flatten() {
            for boundary in [window.from, window.until].into_iter().flatten() {
                if boundary > request.observed_at {
                    analysis.next_transition = Some(
                        analysis
                            .next_transition
                            .map_or(boundary, |current| current.min(boundary)),
                    );
                }
            }
        }
        CardCandidatePlan {
            analysis,
            coverage: self.coverage,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_candidate::{
        CandidateSourceGenerations, RuleSetCandidateCapture, SourceRulesCapture,
    };
    use astral_types::unified_authorization::{
        canonical_rule_set_version_bytes, rule_set_version_digest, AuthorizationId,
        BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
        IdentityCardRecord, OwnerScope, RegistrationState, RegistryEntry, RegistrySnapshot,
        RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState, RuleSetVersionRecord,
        TenantRecord, TenantScope, UserCardRecord, UserCardState, UserRecord,
    };
    use policy_engine::unified_rules::CandidateTarget;
    use std::num::NonZeroU64;

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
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

    fn capture() -> CardCandidateCapture {
        let content =
            br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#;
        let hash_input = canonical_rule_set_version_bytes(b"2", content, b"time");
        let hash = rule_set_version_digest(b"2", content, b"time");
        let binding = BindingRecord {
            binding_id: id(5),
            user_card_id: id(3),
            rule_set_id: id(6),
            layer: BindingLayer::Base,
            validity: None,
            owner_scope: OwnerScope::SelfUser,
            tenant_scope: TenantScope::SelfTenant,
            removal: None,
        };
        let confirmation = BindingConfirmationRecord {
            confirmation_id: id(7),
            binding_id: id(5),
            rule_set_id: id(6),
            observed_version: b"1".to_vec(),
            confirmer_user_id: id(8),
            scope: b"scope".to_vec(),
            operation_id: b"op".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        };
        let change = RuleSetChangeConfirmationRecord {
            confirmation_id: id(9),
            rule_set_id: id(6),
            version: b"2".to_vec(),
            confirmer_user_id: id(8),
            affected_scope: b"scope".to_vec(),
            operation_id: b"op".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        };
        let rule_set = RuleSetCandidateCapture {
            rule_set: Some(RuleSetRecord {
                rule_set_id: id(6),
                owner_tenant_id: id(2),
                current_version: b"2".to_vec(),
                state: RuleSetState::Active,
            }),
            generation: None,
            current_version: Some(RuleSetVersionRecord {
                rule_set_id: id(6),
                version: b"2".to_vec(),
                content: content.to_vec(),
                timestamp: b"time".to_vec(),
                hash_input,
                hash: hash.to_vec(),
            }),
            change_confirmations: vec![change],
        };
        CardCandidateCapture {
            observed_at: 10,
            requested: CandidateIdentity {
                user_id: id(1),
                identity_card_id: id(4),
                user_card_id: id(3),
                tenant_id: id(2),
            },
            user: Some(UserRecord {
                user_id: id(1),
                state: astral_types::unified_authorization::LifecycleState::Active,
            }),
            identity_card: Some(IdentityCardRecord {
                identity_card_id: id(4),
                user_id: id(1),
                state: astral_types::unified_authorization::LifecycleState::Active,
                validity: None,
            }),
            user_card: Some(UserCardRecord {
                user_card_id: id(3),
                user_id: id(1),
                tenant_id: id(2),
                state: UserCardState::Active,
                validity: None,
            }),
            tenant: Some(TenantRecord {
                tenant_id: id(2),
                parent_tenant_id: None,
                state: astral_types::unified_authorization::LifecycleState::Active,
            }),
            bindings: vec![binding],
            rules: SourceRulesCapture {
                binding_confirmations: BTreeMap::from([(id(5), vec![confirmation])]),
                rule_sets: BTreeMap::from([(id(6), rule_set)]),
            },
            registry: Some(
                RegistrySnapshot::new(
                    NonZeroU64::MIN,
                    [RegistryEntry {
                        resource: "invoice".into(),
                        actions: vec!["read".into()],
                        state: RegistrationState::Active,
                    }],
                )
                .unwrap(),
            ),
            generations: CandidateSourceGenerations {
                identity: None,
                binding_set: None,
                registry: Some(NonZeroU64::MIN),
                tenant_tree: None,
            },
            coverage: CaptureCoverage::Unknown,
        }
    }

    #[test]
    fn candidate_match_retains_unknown_coverage() {
        let plan = capture().analyze_untrusted_sources(&request());
        assert_eq!(plan.analysis.outcome, CandidateOutcome::PossibleAllow);
        assert_eq!(plan.coverage, CaptureCoverage::Unknown);
    }

    #[test]
    fn observation_time_mismatch_cannot_form_an_allow_candidate() {
        let mut candidate = capture();
        candidate.observed_at = 11;
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
        candidate.observed_at = 0;
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
    }

    #[test]
    fn mismatched_identity_or_corrupt_version_stays_incomplete() {
        let mut candidate = capture();
        candidate.user_card.as_mut().unwrap().tenant_id = id(10);
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
        let mut candidate = capture();
        candidate
            .rules
            .rule_sets
            .get_mut(&id(6))
            .unwrap()
            .current_version
            .as_mut()
            .unwrap()
            .hash[0] ^= 1;
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
    }

    #[test]
    fn missing_or_drifting_registry_cannot_form_an_allow_candidate() {
        let mut candidate = capture();
        candidate.registry = None;
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
        let mut candidate = capture();
        candidate.generations.registry = NonZeroU64::new(2);
        assert_eq!(
            candidate
                .analyze_untrusted_sources(&request())
                .analysis
                .outcome,
            CandidateOutcome::Incomplete
        );
    }

    #[test]
    fn card_expiry_is_included_in_the_candidate_time_boundary() {
        use astral_types::unified_authorization::ValidityWindow;

        let mut candidate = capture();
        candidate.user_card.as_mut().unwrap().validity = Some(ValidityWindow {
            from: Some(0),
            until: Some(15),
        });
        let plan = candidate.analyze_untrusted_sources(&request());
        assert_eq!(plan.analysis.outcome, CandidateOutcome::PossibleAllow);
        assert_eq!(plan.analysis.next_transition, Some(15));
    }

    #[test]
    fn dependency_candidates_require_matching_generations_and_remain_unproven() {
        use crate::unified_candidate::CandidateDependencyBuildError;
        use crate::unified_session_candidate::SessionDependencyCandidate;
        use policy_engine::unified_rules::{
            compare_candidate_dependencies, CandidateFreshness, CandidateSessionBinding,
            CandidateSessionDependency, CandidateTokenSession, TargetDependency,
        };
        use std::num::NonZeroU64;

        let one = NonZeroU64::MIN;
        let mut candidate = capture();
        let session = SessionDependencyCandidate {
            identity: candidate.requested,
            dependency: CandidateSessionDependency {
                token: CandidateTokenSession {
                    binding: CandidateSessionBinding {
                        session_id: id(10),
                        token_id: id(11),
                        family_id: id(12),
                        generation: one,
                        epoch: one,
                    },
                    token_expires_at: 1_000,
                    token_digest: [13; 32],
                },
                source_facts_hash: [12; 32],
                valid_until: 1_000,
            },
            coverage: CaptureCoverage::Unknown,
        };
        candidate.generations = CandidateSourceGenerations {
            identity: Some(one),
            binding_set: Some(one),
            registry: Some(one),
            tenant_tree: Some(one),
        };
        candidate
            .rules
            .rule_sets
            .get_mut(&id(6))
            .unwrap()
            .generation = Some(one);
        let first = candidate
            .dependency_candidate([1; 32], &session, TargetDependency::TypeOnly, None, 10)
            .unwrap();
        assert_eq!(first.coverage, CaptureCoverage::Unknown);
        candidate
            .rules
            .binding_confirmations
            .get_mut(&id(5))
            .unwrap()[0]
            .scope = b"changed".to_vec();
        // This hand-built candidate models a separate later observation.
        candidate.observed_at = 11;
        let changed_without_generation = candidate
            .dependency_candidate([1; 32], &session, TargetDependency::TypeOnly, None, 11)
            .unwrap();
        assert_eq!(
            compare_candidate_dependencies(
                &first.snapshot,
                &changed_without_generation.snapshot,
                10,
                11,
                None
            ),
            CandidateFreshness::Changed
        );
        candidate
            .rules
            .binding_confirmations
            .get_mut(&id(5))
            .unwrap()[0]
            .scope = b"scope".to_vec();
        candidate.generations.binding_set = NonZeroU64::new(2);
        let second = candidate
            .dependency_candidate([1; 32], &session, TargetDependency::TypeOnly, None, 11)
            .unwrap();
        assert_eq!(
            compare_candidate_dependencies(&first.snapshot, &second.snapshot, 10, 11, None),
            CandidateFreshness::Changed
        );
        candidate.generations.registry = NonZeroU64::new(2);
        assert!(matches!(
            candidate.dependency_candidate([1; 32], &session, TargetDependency::TypeOnly, None, 11),
            Err(CandidateDependencyBuildError::RegistryMismatch)
        ));
        let mut wrong_session = session;
        wrong_session.identity.user_card_id = id(99);
        assert!(matches!(
            candidate.dependency_candidate(
                [1; 32],
                &wrong_session,
                TargetDependency::TypeOnly,
                None,
                11
            ),
            Err(CandidateDependencyBuildError::Invalid)
        ));
    }

    #[test]
    fn shared_rule_updates_change_the_reference_without_rewriting_card_relations() {
        let one = NonZeroU64::MIN;
        let mut candidate = capture();
        candidate.generations = CandidateSourceGenerations {
            identity: Some(one),
            binding_set: Some(one),
            registry: Some(one),
            tenant_tree: Some(one),
        };
        candidate
            .rules
            .rule_sets
            .get_mut(&id(6))
            .unwrap()
            .generation = Some(one);
        let before = candidate.projection_candidate(10).unwrap();
        assert_eq!(before.coverage, CaptureCoverage::Unknown);
        let source = candidate.rules.rule_sets.get_mut(&id(6)).unwrap();
        source.generation = NonZeroU64::new(2);
        source.rule_set.as_mut().unwrap().current_version = b"3".to_vec();
        source.change_confirmations[0].version = b"3".to_vec();
        let version = source.current_version.as_mut().unwrap();
        version.version = b"3".to_vec();
        version.hash_input = canonical_rule_set_version_bytes(
            &version.version,
            &version.content,
            &version.timestamp,
        );
        version.hash =
            rule_set_version_digest(&version.version, &version.content, &version.timestamp)
                .to_vec();
        let after_version = candidate.projection_candidate(10).unwrap();
        assert_eq!(before.relation_hash, after_version.relation_hash);
        assert_ne!(before.shared_rule_sets, after_version.shared_rule_sets);

        candidate
            .rules
            .rule_sets
            .get_mut(&id(6))
            .unwrap()
            .change_confirmations[0]
            .affected_scope = b"changed scope".to_vec();
        let after_change_confirmation = candidate.projection_candidate(10).unwrap();
        assert_eq!(
            after_version.relation_hash,
            after_change_confirmation.relation_hash
        );
        assert_ne!(
            after_version.shared_rule_sets,
            after_change_confirmation.shared_rule_sets
        );

        candidate
            .rules
            .binding_confirmations
            .get_mut(&id(5))
            .unwrap()[0]
            .scope = b"changed".to_vec();
        let after_binding = candidate.projection_candidate(10).unwrap();
        assert_ne!(
            after_change_confirmation.relation_hash,
            after_binding.relation_hash
        );
        assert_eq!(
            after_change_confirmation.shared_rule_sets,
            after_binding.shared_rule_sets
        );
    }
}
