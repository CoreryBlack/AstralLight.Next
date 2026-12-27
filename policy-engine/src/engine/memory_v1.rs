use super::PolicyEngine;
use crate::hit_stats::TimingBreakdown;
impl PolicyEngine {
    /// memory—v1: Evaluate one request against its request-lifecycle root reader.
    ///
    /// This is the memory—v1 formal decision entry. `root` must be the request's
    /// one scope extension and `session` the authority-verified facts bound to
    /// that same scope; identity comes only from the session, never from headers.
    /// The evaluation reads the reader's single phase, requires a `Serving` root,
    /// and rechecks root metadata and trusted time before `Allow`. Any root,
    /// session, scope, rule or time failure yields `Pending`; a complete phase
    /// without a matching confirmed allow (or with a matching deny) yields `Deny`.
    pub fn evaluate_memory_v1(
        &self,
        root: &astral_authorization_root::memory_v1_request::RequestRootExtension,
        session: &astral_authorization_root::memory_v1_session::RequestSessionExtension,
        request: &crate::memory_v1_formal::MemoryV1Request<'_>,
    ) -> crate::memory_v1_formal::MemoryV1Evaluation {
        let start = std::time::Instant::now();
        let evaluation = crate::memory_v1_formal::evaluate_memory_v1(root, session, request);
        let timing = TimingBreakdown {
            total_ns: start.elapsed().as_nanos() as u64,
            ..TimingBreakdown::default()
        };
        self.record_evaluation(
            evaluation.decision == crate::memory_v1_formal::MemoryV1Decision::Allow,
            &timing,
        );
        evaluation
    }

    /// memory—v1: Evaluate one rule-set change confirmation and count the result.
    /// The resulting admission does not authorize a compound mutation or commit.
    pub fn evaluate_memory_v1_rule_set_change(
        &self,
        root: &astral_authorization_root::memory_v1_request::RequestRootExtension,
        session: &astral_authorization_root::memory_v1_session::RequestSessionExtension,
        request: &crate::memory_v1_formal::MemoryV1Request<'_>,
        intent: crate::memory_v1_formal::MemoryV1RuleSetChangeIntent,
    ) -> crate::memory_v1_formal::MemoryV1Evaluation {
        let start = std::time::Instant::now();
        let evaluation = crate::memory_v1_formal::evaluate_memory_v1_rule_set_change(
            root, session, request, intent,
        );
        let timing = TimingBreakdown {
            total_ns: start.elapsed().as_nanos() as u64,
            ..TimingBreakdown::default()
        };
        self.record_evaluation(
            evaluation.decision == crate::memory_v1_formal::MemoryV1Decision::Allow,
            &timing,
        );
        evaluation
    }

    /// memory—v1: Evaluate all same-request actions with one shared final check.
    /// The result is an authorization observation only; it is not a mutation or
    /// commit capability.
    pub fn evaluate_memory_v1_compound(
        &self,
        root: &astral_authorization_root::memory_v1_request::RequestRootExtension,
        session: &astral_authorization_root::memory_v1_session::RequestSessionExtension,
        request: &crate::memory_v1_compound::MemoryV1CompoundRequest<'_>,
    ) -> crate::memory_v1_compound::MemoryV1CompoundEvaluation {
        let start = std::time::Instant::now();
        let evaluation =
            crate::memory_v1_compound::evaluate_memory_v1_compound(root, session, request);
        let timing = TimingBreakdown {
            total_ns: start.elapsed().as_nanos() as u64,
            ..TimingBreakdown::default()
        };
        self.record_evaluation(
            evaluation.decision == crate::memory_v1_formal::MemoryV1Decision::Allow,
            &timing,
        );
        evaluation
    }

    /// memory—v1: Evaluate a complete confirmation batch in one root phase.
    pub fn evaluate_memory_v1_confirmation_batch(
        &self,
        root: &astral_authorization_root::memory_v1_request::RequestRootExtension,
        session: &astral_authorization_root::memory_v1_session::RequestSessionExtension,
        request: &crate::memory_v1_batch::MemoryV1BatchRequest<'_>,
    ) -> crate::memory_v1_batch::MemoryV1BatchEvaluation {
        let start = std::time::Instant::now();
        let evaluation = crate::memory_v1_batch::evaluate_memory_v1_batch(root, session, request);
        let timing = TimingBreakdown {
            total_ns: start.elapsed().as_nanos() as u64,
            ..TimingBreakdown::default()
        };
        self.record_evaluation(
            evaluation.decision == crate::memory_v1_formal::MemoryV1Decision::Allow,
            &timing,
        );
        evaluation
    }

    /// Inspect a candidate on the same reader without granting authority.
    pub async fn evaluate_with_request_root_and_candidate_identity(
        &self,
        ctx: &astral_types::PolicyContext,
        root: astral_authorization_root::memory_v1_request::RequestRootExtension,
        identity: astral_types::unified_authorization::CandidateIdentity,
    ) -> astral_types::PolicyDecision {
        let _ = root.with_reader(|reader| {
            crate::memory_v1_candidate::inspect_typed_request_candidate(reader, &identity)
        });
        self.evaluate_with_request_root(ctx, root).await
    }

    /// A candidate reader alone cannot establish a verified session.
    pub async fn evaluate_with_request_root(
        &self,
        ctx: &astral_types::PolicyContext,
        root: astral_authorization_root::memory_v1_request::RequestRootExtension,
    ) -> astral_types::PolicyDecision {
        use astral_types::{Effect, EvaluationStep, PolicyDecision};
        let start = std::time::Instant::now();
        let status = root.with_reader(|reader| reader.is_current());
        tracing::debug!(?status, "candidate observation without session");
        self.record_evaluation(
            false,
            &TimingBreakdown {
                total_ns: start.elapsed().as_nanos() as u64,
                ..TimingBreakdown::default()
            },
        );
        PolicyDecision {
            allowed: false,
            reason: "AUTHORIZATION_PENDING".to_owned(),
            matched_rule: Some("policy_engine:candidate_without_session".to_owned()),
            audit_required: true,
            evaluation_path: vec![EvaluationStep {
                phase: "FORMAL_EVALUATION".to_owned(),
                result: Effect::Deny,
                detail: format!(
                    "candidate without verified session; fail-closed pending, resource={}",
                    ctx.resource.as_deref().unwrap_or("")
                ),
                matched_rule_id: None,
                source: None,
            }],
            matched_rule_id: None,
            condition_results: None,
            snapshot_version: None,
            org_provenance: None,
        }
    }
}
