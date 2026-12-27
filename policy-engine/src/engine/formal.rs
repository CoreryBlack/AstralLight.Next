//! DarkStar retirement boundary for callers still presenting integer identities.
//! No repository, published grant, ORG_SCOPE or circuit breaker can grant access.
use super::PolicyEngine;
use crate::hit_stats::TimingBreakdown;
use astral_types::{Effect, EvaluationStep, PolicyContext, PolicyDecision};

impl PolicyEngine {
    pub(super) fn retired_evaluation_pending(&self, ctx: &PolicyContext) -> PolicyDecision {
        let start = std::time::Instant::now();
        let decision = PolicyDecision {
            allowed: false,
            reason: "AUTHORIZATION_PENDING".to_owned(),
            matched_rule: Some("policy_engine:legacy_formal_evaluation_retired".to_owned()),
            audit_required: true,
            evaluation_path: vec![EvaluationStep {
                phase: "FORMAL_EVALUATION".to_owned(),
                result: Effect::Deny,
                detail: format!(
                    "legacy V6/V7 formal evaluation chain retired (memory—v1); fail-closed pending, resource={}",
                    ctx.resource.as_deref().unwrap_or("")
                ),
                matched_rule_id: None,
                source: None,
            }],
            matched_rule_id: None,
            condition_results: None,
            snapshot_version: None,
            org_provenance: None,
        };
        self.record_evaluation(
            false,
            &TimingBreakdown {
                total_ns: start.elapsed().as_nanos() as u64,
                ..TimingBreakdown::default()
            },
        );
        decision
    }
    /// Legacy simulation follows the same retirement boundary.
    pub async fn simulate<R: Send + Sync>(&self, ctx: &PolicyContext, repo: &R) -> PolicyDecision {
        self.evaluate(ctx, repo).await
    }
}
