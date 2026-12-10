//! One engine entry with a sealed request contract for each authorization edition.

use astral_types::{PolicyContext, PolicyDecision};

use super::{PolicyEngine, RuleRepository};

pub(super) mod sealed {
    use super::PolicyEngine;

    #[async_trait::async_trait]
    pub trait Evaluator<R: Send + Sync>: Sync {
        type Output: Send;
        async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output;
    }
}

/// A request contract implemented by this crate, not by external callers.
pub trait PolicyInput<R: Send + Sync>: sealed::Evaluator<R, Output = Self::Decision> {
    type Decision: Send;
}

impl<R: RuleRepository> PolicyInput<R> for PolicyContext {
    type Decision = PolicyDecision;
}

#[async_trait::async_trait]
impl<R: RuleRepository> sealed::Evaluator<R> for PolicyContext {
    type Output = PolicyDecision;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        engine.evaluate_v6(self, repository).await
    }
}

impl PolicyEngine {
    /// The sole formal decision entry. The sealed request type selects its
    /// edition and its corresponding trusted repository contract.
    pub async fn evaluate<R, C>(&self, context: &C, repository: &R) -> C::Decision
    where
        R: Send + Sync,
        C: PolicyInput<R>,
    {
        sealed::Evaluator::evaluate_by_engine(context, self, repository).await
    }
}
