//! Bound to the hosting node for one HTTP request, never process-global.
use super::{PublishedReplica, RelationChange};
use astral_common::unified_gateway::VerifiedUnifiedGatewayContext;
use astral_types::unified_authorization::AuthorizationId as Id;
use policy_engine::{UnifiedMutationCandidate, UnifiedPolicyDecision};
use std::{sync::Arc, time::Instant};
pub struct Creation<'a> {
    pub gateway: &'a VerifiedUnifiedGatewayContext,
    pub operation: Id,
    pub change: RelationChange,
    pub actions: Vec<(&'static str, Id)>,
    pub deadline: Instant,
    pub reconcile: bool,
}
pub enum CreationError {
    Conflict,
    Unknown,
    Denied(Box<UnifiedPolicyDecision>),
}
#[async_trait::async_trait]
pub trait AuthorityAccess: Send + Sync {
    fn current(&self) -> Option<Arc<PublishedReplica>>;
    async fn create(
        &self,
        request: Creation<'_>,
    ) -> Result<Vec<UnifiedMutationCandidate>, CreationError>;
}
tokio::task_local! {static ONLINE:Arc<dyn AuthorityAccess>;}
pub fn online() -> Option<Arc<dyn AuthorityAccess>> {
    ONLINE.try_with(Arc::clone).ok()
}
pub async fn in_authority<F: std::future::Future>(a: Arc<dyn AuthorityAccess>, f: F) -> F::Output {
    ONLINE.scope(a, f).await
}
