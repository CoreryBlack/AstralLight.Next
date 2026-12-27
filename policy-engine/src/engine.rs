//! DarkStar card evaluation and distributed authority validation.
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::hit_stats::{AtomicHitStats, HitStats, TimingBreakdown};

mod dispatch;
mod formal;
mod memory_v1;
mod unified;

pub use dispatch::PolicyInput;
pub use unified::*;

/// PolicyEngine（线程安全，统计采用原子快照）
pub struct PolicyEngine {
    stats: AtomicHitStats,
    unified_rule_index: Option<Arc<UnifiedRuleIndex>>,
    /// Trusted verification key for unified authority observations. Absence is
    /// fail-closed.
    unified_platform_tenant: Option<astral_types::unified_authorization::AuthorizationId>,
    unified_authority_key: Option<ed25519_dalek::VerifyingKey>,
    /// Identity of the composition-owned local replica issuer, when enabled.
    unified_local_issuer: Option<Arc<()>>,
    /// Optional local deny-only gate. It never replaces authority observations.
    unified_local_fence: Option<Arc<crate::unified_request_fence::LocalRequestFence>>,
    /// Exact local governance attempt allowed to re-evaluate through its own fence.
    unified_owned_fence: Option<Arc<crate::unified_request_fence::LocalFenceLease>>,
    unified_owned_request_digests: Option<Arc<BTreeSet<[u8; 32]>>>,
}

impl PolicyEngine {
    /// 创建 PolicyEngine 实例
    pub fn new() -> Self {
        Self {
            stats: AtomicHitStats::default(),
            unified_rule_index: None,
            unified_platform_tenant: None,
            unified_authority_key: None,
            unified_local_issuer: None,
            unified_local_fence: None,
            unified_owned_fence: None,
            unified_owned_request_digests: None,
        }
    }

    /// Configure the deployment-owned authority verifier for unified reads.
    /// The caller is responsible for provisioning and rotating this pinned key.
    pub fn new_with_unified_authority(
        public_key: [u8; 32],
    ) -> Result<Self, UnifiedAuthorityKeyError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public_key)
            .map_err(|_| UnifiedAuthorityKeyError)?;
        if key.is_weak() {
            return Err(UnifiedAuthorityKeyError);
        }
        let mut engine = Self::new();
        engine.unified_authority_key = Some(key);
        engine.unified_rule_index = Some(Arc::default());
        Ok(engine)
    }

    /// Pair an engine with a process-local replica owner. Keep the issuer in
    /// the trusted composition root and its replica repository. The engine
    /// never exposes or recreates the issuer.
    pub fn new_with_local_replica_authority(
        public_key: [u8; 32],
    ) -> Result<(Self, LocalReplicaIssuer), UnifiedAuthorityKeyError> {
        let mut engine = Self::new_with_unified_authority(public_key)?;
        let identity = Arc::new(());
        engine.unified_local_issuer = Some(Arc::clone(&identity));
        Ok((engine, LocalReplicaIssuer::new(identity)))
    }

    /// Deployment pin only. This restricts eligible cards and cannot create
    /// a grant. Missing/zero pins keep platform operations unavailable.
    pub fn with_unified_platform_tenant(
        mut self,
        tenant: astral_types::unified_authorization::AuthorizationId,
    ) -> Self {
        self.unified_platform_tenant = (tenant.as_bytes() != &[0; 16]).then_some(tenant);
        self
    }

    /// Use this deployment's verified rule index across request-scoped engines.
    pub fn with_unified_rule_index(mut self, index: Arc<UnifiedRuleIndex>) -> Self {
        self.unified_rule_index = Some(index);
        self
    }

    /// Add a process-local deny-only fence to unified evaluation. The caller
    /// must share the same registry with the owning writer and recovery logic.
    /// This does not prove remote node coverage or replace authoritative reads.
    pub fn with_unified_local_fence(
        mut self,
        fence: Arc<crate::unified_request_fence::LocalRequestFence>,
    ) -> Self {
        self.unified_local_fence = Some(fence);
        self.unified_owned_fence = None;
        self.unified_owned_request_digests = None;
        self
    }

    /// Re-evaluate a locked governance attempt through its own fence only.
    /// The owner must bind the unforgeable local attempt to the exact verified
    /// request; all other fences and authoritative reads remain mandatory.
    pub fn with_owned_unified_local_fence(
        mut self,
        fence: Arc<crate::unified_request_fence::LocalRequestFence>,
        lease: Arc<crate::unified_request_fence::LocalFenceLease>,
    ) -> Self {
        self.unified_local_fence = Some(fence);
        self.unified_owned_fence = Some(lease);
        self.unified_owned_request_digests = None;
        self
    }

    /// Evaluate through a matching local fence without granting a capability
    /// to close it. The permit remains subject to all normal scope rechecks.
    pub fn with_unified_local_fence_permit(
        mut self,
        fence: Arc<crate::unified_request_fence::LocalRequestFence>,
        permit: &crate::unified_request_fence::LocalFenceEvaluationPermit,
        request_digests: &[[u8; 32]],
    ) -> Result<Self, UnifiedPolicyRequestError> {
        let digests: BTreeSet<_> = request_digests.iter().copied().collect();
        if digests.is_empty() || digests.len() > 256 || digests.contains(&[0; 32]) {
            return Err(UnifiedPolicyRequestError);
        }
        self.unified_local_fence = Some(fence);
        self.unified_owned_fence = Some(permit.lease());
        self.unified_owned_request_digests = Some(Arc::new(digests));
        Ok(self)
    }

    // ==================== 统计 ====================

    /// 累加权限评估 的结果计数与阶段耗时。
    fn record_evaluation(&self, allowed: bool, timing: &TimingBreakdown) {
        self.stats.record(allowed, timing);
    }

    /// 获取当前统计数据的快照（对齐 Java `getCacheHitStats()` + `getBreakdownStats()`）
    pub fn get_stats(&self) -> HitStats {
        self.stats.snapshot()
    }

    /// Reset is an observation boundary. Evaluations racing with reset may be
    /// counted before or after the boundary, but each evaluation is atomically
    /// added and is never lost between two completed snapshots.
    pub fn reset_stats(&self) {
        self.stats.reset();
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod tests;
