//! Physical card eligibility and organization diagnostics.

use crate::OrgAuthorityRead;
use astral_types::org_scope::OrgAdmissionResult;
use astral_types::PolicyContext;
use sqlx::MySqlPool;
use time::OffsetDateTime;

use crate::eligibility::CardEligibilityService;
use crate::org_scope_repository::{
    probe_org_scope_gate, OrgAdmissionQuery, OrgScopeGateState, OrgScopeRepository,
    SqlxOrgScopeRepository,
};

/// 运行期物理双卡资格校验所需的最小上下文。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardActiveContext {
    pub user_id: i64,
    pub identity_card_id: i64,
    pub user_card_id: i64,
    pub user_card_tenant_id: i64,
    pub user_card_domain_id: i64,
}

impl CardActiveContext {
    pub(crate) fn is_positive(&self) -> bool {
        self.user_id > 0
            && self.identity_card_id > 0
            && self.user_card_id > 0
            && self.user_card_tenant_id > 0
            && self.user_card_domain_id > 0
    }
}

/// Map the strict published-card evidence error vocabulary onto EXISTING
fn unix_now_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// 运行期物理双卡校验，带时间感知资格缓存（委托 `CardEligibilityService`）。
///
/// PolicyEngine 的 CARD_CONTEXT 只负责校验物理双卡事实；正式授权还必须通过
/// 独立的 V6 published evidence 门禁。此入口不把 ELIGIBILITY head 当作授权
/// proof；资格失效仍由资格缓存与其 source generation 校验处理。
pub async fn check_card_active_cached(
    pool: &MySqlPool,
    context: &CardActiveContext,
) -> Result<bool, astral_types::PolicyError> {
    check_card_active_cached_with_options(pool, context, 300, 60, false).await
}

/// 物理卡校验的可配置入口。Chat 使用更短 TTL 并要求投影 READY；PolicyEngine
/// 使用默认参数，以便由引擎自身返回 AUTHORIZATION_PENDING。
///
/// 投影门禁使用 ELIGIBILITY head（`authorization_projection_head` 中
/// `aggregate_type='ELIGIBILITY'`）；head 缺失或未 READY 时按配置拒绝。
pub async fn check_card_active_cached_with_options(
    pool: &MySqlPool,
    context: &CardActiveContext,
    base_ttl_seconds: u64,
    jitter_max_seconds: u64,
    require_projection_ready: bool,
) -> Result<bool, astral_types::PolicyError> {
    CardEligibilityService::check_cached(
        pool,
        context,
        astral_types::CardEligibilityCheckOptions {
            base_ttl_seconds,
            jitter_max_seconds,
            require_projection_ready,
        },
    )
    .await
}

pub async fn load_org_authorization(
    pool: &MySqlPool,
    org_scope_enabled: bool,
    ctx: &PolicyContext,
) -> Result<OrgAuthorityRead, astral_types::PolicyError> {
    let (Some(tenant_id), Some(user_id), Some(identity_card_id), Some(card_id)) = (
        ctx.tenant_id,
        ctx.user_id,
        ctx.identity_card_id,
        ctx.card_id,
    ) else {
        return Ok(OrgAuthorityRead::Pending {
            code: "org_scope.pending.context_missing".to_owned(),
        });
    };

    match probe_org_scope_gate(pool, tenant_id).await {
        OrgScopeGateState::SchemaUnmanaged | OrgScopeGateState::TenantUnmanaged => {
            Ok(OrgAuthorityRead::Unmanaged)
        }
        OrgScopeGateState::Pending => Ok(OrgAuthorityRead::Unavailable {
            code: "org_scope.pending.gate_unavailable".to_owned(),
        }),
        OrgScopeGateState::TenantManaged { .. } if !org_scope_enabled => {
            Ok(OrgAuthorityRead::Disabled)
        }
        OrgScopeGateState::TenantManaged { .. } => {
            let org_repository = SqlxOrgScopeRepository::new(pool.clone());
            let query = OrgAdmissionQuery {
                tenant_id,
                user_id,
                card_id,
                identity_card_id: Some(identity_card_id),
                now_unix_seconds: unix_now_seconds(),
            };
            match org_repository.load_admission_evidence(&query).await {
                Ok(OrgAdmissionResult::Evidence(evidence)) => Ok(OrgAuthorityRead::Ready(evidence)),
                Ok(OrgAdmissionResult::Pending { code, .. }) => Ok(OrgAuthorityRead::Pending {
                    code: code.as_machine_code().to_owned(),
                }),
                Err(error) => {
                    tracing::warn!(
                        tenant_id,
                        user_id,
                        card_id,
                        error = %error,
                        "org scope evidence read unavailable; failing closed"
                    );
                    Ok(OrgAuthorityRead::Unavailable {
                        code: "org_scope.pending.reader_unavailable".to_owned(),
                    })
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {

    /// The strict pool wrapper owns ONE short transaction with an explicit
    /// commit before returning; the typed result is a whole evidence object,
    /// so an absent current pointer surfaces as an error rather than an empty
    /// authorization set.
    #[test]
    fn strict_pool_reader_commits_explicitly_and_never_returns_empty_success() {
        let source =
            include_str!("../authorization_projection_repository.rs").replace("\r\n", "\n");
        let body = source
            .split("pub async fn load_published_card_grant_evidence(\n    pool")
            .nth(1)
            .and_then(|body| body.split("Bridge from the pure compiler kernel").next())
            .expect("pool-level strict reader must exist");

        // The typed result carries the evidence-error vocabulary directly;
        // transport failures use the declared From<sqlx::Error> conversion.
        assert!(body.contains("-> Result<PublishedCardAuthorization, AuthorizationEvidenceError>"));
        assert!(body.contains("let mut tx = pool.begin().await?;"));
        let begin = body.find("pool.begin()").expect("transaction begin");
        let read = body
            .find("load_published_card_grant_evidence_in_tx(&mut tx, scope)")
            .expect("transaction-scoped reader call");
        let commit = body.find("tx.commit().await?").expect("explicit commit");
        assert!(
            begin < read && read < commit,
            "read must run inside begin..commit"
        );
        // The returned contract is one verified evidence object per scope,
        // not a collection that could degenerate into an empty ALLOW.
        assert!(!body.contains("Ok(vec![") && !body.contains("Ok(Vec::new())"));
    }
}
