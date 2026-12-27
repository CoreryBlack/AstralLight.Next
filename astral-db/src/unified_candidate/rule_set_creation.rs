//! Locked target for creating an empty rule set in the actor's own tenant.
//!
//! Locks and target facts are candidates, not authorization. The owning
//! service must evaluate and recheck the exact request with PolicyEngine and
//! commit source and signed genesis in the same retained transaction.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    UnifiedGatewayContext, UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::{CandidateTokenSession, TenantRelation};
use sqlx::{MySql, Row, Transaction};
use uuid::Uuid;

use super::{
    generation, identity_lock_error, GovernanceBindingLockError as Error,
    LockedAuthenticatedActorPolicyScope,
};
use crate::{unified_session_candidate::identity_lock, UnifiedDatabaseAuthority};

pub struct LockedRuleSetCreationScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    reads: crate::unified_policy_snapshot::LockedActorRows,
    scope_id: AuthorizationId,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    rule_set_id: AuthorizationId,
    tree_generation: NonZeroU64,
    observed_at: i64,
    existing: bool,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    pub async fn lock_rule_set_creation<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        rule_set_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<LockedRuleSetCreationScope<'a, 'db>, Error> {
        let context = gateway.context().clone();
        let token = self.token();
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || context.identity != self.actor()
            || gateway.candidate_token_session() != token
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_RULE_SET_CREATION_PATH | UNIFIED_RULE_SET_CREATION_RECONCILE_PATH
            )
            || context.operation_id.is_none()
            || rule_set_id.as_bytes() == &[0; 16]
        {
            return Err(Error::InvalidRequest);
        }
        let operation_id = context.operation_id.ok_or(Error::InvalidRequest)?;
        let rule_sets = self.rule_sets().to_vec();
        let tx = self.transaction();
        let (tree_generation, observed_at, existing) = tokio::time::timeout(timeout, async {
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            identity_lock::lock_tenant_row(tx, context.identity.tenant_id)
                .await
                .map_err(identity_lock_error)?;
            let tree: u64 = sqlx::query_scalar(
                "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1 FOR SHARE",
            )
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Conflict)?;
            let tree_generation = generation(tree).map_err(|_| Error::Conflict)?;
            let row = sqlx::query(
                "SELECT LEFT(owner_tenant_id,17) AS owner_tenant_id FROM memory_rule_set WHERE rule_set_id=? FOR UPDATE",
            )
            .bind(rule_set_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
            if let Some(row) = &row {
                let tenant: Vec<u8> = row.try_get("owner_tenant_id").map_err(|_| Error::Unknown)?;
                if tenant != context.identity.tenant_id.as_bytes() {
                    return Err(Error::Conflict);
                }
            }
            let bootstrap: Option<i32> = sqlx::query_scalar(
                "SELECT 1 FROM unified_auth_publication_bootstrap WHERE bootstrap_id=? FOR UPDATE",
            )
            .bind(operation_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
            let existing = match (row.is_some(), bootstrap.is_some()) {
                (false, false) => false,
                (true, true) => true,
                (true, false) => return Err(Error::Conflict),
                (false, true) => return Err(Error::Unknown),
            };
            let later = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if later < now {
                return Err(Error::Conflict);
            }
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok((tree_generation, later, existing))
        })
        .await
        .map_err(|_| Error::Unknown)??;
        Ok(LockedRuleSetCreationScope {
            transaction: tx,
            reads: Default::default(),
            scope_id: AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            context,
            token,
            rule_sets,
            rule_set_id,
            tree_generation,
            observed_at,
            existing,
        })
    }
}

impl<'db> LockedRuleSetCreationScope<'_, 'db> {
    pub fn scope_id(&self) -> AuthorizationId {
        self.scope_id
    }
    pub fn actor(&self) -> CandidateIdentity {
        self.context.identity
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn context(&self) -> &UnifiedGatewayContext {
        &self.context
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }
    pub fn rule_set_id(&self) -> AuthorizationId {
        self.rule_set_id
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn existing(&self) -> bool {
        self.existing
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.reads = Default::default();
        self.transaction
    }

    /// Retain locked actor rows only for this evaluation phase. Returning
    /// the transaction to a writer discards every previously read row.
    pub fn policy_reader(&mut self) -> crate::unified_policy_snapshot::LockedPolicyReader<'_, 'db> {
        crate::unified_policy_snapshot::LockedPolicyReader {
            transaction: self.transaction,
            rows: &mut self.reads,
            context: &self.context,
        }
    }

    /// The tenant and its tree generation are locked authority facts; neither
    /// is accepted from the client as a claim of ownership.
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::TenantObject {
            object_key: self.rule_set_id.as_bytes().to_vec(),
            tenant: self.context.identity.tenant_id,
            relation: TenantRelation::Unknown,
            revision: self.tree_generation,
            valid_until: None,
        }
    }

    pub async fn database_time(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<i64, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::InvalidRequest);
        }
        tokio::time::timeout(timeout, async {
            authority
                .verify_in_tx(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(self.transaction)
                .await
                .map_err(|_| Error::Unknown)?;
            if now < self.observed_at {
                return Err(Error::Conflict);
            }
            Ok(now)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
