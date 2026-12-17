//! Bounded, locked discovery of tenant-owned rule sets.
//!
//! A collection scope and its members are candidates only. Its owner must
//! evaluate the collection request, check every returned publication, and
//! recheck the decision before returning while this transaction remains held.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    parse_unified_rule_set_collection_path, UnifiedGatewayContext, UnifiedTargetCandidate,
    VerifiedUnifiedGatewayContext,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::{CandidateTokenSession, TenantRelation};
use sqlx::{MySql, MySqlPool, Row, Transaction};

use super::{
    generation, id, identity_lock_error, rule_set_read::lock_rule_set_read_target,
    GovernanceBindingLockError as Error, LockedAuthenticatedActorPolicyScope,
    LockedRuleSetReadScope,
};
use crate::{unified_session_candidate::identity_lock, UnifiedDatabaseAuthority};

const PAGE_SIZE: usize = 8;

/// Holds the exact tenant, ordered page and actor transaction together.
pub struct LockedRuleSetCollectionScope<'a, 'db> {
    page: LockedRuleSetPage<'a, 'db>,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
}

/// Only the selected business data is locked. This type has no authenticated
/// actor and cannot be used to construct a transactional policy repository.
pub struct LockedRuleSetPage<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    tenant: AuthorizationId,
    ids: Vec<AuthorizationId>,
    next_after: Option<AuthorizationId>,
    tree_generation: NonZeroU64,
    observed_at: i64,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    pub async fn lock_rule_set_collection<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        timeout: Duration,
    ) -> Result<LockedRuleSetCollectionScope<'a, 'db>, Error> {
        let context = gateway.context().clone();
        let token = self.token();
        if context.identity != self.actor() || gateway.candidate_token_session() != token {
            return Err(Error::InvalidRequest);
        }
        let rule_sets = self.rule_sets().to_vec();
        let page = LockedRuleSetPage::lock(self.transaction(), authority, gateway, timeout).await?;
        Ok(LockedRuleSetCollectionScope {
            page,
            context,
            token,
            rule_sets,
        })
    }
}

pub fn rule_set_collection_target(
    tenant: AuthorizationId,
    revision: NonZeroU64,
) -> UnifiedTargetCandidate {
    UnifiedTargetCandidate::TenantObject {
        object_key: b"rule-set-collection-v1".to_vec(),
        tenant,
        relation: TenantRelation::Unknown,
        revision,
        valid_until: None,
    }
}

/// Background discovery only. Compare this candidate to the independently
/// verified actor snapshot before installation and to the locked page on use.
pub async fn collection_tree_generation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<NonZeroU64, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let tree: u64 = sqlx::query_scalar(
        "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Conflict)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    generation(tree).map_err(|_| Error::Conflict)
}

impl<'a, 'db> LockedRuleSetPage<'a, 'db> {
    pub async fn lock(
        tx: &'a mut Transaction<'db, MySql>,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let context = gateway.context();
        let cursor = parse_unified_rule_set_collection_path(&context.path_and_query)
            .ok_or(Error::InvalidRequest)?;
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || context.method != "GET"
            || context.operation_id.is_some()
        {
            return Err(Error::InvalidRequest);
        }
        let (tree_generation, observed_at, ids, next_after) = tokio::time::timeout(timeout, async {
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            identity_lock::share_tenant_row(tx, context.identity.tenant_id)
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
            // Under REPEATABLE READ the ordered range remains protected
            // through publication verification. No page operation writes.
            let rows = if let Some(cursor) = cursor {
                sqlx::query("SELECT rule_set_id,owner_tenant_id FROM unified_auth_rule_set WHERE owner_tenant_id=? AND rule_set_id>? ORDER BY rule_set_id LIMIT 8 FOR SHARE")
                    .bind(context.identity.tenant_id.as_bytes().as_slice())
                    .bind(cursor.as_bytes().as_slice())
                    .fetch_all(&mut **tx)
                    .await
            } else {
                sqlx::query("SELECT rule_set_id,owner_tenant_id FROM unified_auth_rule_set WHERE owner_tenant_id=? ORDER BY rule_set_id LIMIT 8 FOR SHARE")
                    .bind(context.identity.tenant_id.as_bytes().as_slice())
                    .fetch_all(&mut **tx)
                    .await
            }
            .map_err(|_| Error::Unknown)?;
            let mut ids = Vec::with_capacity(rows.len());
            for row in rows {
                let tenant = id(row.try_get("owner_tenant_id").map_err(|_| Error::Unknown)?)
                    .map_err(|_| Error::Conflict)?;
                let set = id(row.try_get("rule_set_id").map_err(|_| Error::Unknown)?)
                    .map_err(|_| Error::Conflict)?;
                if tenant != context.identity.tenant_id
                    || cursor.is_some_and(|cursor| set <= cursor)
                    || ids.last().is_some_and(|previous| set <= *previous)
                {
                    return Err(Error::Conflict);
                }
                ids.push(set);
            }
            // A full page offers a continuation without observing an
            // unverified ninth object; the next page may be empty.
            let next_after = (ids.len() == PAGE_SIZE).then(|| ids.last().copied()).flatten();
            let later = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if later < now {
                return Err(Error::Conflict);
            }
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok((tree_generation, later, ids, next_after))
        })
        .await
        .map_err(|_| Error::Unknown)??;
        Ok(Self {
            transaction: tx,
            tenant: context.identity.tenant_id,
            ids,
            next_after,
            tree_generation,
            observed_at,
        })
    }
}

impl<'a, 'db> LockedRuleSetCollectionScope<'a, 'db> {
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
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.page.transaction
    }
    pub fn target(&self) -> UnifiedTargetCandidate {
        self.page.target()
    }
    pub fn page(&mut self) -> &mut LockedRuleSetPage<'a, 'db> {
        &mut self.page
    }
}

impl<'db> LockedRuleSetPage<'_, 'db> {
    pub fn tenant(&self) -> AuthorizationId {
        self.tenant
    }
    pub fn ids(&self) -> &[AuthorizationId] {
        &self.ids
    }
    /// A full page supplies a cursor; the subsequent page can be empty.
    pub fn next_after(&self) -> Option<AuthorizationId> {
        self.next_after
    }
    /// A tenant-owned collection has the same supported rule scope as its
    /// tenant-owned members; the locked page is not a grant or membership
    /// proof outside this transaction.
    pub fn target(&self) -> UnifiedTargetCandidate {
        rule_set_collection_target(self.tenant, self.tree_generation)
    }

    /// Only a member discovered in this exact locked page can be loaded.
    pub async fn lock_item<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        set: AuthorizationId,
        timeout: Duration,
    ) -> Result<LockedRuleSetReadScope<'a, 'db>, Error> {
        if self.ids.binary_search(&set).is_err() {
            return Err(Error::InvalidRequest);
        }
        lock_rule_set_read_target(self.transaction, authority, self.tenant, set, timeout).await
    }

    pub async fn verify_current(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
    ) -> Result<(), Error> {
        authority
            .verify_in_tx(self.transaction)
            .await
            .map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(self.transaction)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < self.observed_at {
            return Err(Error::Unknown);
        }
        Ok(())
    }
}
