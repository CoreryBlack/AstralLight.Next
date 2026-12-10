//! Locked candidate for creating a user, identity card and credential.
//!
//! The actor, tenant and vacant or already committed identifiers are held in
//! one transaction. This is not permission to create an identity: the owner
//! must use PolicyEngine and recheck the exact request before committing.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    UnifiedGatewayContext, UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CREATION_PATH, UNIFIED_USER_CREATION_RECONCILE_PATH,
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

/// Identifiers and login name are untrusted inputs, not proofs of ownership.
pub struct IdentityCreationTarget<'a> {
    pub user_id: AuthorizationId,
    pub identity_card_id: AuthorizationId,
    pub credential_id: AuthorizationId,
    pub login_name: &'a str,
}

pub struct LockedIdentityCreationScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    scope_id: AuthorizationId,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    operation_id: AuthorizationId,
    user_id: AuthorizationId,
    identity_card_id: AuthorizationId,
    credential_id: AuthorizationId,
    login_name: String,
    tree_generation: NonZeroU64,
    observed_at: i64,
    existing: bool,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    pub async fn lock_identity_creation<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        target: IdentityCreationTarget<'_>,
        timeout: Duration,
    ) -> Result<LockedIdentityCreationScope<'a, 'db>, Error> {
        let context = gateway.context().clone();
        let token = self.token();
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || context.identity != self.actor()
            || gateway.candidate_token_session() != token
            || context.audience != "identity"
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_USER_CREATION_PATH | UNIFIED_USER_CREATION_RECONCILE_PATH
            )
            || context.operation_id.is_none()
            || [
                target.user_id,
                target.identity_card_id,
                target.credential_id,
            ]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || target.login_name.is_empty()
            || target.login_name.len() > 255
            || target.login_name.trim() != target.login_name
            || target.login_name.chars().any(char::is_control)
        {
            return Err(Error::InvalidRequest);
        }
        let operation_id = context.operation_id.ok_or(Error::InvalidRequest)?;
        let rule_sets = self.rule_sets().to_vec();
        let tx = self.transaction();
        let (tree_generation, observed_at, existing) = tokio::time::timeout(timeout, async {
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            let now = crate::unified_authority::database_time(tx)
                .await.map_err(|_| Error::Unknown)?;
            identity_lock::lock_tenant_row(tx, context.identity.tenant_id)
                .await.map_err(identity_lock_error)?;
            let tree: u64 = sqlx::query_scalar(
                "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1 FOR SHARE",
            ).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?;
            let tree_generation = generation(tree).map_err(|_| Error::Conflict)?;
            let receipt = sqlx::query(
                "SELECT tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,created_user_id,created_identity_card_id,created_credential_id,request_digest FROM unified_auth_identity_creation WHERE operation_id=? FOR UPDATE",
            ).bind(operation_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if let Some(row) = &receipt {
                for (column, expected) in [
                    ("tenant_id", context.identity.tenant_id),
                    ("actor_user_id", context.identity.user_id),
                    ("actor_identity_card_id", context.identity.identity_card_id),
                    ("actor_user_card_id", context.identity.user_card_id),
                    ("created_user_id", target.user_id),
                    ("created_identity_card_id", target.identity_card_id),
                    ("created_credential_id", target.credential_id),
                ] {
                    let actual: Vec<u8> = row.try_get(column).map_err(|_| Error::Unknown)?;
                    if actual != expected.as_bytes() { return Err(Error::Conflict); }
                }
                let digest: Vec<u8> = row.try_get("request_digest").map_err(|_| Error::Unknown)?;
                if digest != context.body_digest { return Err(Error::Conflict); }
            }
            let user: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT user_id FROM unified_auth_user WHERE user_id=? FOR UPDATE",
            ).bind(target.user_id.as_bytes().as_slice()).fetch_optional(&mut **tx)
                .await.map_err(|_| Error::Unknown)?;
            let identity: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT user_id FROM unified_auth_identity_card WHERE identity_card_id=? FOR UPDATE",
            ).bind(target.identity_card_id.as_bytes().as_slice()).fetch_optional(&mut **tx)
                .await.map_err(|_| Error::Unknown)?;
            let credential: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT user_id FROM unified_auth_credential WHERE credential_id=? FOR UPDATE",
            ).bind(target.credential_id.as_bytes().as_slice()).fetch_optional(&mut **tx)
                .await.map_err(|_| Error::Unknown)?;
            let existing = receipt.is_some();
            if existing {
                if user.as_deref() != Some(target.user_id.as_bytes().as_slice())
                    || identity.as_deref() != Some(target.user_id.as_bytes().as_slice())
                    || credential.as_deref() != Some(target.user_id.as_bytes().as_slice())
                { return Err(Error::Unknown); }
            } else {
                if user.is_some() || identity.is_some() || credential.is_some() {
                    return Err(Error::Conflict);
                }
                let name: Option<Vec<u8>> = sqlx::query_scalar(
                    "SELECT credential_id FROM unified_auth_credential WHERE login_name=? FOR UPDATE",
                ).bind(target.login_name.as_bytes()).fetch_optional(&mut **tx)
                    .await.map_err(|_| Error::Unknown)?;
                if name.is_some() { return Err(Error::Conflict); }
            }
            let later = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
            if later < now { return Err(Error::Conflict); }
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok((tree_generation, later, existing))
        }).await.map_err(|_| Error::Unknown)??;
        Ok(LockedIdentityCreationScope {
            transaction: tx,
            scope_id: AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            context,
            token,
            rule_sets,
            operation_id,
            user_id: target.user_id,
            identity_card_id: target.identity_card_id,
            credential_id: target.credential_id,
            login_name: target.login_name.to_owned(),
            tree_generation,
            observed_at,
            existing,
        })
    }
}

impl<'db> LockedIdentityCreationScope<'_, 'db> {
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
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn existing(&self) -> bool {
        self.existing
    }
    /// Prevent the writer from substituting a different target after locking.
    pub fn matches_target(&self, target: &IdentityCreationTarget<'_>) -> bool {
        self.user_id == target.user_id
            && self.identity_card_id == target.identity_card_id
            && self.credential_id == target.credential_id
            && self.login_name == target.login_name
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// The target is the creation operation in the actor's locked tenant, not
    /// ownership of the new global identity. Its body still binds all new IDs.
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::TenantObject {
            object_key: self.operation_id.as_bytes().to_vec(),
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
