//! Hold authenticated actor and prospective user-card owner facts together.
//!
//! This is a lock and target candidate, not permission to create a card. The
//! service must evaluate and recheck the exact action through PolicyEngine and
//! commit source, signed admission and publication in this transaction.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    UnifiedGatewayContext, UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CARD_ISSUANCE_PATH, UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity, LifecycleState};
use policy_engine::unified_rules::{CandidateTokenSession, TenantRelation};
use sqlx::{MySql, Row, Transaction};
use uuid::Uuid;

use super::{
    id, identity_lock_error, GovernanceBindingLockError as Error,
    LockedAuthenticatedActorPolicyScope,
};
use crate::{unified_session_candidate::identity_lock, UnifiedDatabaseAuthority};

pub struct LockedCardCreationScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    reads: crate::unified_policy_snapshot::LockedActorRows,
    scope_id: AuthorizationId,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    beneficiary_user_id: AuthorizationId,
    user_card_id: AuthorizationId,
    identity_generation: NonZeroU64,
    identity_valid_until: Option<i64>,
    observed_at: i64,
    existing: bool,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    /// Lock an existing active beneficiary and a vacant card identity in the
    /// actor's own tenant. No binding or authorization is created here.
    pub async fn lock_card_creation<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        beneficiary_user_id: AuthorizationId,
        user_card_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<LockedCardCreationScope<'a, 'db>, Error> {
        let context = gateway.context().clone();
        let token = self.token();
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || context.identity != self.actor()
            || gateway.candidate_token_session() != token
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_USER_CARD_ISSUANCE_PATH | UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH
            )
            || context.operation_id.is_none()
            || beneficiary_user_id.as_bytes() == &[0; 16]
            || user_card_id.as_bytes() == &[0; 16]
        {
            return Err(Error::InvalidRequest);
        }
        let operation_id = context.operation_id.ok_or(Error::InvalidRequest)?;
        let rule_sets = self.rule_sets().to_vec();
        let tx = self.transaction();
        let (identity_generation, identity_valid_until, observed_at, existing) = tokio::time::timeout(
            timeout,
            async {
                authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
                let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
                // This discovery is not trusted until lock_identity_rows locks
                // the user and the exact identity and checks their association.
                let raw: Option<Vec<u8>> = sqlx::query_scalar(
                    "SELECT LEFT(identity_card_id,17) FROM memory_identity_card WHERE user_id=? LIMIT 1",
                )
                .bind(beneficiary_user_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?;
                let identity_id = id(raw.ok_or(Error::Conflict)?).map_err(|_| Error::Conflict)?;
                let target = CandidateIdentity {
                    user_id: beneficiary_user_id,
                    identity_card_id: identity_id,
                    user_card_id,
                    tenant_id: context.identity.tenant_id,
                };
                let identity = identity_lock::lock_identity_rows(tx, target)
                    .await.map_err(identity_lock_error)?;
                if identity.identity_card.state != LifecycleState::Active
                    || identity.identity_card.validity.is_some_and(|window| !window.is_valid() || !window.contains(now))
                {
                    return Err(Error::Conflict);
                }
                identity_lock::lock_tenant_row(tx, target.tenant_id)
                    .await.map_err(identity_lock_error)?;
                let existing = sqlx::query(
                    "SELECT LEFT(user_id,17) AS user_id, LEFT(tenant_id,17) AS tenant_id FROM memory_user_card WHERE user_card_id=? FOR UPDATE",
                )
                .bind(user_card_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?;
                if let Some(row) = &existing {
                    let user: Vec<u8> = row.try_get("user_id").map_err(|_| Error::Unknown)?;
                    let tenant: Vec<u8> = row.try_get("tenant_id").map_err(|_| Error::Unknown)?;
                    if user != beneficiary_user_id.as_bytes() || tenant != context.identity.tenant_id.as_bytes() {
                        return Err(Error::Conflict);
                    }
                }
                let bootstrap: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM unified_auth_publication_bootstrap WHERE bootstrap_id=? FOR UPDATE",
                )
                .bind(operation_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?;
                let exists = match (existing.is_some(), bootstrap.is_some()) {
                    (false, false) => false,
                    (true, true) => true,
                    (true, false) => return Err(Error::Conflict),
                    (false, true) => return Err(Error::Unknown),
                };
                let later = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
                if later < now || identity.identity_card.validity.is_some_and(|window| !window.contains(later)) {
                    return Err(Error::Conflict);
                }
                authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
                Ok((identity.generation, identity.identity_card.validity.and_then(|window| window.until), later, exists))
            },
        ).await.map_err(|_| Error::Unknown)??;
        Ok(LockedCardCreationScope {
            transaction: tx,
            reads: Default::default(),
            scope_id: AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            context,
            token,
            rule_sets,
            beneficiary_user_id,
            user_card_id,
            identity_generation,
            identity_valid_until,
            observed_at,
            existing,
        })
    }
}

impl<'db> LockedCardCreationScope<'_, 'db> {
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
    pub fn beneficiary_user_id(&self) -> AuthorizationId {
        self.beneficiary_user_id
    }
    pub fn user_card_id(&self) -> AuthorizationId {
        self.user_card_id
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

    /// Target ownership and revision are derived from the locked beneficiary
    /// identity; the client cannot choose an owner, relation or revision.
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::Object {
            object_key: self.user_card_id.as_bytes().to_vec(),
            owner: self.beneficiary_user_id,
            tenant: self.context.identity.tenant_id,
            relation: TenantRelation::Unknown,
            revision: self.identity_generation,
            valid_until: self.identity_valid_until,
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
            if now < self.observed_at || self.identity_valid_until.is_some_and(|until| now >= until)
            {
                return Err(Error::Conflict);
            }
            Ok(now)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
