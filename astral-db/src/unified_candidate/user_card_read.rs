//! Same-transaction target facts for a policy-protected user-card read.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    parse_unified_user_card_detail_path, UnifiedGatewayContext, UnifiedTargetCandidate,
    VerifiedUnifiedGatewayContext,
};
use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, UserCardState, ValidityWindow,
};
use policy_engine::unified_rules::{CandidateTokenSession, TenantRelation};
use sqlx::{MySql, Row, Transaction};

use super::{
    card_state, generation, id, identity_lock_error, GovernanceBindingLockError as Error,
    LockedAuthenticatedActorPolicyScope,
};
use crate::{unified_session_candidate::identity_lock, UnifiedDatabaseAuthority};

/// Metadata from a locked source row. This is not an authorization decision.
#[derive(Clone, Debug)]
pub struct UserCardDetailCandidate {
    pub user_card_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub state: UserCardState,
    pub binding_set_generation: NonZeroU64,
    pub validity: Option<ValidityWindow>,
}

pub struct LockedUserCardReadScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    context: UnifiedGatewayContext,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    detail: UserCardDetailCandidate,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    /// The source card, actor session and actor policy remain locked until the
    /// owner has completed PolicyEngine evaluation and released the transaction.
    pub async fn lock_user_card_read<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        gateway: &VerifiedUnifiedGatewayContext,
        user_card_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<LockedUserCardReadScope<'a, 'db>, Error> {
        let context = gateway.context().clone();
        let token = self.token();
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || context.identity != self.actor()
            || gateway.candidate_token_session() != token
            || context.method != "GET"
            || context.operation_id.is_some()
            || parse_unified_user_card_detail_path(&context.path_and_query) != Some(user_card_id)
        {
            return Err(Error::InvalidRequest);
        }
        let rule_sets = self.rule_sets().to_vec();
        let tx = self.transaction();
        let detail = tokio::time::timeout(timeout, async {
            authority
                .verify_in_tx(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            let before = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            identity_lock::lock_tenant_row(tx, context.identity.tenant_id)
                .await
                .map_err(identity_lock_error)?;
            let row = sqlx::query(
                "SELECT LEFT(user_card_id,17) AS user_card_id, LEFT(user_id,17) AS user_id, \
                 LEFT(tenant_id,17) AS tenant_id, LEFT(card_state,17) AS card_state, \
                 binding_set_generation,valid_from,valid_until FROM unified_auth_user_card \
                 WHERE user_card_id=? AND tenant_id=? FOR UPDATE",
            )
            .bind(user_card_id.as_bytes().as_slice())
            .bind(context.identity.tenant_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Conflict)?;
            let card = id(row.try_get("user_card_id").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Conflict)?;
            let user = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Conflict)?;
            let tenant = id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)
                .map_err(|_| Error::Conflict)?;
            if card != user_card_id
                || tenant != context.identity.tenant_id
                || user.as_bytes() == &[0; 16]
            {
                return Err(Error::Conflict);
            }
            let state = card_state(
                &row.try_get::<Vec<u8>, _>("card_state")
                    .map_err(|_| Error::Unknown)?,
            )
            .map_err(|_| Error::Conflict)?;
            let binding_set_generation = generation(
                row.try_get("binding_set_generation")
                    .map_err(|_| Error::Unknown)?,
            )
            .map_err(|_| Error::Conflict)?;
            let validity = ValidityWindow::normalize_optional(Some(ValidityWindow {
                from: row.try_get("valid_from").map_err(|_| Error::Unknown)?,
                until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
            }));
            if validity.is_some_and(|window| !window.is_valid()) {
                return Err(Error::Conflict);
            }
            let after = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if after < before {
                return Err(Error::Conflict);
            }
            authority
                .verify_in_tx(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            Ok(UserCardDetailCandidate {
                user_card_id: card,
                user_id: user,
                tenant_id: tenant,
                state,
                binding_set_generation,
                validity,
            })
        })
        .await
        .map_err(|_| Error::Unknown)??;
        Ok(LockedUserCardReadScope {
            transaction: tx,
            context,
            token,
            rule_sets,
            detail,
        })
    }
}

impl<'db> LockedUserCardReadScope<'_, 'db> {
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
    pub fn detail(&self) -> &UserCardDetailCandidate {
        &self.detail
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::Object {
            object_key: self.detail.user_card_id.as_bytes().to_vec(),
            owner: self.detail.user_id,
            tenant: self.detail.tenant_id,
            relation: TenantRelation::Unknown,
            // This generation is not a general card-metadata version. The
            // protected read must keep its source row locked throughout.
            revision: self.detail.binding_set_generation,
            valid_until: None,
        }
    }
}
