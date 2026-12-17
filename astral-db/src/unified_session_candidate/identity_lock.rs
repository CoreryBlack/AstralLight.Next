//! Shared row locks for the identity and card sides of session operations.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    validate_card_references, AuthorizationId, CandidateIdentity, IdentityCardRecord,
    LifecycleState, TenantRecord, UserCardRecord, UserCardState, UserRecord, ValidityWindow,
};
use sqlx::{MySql, Row, Transaction};

use super::{generation, id, SessionCandidateError};

fn lifecycle(value: &[u8]) -> Result<LifecycleState, SessionCandidateError> {
    match value {
        b"ACTIVE" => Ok(LifecycleState::Active),
        b"DISABLED" => Ok(LifecycleState::Disabled),
        b"REVOKED" => Ok(LifecycleState::Revoked),
        _ => Err(SessionCandidateError::Invalid),
    }
}

pub(crate) struct LockedIdentityRows {
    pub user: UserRecord,
    pub identity_card: IdentityCardRecord,
    pub generation: NonZeroU64,
}

pub(crate) async fn lock_identity_rows(
    tx: &mut Transaction<'_, MySql>,
    requested: CandidateIdentity,
) -> Result<LockedIdentityRows, SessionCandidateError> {
    let row = sqlx::query(
        "SELECT LEFT(user_id,17) AS user_id, LEFT(user_state,17) AS user_state FROM unified_auth_user WHERE user_id=? FOR UPDATE",
    )
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    let user = UserRecord {
        user_id: id(row.try_get("user_id")?)?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("user_state")?)?,
    };
    if user.state != LifecycleState::Active {
        return Err(SessionCandidateError::Inactive);
    }
    let row = sqlx::query(
        "SELECT LEFT(identity_card_id,17) AS identity_card_id, LEFT(user_id,17) AS user_id, generation, \
         LEFT(identity_state,17) AS identity_state, valid_from, valid_until \
         FROM unified_auth_identity_card WHERE identity_card_id=? AND user_id=? FOR UPDATE",
    )
    .bind(requested.identity_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    Ok(LockedIdentityRows {
        user,
        identity_card: IdentityCardRecord {
            identity_card_id: id(row.try_get("identity_card_id")?)?,
            user_id: id(row.try_get("user_id")?)?,
            state: lifecycle(&row.try_get::<Vec<u8>, _>("identity_state")?)?,
            validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
                from: row.try_get("valid_from")?,
                until: row.try_get("valid_until")?,
            })),
        },
        generation: generation(row.try_get("generation")?)?,
    })
}

pub(crate) async fn lock_tenant_row(
    tx: &mut Transaction<'_, MySql>,
    tenant_id: AuthorizationId,
) -> Result<TenantRecord, SessionCandidateError> {
    read_active_tenant(
        tx,
        tenant_id,
        "SELECT LEFT(tenant_id,17) AS tenant_id, LEFT(parent_tenant_id,17) AS parent_tenant_id, \
         LEFT(tenant_state,17) AS tenant_state \
         FROM unified_auth_tenant WHERE tenant_id=? FOR UPDATE",
    )
    .await
}

/// Read-only range scans must exclude tenant changes while allowing another
/// reader to hold the same tenant and page. Writers keep FOR UPDATE above.
pub(crate) async fn share_tenant_row(
    tx: &mut Transaction<'_, MySql>,
    tenant_id: AuthorizationId,
) -> Result<TenantRecord, SessionCandidateError> {
    read_active_tenant(
        tx,
        tenant_id,
        "SELECT LEFT(tenant_id,17) AS tenant_id, LEFT(parent_tenant_id,17) AS parent_tenant_id, \
         LEFT(tenant_state,17) AS tenant_state \
         FROM unified_auth_tenant WHERE tenant_id=? FOR SHARE",
    )
    .await
}

async fn read_active_tenant(
    tx: &mut Transaction<'_, MySql>,
    tenant_id: AuthorizationId,
    statement: &'static str,
) -> Result<TenantRecord, SessionCandidateError> {
    let row = sqlx::query(statement)
        .bind(tenant_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(SessionCandidateError::Missing)?;
    let tenant = TenantRecord {
        tenant_id: id(row.try_get("tenant_id")?)?,
        parent_tenant_id: row
            .try_get::<Option<Vec<u8>>, _>("parent_tenant_id")?
            .map(id)
            .transpose()?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("tenant_state")?)?,
    };
    if tenant.state != LifecycleState::Active {
        return Err(SessionCandidateError::Inactive);
    }
    Ok(tenant)
}

pub(super) async fn lock_user_card_row(
    tx: &mut Transaction<'_, MySql>,
    requested: CandidateIdentity,
    identity_card: &IdentityCardRecord,
    observed_at: i64,
) -> Result<(UserCardRecord, NonZeroU64), SessionCandidateError> {
    let row = sqlx::query(
        "SELECT LEFT(user_card_id,17) AS user_card_id, LEFT(user_id,17) AS user_id, \
         LEFT(tenant_id,17) AS tenant_id, LEFT(card_state,17) AS card_state, \
         binding_set_generation, valid_from, valid_until FROM unified_auth_user_card \
         WHERE user_card_id=? AND user_id=? AND tenant_id=? FOR UPDATE",
    )
    .bind(requested.user_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .bind(requested.tenant_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    let state = match row.try_get::<Vec<u8>, _>("card_state")?.as_slice() {
        b"ACTIVE" => UserCardState::Active,
        b"DISABLED" => UserCardState::Disabled,
        b"REVOKED" => UserCardState::Revoked,
        _ => return Err(SessionCandidateError::Invalid),
    };
    let card = UserCardRecord {
        user_card_id: id(row.try_get("user_card_id")?)?,
        user_id: id(row.try_get("user_id")?)?,
        tenant_id: id(row.try_get("tenant_id")?)?,
        state,
        validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
            from: row.try_get("valid_from")?,
            until: row.try_get("valid_until")?,
        })),
    };
    let card_generation = generation(row.try_get("binding_set_generation")?)?;
    validate_card_references(requested, identity_card, &card, observed_at)
        .map_err(|_| SessionCandidateError::Invalid)?;
    Ok((card, card_generation))
}
