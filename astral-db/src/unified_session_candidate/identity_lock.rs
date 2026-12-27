//! Shared row locks for the identity and card sides of session operations.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    validate_card_references, AuthorizationId, CandidateIdentity, IdentityCardRecord,
    LifecycleState, TenantRecord, UserCardRecord, UserCardState, UserRecord, ValidityWindow,
};
use sqlx::{mysql::MySqlRow, Executor, MySql, Row, Transaction};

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
        "SELECT LEFT(user_id,17) AS user_id, LEFT(user_state,17) AS user_state FROM memory_user WHERE user_id=? FOR UPDATE",
    )
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    let user = decode_user(&row)?;
    let row = sqlx::query(
        "SELECT LEFT(identity_card_id,17) AS identity_card_id, LEFT(user_id,17) AS user_id, generation, \
         LEFT(identity_state,17) AS identity_state, valid_from, valid_until \
         FROM memory_identity_card WHERE identity_card_id=? AND user_id=? FOR UPDATE",
    )
    .bind(requested.identity_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    decode_identity(user, &row)
}

fn decode_user(row: &MySqlRow) -> Result<UserRecord, SessionCandidateError> {
    let user = UserRecord {
        user_id: id(row.try_get("user_id")?)?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("user_state")?)?,
    };
    if user.state != LifecycleState::Active {
        return Err(SessionCandidateError::Inactive);
    }
    Ok(user)
}

fn decode_identity(
    user: UserRecord,
    row: &MySqlRow,
) -> Result<LockedIdentityRows, SessionCandidateError> {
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
         FROM memory_tenant WHERE tenant_id=? FOR UPDATE",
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
         FROM memory_tenant WHERE tenant_id=? FOR SHARE",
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
    decode_tenant(&row)
}

fn decode_tenant(row: &MySqlRow) -> Result<TenantRecord, SessionCandidateError> {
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
         LEFT(tenant_id,17) AS tenant_id, LEFT(status,17) AS status, \
         binding_set_generation, valid_from, valid_until FROM memory_user_card \
         WHERE user_card_id=? AND user_id=? AND tenant_id=? FOR UPDATE",
    )
    .bind(requested.user_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .bind(requested.tenant_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SessionCandidateError::Missing)?;
    decode_card(&row, requested, identity_card, observed_at)
}

fn decode_card(
    row: &MySqlRow,
    requested: CandidateIdentity,
    identity_card: &IdentityCardRecord,
    observed_at: i64,
) -> Result<(UserCardRecord, NonZeroU64), SessionCandidateError> {
    let state = match row.try_get::<Vec<u8>, _>("status")?.as_slice() {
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

macro_rules! identity_statements {
    () => { "SELECT user_id,LEFT(user_state,17) AS user_state FROM memory_user WHERE user_id=@al_u FOR UPDATE;
         SELECT identity_card_id,user_id,generation,LEFT(identity_state,17) AS identity_state,valid_from,valid_until
         FROM memory_identity_card WHERE identity_card_id=@al_i AND user_id=@al_u FOR UPDATE;
         SELECT tenant_id,parent_tenant_id,LEFT(tenant_state,17) AS tenant_state
         FROM memory_tenant WHERE tenant_id=@al_t FOR UPDATE;
         SELECT user_card_id,user_id,tenant_id,LEFT(status,17) AS status,binding_set_generation,valid_from,valid_until
         FROM memory_user_card WHERE user_card_id=@al_c AND user_id=@al_u AND tenant_id=@al_t FOR UPDATE;" };
}
pub(super) use identity_statements;

// Preserve lock order as separate statements in one packet. Bind all four
// public identifiers before every use, never interpolate request data. The
// final SET clears them before Rust decodes any row.
pub(super) async fn lock_access_identity(
    tx: &mut Transaction<'_, MySql>,
    actor: CandidateIdentity,
    now: i64,
) -> Result<(IdentityCardRecord, UserCardRecord), SessionCandidateError> {
    sqlx::query("SET @al_u=?, @al_i=?, @al_t=?, @al_c=?")
        .bind(actor.user_id.as_bytes().as_slice())
        .bind(actor.identity_card_id.as_bytes().as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice())
        .bind(actor.user_card_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await?;
    let rows = tx
        .fetch_all(concat!(
            identity_statements!(),
            "SET @al_u=NULL,@al_i=NULL,@al_t=NULL,@al_c=NULL"
        ))
        .await?;
    decode_access_identity(&rows, actor, now)
}

pub(super) fn decode_access_identity(
    rows: &[MySqlRow],
    actor: CandidateIdentity,
    now: i64,
) -> Result<(IdentityCardRecord, UserCardRecord), SessionCandidateError> {
    let [user, identity, tenant, card] = rows else {
        return Err(SessionCandidateError::Missing);
    };
    let user = decode_user(user)?;
    if user.user_id != actor.user_id || decode_tenant(tenant)?.tenant_id != actor.tenant_id {
        return Err(SessionCandidateError::Invalid);
    }
    let identity = decode_identity(user, identity)?;
    let (card, _) = decode_card(card, actor, &identity.identity_card, now)?;
    Ok((identity.identity_card, card))
}
