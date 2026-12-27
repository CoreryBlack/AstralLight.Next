//! Transactional identity for one unified session operation.
//!
//! The key is correlation and uniqueness only. It never grants access or
//! proves a session mutation; the owning writer must commit the exact source
//! record in the same transaction and independently verify it afterward.

use astral_types::unified_authorization::AuthorizationId;
use sqlx::{MySql, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOperationKind {
    Login,
    Refresh,
    Switch,
    Logout,
    CredentialRevoke,
    FactorChange,
}

impl SessionOperationKind {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Login => b"LOGIN",
            Self::Refresh => b"REFRESH",
            Self::Switch => b"SWITCH",
            Self::Logout => b"LOGOUT",
            Self::CredentialRevoke => b"CREDREV",
            Self::FactorChange => b"FACTOR",
        }
    }
}

/// Existing is only a hint to inspect the exact source operation. A key
/// without its source row is UNKNOWN and must not create a new operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOperationClaim {
    New,
    Existing,
}

/// Complete source shape committed by the particular session writer.
/// The lower-level rotation writer does not issue tokens; its receipt is not
/// interchangeable with the HTTP switch writer's complete source record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOperationWriter {
    Login,
    Refresh,
    Switch,
    RotationOnly,
    Logout,
    CredentialRevoke,
    FactorChange,
}

impl SessionOperationWriter {
    fn kind(self) -> SessionOperationKind {
        match self {
            Self::Login => SessionOperationKind::Login,
            Self::Refresh => SessionOperationKind::Refresh,
            Self::Switch | Self::RotationOnly => SessionOperationKind::Switch,
            Self::Logout => SessionOperationKind::Logout,
            Self::CredentialRevoke => SessionOperationKind::CredentialRevoke,
            Self::FactorChange => SessionOperationKind::FactorChange,
        }
    }

    fn sources(self) -> (i64, i64, i64, i64, i64, i64) {
        match self {
            Self::Login => (1, 0, 0, 0, 0, 0),
            // Refresh and logout publish a session fence, so they also commit
            // one rotation record alongside their own source row.
            Self::Refresh => (0, 1, 1, 0, 0, 0),
            Self::Switch => (0, 1, 1, 0, 0, 0),
            Self::RotationOnly => (0, 0, 1, 0, 0, 0),
            Self::Logout => (0, 0, 1, 1, 0, 0),
            Self::CredentialRevoke => (0, 0, 0, 0, 1, 0),
            Self::FactorChange => (0, 0, 0, 0, 0, 1),
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionOperationError {
    #[error("invalid session operation identity")]
    Invalid,
    #[error("session operation identity belongs to another kind or user")]
    Conflict,
    #[error("session operation identity outcome is unknown")]
    Unknown,
}

fn valid(operation: AuthorizationId, user: AuthorizationId) -> bool {
    operation.as_bytes() != &[0; 16] && user.as_bytes() != &[0; 16]
}

async fn current_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, SessionOperationError> {
    crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)
}

fn check_row(
    row: &sqlx::mysql::MySqlRow,
    user: AuthorizationId,
    kind: SessionOperationKind,
    now: i64,
) -> Result<(), SessionOperationError> {
    let stored_user: Vec<u8> = row
        .try_get("user_id")
        .map_err(|_| SessionOperationError::Unknown)?;
    let stored_kind: Vec<u8> = row
        .try_get("operation_kind")
        .map_err(|_| SessionOperationError::Unknown)?;
    let created: i64 = row
        .try_get("created_at")
        .map_err(|_| SessionOperationError::Unknown)?;
    if stored_user.len() != 16
        || stored_user.as_slice() == [0; 16]
        || !matches!(
            stored_kind.as_slice(),
            b"LOGIN" | b"REFRESH" | b"SWITCH" | b"LOGOUT" | b"CREDREV" | b"FACTOR"
        )
        || created <= 0
        || now < created
    {
        return Err(SessionOperationError::Unknown);
    }
    if stored_user != user.as_bytes() || stored_kind != kind.as_bytes() {
        return Err(SessionOperationError::Conflict);
    }
    Ok(())
}

/// Claim within the same transaction as the owning source operation. The
/// caller must distinguish New from Existing and roll back on every error.
/// Concurrent inserts serialize at the primary key. Any ambiguous database
/// result remains UNKNOWN; never blindly replay.
pub async fn claim_session_operation_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    operation: AuthorizationId,
    user: AuthorizationId,
    kind: SessionOperationKind,
) -> Result<SessionOperationClaim, SessionOperationError> {
    if !valid(operation, user) {
        return Err(SessionOperationError::Invalid);
    }
    let now = authority
        .verified_time(tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)?;
    let inserted = sqlx::query("INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) VALUES (?,?,?,?)")
            .bind(operation.as_bytes().as_slice())
            .bind(kind.as_bytes())
            .bind(user.as_bytes().as_slice())
            .bind(now)
            .execute(&mut **tx)
            .await;
    let claim = match inserted {
        Ok(result) if result.rows_affected() == 1 => SessionOperationClaim::New,
        Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
            let row = sqlx::query("SELECT operation_kind,user_id,created_at FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE")
                .bind(operation.as_bytes().as_slice())
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| SessionOperationError::Unknown)?
                .ok_or(SessionOperationError::Unknown)?;
            let after_wait = current_time(tx).await?;
            if after_wait < now {
                return Err(SessionOperationError::Unknown);
            }
            check_row(&row, user, kind, after_wait)?;
            SessionOperationClaim::Existing
        }
        _ => return Err(SessionOperationError::Unknown),
    };
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)?;
    Ok(claim)
}

/// Verify the exact committed key in the caller's writer snapshot. This
/// cannot replace verification of the corresponding source and audit rows.
pub async fn verify_session_operation_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    operation: AuthorizationId,
    user: AuthorizationId,
    kind: SessionOperationKind,
) -> Result<(), SessionOperationError> {
    if !valid(operation, user) {
        return Err(SessionOperationError::Invalid);
    }
    let now = authority
        .verified_time(tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)?;
    let row = sqlx::query("SELECT operation_kind,user_id,created_at FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)?
        .ok_or(SessionOperationError::Unknown)?;
    check_row(&row, user, kind, now)?;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)
}

async fn source_shape(
    tx: &mut Transaction<'_, MySql>,
    operation: AuthorizationId,
) -> Result<(i64, i64, i64, i64, i64, i64), SessionOperationError> {
    sqlx::query_as("SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_session_issue WHERE operation_id=?) AS SIGNED), CAST(EXISTS(SELECT 1 FROM unified_auth_session_refresh WHERE operation_id=?) AS SIGNED), CAST(EXISTS(SELECT 1 FROM unified_auth_session_rotation WHERE operation_id=?) AS SIGNED), CAST(EXISTS(SELECT 1 FROM unified_auth_session_logout WHERE operation_id=?) AS SIGNED), CAST(EXISTS(SELECT 1 FROM unified_auth_credential_revocation WHERE operation_id=?) AS SIGNED), CAST(EXISTS(SELECT 1 FROM unified_auth_identity_security_audit WHERE operation_id=? AND event_kind IN ('MFA_ENABLE','MFA_DISABLE','MFA_REGENERATE')) AS SIGNED)")
        .bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| SessionOperationError::Unknown)
}

/// Claim a key and validate its complete source shape. Call immediately after
/// beginning a writer transaction, before any consistent InnoDB read: the key
/// lock serializes compliant writers and the first consistent snapshot then
/// includes the source committed by the prior key owner. All source writers
/// must follow this protocol. Roll back on every failure.
pub async fn claim_session_writer_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    operation: AuthorizationId,
    user: AuthorizationId,
    writer: SessionOperationWriter,
) -> Result<SessionOperationClaim, SessionOperationError> {
    let claim =
        claim_session_operation_in_tx(tx, authority, operation, user, writer.kind()).await?;
    let expected = match claim {
        SessionOperationClaim::New => (0, 0, 0, 0, 0, 0),
        SessionOperationClaim::Existing => writer.sources(),
    };
    if source_shape(tx, operation).await? != expected {
        return Err(SessionOperationError::Unknown);
    }
    Ok(claim)
}

/// Verify the committed key and complete source shape in one writer snapshot.
/// Exact contents, current validity and audit proof remain the owner's duties.
pub async fn verify_session_writer_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    operation: AuthorizationId,
    user: AuthorizationId,
    writer: SessionOperationWriter,
) -> Result<(), SessionOperationError> {
    verify_session_operation_in_tx(tx, authority, operation, user, writer.kind()).await?;
    if source_shape(tx, operation).await? != writer.sources() {
        return Err(SessionOperationError::Unknown);
    }
    Ok(())
}
