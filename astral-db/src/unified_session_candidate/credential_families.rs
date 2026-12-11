//! Locked source inventory used to check a credential-fence candidate.
//!
//! The scan and its locks are valid only in the caller's transaction. They do
//! not prove that all session writers cooperate, freeze future inserts after
//! commit, or establish a durable distributed fence.

use std::{collections::BTreeSet, num::NonZeroU64};

use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceKind, SessionFenceMaterial, MAX_CREDENTIAL_FENCE_FAMILIES,
};
use sqlx::{MySql, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

#[derive(Debug, thiserror::Error)]
pub enum CredentialFamilyInventoryError {
    #[error("credential family inventory is invalid or incomplete")]
    Invalid,
    #[error("credential family inventory database is unavailable")]
    Database(#[from] sqlx::Error),
    #[error("credential family inventory writer is unknown")]
    Authority,
}

/// A candidate observation, never a durable fence or commit authorization.
pub struct CredentialFamilyInventory<'a, 'db> {
    _transaction: &'a mut Transaction<'db, MySql>,
    database_fingerprint: [u8; 32],
    user: AuthorizationId,
    credential: AuthorizationId,
    generation: NonZeroU64,
    families: Vec<AuthorizationId>,
}

impl CredentialFamilyInventory<'_, '_> {
    pub fn families(&self) -> &[AuthorizationId] {
        &self.families
    }

    /// Checks exact identity and inventory, not the signature or writer fence.
    pub fn matches_plan(&self, plan: &SessionFenceMaterial) -> bool {
        plan.validate().is_ok()
            && plan.kind() == SessionFenceKind::CredentialRevoke
            && plan.database_fingerprint() == &self.database_fingerprint
            && plan.user_id() == self.user
            && plan.credential_id() == Some(self.credential)
            && plan.previous_credential_generation() == Some(self.generation)
            && plan.affected_families() == self.families
    }
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, CredentialFamilyInventoryError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| CredentialFamilyInventoryError::Invalid)?;
    if bytes == [0; 16] {
        return Err(CredentialFamilyInventoryError::Invalid);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

/// Locks the credential and all currently visible source sessions, with a
/// bounded locking read. The owner must separately prevent new session writes
/// for this credential while the distributed plan is prepared and committed.
pub async fn lock_credential_family_inventory<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    user: AuthorizationId,
    credential: AuthorizationId,
    generation: NonZeroU64,
) -> Result<CredentialFamilyInventory<'a, 'db>, CredentialFamilyInventoryError> {
    if user.as_bytes() == &[0; 16]
        || credential.as_bytes() == &[0; 16]
        || generation.get() == u64::MAX
    {
        return Err(CredentialFamilyInventoryError::Invalid);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| CredentialFamilyInventoryError::Authority)?;
    let credential_row = sqlx::query(
        "SELECT LEFT(user_id,17) AS user_id, LEFT(credential_state,17) AS credential_state, generation FROM unified_auth_credential WHERE credential_id=? FOR UPDATE",
    )
    .bind(credential.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(CredentialFamilyInventoryError::Invalid)?;
    if id(credential_row.try_get("user_id")?)? != user
        || credential_row.try_get::<Vec<u8>, _>("credential_state")? != b"ACTIVE"
        || credential_row.try_get::<u64, _>("generation")? != generation.get()
    {
        return Err(CredentialFamilyInventoryError::Invalid);
    }
    let rows = sqlx::query(
        "SELECT LEFT(user_id,17) AS user_id, LEFT(family_id,17) AS family_id FROM unified_auth_session WHERE credential_id=? ORDER BY session_id LIMIT ? FOR UPDATE",
    )
    .bind(credential.as_bytes().as_slice())
    .bind((MAX_CREDENTIAL_FENCE_FAMILIES + 1) as u64)
    .fetch_all(&mut **tx)
    .await?;
    if rows.is_empty() || rows.len() > MAX_CREDENTIAL_FENCE_FAMILIES {
        return Err(CredentialFamilyInventoryError::Invalid);
    }
    let mut families = BTreeSet::new();
    for row in rows {
        if id(row.try_get("user_id")?)? != user {
            return Err(CredentialFamilyInventoryError::Invalid);
        }
        families.insert(id(row.try_get("family_id")?)?);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| CredentialFamilyInventoryError::Authority)?;
    Ok(CredentialFamilyInventory {
        _transaction: tx,
        database_fingerprint: authority.fingerprint(),
        user,
        credential,
        generation,
        families: families.into_iter().collect(),
    })
}
