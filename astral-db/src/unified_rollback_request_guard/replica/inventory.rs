//! Transactional wake-up counter. Never a substitute for a signed publication.
use super::{ReplicaError, UnifiedRollbackRequestGuard};

pub enum Creation {
    Principal([u8; 16], [u8; 16]),
    Card([u8; 16]),
    RuleSet([u8; 16]),
}

/// Record the change under the source transaction's row lock. An AUTO_INCREMENT
/// id would allow a later commit to overtake an uncommitted predecessor.
pub async fn record_creation(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    creation: Creation,
) -> Result<(), sqlx::Error> {
    let (kind, object, identity) = match creation {
        Creation::Principal(user, identity) => (1u8, user, Some(identity)),
        Creation::Card(id) => (4, id, None),
        Creation::RuleSet(id) => (5, id, None),
    };
    sqlx::query("INSERT INTO unified_auth_replica_inventory(slot,revision,kind) VALUES(0,1,0) ON DUPLICATE KEY UPDATE revision=revision+1")
        .execute(&mut **tx).await?;
    let result = sqlx::query("INSERT INTO unified_auth_replica_inventory(slot,revision,kind,object_id,identity_id) SELECT revision,revision,?,?,? FROM unified_auth_replica_inventory WHERE slot=0")
        .bind(kind).bind(object.as_slice()).bind(identity.as_ref().map(|v|v.as_slice()))
        .execute(&mut **tx).await?;
    if result.rows_affected() != 1 {
        return Err(sqlx::Error::RowNotFound);
    }
    Ok(())
}

pub(in crate::unified_rollback_request_guard) async fn revision(
    connection: &mut sqlx::MySqlConnection,
) -> Result<u64, ReplicaError> {
    sqlx::query_scalar("SELECT revision FROM unified_auth_replica_inventory WHERE slot=0")
        .fetch_optional(connection)
        .await
        .map(|v| v.unwrap_or(0))
        .map_err(|_| ReplicaError::Unconfirmed)
}

impl UnifiedRollbackRequestGuard {
    pub async fn inventory_revision(&self) -> Result<u64, ReplicaError> {
        let mut c = self
            .source_pool
            .acquire()
            .await
            .map_err(|_| ReplicaError::Unconfirmed)?;
        revision(&mut c).await
    }
}

// Validate only the cold seed. Inventory rows never describe a live
// successor and cannot supply missing objects to the in-memory authority.
pub(super) async fn verify_seed(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    revision: u64,
    states: &super::Lifecycles,
) -> Result<(), ReplicaError> {
    use futures_util::TryStreamExt;
    use sqlx::Row;
    use ReplicaError::Incomplete;
    if revision > states.len() as u64 {
        return Err(Incomplete);
    }
    let mut rows=sqlx::query("SELECT slot,kind,object_id,identity_id FROM unified_auth_replica_inventory WHERE slot>0 ORDER BY slot").fetch(&mut **tx);
    let mut previous = 0;
    let mut seen = std::collections::BTreeSet::new();
    while let Some(row) = rows.try_next().await.map_err(|_| Incomplete)? {
        previous += 1;
        let slot: u64 = row.try_get("slot").map_err(|_| Incomplete)?;
        let kind: u8 = row.try_get("kind").map_err(|_| Incomplete)?;
        let read = |name: &str| -> Result<super::BinaryId, ReplicaError> {
            row.try_get::<Vec<u8>, _>(name)
                .map_err(|_| Incomplete)?
                .try_into()
                .map_err(|_| Incomplete)
        };
        let mut require = |key| {
            (states.contains_key(&key) && seen.insert(key))
                .then_some(())
                .ok_or(Incomplete)
        };
        if slot != previous || slot > revision || !matches!(kind, 1 | 4 | 5) {
            return Err(Incomplete);
        }
        require((kind, read("object_id")?))?;
        if kind == 1 {
            require((2, read("identity_id")?))?;
        }
    }
    (previous == revision).then_some(()).ok_or(Incomplete)
}
