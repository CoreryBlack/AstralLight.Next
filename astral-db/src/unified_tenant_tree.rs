//! Bounded tenant-ancestry observations from the configured MySQL writer.
//!
//! A checked observation does not grant access or prove deployment topology,
//! complete writer coverage, target ownership or final request freshness.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::AuthorizationId;
use policy_engine::unified_rules::TenantRelation;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

pub(crate) const MAX_DEPTH: usize = 128;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedTenantRelationship {
    Same,
    Descendant,
    Unrelated,
}

/// The complete observed paths for one pair, reduced to a stable commitment.
/// Re-observe before admission; no caller-supplied parent or relation is trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedTenantRelationObservation {
    actor_tenant: AuthorizationId,
    target_tenant: AuthorizationId,
    relationship: UnifiedTenantRelationship,
    tree_generation: NonZeroU64,
    path_hash: [u8; 32],
}

impl UnifiedTenantRelationObservation {
    pub fn actor_tenant(&self) -> AuthorizationId {
        self.actor_tenant
    }
    pub fn target_tenant(&self) -> AuthorizationId {
        self.target_tenant
    }
    pub fn relationship(&self) -> UnifiedTenantRelationship {
        self.relationship
    }
    pub fn tree_generation(&self) -> NonZeroU64 {
        self.tree_generation
    }
    pub fn path_hash(&self) -> &[u8; 32] {
        &self.path_hash
    }

    /// For same-tenant requests the engine checks exact tenant equality and
    /// ignores this field. Unknown avoids falsely calling self a descendant.
    pub fn candidate_relation(&self) -> TenantRelation {
        match self.relationship {
            UnifiedTenantRelationship::Same => TenantRelation::Unknown,
            UnifiedTenantRelationship::Descendant => TenantRelation::Descendant,
            UnifiedTenantRelationship::Unrelated => TenantRelation::Unrelated,
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedTenantRelationError {
    #[error("invalid tenant identity or observation budget")]
    InvalidRequest,
    #[error("tenant or tenant-tree head is missing")]
    Incomplete,
    #[error("tenant hierarchy or generation is invalid")]
    Conflict,
    #[error("tenant hierarchy exceeds the bounded depth")]
    BudgetExceeded,
    #[error("database or writer authority is unavailable")]
    Unknown,
}

pub(crate) type Edge = (AuthorizationId, Option<AuthorizationId>);

fn decode_id(bytes: Vec<u8>) -> Result<AuthorizationId, UnifiedTenantRelationError> {
    let value: [u8; 16] = bytes
        .try_into()
        .map_err(|_| UnifiedTenantRelationError::Conflict)?;
    if value == [0; 16] {
        return Err(UnifiedTenantRelationError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(value))
}

async fn paths(
    tx: &mut Transaction<'_, MySql>,
    actor: AuthorizationId,
    target: AuthorizationId,
) -> Result<(Vec<Edge>, Vec<Edge>), UnifiedTenantRelationError> {
    // One bounded query avoids a network round trip for each ancestor while
    // retaining the caller's consistent snapshot for both complete paths.
    let rows = sqlx::query(
        "WITH RECURSIVE tenant_path (origin, tenant_id, parent_tenant_id, depth) AS (\
         SELECT 1, tenant_id, parent_tenant_id, 0 FROM unified_auth_tenant WHERE tenant_id=? AND tenant_state='ACTIVE' \
         UNION ALL SELECT 2, tenant_id, parent_tenant_id, 0 FROM unified_auth_tenant WHERE tenant_id=? AND tenant_state='ACTIVE' \
         UNION ALL SELECT p.origin, t.tenant_id, t.parent_tenant_id, p.depth+1 \
         FROM tenant_path p JOIN unified_auth_tenant t ON t.tenant_id=p.parent_tenant_id AND t.tenant_state='ACTIVE' \
         WHERE p.depth < ?) \
         SELECT CAST(origin AS UNSIGNED) AS origin, LEFT(tenant_id,17) AS tenant_id, \
         LEFT(parent_tenant_id,17) AS parent_tenant_id, CAST(depth AS UNSIGNED) AS depth \
         FROM tenant_path ORDER BY origin, depth",
    )
    .bind(actor.as_bytes().as_slice())
    .bind(target.as_bytes().as_slice())
    .bind((MAX_DEPTH - 1) as u32)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| UnifiedTenantRelationError::Unknown)?;
    let mut actor_edges = Vec::new();
    let mut target_edges = Vec::new();
    let mut actor_seen = BTreeSet::new();
    let mut target_seen = BTreeSet::new();
    for row in rows {
        let origin: u64 = row
            .try_get("origin")
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        let depth: u64 = row
            .try_get("depth")
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        let (edges, seen, start) = match origin {
            1 => (&mut actor_edges, &mut actor_seen, actor),
            2 => (&mut target_edges, &mut target_seen, target),
            _ => return Err(UnifiedTenantRelationError::Conflict),
        };
        if depth != edges.len() as u64 || edges.len() >= MAX_DEPTH {
            return Err(UnifiedTenantRelationError::Conflict);
        }
        let actual = decode_id(
            row.try_get("tenant_id")
                .map_err(|_| UnifiedTenantRelationError::Unknown)?,
        )?;
        let expected = edges.last().map_or(Some(start), |edge: &Edge| edge.1);
        if Some(actual) != expected || !seen.insert(actual) {
            return Err(UnifiedTenantRelationError::Conflict);
        }
        let parent = row
            .try_get::<Option<Vec<u8>>, _>("parent_tenant_id")
            .map_err(|_| UnifiedTenantRelationError::Unknown)?
            .map(decode_id)
            .transpose()?;
        edges.push((actual, parent));
    }
    for edges in [&actor_edges, &target_edges] {
        match edges.last() {
            None => return Err(UnifiedTenantRelationError::Incomplete),
            Some((_, None)) => {}
            Some((_, Some(_))) if edges.len() == MAX_DEPTH => {
                return Err(UnifiedTenantRelationError::BudgetExceeded);
            }
            Some((_, Some(_))) => return Err(UnifiedTenantRelationError::Incomplete),
        }
    }
    Ok((actor_edges, target_edges))
}

/// Read on the caller's established consistent snapshot, without acquiring
/// a second connection. The caller owns endpoint checks and the deadline.
pub(crate) async fn capture_in_tx(
    tx: &mut Transaction<'_, MySql>,
    actor_tenant: AuthorizationId,
    target_tenant: AuthorizationId,
) -> Result<UnifiedTenantRelationObservation, UnifiedTenantRelationError> {
    if [actor_tenant, target_tenant]
        .iter()
        .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(UnifiedTenantRelationError::InvalidRequest);
    }
    let raw: Option<u64> = sqlx::query_scalar(
        "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| UnifiedTenantRelationError::Unknown)?;
    let raw = raw.ok_or(UnifiedTenantRelationError::Incomplete)?;
    let generation = NonZeroU64::new(raw)
        .filter(|g| g.get() != u64::MAX)
        .ok_or(UnifiedTenantRelationError::Conflict)?;
    let (actor_path, target_path) = paths(tx, actor_tenant, target_tenant).await?;
    observation_from_paths(
        actor_tenant,
        target_tenant,
        generation,
        &actor_path,
        &target_path,
    )
}

/// Reconstruct a candidate observation from two complete, ordered paths.
/// Callers must separately establish origin, writer continuity and freshness.
pub(crate) fn observation_from_paths(
    actor_tenant: AuthorizationId,
    target_tenant: AuthorizationId,
    generation: NonZeroU64,
    actor_path: &[Edge],
    target_path: &[Edge],
) -> Result<UnifiedTenantRelationObservation, UnifiedTenantRelationError> {
    if generation.get() == u64::MAX
        || [actor_tenant, target_tenant]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(UnifiedTenantRelationError::InvalidRequest);
    }
    let mut parents = BTreeMap::new();
    for (start, path) in [(actor_tenant, actor_path), (target_tenant, target_path)] {
        if path.is_empty() {
            return Err(UnifiedTenantRelationError::Incomplete);
        }
        if path.len() > MAX_DEPTH {
            return Err(UnifiedTenantRelationError::BudgetExceeded);
        }
        let mut expected = Some(start);
        let mut seen = BTreeSet::new();
        for (id, parent) in path {
            if Some(*id) != expected
                || id.as_bytes() == &[0; 16]
                || parent.is_some_and(|id| id.as_bytes() == &[0; 16])
                || !seen.insert(*id)
            {
                return Err(UnifiedTenantRelationError::Conflict);
            }
            if parents
                .insert(*id, *parent)
                .is_some_and(|previous| previous != *parent)
            {
                return Err(UnifiedTenantRelationError::Conflict);
            }
            expected = *parent;
        }
        if expected.is_some() {
            return Err(if path.len() == MAX_DEPTH {
                UnifiedTenantRelationError::BudgetExceeded
            } else {
                UnifiedTenantRelationError::Incomplete
            });
        }
    }
    let relationship = if actor_tenant == target_tenant {
        UnifiedTenantRelationship::Same
    } else if target_path
        .iter()
        .skip(1)
        .any(|(tenant, _)| *tenant == actor_tenant)
    {
        UnifiedTenantRelationship::Descendant
    } else {
        UnifiedTenantRelationship::Unrelated
    };
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/tenant-path/1\0");
    hash.update(actor_tenant.as_bytes());
    hash.update(target_tenant.as_bytes());
    hash.update(generation.get().to_be_bytes());
    for edges in [actor_path, target_path] {
        hash.update((edges.len() as u64).to_be_bytes());
        for (id, parent) in edges {
            hash.update(id.as_bytes());
            match parent {
                None => hash.update([0]),
                Some(parent) => {
                    hash.update([1]);
                    hash.update(parent.as_bytes());
                }
            }
        }
    }
    Ok(UnifiedTenantRelationObservation {
        actor_tenant,
        target_tenant,
        relationship,
        tree_generation: generation,
        path_hash: hash.finalize().into(),
    })
}

/// Resolve a pair for target construction. This is one bounded observation;
/// callers must recheck it with their exact request and current source state.
pub async fn capture_unified_tenant_relation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    actor_tenant: AuthorizationId,
    target_tenant: AuthorizationId,
    timeout: Duration,
) -> Result<UnifiedTenantRelationObservation, UnifiedTenantRelationError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(UnifiedTenantRelationError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        let observed = capture_in_tx(&mut tx, actor_tenant, target_tenant).await?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        tx.rollback()
            .await
            .map_err(|_| UnifiedTenantRelationError::Unknown)?;
        Ok(observed)
    })
    .await
    .unwrap_or(Err(UnifiedTenantRelationError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(UnifiedTenantRelationError::InvalidRequest) => "invalid",
        Err(UnifiedTenantRelationError::Incomplete) => "incomplete",
        Err(UnifiedTenantRelationError::Conflict) => "conflict",
        Err(UnifiedTenantRelationError::BudgetExceeded) => "budget",
        Err(UnifiedTenantRelationError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_tenant_relation_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_tenant_relation_total", "outcome" => outcome).increment(1);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([byte; 16])
    }

    #[test]
    fn reconstructed_paths_reject_cycles_and_conflicting_shared_ancestors() {
        let (actor, parent, target, other) = (id(1), id(2), id(3), id(4));
        let actor_path = [(actor, Some(parent)), (parent, None)];
        let descendant = [(target, Some(actor)), (actor, Some(parent)), (parent, None)];
        let valid =
            observation_from_paths(actor, target, NonZeroU64::MIN, &actor_path, &descendant)
                .unwrap();
        assert_eq!(valid.relationship(), UnifiedTenantRelationship::Descendant);
        let conflicting = [(target, Some(parent)), (parent, Some(other)), (other, None)];
        assert_eq!(
            observation_from_paths(actor, target, NonZeroU64::MIN, &actor_path, &conflicting),
            Err(UnifiedTenantRelationError::Conflict),
        );
        let cyclic = [(actor, Some(parent)), (parent, Some(actor)), (actor, None)];
        assert_eq!(
            observation_from_paths(actor, target, NonZeroU64::MIN, &cyclic, &descendant),
            Err(UnifiedTenantRelationError::Conflict),
        );
    }
}
