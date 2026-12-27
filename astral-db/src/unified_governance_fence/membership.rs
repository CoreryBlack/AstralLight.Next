//! Locked, bounded membership capture for the unified governance barrier.
//!
//! This confirms database rows match an independently pinned list in one
//! transaction. It cannot prove all ingress paths are fenced, a node is
//! reachable, a READY field is truthful, or recovery compared actual content.
//! Every membership writer must lock the same cluster row first; deployment
//! still has to enforce writer/DDL and single-primary boundaries externally.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{AuthorizationId, FenceMembership};
use sqlx::{MySql, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceMembershipCaptureError {
    #[error("invalid fence membership request")]
    Invalid,
    #[error("stored membership does not match the pinned complete set")]
    Conflict,
    #[error("fence membership or writer observation is unavailable")]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceNodeState {
    Isolated,
    Recovering,
    Ready,
}

/// A locked row observation, not an authenticated node-health or recovery proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedFenceNode {
    node_id: AuthorizationId,
    incarnation_id: Option<AuthorizationId>,
    generation: u64,
    state: FenceNodeState,
    reconciled_digest: Option<[u8; 32]>,
}

impl LockedFenceNode {
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn incarnation_id(&self) -> Option<AuthorizationId> {
        self.incarnation_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn state(&self) -> FenceNodeState {
        self.state
    }
    pub fn reconciled_digest(&self) -> Option<&[u8; 32]> {
        self.reconciled_digest.as_ref()
    }
}

/// Keeps the transaction that holds the cluster and all member row locks.
/// Dropping this value does not commit, grant service, or complete a barrier.
pub struct LockedFenceMembership<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    membership: FenceMembership,
    cluster_revision: NonZeroU64,
    active_barriers: u32,
    nodes: Vec<LockedFenceNode>,
}

impl<'db> LockedFenceMembership<'_, 'db> {
    pub fn membership(&self) -> &FenceMembership {
        &self.membership
    }
    pub fn matches_membership(&self, expected: &FenceMembership) -> bool {
        &self.membership == expected
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.cluster_revision
    }
    pub fn active_barriers(&self) -> u32 {
        self.active_barriers
    }
    pub fn nodes(&self) -> &[LockedFenceNode] {
        &self.nodes
    }
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, FenceMembershipCaptureError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| FenceMembershipCaptureError::Conflict)?;
    if bytes == [0; 16] {
        return Err(FenceMembershipCaptureError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

fn optional_id(
    bytes: Option<Vec<u8>>,
) -> Result<Option<AuthorizationId>, FenceMembershipCaptureError> {
    bytes.map(id).transpose()
}

fn digest(bytes: Vec<u8>) -> Result<[u8; 32], FenceMembershipCaptureError> {
    let value: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FenceMembershipCaptureError::Conflict)?;
    if value == [0; 32] {
        return Err(FenceMembershipCaptureError::Conflict);
    }
    Ok(value)
}

/// All participants, including isolated nodes, are captured. The exact set is
/// locked in canonical order; a missing, duplicate, extra or mismatched row is
/// never interpreted as a smaller valid cluster.
pub async fn lock_fence_membership_in_transaction<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    timeout: Duration,
) -> Result<LockedFenceMembership<'a, 'db>, FenceMembershipCaptureError> {
    if timeout.is_zero()
        || timeout > MAX_TIMEOUT
        || membership.database_fingerprint() != &authority.fingerprint()
    {
        return Err(FenceMembershipCaptureError::Invalid);
    }
    let started = Instant::now();
    let captured =
        tokio::time::timeout(timeout, capture(transaction, authority, membership, false))
            .await
            .unwrap_or(Err(FenceMembershipCaptureError::Unknown));
    metrics::histogram!("astral_unified_governance_fence_membership_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_membership_lock_total", "outcome" => if captured.is_ok() { "captured" } else { "unavailable" }).increment(1);
    let (cluster_revision, active_barriers, nodes) = captured?;
    Ok(LockedFenceMembership {
        transaction,
        membership: membership.clone(),
        cluster_revision,
        active_barriers,
        nodes,
    })
}

macro_rules! members {
    ($suffix:literal) => { concat!("SELECT c.database_fingerprint,c.membership_generation AS cluster_generation,c.membership_digest,
         c.member_count,c.barrier_count,c.revision,m.node_id,m.verification_key,m.incarnation_id,
         m.node_generation,m.membership_generation,CAST(m.node_state AS CHAR) AS node_state,m.reconciled_digest
         FROM unified_auth_gf_cluster c STRAIGHT_JOIN unified_auth_gf_member m ON m.cluster_id=c.cluster_id
         WHERE c.cluster_id=? AND UUID_TO_BIN(@@server_uuid)=? AND BINARY DATABASE()=?
         AND @@GLOBAL.read_only=0 AND @@GLOBAL.super_read_only=0 ORDER BY m.node_id LIMIT ?", $suffix) };
}

// Notice consumption and post-commit rereads never mint an exclusive
// membership token. All cluster writers still require the exclusive lock.
pub(crate) async fn share_session_membership(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
) -> Result<(NonZeroU64, Vec<LockedFenceNode>), FenceMembershipCaptureError> {
    use FenceMembershipCaptureError as Error;
    if membership.database_fingerprint() != &authority.fingerprint() {
        return Err(Error::Invalid);
    }
    let (revision, _, nodes) = capture(tx, authority, membership, true).await?;
    Ok((revision, nodes))
}

async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    shared: bool,
) -> Result<(NonZeroU64, u32, Vec<LockedFenceNode>), FenceMembershipCaptureError> {
    use FenceMembershipCaptureError as Error;
    // A single cluster primary key precedes the ordered member range.
    // Retain the +1 sentinel and compare every node to the pinned membership.
    let rows = sqlx::query(if shared {
        members!(" FOR SHARE")
    } else {
        members!(" FOR UPDATE")
    })
    .bind(membership.cluster_id().as_bytes().as_slice())
    .bind(authority.server_id().as_bytes().as_slice())
    .bind(authority.database_name().as_bytes())
    .bind((membership.members().len() + 1) as u64)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    let Some(_) = rows.first() else {
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        return Err(Error::Conflict);
    };
    validate_rows(authority, membership, rows)
}

fn validate_rows(
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    rows: Vec<sqlx::mysql::MySqlRow>,
) -> Result<(NonZeroU64, u32, Vec<LockedFenceNode>), FenceMembershipCaptureError> {
    use FenceMembershipCaptureError as Error;
    let row = rows.first().ok_or(Error::Conflict)?;
    let fingerprint = digest(
        row.try_get("database_fingerprint")
            .map_err(|_| Error::Unknown)?,
    )?;
    let membership_digest = digest(
        row.try_get("membership_digest")
            .map_err(|_| Error::Unknown)?,
    )?;
    let generation: u64 = row
        .try_get("cluster_generation")
        .map_err(|_| Error::Unknown)?;
    let count: u16 = row.try_get("member_count").map_err(|_| Error::Unknown)?;
    let active_barriers: u32 = row.try_get("barrier_count").map_err(|_| Error::Unknown)?;
    let revision: u64 = row.try_get("revision").map_err(|_| Error::Unknown)?;
    if fingerprint != authority.fingerprint()
        || &membership_digest != membership.digest()
        || generation != membership.generation().get()
        || usize::from(count) != membership.members().len()
        || active_barriers > 4096
        || revision == u64::MAX
    {
        return Err(Error::Conflict);
    }
    let cluster_revision = NonZeroU64::new(revision).ok_or(Error::Conflict)?;
    if rows.len() != membership.members().len() {
        return Err(Error::Conflict);
    }
    let mut nodes = Vec::with_capacity(rows.len());
    for (row, expected) in rows.into_iter().zip(membership.members()) {
        let node_id = id(row.try_get("node_id").map_err(|_| Error::Unknown)?)?;
        let key = digest(
            row.try_get("verification_key")
                .map_err(|_| Error::Unknown)?,
        )?;
        let incarnation_id =
            optional_id(row.try_get("incarnation_id").map_err(|_| Error::Unknown)?)?;
        let node_generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
        let row_membership: u64 = row
            .try_get("membership_generation")
            .map_err(|_| Error::Unknown)?;
        let state: String = row.try_get("node_state").map_err(|_| Error::Unknown)?;
        let reconciled_digest: Option<Vec<u8>> = row
            .try_get("reconciled_digest")
            .map_err(|_| Error::Unknown)?;
        let reconciled_digest = reconciled_digest.map(digest).transpose()?;
        if node_id != expected.node_id()
            || &key != expected.verification_key()
            || row_membership != membership.generation().get()
            || node_generation == u64::MAX
        {
            return Err(Error::Conflict);
        }
        let state = match state.as_str() {
            "ISOLATED" if reconciled_digest.is_none() => FenceNodeState::Isolated,
            "RECOVERING" if incarnation_id.is_some() && reconciled_digest.is_none() => {
                FenceNodeState::Recovering
            }
            "READY"
                if incarnation_id.is_some()
                    && node_generation > 0
                    && reconciled_digest.is_some() =>
            {
                FenceNodeState::Ready
            }
            _ => return Err(Error::Conflict),
        };
        nodes.push(LockedFenceNode {
            node_id,
            incarnation_id,
            generation: node_generation,
            state,
            reconciled_digest,
        });
    }
    Ok((cluster_revision, active_barriers, nodes))
}

#[cfg(test)]
pub(super) fn replacement_member(
    incarnation: AuthorizationId,
    generation: u64,
    digest: [u8; 32],
    state: FenceNodeState,
) -> LockedFenceNode {
    LockedFenceNode {
        node_id: AuthorizationId::from_bytes([1; 16]),
        incarnation_id: Some(incarnation),
        generation,
        state,
        reconciled_digest: Some(digest),
    }
}
