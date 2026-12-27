//! Locked, signed inventory of active session barriers for recovery.
//!
//! This is only one half of recovery: governance barriers, authoritative
//! content, writer coverage, participant history and local state still need
//! independent checks before an isolated node can serve requests.
use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceScopeKind, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use crate::{
    unified_governance_fence::SessionFenceVerifier,
    unified_session_barrier::LockedSessionBarrierState, UnifiedDatabaseAuthority,
};

const MAX_PLAN_BYTES: usize = 16693;
const MAX_TOTAL_PLAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_SCOPES: usize = 16384;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveSessionSnapshotError {
    #[error("session barrier snapshot request is invalid")]
    Invalid,
    #[error("session barrier snapshot is incomplete or inconsistent")]
    Conflict,
    #[error("session barrier snapshot or writer is unavailable")]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveSessionBarrierPhase {
    Preparing,
    Fenced,
    CommitUnknown,
    Committed,
    Published,
    Quarantined,
}

pub struct ActiveSessionBarrier {
    signed_plan: SignedSessionFencePlan,
    signed_admission: SignedSessionFenceAdmission,
    request_digest: [u8; 32],
    cluster_revision: NonZeroU64,
    transition_generation: NonZeroU64,
    phase: ActiveSessionBarrierPhase,
}

impl ActiveSessionBarrier {
    pub fn signed_plan(&self) -> &SignedSessionFencePlan {
        &self.signed_plan
    }
    pub fn signed_admission(&self) -> &SignedSessionFenceAdmission {
        &self.signed_admission
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.cluster_revision
    }
    pub fn transition_generation(&self) -> NonZeroU64 {
        self.transition_generation
    }
    pub fn phase(&self) -> ActiveSessionBarrierPhase {
        self.phase
    }
}

pub struct LockedActiveSessionBarriers<'a, 'db> {
    state: LockedSessionBarrierState<'a, 'db>,
    pub(super) verifier: SessionFenceVerifier,
    plans: Vec<ActiveSessionBarrier>,
    digest: [u8; 32],
}

impl<'db> LockedActiveSessionBarriers<'_, 'db> {
    pub fn plans(&self) -> &[ActiveSessionBarrier] {
        &self.plans
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn state(&self) -> &LockedSessionBarrierState<'_, 'db> {
        &self.state
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.state.transaction()
    }
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, ActiveSessionSnapshotError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| ActiveSessionSnapshotError::Conflict)?;
    if bytes == [0; 16] {
        return Err(ActiveSessionSnapshotError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

fn digest(bytes: Vec<u8>) -> Result<[u8; 32], ActiveSessionSnapshotError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ActiveSessionSnapshotError::Conflict)?;
    if bytes == [0; 32] {
        return Err(ActiveSessionSnapshotError::Conflict);
    }
    Ok(bytes)
}

fn generation(value: u64) -> Result<NonZeroU64, ActiveSessionSnapshotError> {
    if value == u64::MAX {
        return Err(ActiveSessionSnapshotError::Conflict);
    }
    NonZeroU64::new(value).ok_or(ActiveSessionSnapshotError::Conflict)
}

/// Verifies the entire bounded set while retaining the cluster locks. No
/// snapshot is accepted if its count, signed plan or stored scopes disagree.
pub async fn lock_active_session_barriers<'a, 'db>(
    mut state: LockedSessionBarrierState<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    timeout: Duration,
) -> Result<LockedActiveSessionBarriers<'a, 'db>, ActiveSessionSnapshotError> {
    use ActiveSessionSnapshotError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !verifier.matches_membership(state.membership().membership())
        || state.membership().membership().database_fingerprint() != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let membership = state.membership().membership().clone();
    let current_revision = state.membership().cluster_revision();
    let session_revision = state.session_revision();
    let count = state.active_barriers() as usize;
    let (plans, digest) = tokio::time::timeout(timeout, async {
        let tx = state.transaction();
        InventoryRead {
            authority,
            verifier,
            membership: &membership,
            current_revision,
            session_revision,
            count,
            only: None,
            shared: false,
        }
        .read(tx)
        .await
    })
    .await
    .unwrap_or(Err(Error::Unknown))?;
    Ok(LockedActiveSessionBarriers {
        state,
        verifier: verifier.clone(),
        plans,
        digest,
    })
}

/// Observe a single signed notice under shared locks. The caller checks the
/// exact node incarnation, wire and acknowledgement before ending the read.
/// No writer token can be constructed from this observation.
pub async fn lock_session_notice(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &astral_types::unified_authorization::FenceMembership,
    verifier: &SessionFenceVerifier,
    operation: AuthorizationId,
    node: AuthorizationId,
) -> Result<
    (
        ActiveSessionBarrier,
        NonZeroU64,
        crate::unified_governance_fence::LockedFenceNode,
    ),
    ActiveSessionSnapshotError,
> {
    let (mut items, revision, member) =
        shared_inventory(tx, authority, membership, verifier, Some(operation), node).await?;
    let plan = items
        .pop()
        .filter(|v| v.signed_plan().material.operation_id() == operation)
        .ok_or(ActiveSessionSnapshotError::Conflict)?;
    Ok((plan, revision, member))
}

pub(super) async fn shared_inventory(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &astral_types::unified_authorization::FenceMembership,
    verifier: &SessionFenceVerifier,
    only: Option<AuthorizationId>,
    node: AuthorizationId,
) -> Result<
    (
        Vec<ActiveSessionBarrier>,
        NonZeroU64,
        crate::unified_governance_fence::LockedFenceNode,
    ),
    ActiveSessionSnapshotError,
> {
    use ActiveSessionSnapshotError as Error;
    let (current_revision, members) =
        crate::unified_governance_fence::share_session_membership(tx, authority, membership)
            .await
            .map_err(|_| Error::Unknown)?;
    let member = members
        .into_iter()
        .find(|m| m.node_id() == node)
        .ok_or(Error::Conflict)?;
    let (count, session_revision) =
        super::read_session_state(tx, authority, membership.cluster_id(), true)
            .await
            .map_err(|_| Error::Unknown)?;
    if count == 0 || only.is_some_and(|op| op.as_bytes() == &[0; 16]) {
        return Err(Error::Conflict);
    }
    let (items, _) = InventoryRead {
        authority,
        verifier,
        membership,
        current_revision,
        session_revision,
        count: if only.is_some() { 1 } else { count as usize },
        only,
        shared: true,
    }
    .read(tx)
    .await?;
    Ok((items, current_revision, member))
}

struct InventoryRead<'a> {
    pub authority: &'a UnifiedDatabaseAuthority,
    pub verifier: &'a SessionFenceVerifier,
    pub membership: &'a astral_types::unified_authorization::FenceMembership,
    pub current_revision: NonZeroU64,
    pub session_revision: NonZeroU64,
    pub count: usize,
    only: Option<AuthorizationId>,
    shared: bool,
}
impl InventoryRead<'_> {
    pub(crate) async fn read(
        self,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<(Vec<ActiveSessionBarrier>, [u8; 32]), ActiveSessionSnapshotError> {
        use ActiveSessionSnapshotError as Error;
        let Self {
            authority,
            verifier,
            membership,
            current_revision,
            session_revision,
            count,
            only,
            shared,
        } = self;
        if count > 4096
            || !verifier.matches_membership(membership)
            || membership.database_fingerprint() != &authority.fingerprint()
        {
            return Err(Error::Invalid);
        }
        let state_membership_digest = *membership.digest();
        macro_rules! locked {
            ($sql:literal) => {
                if shared {
                    concat!($sql, " FOR SHARE")
                } else {
                    concat!($sql, " FOR UPDATE")
                }
            };
        }
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        // Until terminal records have independently verified completion or
        // rollback proofs, never hide them with an active-state SQL filter.
        macro_rules! barriers{($tail:literal)=>{concat!("SELECT operation_id,plan_digest,request_digest,membership_generation,membership_digest,cluster_revision,expected_nodes,scope_count,CAST(barrier_state AS CHAR) AS barrier_state,transition_generation,created_at,updated_at FROM unified_auth_sf_barrier WHERE cluster_id=?", $tail)}}
        let cluster = membership.cluster_id();
        let rows = match only {
            Some(ref operation) => {
                sqlx::query(barriers!(" AND operation_id=? FOR SHARE"))
                    .bind(cluster.as_bytes().as_slice())
                    .bind(operation.as_bytes().as_slice())
                    .fetch_all(&mut **tx)
                    .await
            }
            None => {
                sqlx::query(if shared {
                    barriers!(" ORDER BY operation_id LIMIT 4097 FOR SHARE")
                } else {
                    barriers!(" ORDER BY operation_id LIMIT 4097 FOR UPDATE")
                })
                .bind(cluster.as_bytes().as_slice())
                .fetch_all(&mut **tx)
                .await
            }
        }
        .map_err(|_| Error::Unknown)?;
        if rows.len() != count {
            return Err(Error::Conflict);
        }
        let mut plans = Vec::with_capacity(count);
        let mut total_bytes = 0usize;
        let mut total_scopes = 0usize;
        let mut hash = inventory_prefix(
            &state_membership_digest,
            current_revision,
            session_revision,
            count,
        );
        for row in rows {
            let operation = id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?;
            let plan_digest = digest(row.try_get("plan_digest").map_err(|_| Error::Unknown)?)?;
            let request_digest =
                digest(row.try_get("request_digest").map_err(|_| Error::Unknown)?)?;
            let generation_value: u64 = row
                .try_get("membership_generation")
                .map_err(|_| Error::Unknown)?;
            let membership_digest = digest(
                row.try_get("membership_digest")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let revision = generation(
                row.try_get("cluster_revision")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let expected_nodes: u16 = row.try_get("expected_nodes").map_err(|_| Error::Unknown)?;
            let scope_count: u16 = row.try_get("scope_count").map_err(|_| Error::Unknown)?;
            let phase_string: String = row.try_get("barrier_state").map_err(|_| Error::Unknown)?;
            let (phase, phase_tag) = match phase_string.as_str() {
                "PREPARING" => (ActiveSessionBarrierPhase::Preparing, 1u8),
                "FENCED" => (ActiveSessionBarrierPhase::Fenced, 2),
                "COMMIT_UNKNOWN" => (ActiveSessionBarrierPhase::CommitUnknown, 3),
                "COMMITTED" => (ActiveSessionBarrierPhase::Committed, 4),
                "PUBLISHED" => (ActiveSessionBarrierPhase::Published, 5),
                "QUARANTINED" => (ActiveSessionBarrierPhase::Quarantined, 6),
                _ => return Err(Error::Conflict),
            };
            let transition = generation(
                row.try_get("transition_generation")
                    .map_err(|_| Error::Unknown)?,
            )?;
            let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
            let updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            if generation_value != membership.generation().get()
                || &membership_digest != membership.digest()
                || revision > current_revision
                || usize::from(expected_nodes) != membership.members().len()
                || scope_count == 0
                || scope_count > 1025
                || created <= 0
                || updated < created
            {
                return Err(Error::Conflict);
            }
            total_scopes = total_scopes
                .checked_add(usize::from(scope_count))
                .ok_or(Error::Conflict)?;
            if total_scopes > MAX_TOTAL_SCOPES {
                return Err(Error::Conflict);
            }
            let signed_row = sqlx::query(locked!("SELECT LEFT(signed_plan,?) AS signed_plan,LEFT(signed_admission,201) AS signed_admission FROM unified_auth_sf_barrier WHERE operation_id=?"))
                .bind((MAX_PLAN_BYTES + 1) as u64).bind(operation.as_bytes().as_slice())
                .fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
            let wire: Vec<u8> = signed_row
                .try_get("signed_plan")
                .map_err(|_| Error::Unknown)?;
            let admission_wire: Vec<u8> = signed_row
                .try_get("signed_admission")
                .map_err(|_| Error::Unknown)?;
            total_bytes = total_bytes
                .checked_add(wire.len())
                .and_then(|value| value.checked_add(admission_wire.len()))
                .ok_or(Error::Conflict)?;
            if wire.len() > MAX_PLAN_BYTES || total_bytes > MAX_TOTAL_PLAN_BYTES {
                return Err(Error::Conflict);
            }
            let signed = SignedSessionFencePlan::decode(&wire).map_err(|_| Error::Conflict)?;
            verifier.verify_plan(&signed).map_err(|_| Error::Conflict)?;
            let admission = SignedSessionFenceAdmission::decode(&admission_wire, &signed.material)
                .map_err(|_| Error::Conflict)?;
            verifier
                .verify_admission(&signed, &admission)
                .map_err(|_| Error::Conflict)?;
            if signed.material.operation_id() != operation
                || signed.material.digest().map_err(|_| Error::Conflict)? != plan_digest
            {
                return Err(Error::Conflict);
            }
            if admission.material.request_digest != request_digest
                || created < admission.material.issued_at
                || created >= admission.material.valid_until
            {
                return Err(Error::Conflict);
            }
            let mut expected = BTreeSet::new();
            for scope in signed.material.scopes().map_err(|_| Error::Conflict)? {
                let kind = match scope.kind() {
                    SessionFenceScopeKind::Session => "SESSION",
                    SessionFenceScopeKind::SessionFamily => "FAMILY",
                    // v3 signed plans must never widen a credential to its principal.
                    SessionFenceScopeKind::PrincipalSessions => return Err(Error::Conflict),
                };
                expected.insert((kind.to_string(), scope.id()));
            }
            if let Some(credential) = signed.material.credential_id() {
                expected.insert(("CREDENTIAL".to_string(), credential));
            }
            if expected.len() != usize::from(scope_count) {
                return Err(Error::Conflict);
            }
            let scope_rows = sqlx::query(locked!("SELECT scope_ordinal,CAST(scope_kind AS CHAR) AS scope_kind,aggregate_id,session_family_id FROM unified_auth_sf_scope WHERE operation_id=? ORDER BY scope_ordinal LIMIT ?"))
                .bind(operation.as_bytes().as_slice()).bind(u64::from(scope_count) + 1)
                .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if scope_rows.len() != expected.len() {
                return Err(Error::Conflict);
            }
            let mut actual = BTreeSet::new();
            for (index, scope) in scope_rows.into_iter().enumerate() {
                let ordinal: u16 = scope.try_get("scope_ordinal").map_err(|_| Error::Unknown)?;
                let kind: String = scope.try_get("scope_kind").map_err(|_| Error::Unknown)?;
                let aggregate = id(scope.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?;
                let family: Option<Vec<u8>> = scope
                    .try_get("session_family_id")
                    .map_err(|_| Error::Unknown)?;
                if (kind == "SESSION"
                    && family.as_deref() != Some(signed.material.family_id().as_bytes().as_slice()))
                    || (kind != "SESSION" && family.is_some())
                {
                    return Err(Error::Conflict);
                }
                if usize::from(ordinal) != index || !actual.insert((kind, aggregate)) {
                    return Err(Error::Conflict);
                }
            }
            if actual != expected {
                return Err(Error::Conflict);
            }
            let participants = sqlx::query(locked!("SELECT node_id FROM unified_auth_sf_participant WHERE operation_id=? AND cluster_id=? ORDER BY node_id LIMIT ?"))
                .bind(operation.as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
                .bind((membership.members().len() + 1) as u64)
                .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if participants.len() != membership.members().len() {
                return Err(Error::Conflict);
            }
            for (participant, member) in participants.iter().zip(membership.members()) {
                let node = id(participant.try_get("node_id").map_err(|_| Error::Unknown)?)?;
                if node != member.node_id() {
                    return Err(Error::Conflict);
                }
            }
            hash.update(operation.as_bytes());
            hash.update(plan_digest);
            hash.update(request_digest);
            hash.update(revision.get().to_be_bytes());
            hash.update(transition.get().to_be_bytes());
            hash.update([phase_tag]);
            hash.update(Sha256::digest(&wire));
            hash.update(Sha256::digest(&admission_wire));
            plans.push(ActiveSessionBarrier {
                signed_plan: signed,
                signed_admission: admission,
                request_digest,
                cluster_revision: revision,
                transition_generation: transition,
                phase,
            });
        }
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok((plans, hash.finalize().into()))
    }
}
fn inventory_prefix(
    digest: &[u8; 32],
    current_revision: NonZeroU64,
    session_revision: NonZeroU64,
    count: usize,
) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/session-active-snapshot/1\0");
    hash.update(digest);
    hash.update(current_revision.get().to_be_bytes());
    hash.update(session_revision.get().to_be_bytes());
    hash.update((count as u32).to_be_bytes());
    hash
}

/// Under the already held governance and membership locks, establish the
/// empty session inventory in one locking read. A count alone is insufficient.
pub(super) async fn lock_session_inventory<'a, 'db>(
    mut membership: crate::unified_governance_fence::LockedFenceMembership<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    timeout: Duration,
) -> Result<LockedActiveSessionBarriers<'a, 'db>, ActiveSessionSnapshotError> {
    use ActiveSessionSnapshotError as Error;
    let pin = membership.membership().clone();
    if !verifier.matches_membership(&pin) || pin.database_fingerprint() != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let revision: Option<u64> = sqlx::query_scalar(
        "SELECT s.revision FROM unified_auth_sf_cluster_state s
         LEFT JOIN unified_auth_sf_barrier b ON b.cluster_id=s.cluster_id
         WHERE s.cluster_id=? AND s.barrier_count=0 AND b.operation_id IS NULL
         AND UUID_TO_BIN(@@server_uuid)=? AND BINARY DATABASE()=?
         AND @@GLOBAL.read_only=0 AND @@GLOBAL.super_read_only=0 FOR UPDATE",
    )
    .bind(pin.cluster_id().as_bytes().as_slice())
    .bind(authority.server_id().as_bytes().as_slice())
    .bind(authority.database_name().as_bytes())
    .fetch_optional(&mut **membership.transaction())
    .await
    .map_err(|_| Error::Unknown)?;
    if let Some(session_revision) = revision
        .and_then(NonZeroU64::new)
        .filter(|v| v.get() != u64::MAX)
    {
        let digest = inventory_prefix(
            pin.digest(),
            membership.cluster_revision(),
            session_revision,
            0,
        )
        .finalize()
        .into();
        return Ok(LockedActiveSessionBarriers {
            state: LockedSessionBarrierState {
                membership,
                active_barriers: 0,
                session_revision,
            },
            verifier: verifier.clone(),
            plans: Vec::new(),
            digest,
        });
    }
    let state = super::lock_session_barrier_state(membership, authority, timeout)
        .await
        .map_err(|_| Error::Unknown)?;
    lock_active_session_barriers(state, authority, verifier, timeout).await
}
