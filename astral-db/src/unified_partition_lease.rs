//! Tenant read-image publication lease. A confirmed transaction binds the
//! membership revision and witnessed source prefix. It cannot authorize a
//! source mutation. A follower never changes the row or extends a deadline.
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_all_applied_with_ledger, ActiveFencePhase, FenceNodeState, GovernanceFenceVerifier,
        SessionFenceVerifier,
    },
    unified_rollback_request_guard::UnifiedRollbackRequestGuard,
    unified_rollback_source::SourceRollbackObservation,
    unified_session_barrier::{
        lock_combined_recovery_fences, ActiveSessionBarrierPhase, LockedCombinedRecoveryFences,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId as Id, FenceMembership};
use policy_engine::unified_request_fence::{
    LocalGovernanceFencePlan, LocalRequestFence, LocalSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::{MySqlPool, Row};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TERM: i64 = 4_000_000;
const MARGIN: i64 = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionMember {
    pub node: Id,
    pub incarnation: Id,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LeaseError {
    #[error("partition is blocked or its authority changed")]
    Blocked,
    #[error("partition renewal stopped at a verified in-progress governance batch")]
    Publishing { batch: Id, digest: [u8; 32] },
    #[error("an adjacent publication is awaiting the current partition writer")]
    AwaitingPublisher,
    #[error("unconfirmed partition observation")]
    Unknown,
}
use LeaseError::{Blocked, Unknown};
impl From<sqlx::Error> for LeaseError {
    fn from(_: sqlx::Error) -> Self {
        Unknown
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartitionLease {
    pub tenant: Id,
    pub writer: PartitionMember,
    pub epoch: u64,
    pub revision: u64,
    pub session_revision: u64,
    /// Issuance time of the durable term, identical for every follower.
    pub issued_us: i64,
    /// Database time observed under the lease lock, never the HTTP clock.
    pub observed_us: i64,
    pub deadline: Instant,
    pub head: SourceRollbackObservation,
}

impl PartitionLease {
    /// A follower sampling the same term later cannot use a shorter database
    /// round trip to extend the original deadline. A new term with the same
    /// epoch can only come from the same publisher before expiry.
    pub fn continuous_deadline(&self, next: &Self) -> Option<Instant> {
        if self.tenant != next.tenant
            || self.writer != next.writer
            || self.epoch != next.epoch
            || self.revision != next.revision
            || self.session_revision != next.session_revision
            || self.head != next.head
            || self.issued_us <= 0
            || self.observed_us < self.issued_us
            || self.observed_us >= self.issued_us.checked_add(TERM)?
            || self.issued_us > next.issued_us
            || (next.issued_us != self.issued_us
                && (next.issued_us < self.observed_us
                    || next.issued_us < self.issued_us.checked_add(TERM / 2)?))
            || self.observed_us > next.observed_us
            || next.observed_us < next.issued_us
            || next.observed_us >= next.issued_us.checked_add(TERM)?
            || next.issued_us >= self.issued_us.checked_add(TERM)?
            || Instant::now() >= self.deadline.min(next.deadline)
        {
            return None;
        }
        Some(if self.issued_us == next.issued_us {
            self.deadline.min(next.deadline)
        } else {
            next.deadline
        })
    }
}

fn clock_us() -> Result<i64, LeaseError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Blocked)?
        .as_micros()
        .try_into()
        .map_err(|_| Blocked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RowState {
    writer: PartitionMember,
    epoch: u64,
    revision: u64,
    source: u64,
    digest: [u8; 32],
    issued: i64,
    expires: i64,
}

// Only the existing publisher may retire its own term early. A single
// governance batch advances the source once and the cluster revision twice
// (PREPARE and PUBLISHED). A member transition, another batch or a session
// write cannot be inferred from a matching head alone.
impl RowState {
    fn adjacent(&self, member: PartitionMember, revision: u64, source: u64) -> bool {
        self.writer == member
            && self.revision != 0
            && self.source != 0
            && self.revision.checked_add(2) == Some(revision)
            && self.source.checked_add(1) == Some(source)
    }
}

// Transaction-local evidence only. This never authorizes a request, releases
// a fence, changes the publisher or renews a resident image.
struct AppliedCutover {
    revision: u64,
    source: u64,
    digest: [u8; 32],
}

fn plan(
    old: Option<RowState>,
    member: PartitionMember,
    revision: u64,
    source: u64,
    digest: [u8; 32],
    now: i64,
    cutover: Option<AppliedCutover>,
) -> Result<RowState, LeaseError> {
    if now <= 0 || member.generation == 0 || source == 0 || revision == 0 || digest == [0; 32] {
        return Err(Blocked);
    }
    let mut epoch = 1;
    if let Some(row) = old {
        if row.epoch == 0
            || row.epoch == u64::MAX
            || now < row.issued
            || row.issued <= 0
            || row.expires.checked_sub(row.issued) != Some(TERM)
            || revision < row.revision
            || source < row.source
            || (source == row.source && digest != row.digest)
        {
            return Err(Blocked);
        }
        if now < row.expires && row.revision == revision && row.source == source {
            if row.writer != member || row.expires - now > TERM / 2 {
                return Ok(row);
            }
            epoch = row.epoch;
        } else {
            if now < row.expires
                && !(row.adjacent(member, revision, source)
                    && row.digest != digest
                    && cutover.is_some_and(|proof| {
                        proof.revision == revision
                            && proof.source == source
                            && proof.digest == digest
                    }))
            {
                return Err(Blocked);
            }
            epoch = row
                .epoch
                .checked_add(1)
                .filter(|v| *v < u64::MAX)
                .ok_or(Blocked)?;
        }
    }
    Ok(RowState {
        writer: member,
        epoch,
        revision,
        source,
        digest,
        issued: now,
        expires: now.checked_add(TERM).ok_or(Blocked)?,
    })
}

fn id(row: &sqlx::mysql::MySqlRow, name: &str) -> Result<Id, LeaseError> {
    let bytes: [u8; 16] = row
        .try_get::<Vec<u8>, _>(name)?
        .try_into()
        .map_err(|_| Blocked)?;
    if bytes == [0; 16] {
        return Err(Blocked);
    }
    Ok(Id::from_bytes(bytes))
}

/// Reject missing or non-transactional lease storage before accepting traffic.
pub async fn verify_partition_schema(
    pool: &MySqlPool,
    database: &UnifiedDatabaseAuthority,
) -> Result<(), LeaseError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tx = pool.begin().await?;
        database.verify_in_tx(&mut tx).await.map_err(|_| Unknown)?;
        let engine: Option<String> = sqlx::query_scalar(
            "SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
             AND TABLE_NAME='unified_auth_partition_lease' AND TABLE_TYPE='BASE TABLE'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let primary: Vec<String> = sqlx::query_scalar(
            "SELECT CASE WHEN NON_UNIQUE=0 AND SUB_PART IS NULL THEN COLUMN_NAME ELSE '' END
             FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()
             AND TABLE_NAME='unified_auth_partition_lease' AND INDEX_NAME='PRIMARY'
             ORDER BY SEQ_IN_INDEX",
        )
        .fetch_all(&mut *tx)
        .await?;
        if engine.as_deref() != Some("InnoDB") || primary != ["tenant_id"] {
            return Err(Blocked);
        }
        sqlx::query(
            "SELECT tenant_id,cluster_id,node_id,incarnation_id,node_generation,
                     cluster_revision,writer_epoch,source_generation,head_digest,operation_id,
                     issued_us,expires_us FROM unified_auth_partition_lease LIMIT 0",
        )
        .execute(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(())
    })
    .await
    .map_err(|_| Unknown)?
}

// The durable inventories retain published records. Require local
// governance completion and exact local coverage for every published session.
// PREPARING, COMMITTED, unknown and quarantined records always block issuance.
fn require_protected_scopes(
    combined: &LockedCombinedRecoveryFences<'_, '_>,
    local: &LocalRequestFence,
) -> Result<(), LeaseError> {
    let governance = combined
        .governance()
        .iter()
        .map(|item| {
            if item.phase() != ActiveFencePhase::Published {
                return Err(Blocked);
            }
            LocalGovernanceFencePlan::from_fence_plan(item.plan()).map_err(|_| Blocked)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let sessions = combined
        .sessions()
        .plans()
        .iter()
        .map(|item| {
            if item.phase() != ActiveSessionBarrierPhase::Published {
                return Err(Blocked);
            }
            LocalSessionFencePlan::from_material(&item.signed_plan().material).map_err(|_| Blocked)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !local.published_scopes_protected(&governance, &sessions) {
        return Err(Blocked);
    }
    Ok(())
}

pub struct PartitionFences<'a> {
    pub local: &'a LocalRequestFence,
    pub membership: &'a FenceMembership,
    pub governance: &'a GovernanceFenceVerifier,
    pub admission: &'a UnifiedGovernanceAdmissionVerifier,
    pub sessions: &'a SessionFenceVerifier,
}

/// All observations, including reconciliation after an ambiguous COMMIT,
/// start by locking the same membership and tenant row. No blind replay.
pub async fn coordinate_partition(
    pool: &MySqlPool,
    database: &UnifiedDatabaseAuthority,
    fences: PartitionFences<'_>,
    member: PartitionMember,
    tenant: Id,
    guard: &UnifiedRollbackRequestGuard,
) -> Result<PartitionLease, LeaseError> {
    let started = Instant::now();
    let budget = Duration::from_secs(2);
    let operation = uuid::Uuid::new_v4();
    let coordinate = async {
        // Start the monotonic budget *before* observing the independent
        // witness. No cached or caller-constructed head can issue a lease.
        if !guard.matches_source(database) {
            return Err(Blocked);
        }
        let head = guard.verified_head().await.map_err(|error| {
            tracing::error!(?error, %operation, "partition source witness rejected operation");
            Unknown
        })?;
        let mut tx = pool.begin().await?;
        let membership = fences.membership;
        let mut combined = lock_combined_recovery_fences(
            &mut tx,
            database,
            membership,
            fences.governance,
            fences.admission,
            fences.sessions,
            budget,
        )
        .await
        .map_err(|_| Unknown)?;
        // Membership can observe PREPARE before the local AMQP consumer.
        // Withdraw the old term immediately but keep the authenticated batch
        // identity for scheduling. This read-only observation grants no lease.
        if let Some(item) = combined
            .governance()
            .iter()
            .find(|item| item.phase() != ActiveFencePhase::Published)
        {
            let pending = LeaseError::Publishing {
                batch: item.plan().batch_id(),
                digest: *item.plan().batch_digest(),
            };
            tx.rollback().await?;
            return Err(pending);
        }
        require_protected_scopes(&combined, fences.local)?;
        let locked = combined.sessions().state().membership();
        let revision = locked.cluster_revision().get();
        let ready = |who: PartitionMember| {
            locked.nodes().iter().any(|node| {
                node.node_id() == who.node
                    && node.incarnation_id() == Some(who.incarnation)
                    && node.generation() == who.generation
                    && node.state() == FenceNodeState::Ready
            })
        };
        if locked.active_barriers() as usize != combined.governance().len()
            || !ready(member)
            || !head.checkpoint.is_valid()
        {
            return Err(Blocked);
        }
        let mut hash = Sha256::new();
        hash.update(b"astral/partition-lease/1");
        hash.update(database.fingerprint());
        hash.update(tenant.as_bytes());
        hash.update(head.checkpoint.source_commitment);
        hash.update(head.checkpoint.keyset_commitment);
        hash.update(head.root_schedule_commitment);
        if let Some(op) = head.operation_id {
            hash.update(op.as_bytes());
        }
        let digest = hash.finalize().into();
        let source = head.checkpoint.generation.get();
        let cluster = membership.cluster_id();
        let session_revision = combined.sessions().state().session_revision().get();
        let conn = &mut **combined.transaction();
        // A locking read observes the current head even if the membership
        // checks already established a repeatable-read snapshot.
        let valid: Option<u64> = sqlx::query_scalar(
            "SELECT generation FROM unified_auth_rollback_head
             WHERE source_authority=? AND generation=? AND source_commitment=?
             AND keyset_commitment=? AND root_schedule_commitment=?
             AND operation_id <=> ? FOR SHARE",
        )
        .bind(database.fingerprint().as_slice())
        .bind(source)
        .bind(head.checkpoint.source_commitment.as_slice())
        .bind(head.checkpoint.keyset_commitment.as_slice())
        .bind(head.root_schedule_commitment.as_slice())
        .bind(
            head.operation_id
                .as_ref()
                .map(|id| id.as_bytes().as_slice()),
        )
        .fetch_optional(&mut *conn)
        .await?;
        if valid != Some(source) {
            return Err(Blocked);
        }
        let row=sqlx::query("SELECT cluster_id,node_id,incarnation_id,node_generation,writer_epoch,cluster_revision,source_generation,head_digest,issued_us,expires_us FROM unified_auth_partition_lease WHERE tenant_id=? FOR UPDATE")
            .bind(tenant.as_bytes().as_slice()).fetch_optional(&mut *conn).await?;
        let old = row
            .map(|row| -> Result<_, LeaseError> {
                if id(&row, "cluster_id")? != cluster {
                    return Err(Blocked);
                }
                Ok(RowState {
                    writer: PartitionMember {
                        node: id(&row, "node_id")?,
                        incarnation: id(&row, "incarnation_id")?,
                        generation: row.try_get("node_generation")?,
                    },
                    epoch: row.try_get("writer_epoch")?,
                    revision: row.try_get("cluster_revision")?,
                    source: row.try_get("source_generation")?,
                    digest: row
                        .try_get::<Vec<u8>, _>("head_digest")?
                        .try_into()
                        .map_err(|_| Blocked)?,
                    issued: row.try_get("issued_us")?,
                    expires: row.try_get("expires_us")?,
                })
            })
            .transpose()?;
        sqlx::query("SET timestamp=DEFAULT")
            .execute(&mut *conn)
            .await?;
        let earliest = clock_us()?;
        let now: i64 = sqlx::query_scalar(
            "SELECT CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6))*1000000 AS SIGNED)",
        )
        .fetch_one(&mut *conn)
        .await?;
        let latest = clock_us()?;
        if latest < earliest
            || now < earliest.saturating_sub(MARGIN)
            || now > latest.saturating_add(MARGIN)
        {
            return Err(Blocked);
        }
        // This is a read-only, definitive miss. A follower can observe the
        // same row later, but never write on behalf of the publisher.
        if old.is_some_and(|row| {
            row.writer != member
                && row.issued <= now
                && now < row.expires
                && row.expires.checked_sub(row.issued) == Some(TERM)
                && row.adjacent(row.writer, revision, source)
                && row.digest != digest
        }) {
            tx.rollback().await?;
            return Err(LeaseError::AwaitingPublisher);
        }
        let cutover =
            if old.is_some_and(|row| now < row.expires && row.adjacent(member, revision, source)) {
                // The combined snapshot already holds membership and both inventories.
                // Bind the independent witness to the exact signed ledger and both
                // acknowledgement generations, with no network call inside the tx.
                let batch = head.operation_id.ok_or(Blocked)?;
                let candidate = combined
                    .governance()
                    .iter()
                    .find(|entry| entry.plan().batch_id() == batch)
                    .ok_or(Blocked)?;
                let published = candidate.plan().clone();
                let request_digest = *candidate.request_digest();
                if published.membership() != membership {
                    return Err(Blocked);
                }
                let applied = lock_all_applied_with_ledger(
                    combined.transaction(),
                    database,
                    &published,
                    &request_digest,
                    fences.governance,
                    fences.admission,
                    budget.checked_sub(started.elapsed()).ok_or(Unknown)?,
                )
                .await
                .map_err(|_| Unknown)?;
                if applied.cluster_revision().get() != revision
                    || applied.node_count() != membership.members().len()
                    || applied.plan_digest() != published.digest()
                {
                    return Err(Blocked);
                }
                require_protected_scopes(&combined, fences.local)?;
                Some(AppliedCutover {
                    revision,
                    source,
                    digest,
                })
            } else {
                None
            };
        let next = plan(old, member, revision, source, digest, now, cutover)?;
        if !combined
            .sessions()
            .state()
            .membership()
            .nodes()
            .iter()
            .any(|n| {
                n.node_id() == next.writer.node
                    && n.incarnation_id() == Some(next.writer.incarnation)
                    && n.generation() == next.writer.generation
                    && n.state() == FenceNodeState::Ready
            })
        {
            return Err(Blocked);
        }
        let remaining = u64::try_from(next.expires - now - MARGIN).map_err(|_| Blocked)?;
        let deadline = started
            .checked_add(Duration::from_micros(remaining))
            .ok_or(Blocked)?;
        if deadline <= Instant::now() {
            return Err(Blocked);
        }
        if Some(next) != old {
            let conn = &mut **combined.transaction();
            let query = if old.is_some() {
                "UPDATE unified_auth_partition_lease SET node_id=?,incarnation_id=?,node_generation=?,writer_epoch=?,cluster_revision=?,source_generation=?,head_digest=?,issued_us=?,expires_us=?,operation_id=? WHERE tenant_id=? AND cluster_id=? AND writer_epoch=? AND expires_us=?"
            } else {
                "INSERT INTO unified_auth_partition_lease (node_id,incarnation_id,node_generation,writer_epoch,cluster_revision,source_generation,head_digest,issued_us,expires_us,operation_id,tenant_id,cluster_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
            };
            let mut write = sqlx::query(query)
                .bind(member.node.as_bytes().as_slice())
                .bind(member.incarnation.as_bytes().as_slice())
                .bind(member.generation)
                .bind(next.epoch)
                .bind(revision)
                .bind(source)
                .bind(digest.as_slice())
                .bind(now)
                .bind(next.expires)
                .bind(operation.as_bytes().as_slice())
                .bind(tenant.as_bytes().as_slice())
                .bind(cluster.as_bytes().as_slice());
            if let Some(old) = old {
                write = write.bind(old.epoch).bind(old.expires);
            }
            if write.execute(&mut *conn).await?.rows_affected() != 1 {
                return Err(Blocked);
            }
        }
        tx.commit().await?;
        if old.is_some_and(|row| row.epoch < next.epoch && now < row.expires) {
            metrics::counter!("astral_partition_applied_cutovers_total").increment(1);
            tracing::debug!(%tenant, epoch = next.epoch, source, revision, "partition publisher advanced after all applied");
        }
        if Instant::now() >= deadline {
            return Err(Blocked);
        }
        Ok(PartitionLease {
            tenant,
            writer: next.writer,
            epoch: next.epoch,
            revision,
            session_revision,
            issued_us: next.issued,
            observed_us: now,
            deadline,
            head,
        })
    };
    let result = tokio::time::timeout(budget, coordinate)
        .await
        .unwrap_or(Err(Unknown));
    metrics::histogram!("astral_partition_coordination_seconds")
        .record(started.elapsed().as_secs_f64());
    if matches!(result, Err(Blocked | Unknown)) {
        tracing::warn!(%operation, %tenant, "partition lease unavailable");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn member(n: u8) -> PartitionMember {
        PartitionMember {
            node: Id::from_bytes([n; 16]),
            incarnation: Id::from_bytes([n + 1; 16]),
            generation: 1,
        }
    }
    fn sample() -> PartitionLease {
        use astral_types::unified_authorization::RollbackCheckpoint;
        PartitionLease {
            tenant: Id::from_bytes([8; 16]),
            writer: member(1),
            epoch: 1,
            revision: 1,
            session_revision: 1,
            issued_us: 100,
            observed_us: 101,
            deadline: Instant::now() + Duration::from_secs(2),
            head: SourceRollbackObservation {
                checkpoint: RollbackCheckpoint {
                    generation: std::num::NonZeroU64::MIN,
                    source_commitment: [1; 32],
                    keyset_commitment: [2; 32],
                },
                root_schedule_commitment: [3; 32],
                operation_id: None,
            },
        }
    }
    #[test]
    fn repeated_observations_can_only_shorten_the_same_durable_term() {
        let old = sample();
        let mut next = old;
        next.observed_us += 1;
        next.deadline += Duration::from_secs(1);
        assert_eq!(old.continuous_deadline(&next), Some(old.deadline));
        next.deadline -= Duration::from_millis(1200);
        assert_eq!(old.continuous_deadline(&next), Some(next.deadline));
        next.issued_us += TERM / 2;
        next.observed_us += TERM / 2;
        next.deadline += Duration::from_secs(1);
        assert_eq!(old.continuous_deadline(&next), Some(next.deadline));
        let observed_late = PartitionLease {
            observed_us: next.observed_us,
            ..old
        };
        assert!(observed_late.continuous_deadline(&next).is_none());
    }

    #[test]
    fn renewal_requires_continuous_time_and_identical_authority() {
        let old = sample();
        let mut other_head = old.head;
        other_head.root_schedule_commitment = [4; 32];
        for invalid in [
            PartitionLease {
                tenant: Id::from_bytes([2; 16]),
                ..old
            },
            PartitionLease {
                writer: member(2),
                ..old
            },
            PartitionLease { epoch: 2, ..old },
            PartitionLease { revision: 2, ..old },
            PartitionLease {
                session_revision: 2,
                ..old
            },
            PartitionLease {
                head: other_head,
                ..old
            },
            PartitionLease {
                observed_us: 100,
                ..old
            },
            PartitionLease {
                issued_us: 101,
                ..old
            },
            PartitionLease {
                observed_us: old.issued_us + TERM,
                ..old
            },
            PartitionLease {
                issued_us: old.issued_us + TERM,
                observed_us: old.issued_us + TERM,
                ..old
            },
            PartitionLease {
                deadline: Instant::now(),
                ..old
            },
            PartitionLease {
                issued_us: i64::MAX,
                observed_us: i64::MAX,
                ..old
            },
        ] {
            assert!(old.continuous_deadline(&invalid).is_none());
        }
        let expired = PartitionLease {
            deadline: Instant::now(),
            ..old
        };
        assert!(expired.continuous_deadline(&old).is_none());
    }

    #[test]
    fn only_owner_renews_then_takeover_advances_epoch() {
        let a = member(1);
        let b = member(2);
        let first = plan(None, a, 1, 1, [4; 32], 100, None).unwrap();
        let now = first.expires - 500_000;
        assert_eq!(plan(Some(first), b, 1, 1, [4; 32], now, None), Ok(first));
        let renewed = plan(Some(first), a, 1, 1, [4; 32], now, None).unwrap();
        assert_eq!(renewed.epoch, 1);
        assert!(renewed.expires > first.expires);
        let next = plan(Some(renewed), b, 2, 2, [5; 32], renewed.expires, None).unwrap();
        assert_eq!((next.epoch, next.writer), (2, b));
        assert_eq!(
            plan(Some(next), a, 2, 2, [5; 32], next.expires - 1, None),
            Ok(next)
        );
    }
    #[test]
    fn early_cutover_requires_exact_owner_adjacent_change_and_bound_proof() {
        let owner = member(1);
        let row = plan(None, owner, 7, 3, [4; 32], 100, None).unwrap();
        let proof = || {
            Some(AppliedCutover {
                revision: 9,
                source: 4,
                digest: [5; 32],
            })
        };
        let next = plan(Some(row), owner, 9, 4, [5; 32], 101, proof()).unwrap();
        assert_eq!((next.writer, next.epoch, next.issued), (owner, 2, 101));
        assert_eq!(
            plan(Some(next), member(2), 9, 4, [5; 32], 102, None),
            Ok(next)
        );
        assert_eq!(
            plan(Some(row), owner, 9, 4, [5; 32], 101, None),
            Err(Blocked)
        );
        for (who, previous, hash) in [
            (member(2), row, 5),
            (
                PartitionMember {
                    generation: 2,
                    ..owner
                },
                row,
                5,
            ),
            (
                PartitionMember {
                    incarnation: member(2).incarnation,
                    ..owner
                },
                row,
                5,
            ),
            (owner, RowState { revision: 6, ..row }, 5),
            (owner, RowState { source: 2, ..row }, 5),
            (
                owner,
                RowState {
                    epoch: u64::MAX - 1,
                    ..row
                },
                5,
            ),
            (owner, row, 6),
            (owner, row, 4),
        ] {
            assert_eq!(
                plan(Some(previous), who, 9, 4, [hash; 32], 101, proof()),
                Err(Blocked)
            );
        }
    }

    #[test]
    fn membership_prefix_clock_and_epoch_are_fenced() {
        let a = member(1);
        let row = plan(None, a, 2, 3, [4; 32], 100, None).unwrap();
        for (r, s, h, t) in [
            (3, 3, 4, 101),
            (2, 4, 5, 101),
            (2, 3, 5, row.expires),
            (2, 2, 4, row.expires),
            (1, 3, 4, row.expires),
            (2, 3, 4, 99),
        ] {
            assert_eq!(plan(Some(row), a, r, s, [h; 32], t, None), Err(Blocked));
        }
        let exhausted = RowState {
            epoch: u64::MAX - 1,
            ..row
        };
        assert_eq!(
            plan(Some(exhausted), a, 2, 3, [4; 32], row.expires, None),
            Err(Blocked)
        );
    }
}
