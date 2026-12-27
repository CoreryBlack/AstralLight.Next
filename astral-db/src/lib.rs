//! AstralLight 数据库访问层
//!
//! Provides projection diagnostics and
//! durable source, projection, session and audit repositories.
//!
//! # 历史测试库只读校验
//!
//! ```
//! use astral_db::connect_and_validate_schema;
//! use std::error::Error;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn Error>> {
//!     if let Ok(database_url) = std::env::var("DATABASE_URL") {
//!         let pool = connect_and_validate_schema(&database_url).await?;
//!         drop(pool);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # 服务连接池扩容
//!
//! 历史集成测试使用
//! [`connect_and_validate_schema_with_pool_options`] 以可配置的
//! `max_connections` / `acquire_timeout` 构建服务池；启动校验契约与
//! [`connect_and_validate_schema`] 完全一致。

use std::str::FromStr;
use std::time::Duration;

#[cfg(feature = "e4-observability")]
use sha2::{Digest, Sha256};
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions};

#[cfg(test)]
#[path = "../tests/support/fresh_schema.rs"]
mod fresh_schema;

#[cfg(test)]
#[path = "unified_governance_write/commit_fault_proxy.rs"]
mod commit_fault_proxy;

#[cfg(test)]
#[path = "unified_sdk_replay/test_support.rs"]
mod unified_sdk_test_support;

mod authorization_projection_repository;
mod authorization_read_surface;
pub use authorization_read_surface::AuthorizationReadSurface;
mod projection_evidence_reader;
pub use projection_evidence_reader::OrgAuthorityRead;
#[cfg(test)]
pub use projection_evidence_reader::ProjectionEvidenceReader;
mod authorization_snapshot;
mod auxiliary_authorization_mirror;
mod cache_epoch;
mod cross_city_repository;
mod cross_city_runtime_repository;
mod cross_city_transport_repository;
mod eligibility;
#[cfg(test)]
mod evidence_cache_experiment;
pub mod grant_ledger;
mod grant_repository;
// Historical permanent bindings are used only by the offline E4/M5 fixtures.
#[cfg(any(test, feature = "test-support"))]
pub mod integration_identity_mapping;
pub mod invalidation_inbox_repository;
pub mod local_message_repository;
pub mod local_projection_bus;
pub mod local_projection_snapshot;
pub mod memory_projection_hub;
mod migration;
mod mq_idempotency_repository;
pub mod unified_atomic_commit;
pub mod unified_governance_keys;
pub mod unified_rollback_request_guard;
pub mod unified_rollback_roots;
pub mod unified_rollback_source;
pub mod unified_rollback_transaction;
pub mod unified_rollback_witness;

/// 测试支撑门控出口：契约级内存租约存储仅在 test 或 test-support 下可见。
#[cfg(any(test, feature = "test-support"))]
pub use mq_idempotency_repository::testing;
pub mod generation_archive;
pub mod org_scope_repository;
mod permission_query;
mod projection;
mod projection_execution;
mod quarantine;
mod repository;
mod resource_ownership;
mod session_state_repository;
mod sod_check;
mod unified_authority;
mod unified_connection;
pub use unified_connection::UnifiedConnection;
pub mod unified_credential_fence_schema;
mod unified_credential_operation_schema;
pub use unified_authority::{UnifiedAuthorityError, UnifiedDatabaseAuthority};
pub mod sdk_host_claim;
/// Bounded read-only observations for the new model; not authorization proof.
pub mod unified_bootstrap_manifest;
pub mod unified_candidate;
pub mod unified_content_mirror;
pub mod unified_deny_audit;
pub mod unified_governance_admission;
pub mod unified_governance_fence;
pub mod unified_governance_ledger;
pub mod unified_governance_reconcile;
pub mod unified_governance_write;
pub mod unified_identity_creation_schema;
pub mod unified_identity_security_schema;
pub mod unified_initialization;
pub mod unified_policy_snapshot;
pub mod unified_publication;
mod unified_schema_check;
pub mod unified_sdk_business_operation;
pub mod unified_sdk_mapping;
pub mod unified_sdk_replay;
pub mod unified_sensitive_read_audit;
pub mod unified_session_barrier;
pub mod unified_session_candidate;
pub mod unified_session_operation;
pub mod unified_session_operation_schema;
pub mod unified_snapshot;
pub mod unified_tenant_tree;

pub use authorization_projection_repository::*;
pub use authorization_snapshot::{
    authorization_aggregate_key, capture_projection_snapshot, check_projection_snapshot_freshness,
    decode_projection_snapshot_payload, load_projection_snapshot_hint, save_projection_snapshot,
    validate_published_state_snapshot, PendingDeltaSnapshot, ProjectionSnapshotCapture,
    ProjectionSnapshotDocument, ProjectionSnapshotError, ProjectionSnapshotHint,
    SnapshotAggregateDivergence, SnapshotHintDivergenceKind, MAX_CAPTURE_PUBLISHED_STATES,
    MAX_PENDING_DELTA_ROWS, MAX_PROJECTION_SNAPSHOT_HINT_AGE_SECONDS, SNAPSHOT_PAYLOAD_VERSION,
};
pub use auxiliary_authorization_mirror::{
    auxiliary_authorization_mirror, install_auxiliary_authorization_mirror,
    AuxiliaryAuthorizationMirror,
};
pub use cache_epoch::*;
pub use cross_city_repository::*;
pub use cross_city_runtime_repository::*;
pub use cross_city_transport_repository::*;
pub use eligibility::*;
pub use grant_repository::*;
pub use invalidation_inbox_repository::*;
pub use local_message_repository::*;
pub use local_projection_bus::{
    close_local_projection_bus, dispatch_committed_projection_delta, install_local_projection_bus,
    local_projection_bus, local_projection_bus_installed, take_global_local_projection_receiver,
    CommitDeltaAggregateKey, CommitDeltaDelivery, CommitDeltaEnvelope, LocalProjectionBus,
    LocalProjectionBusConfig, LocalProjectionDispatchError, LocalProjectionInstallError,
    LocalProjectionOwnerTaken, LOCAL_PROJECTION_BUS_DEFAULT_CAPACITY,
    LOCAL_PROJECTION_BUS_MAX_CAPACITY, LOCAL_PROJECTION_BUS_MAX_PAYLOAD_BYTES,
    LOCAL_PROJECTION_BUS_MAX_QUEUED_PER_AGGREGATE, LOCAL_PROJECTION_BUS_MAX_TOTAL_BYTES,
};
pub use local_projection_snapshot::*;
pub use memory_projection_hub::*;
pub use migration::*;
pub use mq_idempotency_repository::{
    complete_lease_in_tx, MqConsumerLeaseStore, MqLeaseClaim, MqLeaseClaimOutcome, MqLeaseComplete,
    MqLeaseError, MqLeaseKey, MqLeaseRelease, MqLeaseRenew, SqlxMqConsumerLeaseStore,
    MQ_LEASE_MAX_MESSAGE_ID_LEN, MQ_LEASE_MAX_MESSAGE_TYPE_LEN, MQ_LEASE_MAX_OWNER_LEN,
    MQ_LEASE_MAX_TTL_SECONDS,
};
pub use org_scope_repository::*;
pub use permission_query::*;
pub use projection::*;
pub use projection_execution::{
    begin_owned_delta_execution, claim_next_owned_delta_event,
    claim_next_owned_delta_event_in_partition, claim_owned_delta_event_by_stable_event,
    extend_owned_delta_execution_lease, fail_owned_delta_event, load_owned_claimed_delta_event,
    load_owned_delta_completion, owned_delta_lease_is_retired, owned_execution_outcome_is_unknown,
    project_owned_authorization_delta_in_tx, quarantine_owned_delta_event,
    release_owned_delta_event, validate_projection_owned_schema, OwnedCompletionIdentity,
    OwnedDeltaClaim, OwnedDeltaCompletionProof, OwnedDeltaLease, OwnedStableEventOutcome,
};
pub use quarantine::*;
pub use repository::*;
pub use resource_ownership::*;
pub use session_state_repository::*;
pub use sod_check::*;

// ─────────────────────────────────────────────────────────────────────────────
// 服务连接池扩容（读链规模化：默认 5 连接 / 30s acquire 在并发下排队成瓶颈）
// ─────────────────────────────────────────────────────────────────────────────

/// 服务池会话契约字面量（必须与 `migration.rs` 的同名常量逐字一致——
/// `migration.rs` 禁改，故以源码文本比对锚定防止两份契约漂移，见测试
/// `service_pool_session_contract_mirrors_migration_contract`）。
const SERVICE_POOL_CHARSET: &str = "utf8mb4";
const SERVICE_POOL_COLLATION: &str = "utf8mb4_unicode_ci";
const SERVICE_POOL_UTC_TIME_ZONE_SQL: &str = "SET time_zone = '+00:00'";

#[cfg(feature = "e4-observability")]
const SERVICE_POOL_PRECONDITION_SQL: &str = "SELECT CONNECTION_ID(), @@server_uuid, @@global.read_only, @@global.super_read_only, @@session.transaction_isolation, @@session.time_zone, CAST(UNIX_TIMESTAMP(UTC_TIMESTAMP(6)) * 1000000000 AS UNSIGNED)";

#[cfg(feature = "e4-observability")]
fn wall_unix_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

#[cfg(feature = "e4-observability")]
async fn observe_service_pool_connection(
    connection: &mut sqlx::MySqlConnection,
) -> Result<(), sqlx::Error> {
    let wall_start_ns = wall_unix_ns();
    let (
        connection_id,
        server_uuid,
        read_only,
        super_read_only,
        isolation,
        time_zone,
        db_utc_unix_ns,
    ): (u64, String, i64, i64, String, String, u64) = sqlx::query_as(SERVICE_POOL_PRECONDITION_SQL)
        .fetch_one(&mut *connection)
        .await?;
    let wall_end_ns = wall_unix_ns();
    let db_utc_unix_ns = u128::from(db_utc_unix_ns);
    let offset_lower_ns = db_utc_unix_ns as i128 - wall_end_ns as i128;
    let offset_upper_ns = db_utc_unix_ns as i128 - wall_start_ns as i128;
    let server_identity_sha256 = format!("{:x}", Sha256::digest(server_uuid.as_bytes()));
    let stamp = astral_common::experiment_observation::stamp();
    tracing::info!(
        target: "authz_e4",
        event = "pool_connection_precondition",
        process_observation_id = %stamp.process_observation_id,
        event_sequence = stamp.event_sequence,
        wall_unix_ns = %stamp.wall_unix_ns,
        connection_id,
        server_identity_sha256,
        global_read_only = read_only != 0,
        global_super_read_only = super_read_only != 0,
        primary_route = read_only == 0 && super_read_only == 0,
        session_isolation = %isolation,
        session_time_zone = %time_zone,
        db_utc_unix_ns = %db_utc_unix_ns,
        wall_start_ns = %wall_start_ns,
        wall_end_ns = %wall_end_ns,
        offset_lower_ns = %offset_lower_ns,
        offset_upper_ns = %offset_upper_ns,
        db_clock_inside_call_interval = wall_start_ns <= db_utc_unix_ns
            && db_utc_unix_ns <= wall_end_ns,
        "e4 deployment precondition observation"
    );
    Ok(())
}

/// 以可配置的池参数（`max_connections` / `acquire_timeout`）构建服务连接池，
/// 启动校验契约与 [`connect_and_validate_schema`] 完全一致。
///
/// 背景（读链规模化）：压测显示默认池（5 连接 / 30s acquire）在 50 并发下
/// 连接排队成为吞吐瓶颈（Threads_connected 排队主因）。trustgraph 以更大
/// 池（默认 80，处于 MySQL 服务端 max_connections=151 预算内）与更快的
/// acquire 失败反馈（默认 5s）运行。
///
/// 校验契约保持逐字一致的原因：历史库列和索引检查 的实现细节在 `migration`
/// 模块内部（不导出），此处不复制第二份会漂移的校验实现，而是复用
/// [`connect_and_validate_schema`] 在其专用小池（5 连接）上完成全部启动校验
/// （历史库列和索引检查 + schema 契约），校验池用后即弃；服务池以扩容参数
/// 惰性建立（`min_connections` 保持 sqlx 默认 0，物理连接按需打开），并对其
/// 本体复跑 [`validate_schema_contract`]，证明扩容池的会话契约下 schema 契约
/// 依然成立。两段校验都只在启动期执行，不构成运行期成本。
///
/// 参数守卫：`max_connections`/`acquire_timeout` 为 0 在任何 DB 连接发生之前
/// 即拒绝（fail-fast，绝不以病态池参数静默启动）。
pub async fn connect_and_validate_schema_with_pool_options(
    database_url: &str,
    max_connections: u32,
    acquire_timeout: Duration,
) -> Result<MySqlPool, MigrationError> {
    if max_connections == 0 {
        return Err(MigrationError::Failed(
            "service pool max_connections must be >= 1".into(),
        ));
    }
    if acquire_timeout.is_zero() {
        return Err(MigrationError::Failed(
            "service pool acquire_timeout must be positive".into(),
        ));
    }

    // 服务池会话契约与 mysql_pool_options 一致：schema charset/collation 的
    // 物理连接级契约 + UTC 会话时区（字面量经测试锚定与 migration.rs 同源）。
    let connect_options = MySqlConnectOptions::from_str(database_url)
        .map(|options| {
            options
                .charset(SERVICE_POOL_CHARSET)
                .collation(SERVICE_POOL_COLLATION)
        })
        .map_err(|e| MigrationError::Failed(format!("parse database URL: {e}")))?;
    let pool = MySqlPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query(SERVICE_POOL_UTC_TIME_ZONE_SQL)
                    .execute(&mut *connection)
                    .await?;
                #[cfg(feature = "e4-observability")]
                observe_service_pool_connection(connection).await?;
                Ok(())
            })
        })
        .connect_with(connect_options)
        .await
        .map_err(|e| MigrationError::Failed(format!("connect: {e}")))?;

    match connect_and_validate_schema(database_url).await {
        Ok(validation_pool) => {
            // 校验池使命完成即弃（5 连接上限，启动期瞬时占用）。
            drop(validation_pool);
        }
        Err(error) => {
            drop(pool);
            return Err(error);
        }
    }
    // 服务池本体复跑 schema 契约校验（启动期；证明扩容池会话契约下契约
    // 成立，同时是对新池的连通性冒烟）。校验失败即弃服务池并上抛。
    match validate_schema_contract(&pool).await {
        Ok(()) => Ok(pool),
        Err(error) => {
            drop(pool);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 服务池会话契约字面量与 migration.rs 的常量逐字锚定（migration.rs 禁改，
    /// 以源码文本比对防漂移：任一侧改动而另一侧未同步即失败）。
    #[test]
    fn service_pool_session_contract_mirrors_migration_contract() {
        let source = include_str!("migration.rs");
        for (constant, ours) in [
            ("const MYSQL_SCHEMA_CHARSET: &str = ", SERVICE_POOL_CHARSET),
            (
                "const MYSQL_SCHEMA_COLLATION: &str = ",
                SERVICE_POOL_COLLATION,
            ),
            (
                "const SET_UTC_TIME_ZONE_SQL: &str = ",
                SERVICE_POOL_UTC_TIME_ZONE_SQL,
            ),
        ] {
            let line = source
                .lines()
                .find(|line| line.trim_start().starts_with(constant))
                .unwrap_or_else(|| panic!("migration contract constant missing: {constant}"));
            assert!(
                line.contains(ours),
                "service pool session contract {ours:?} must mirror the migration.rs contract: {line}"
            );
        }
    }

    /// 扩容池参数守卫：0 连接 / 0 超时在任何 DB 连接发生之前即拒绝
    /// （fail-fast；本测试不接触真实数据库）。
    #[tokio::test]
    async fn pool_options_guard_rejects_zero_bounds_before_connecting() {
        let error = connect_and_validate_schema_with_pool_options(
            "mysql://user:pass@127.0.0.1:1/none",
            0,
            Duration::from_secs(5),
        )
        .await
        .expect_err("zero max_connections must be rejected");
        assert!(error.to_string().contains("max_connections"));

        let error = connect_and_validate_schema_with_pool_options(
            "mysql://user:pass@127.0.0.1:1/none",
            80,
            Duration::ZERO,
        )
        .await
        .expect_err("zero acquire_timeout must be rejected");
        assert!(error.to_string().contains("acquire_timeout"));
    }
}

pub mod memory_v1_apply;
pub mod memory_v1_apply_facts;
pub mod memory_v1_apply_plan;
pub mod memory_v1_apply_records;
pub mod memory_v1_candidate_loader;
pub mod memory_v1_schema;
pub use memory_v1_apply::{
    apply_memory_v1_deny_message, apply_memory_v1_deny_observation,
    apply_memory_v1_mutation_message, claim_memory_v1_apply_lease,
    initialize_memory_v1_apply_progress, read_memory_v1_apply_progress,
    reconcile_memory_v1_unknown_commit, release_memory_v1_apply_lease, renew_memory_v1_apply_lease,
    MemoryV1AppliedOperation, MemoryV1ApplyDenial, MemoryV1ApplyDenialReason,
    MemoryV1ApplyDenyObservationRequest, MemoryV1ApplyDenyRequest, MemoryV1ApplyError,
    MemoryV1ApplyFenceToken, MemoryV1ApplyFrameKind, MemoryV1ApplyIdentity, MemoryV1ApplyLease,
    MemoryV1ApplyLeaseClaim, MemoryV1ApplyLeaseRenew, MemoryV1ApplyOutcome,
    MemoryV1ApplyPredecessor, MemoryV1ApplyProgressInit, MemoryV1ApplyProgressRow,
    MemoryV1ApplyReceipt, MemoryV1ApplyReconciliation, MemoryV1ApplyReconciliationInput,
    MemoryV1ApplyRequest, MemoryV1ApplyVerifiedFrameContent,
};
