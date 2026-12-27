//! Connection setup and read-only schema checks for Monitor and historical fixtures.
//! The unified initializer owns fresh DDL. Runtime checks never apply migrations.
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::MySqlPool;
use std::collections::HashSet;
use std::str::FromStr;
mod manifest_v3;
use manifest_v3::{authorization_projection_manifest_v3_recorded, validate_manifest_v3_runtime};
const MYSQL_SCHEMA_CHARSET: &str = "utf8mb4";
const MYSQL_SCHEMA_COLLATION: &str = "utf8mb4_unicode_ci";
const MYSQL_MIGRATION_COLLATION: &str = "utf8mb4_0900_ai_ci";
const SET_UTC_TIME_ZONE_SQL: &str = "SET time_zone = '+00:00'";
const AUTHORIZATION_PROJECTION_LINEAGE_FENCE_VERSION: i64 = 20260827000001;
const MONITOR_SCHEMA_TABLES: &[&str] = &[
    "alert_rule",
    "notification_channel",
    "monitor_metric_snapshot",
    "monitor_alert_history",
    "monitor_activity_log",
];
/// Delta claim sibling-ordering gate support index (campaign finding 10.D-2):
/// introduces `idx_ade_grant_chain` on authorization_delta_event via
/// 20260903000001_delta_claim_grant_chain_index.sql.
const DELTA_CLAIM_GRANT_CHAIN_INDEX_VERSION: i64 = 20260903000001;
const DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_VERSION: i64 = 20260914000001;
const REDUNDANT_ARCHIVE_INDEX_REMOVAL_VERSION: i64 = 20261004000001;
const AUTHORIZATION_PROJECTION_MANIFEST_V3_VERSION: i64 = 20261027000001;
const POST_CREATOR_INDEX_REMOVALS: &[(i64, &str, &str)] = &[
    (
        REDUNDANT_ARCHIVE_INDEX_REMOVAL_VERSION,
        "authorization_impact_plan",
        "idx_aip_aggregate",
    ),
    (
        REDUNDANT_ARCHIVE_INDEX_REMOVAL_VERSION,
        "authorization_projection_manifest",
        "idx_apm_aggregate",
    ),
];

/// Indexes appended to creator tables by LATER additive Rust migrations.
///
/// Mirrors the lineage-fence column-tail resolver: the creator contract
/// ([`INCREMENTAL_PROJECTION_ARCHIVE_INDEXES`] and the 20260825000002 artifact
/// contract) stays verbatim so a pending post-creator index migration can
/// never look like creator-shape drift. While the defining migration is
/// pending the addition is TOLERATED (excluded from the exact-shape set so a
/// fresh database converges); once it is durably recorded the index becomes
/// REQUIRED — a missing index is drift and fails closed.
const POST_CREATOR_INDEX_ADDITIONS: &[(i64, &str, &str, &[&str], bool)] = &[(
    DELTA_CLAIM_GRANT_CHAIN_INDEX_VERSION,
    "authorization_delta_event",
    "idx_ade_grant_chain",
    &["tenant_id", "grant_id", "status", "target_version"],
    false,
)];

/// Versions of post-creator index additions that are durably recorded as
/// successfully executed. A missing migration-history table means no explicit
/// migration run ever happened yet, so nothing counts as recorded.
async fn recorded_post_creator_index_versions(
    pool: &MySqlPool,
) -> Result<HashSet<i64>, MigrationError> {
    if !migration_history_table_exists(pool).await? {
        return Ok(HashSet::new());
    }
    let recorded = recorded_successful_versions(pool).await?;
    Ok(POST_CREATOR_INDEX_ADDITIONS
        .iter()
        .map(|(version, _, _, _, _)| *version)
        .chain(
            POST_CREATOR_INDEX_REMOVALS
                .iter()
                .map(|(version, _, _)| *version),
        )
        .filter(|version| recorded.contains(version))
        .collect())
}

/// Resolve creator indexes against recorded additions/removals. A pending
/// removal accepts only the exact old index or its absence after partial DDL.
async fn incremental_projection_resolved_index_contract(
    pool: &MySqlPool,
    table: &str,
) -> Result<Vec<(&'static str, &'static str, &'static [&'static str], bool)>, MigrationError> {
    let recorded = recorded_post_creator_index_versions(pool).await?;
    let mut present_removals = HashSet::new();
    if !recorded.contains(&REDUNDANT_ARCHIVE_INDEX_REMOVAL_VERSION) {
        for (_, index_table, index) in POST_CREATOR_INDEX_REMOVALS {
            if *index_table == table && schema_index_exists(pool, table, index).await? {
                present_removals.insert(*index);
            }
        }
    }
    Ok(resolve_archive_index_contract(
        table,
        &recorded,
        &present_removals,
    ))
}

fn resolve_archive_index_contract(
    table: &str,
    recorded: &HashSet<i64>,
    present_removals: &HashSet<&str>,
) -> Vec<(&'static str, &'static str, &'static [&'static str], bool)> {
    let mut resolved: Vec<_> = INCREMENTAL_PROJECTION_ARCHIVE_INDEXES
        .iter()
        .filter(|(index_table, index, _, _)| {
            *index_table == table
                && !POST_CREATOR_INDEX_REMOVALS.iter().any(
                    |(version, removal_table, removal_index)| {
                        removal_table == index_table
                            && removal_index == index
                            && (recorded.contains(version) || !present_removals.contains(index))
                    },
                )
        })
        .copied()
        .collect();
    for (version, index_table, index, columns, unique) in POST_CREATOR_INDEX_ADDITIONS {
        if *index_table == table && recorded.contains(version) {
            resolved.push((*index_table, *index, *columns, *unique));
        }
    }
    resolved
}
const PROJECTION_OWNED_EXECUTION_VERSION: i64 = 20261015000001;
const IDENTITY_CREDENTIAL_FENCE_COLUMNS: &[HistoricalColumnSpec] = &[
    HistoricalColumnSpec {
        table: "user_local_credential",
        name: "credential_version",
        column_type: "BIGINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
        after: "password_hash",
    },
    HistoricalColumnSpec {
        table: "user_mfa",
        name: "last_totp_counter",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
        after: "last_used_at",
    },
    HistoricalColumnSpec {
        table: "mfa_attempt_log",
        name: "attempt_code",
        column_type: "VARCHAR(64)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
        after: "mfa_type",
    },
    HistoricalColumnSpec {
        table: "mfa_attempt_log",
        name: "status",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("UNKNOWN"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
        after: "attempt_code",
    },
    HistoricalColumnSpec {
        table: "mfa_attempt_log",
        name: "user_agent",
        column_type: "VARCHAR(512)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
        after: "ip",
    },
    HistoricalColumnSpec {
        table: "auth_device_session",
        name: "credential_version",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
        after: "session_epoch",
    },
];
const IDENTITY_CREDENTIAL_FENCE_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "mfa_attempt_log",
        "uk_mal_attempt_code",
        &["attempt_code"],
        true,
    ),
    (
        "mfa_attempt_log",
        "idx_mal_user_attempt_status",
        &["user_id", "attempted_at", "success", "status"],
        false,
    ),
    (
        "auth_device_session",
        "idx_ads_user_credential_version",
        &["user_id", "credential_version", "status"],
        false,
    ),
];
const ASYNC_OPERATION_TABLES: &[&str] = &["async_operation", "async_operation_item"];
const CHAT_DELIVERY_INTENT_TABLES: &[&str] =
    &["chat_delivery_intent", "chat_delivery_intent_recipient"];
const ASYNC_OPERATION_COLUMNS: &[SchemaColumnContract] = &[
    incremental_text_column("async_operation", "task_id", "VARCHAR(64)", true, None),
    incremental_text_column("async_operation", "task_type", "VARCHAR(32)", true, None),
    incremental_text_column(
        "async_operation",
        "status",
        "VARCHAR(16)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column("async_operation", "requester_user_id", "BIGINT", true, None),
    incremental_scalar_column("async_operation", "requester_card_id", "BIGINT", true, None),
    incremental_scalar_column(
        "async_operation",
        "requester_tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "async_operation",
        "requester_domain_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "async_operation",
        "authorization_target_card_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "async_operation",
        "authorization_target_tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "async_operation",
        "authorization_target_domain_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column("async_operation", "target_user_id", "BIGINT", true, None),
    incremental_scalar_column("async_operation", "total_items", "INT UNSIGNED", true, None),
    incremental_scalar_column(
        "async_operation",
        "completed_items",
        "INT UNSIGNED",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "async_operation",
        "owner_instance_id",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "async_operation",
        "error_message",
        "VARCHAR(255)",
        false,
        None,
    ),
    incremental_scalar_column(
        "async_operation",
        "created_at",
        "BIGINT",
        true,
        Some("UNIX_TIMESTAMP()"),
    ),
    incremental_scalar_column(
        "async_operation",
        "updated_at",
        "BIGINT",
        true,
        Some("UNIX_TIMESTAMP()"),
    ),
    incremental_text_column("async_operation_item", "task_id", "VARCHAR(64)", true, None),
    incremental_scalar_column("async_operation_item", "card_id", "BIGINT", true, None),
    incremental_scalar_column("async_operation_item", "tenant_id", "BIGINT", true, None),
    incremental_scalar_column("async_operation_item", "domain_id", "BIGINT", true, None),
    incremental_text_column(
        "async_operation_item",
        "operation_id",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "async_operation_item",
        "status",
        "VARCHAR(16)",
        true,
        Some("PENDING"),
    ),
    incremental_text_column(
        "async_operation_item",
        "error_message",
        "VARCHAR(255)",
        false,
        None,
    ),
    incremental_scalar_column(
        "async_operation_item",
        "created_at",
        "BIGINT",
        true,
        Some("UNIX_TIMESTAMP()"),
    ),
    incremental_scalar_column(
        "async_operation_item",
        "updated_at",
        "BIGINT",
        true,
        Some("UNIX_TIMESTAMP()"),
    ),
];
const CHAT_DELIVERY_INTENT_COLUMNS: &[SchemaColumnContract] = &[
    incremental_text_column("chat_delivery_intent", "intent_id", "CHAR(36)", true, None),
    incremental_text_column(
        "chat_delivery_intent",
        "scope_key_sha256",
        "CHAR(64)",
        true,
        None,
    ),
    SchemaColumnContract {
        table: "chat_delivery_intent",
        name: "client_msg_id",
        column_type: "VARCHAR(64)",
        not_null: true,
        default: None,
        charset: Some("ascii"),
        collation: Some("ascii_bin"),
    },
    incremental_text_column(
        "chat_delivery_intent",
        "request_sha256",
        "CHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "chat_delivery_intent",
        "message_uuid",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_scalar_column("chat_delivery_intent", "message_id", "BIGINT", false, None),
    incremental_scalar_column(
        "chat_delivery_intent",
        "conversation_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column("chat_delivery_intent", "sender_id", "BIGINT", true, None),
    incremental_scalar_column(
        "chat_delivery_intent",
        "identity_card_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column("chat_delivery_intent", "user_card_id", "BIGINT", true, None),
    incremental_scalar_column("chat_delivery_intent", "tenant_id", "BIGINT", true, None),
    incremental_scalar_column("chat_delivery_intent", "domain_id", "BIGINT", true, None),
    incremental_text_column(
        "chat_delivery_intent",
        "payload_json",
        "MEDIUMTEXT",
        false,
        None,
    ),
    incremental_text_column(
        "chat_delivery_intent",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column("chat_delivery_intent", "attempts", "INT", true, Some("0")),
    incremental_scalar_column(
        "chat_delivery_intent",
        "next_attempt_at",
        "DATETIME(6)",
        false,
        None,
    ),
    incremental_text_column(
        "chat_delivery_intent",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent",
        "lease_generation",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "chat_delivery_intent",
        "lease_expires_at",
        "DATETIME(6)",
        false,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent",
        "published_at",
        "DATETIME(6)",
        false,
        None,
    ),
    incremental_text_column(
        "chat_delivery_intent",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent",
        "created_at",
        "DATETIME(6)",
        true,
        Some("CURRENT_TIMESTAMP(6)"),
    ),
    incremental_scalar_column(
        "chat_delivery_intent",
        "updated_at",
        "DATETIME(6)",
        true,
        Some("CURRENT_TIMESTAMP(6)"),
    ),
    incremental_text_column(
        "chat_delivery_intent_recipient",
        "intent_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "recipient_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "identity_card_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "user_card_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "domain_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "chat_delivery_intent_recipient",
        "created_at",
        "DATETIME(6)",
        true,
        Some("CURRENT_TIMESTAMP(6)"),
    ),
];
const CHAT_DELIVERY_INTENT_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("chat_delivery_intent", "PRIMARY", &["intent_id"], true),
    (
        "chat_delivery_intent",
        "uk_chat_delivery_intent_scope_client",
        &["scope_key_sha256", "client_msg_id"],
        true,
    ),
    (
        "chat_delivery_intent",
        "uk_chat_delivery_intent_message_uuid",
        &["message_uuid"],
        true,
    ),
    (
        "chat_delivery_intent",
        "uk_chat_delivery_intent_message_id",
        &["message_id"],
        true,
    ),
    (
        "chat_delivery_intent",
        "idx_chat_delivery_intent_claim",
        &["status", "lease_expires_at", "created_at", "intent_id"],
        false,
    ),
    (
        "chat_delivery_intent",
        "idx_chat_delivery_intent_conversation",
        &["conversation_id", "created_at"],
        false,
    ),
    (
        "chat_delivery_intent_recipient",
        "PRIMARY",
        &[
            "intent_id",
            "recipient_id",
            "identity_card_id",
            "user_card_id",
        ],
        true,
    ),
    (
        "chat_delivery_intent_recipient",
        "idx_chat_delivery_intent_recipient_user",
        &["recipient_id", "created_at"],
        false,
    ),
];
const AUTH_FAMILY_SESSION_TABLE: &str = "auth_device_session";
const AUTH_FAMILY_SESSION_STATE_COLUMN: &str = "session_state";
const AUTH_FAMILY_SESSION_VERSION_COLUMN: &str = "session_version";
const AUTH_FAMILY_SESSION_EPOCH_COLUMN: &str = "session_epoch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HistoricalColumnSpec {
    table: &'static str,
    name: &'static str,
    column_type: &'static str,
    not_null: bool,
    default: Option<&'static str>,
    charset: Option<&'static str>,
    collation: Option<&'static str>,
    after: &'static str,
}

const AUTH_FAMILY_SESSION_COLUMNS: &[HistoricalColumnSpec] = &[
    HistoricalColumnSpec {
        table: AUTH_FAMILY_SESSION_TABLE,
        name: AUTH_FAMILY_SESSION_STATE_COLUMN,
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
        after: "current_user_card_id",
    },
    HistoricalColumnSpec {
        table: AUTH_FAMILY_SESSION_TABLE,
        name: AUTH_FAMILY_SESSION_VERSION_COLUMN,
        column_type: "BIGINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
        after: AUTH_FAMILY_SESSION_STATE_COLUMN,
    },
    HistoricalColumnSpec {
        table: AUTH_FAMILY_SESSION_TABLE,
        name: AUTH_FAMILY_SESSION_EPOCH_COLUMN,
        column_type: "BIGINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
        after: AUTH_FAMILY_SESSION_VERSION_COLUMN,
    },
];

const TRUSTGRAPH_RUNTIME_TABLES: &[BaselineTableContract] = &[
    BaselineTableContract {
        table: "sod_policy",
        key_column: "policy_id",
        key_type: "BIGINT",
        charset: MYSQL_SCHEMA_CHARSET,
        collation: MYSQL_SCHEMA_COLLATION,
    },
    BaselineTableContract {
        table: "sod_violation",
        key_column: "violation_id",
        key_type: "BIGINT",
        charset: MYSQL_SCHEMA_CHARSET,
        collation: MYSQL_SCHEMA_COLLATION,
    },
    BaselineTableContract {
        table: "identity_global_admin",
        key_column: "id",
        key_type: "BIGINT",
        charset: MYSQL_SCHEMA_CHARSET,
        collation: MYSQL_MIGRATION_COLLATION,
    },
];

fn mysql_connection_options(database_url: &str) -> Result<MySqlConnectOptions, MigrationError> {
    MySqlConnectOptions::from_str(database_url)
        .map(|options| {
            options
                .charset(MYSQL_SCHEMA_CHARSET)
                .collation(MYSQL_SCHEMA_COLLATION)
        })
        .map_err(|e| MigrationError::Failed(format!("parse database URL: {e}")))
}

fn mysql_pool_options() -> MySqlPoolOptions {
    MySqlPoolOptions::new()
        .max_connections(5)
        // 关闭 acquire 前 PING 探活：每次从池取连接的 PING 是一个纯网络往返，
        // 在查询密集路径上与业务查询 1:1 放大。安全性不变：失效连接的首条查询
        // 以错误失败并向调用方传播，授权链按依赖失败走 PENDING/DENY（fail-closed），
        // 不存在以旧状态或旧连接数据放行的路径。
        .test_before_acquire(false)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query(SET_UTC_TIME_ZONE_SQL)
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
}

/// Create a MySQL pool with the schema's historical UTF-8 collation contract.
///
/// `MySqlConnectOptions` emits `SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci`
/// for every physical service connection.
pub async fn connect_configured_pool(database_url: &str) -> Result<MySqlPool, sqlx::Error> {
    let options = mysql_connection_options(database_url).map_err(|error| {
        sqlx::Error::Configuration(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            error.to_string(),
        )))
    })?;
    mysql_pool_options().connect_with(options).await
}

// MySQL 8 exposes information_schema text columns as VARBINARY in some sqlx
// result paths. Keep existence/index checks numeric and compare identifiers as
// binary values; metadata that must be inspected is explicitly cast to BINARY
// and decoded from Vec<u8> below. A failed decode is always fail-closed.
// MySQL 5.7 and 8 expose information_schema numeric fields as unsigned
// integers. Cast every selected numeric field to binary text and parse it
// strictly below, avoiding sqlx signed/unsigned type metadata differences.
const SCHEMA_TABLE_EXISTS_SQL: &str =
    "SELECT CAST(COUNT(*) AS BINARY) FROM information_schema.TABLES \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(TABLE_TYPE AS BINARY) = CAST('BASE TABLE' AS BINARY)";
const SCHEMA_COLUMN_EXISTS_SQL: &str =
    "SELECT CAST(COUNT(*) AS BINARY) FROM information_schema.COLUMNS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(COLUMN_NAME AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_INDEX_STATS_SQL: &str = "SELECT CAST(COUNT(*) AS BINARY), CAST(MIN(NON_UNIQUE) AS BINARY), CAST(MAX(NON_UNIQUE) AS BINARY) \
     FROM information_schema.STATISTICS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(INDEX_NAME AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_INDEX_COLUMN_EXISTS_SQL: &str =
    "SELECT CAST(COUNT(*) AS BINARY) FROM information_schema.STATISTICS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(INDEX_NAME AS BINARY) = CAST(? AS BINARY) \
       AND SEQ_IN_INDEX = ? \
       AND SUB_PART IS NULL \
       AND CAST(COLUMN_NAME AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_TABLE_CONTRACT_SQL: &str = "SELECT CAST(COUNT(*) AS BINARY) FROM information_schema.TABLES AS t JOIN information_schema.COLLATION_CHARACTER_SET_APPLICABILITY AS c ON CAST(c.COLLATION_NAME AS BINARY) = CAST(t.TABLE_COLLATION AS BINARY) WHERE CAST(t.TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) AND CAST(t.TABLE_NAME AS BINARY) = CAST(? AS BINARY) AND CAST(t.TABLE_TYPE AS BINARY) = CAST('BASE TABLE' AS BINARY) AND CAST(c.CHARACTER_SET_NAME AS BINARY) = CAST(? AS BINARY) AND CAST(t.TABLE_COLLATION AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_TABLE_ENGINE_CONTRACT_SQL: &str = "SELECT CAST(COUNT(*) AS BINARY) FROM information_schema.TABLES AS t WHERE CAST(t.TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) AND CAST(t.TABLE_NAME AS BINARY) = CAST(? AS BINARY) AND CAST(t.TABLE_TYPE AS BINARY) = CAST('BASE TABLE' AS BINARY) AND CAST(t.ENGINE AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_COLUMN_METADATA_SQL: &str = "SELECT CAST(COLUMN_NAME AS BINARY), CAST(COLUMN_TYPE AS BINARY), CAST(IS_NULLABLE AS BINARY), CAST(COLUMN_DEFAULT AS BINARY), CAST(CHARACTER_SET_NAME AS BINARY), CAST(COLLATION_NAME AS BINARY) \
     FROM information_schema.COLUMNS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(COLUMN_NAME AS BINARY) = CAST(? AS BINARY)";
const HISTORICAL_COLUMN_METADATA_SQL: &str = "SELECT CAST(COLUMN_NAME AS BINARY), CAST(COLUMN_TYPE AS BINARY), CAST(IS_NULLABLE AS BINARY), CAST(COLUMN_DEFAULT AS BINARY), CAST(CHARACTER_SET_NAME AS BINARY), CAST(COLLATION_NAME AS BINARY), CAST(ORDINAL_POSITION AS BINARY) \
     FROM information_schema.COLUMNS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(COLUMN_NAME AS BINARY) = CAST(? AS BINARY)";
const HISTORICAL_COLUMN_POSITION_SQL: &str = "SELECT CAST(immediate_previous.COLUMN_NAME AS BINARY), CAST(immediate_previous.ORDINAL_POSITION AS BINARY), CAST(current_column.ORDINAL_POSITION AS BINARY), CAST(expected_previous.ORDINAL_POSITION AS BINARY) \
     FROM information_schema.COLUMNS AS current_column \
     LEFT JOIN information_schema.COLUMNS AS immediate_previous \
       ON CAST(immediate_previous.TABLE_SCHEMA AS BINARY) = CAST(current_column.TABLE_SCHEMA AS BINARY) \
      AND CAST(immediate_previous.TABLE_NAME AS BINARY) = CAST(current_column.TABLE_NAME AS BINARY) \
      AND immediate_previous.ORDINAL_POSITION = current_column.ORDINAL_POSITION - 1 \
     LEFT JOIN information_schema.COLUMNS AS expected_previous \
       ON CAST(expected_previous.TABLE_SCHEMA AS BINARY) = CAST(current_column.TABLE_SCHEMA AS BINARY) \
      AND CAST(expected_previous.TABLE_NAME AS BINARY) = CAST(current_column.TABLE_NAME AS BINARY) \
      AND CAST(expected_previous.COLUMN_NAME AS BINARY) = CAST(? AS BINARY) \
     WHERE CAST(current_column.TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(current_column.TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
       AND CAST(current_column.COLUMN_NAME AS BINARY) = CAST(? AS BINARY)";
const SCHEMA_COLUMN_ORDER_SQL: &str =
    "SELECT CAST(COLUMN_NAME AS BINARY), CAST(ORDINAL_POSITION AS BINARY) \
     FROM information_schema.COLUMNS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
     ORDER BY ORDINAL_POSITION";
const SCHEMA_INDEX_METADATA_SQL: &str = "SELECT CAST(INDEX_NAME AS BINARY), CAST(NON_UNIQUE AS BINARY), CAST(SEQ_IN_INDEX AS BINARY), CAST(COLUMN_NAME AS BINARY), CAST(SUB_PART AS BINARY), CAST(EXPRESSION AS BINARY) \
     FROM information_schema.STATISTICS \
     WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
     ORDER BY INDEX_NAME, SEQ_IN_INDEX";
const SCHEMA_FOREIGN_KEY_LIST_SQL: &str = "SELECT CAST(k.CONSTRAINT_NAME AS BINARY), CAST(k.COLUMN_NAME AS BINARY), CAST(k.REFERENCED_TABLE_NAME AS BINARY), CAST(k.REFERENCED_COLUMN_NAME AS BINARY), CAST(r.DELETE_RULE AS BINARY) \
     FROM information_schema.KEY_COLUMN_USAGE AS k \
     JOIN information_schema.REFERENTIAL_CONSTRAINTS AS r \
       ON CAST(r.CONSTRAINT_SCHEMA AS BINARY) = CAST(k.CONSTRAINT_SCHEMA AS BINARY) \
      AND CAST(r.TABLE_NAME AS BINARY) = CAST(k.TABLE_NAME AS BINARY) \
      AND CAST(r.CONSTRAINT_NAME AS BINARY) = CAST(k.CONSTRAINT_NAME AS BINARY) \
     WHERE CAST(k.CONSTRAINT_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
       AND CAST(k.TABLE_NAME AS BINARY) = CAST(? AS BINARY) \
     ORDER BY k.CONSTRAINT_NAME, k.ORDINAL_POSITION";
const TRUSTGRAPH_BASELINE_RUNTIME_NULLS_SQL: &str = "SELECT CAST((SELECT COUNT(*) FROM sod_policy WHERE status IS NULL) + (SELECT COUNT(*) FROM sod_violation WHERE policy_name IS NULL OR card_id IS NULL) AS BINARY)";

/// 迁移错误
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error("Migration failed: {0}")]
    Failed(String),
    #[error("migration recovery required: {reason}")]
    RecoveryRequired { reason: String },
}

/// Java-managed baseline table contracts that must be verified before Rust
/// adopts baseline history.  Table names alone are not evidence: every
/// contract checks a stable primary-key column/type and the table's
/// charset/collation.  An empty schema is therefore never treated as Java
/// ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BaselineTableContract {
    table: &'static str,
    key_column: &'static str,
    key_type: &'static str,
    charset: &'static str,
    collation: &'static str,
}

const REQUIRED_SCHEMA_COLUMNS: &[(&str, &[&str])] = &[
    ("platform_domain", &["domain_id", "status"]),
    (
        "tenant",
        &[
            "tenant_id",
            "tenant_code",
            "tenant_name",
            "tenant_type",
            "status",
        ],
    ),
    ("tenant_domain_map", &["tenant_id", "domain_id", "status"]),
    (
        "identity_card",
        &[
            "card_id",
            "user_id",
            "status",
            "token_version",
            "expires_at",
            "disabled_reason",
            "last_used_at",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "user_card",
        &[
            "card_id",
            "user_id",
            "domain_id",
            "card_type",
            "card_status",
            "template_id",
            "level_id",
            "valid_from",
            "valid_until",
            "tenant_id",
        ],
    ),
    (
        "user_card_template",
        &[
            "template_id",
            "domain_id",
            "tenant_id",
            "template_code",
            "template_name",
            "card_type",
            "template_scope",
            "version_no",
            "default_priority",
            "default_roles_json",
            "resource_scope_json",
            "status",
        ],
    ),
    (
        "identity_level_template",
        &[
            "template_id",
            "template_code",
            "domain_id",
            "principal_type",
            "grant_type",
            "level_no",
            "user_card_template_id",
            "status",
            "version_no",
            "force_cover",
        ],
    ),
    ("identity_global_admin", &["id", "user_id", "status"]),
    (
        "permission_request",
        &[
            "request_id",
            "user_id",
            "request_type",
            "request_content",
            "status",
            "approver_id",
            "approved_at",
            "approve_comment",
            "created_at",
        ],
    ),
    (
        "permission_rule",
        &[
            "rule_id",
            "card_id",
            "tenant_id",
            "resource_type",
            "resource_id",
            "action_code",
            "effect",
            "condition_json",
            "priority",
            "source_type",
            "source_id",
            "valid_from",
            "valid_to",
            "enabled",
        ],
    ),
    // AL-native local message outbox. It is a transport queue for events that
    // do not already have an aggregate-specific durable outbox.
    (
        "al_message_outbox",
        &[
            "message_id",
            "operation_id",
            "message_type",
            "queue_name",
            "ordering_key",
            "tenant_id",
            "origin_region",
            "target_region",
            "schema_version",
            "payload_json",
            "headers_json",
            "payload_sha256",
            "status",
            "attempts",
            "next_attempt_at",
            "lease_owner",
            "lease_expires_at",
            "processed_at",
            "last_error",
            "created_at",
            "updated_at",
            "scope_sequence",
        ],
    ),
    (
        "async_operation",
        &[
            "task_id",
            "task_type",
            "status",
            "requester_user_id",
            "requester_card_id",
            "requester_tenant_id",
            "requester_domain_id",
            "authorization_target_card_id",
            "authorization_target_tenant_id",
            "authorization_target_domain_id",
            "target_user_id",
            "total_items",
            "completed_items",
            "owner_instance_id",
            "error_message",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "async_operation_item",
        &[
            "task_id",
            "card_id",
            "tenant_id",
            "domain_id",
            "operation_id",
            "status",
            "error_message",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "permission_rule_template",
        &[
            "template_rule_id",
            "template_id",
            "resource_type",
            "resource_id",
            "action_code",
            "effect",
            "condition_json",
            "priority",
            "enabled",
        ],
    ),
    (
        "rule_set",
        &[
            "rule_set_id",
            "name",
            "code",
            "source_type",
            "source_id",
            "enabled",
            "tenant_id",
        ],
    ),
    (
        "rule_set_entry",
        &[
            "entry_id",
            "rule_set_id",
            "resource_type",
            "resource_id",
            "action_code",
            "effect",
            "condition_json",
            "priority",
            "enabled",
            "valid_from",
            "valid_to",
            "tenant_id",
        ],
    ),
    (
        "rule_set_projection_audit",
        &[
            "audit_id",
            "rule_set_id",
            "entry_id",
            "changed_by",
            "change_type",
            "old_value_json",
            "new_value_json",
            "changed_at",
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "event_id",
            "source_generation",
            "operation_id",
        ],
    ),
    (
        "card_rule_set_ref",
        &["id", "card_id", "rule_set_id", "ref_type", "tenant_id"],
    ),
    (
        "auth_token_family",
        &["family_id", "family_key", "user_id", "status"],
    ),
    (
        "auth_device_session",
        &[
            "session_id",
            "family_id",
            "user_id",
            "current_user_card_id",
            "session_state",
            "session_version",
            "session_epoch",
        ],
    ),
    (
        "authorization_projection_head",
        &[
            "head_id",
            "aggregate_type",
            "aggregate_id",
            "source_generation",
            "revoke_fence",
            "last_event_id",
            "last_error",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "authorization_projection_outbox",
        &[
            "outbox_id",
            "event_id",
            "aggregate_type",
            "aggregate_id",
            "tenant_id",
            "event_type",
            "source_generation",
            "sequence_number",
            "revoke_fence",
            "payload_json",
            "status",
            "attempts",
            "next_attempt_at",
            "lease_owner",
            "lease_expires_at",
            "processed_at",
            "processed_by",
            "terminal_transitions",
            "last_error",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "authorization_delta_event",
        &["invalidates_published_evidence"],
    ),
    (
        "auth_session_operation",
        &[
            "operation_id",
            "session_id",
            "user_id",
            "operation_type",
            "idempotency_key_hash",
            "request_hash",
            "refresh_token_hash",
            "target_card_id",
            "selected_identity_card_id",
            "source_card_id",
            "previous_session_version",
            "previous_session_epoch",
            "expected_session_version",
            "expected_session_epoch",
            "device_id",
            "new_refresh_token_hash",
            "new_refresh_expires_at",
            "recovery_attempts",
            "recovery_claim_owner",
            "recovery_claim_expires_at",
            "last_error",
            "status",
            "response_ciphertext",
            "response_expires_at",
            "recovery_expires_at",
            "completed_at",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "auth_session_outbox",
        &[
            "outbox_id",
            "operation_id",
            "session_id",
            "event_type",
            "sequence_number",
            "projection_key",
            "payload_json",
            "status",
            "attempts",
            "next_attempt_at",
            "lease_owner",
            "lease_expires_at",
            "processed_at",
            "processed_by",
            "terminal_transitions",
            "last_error",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "auth_session_jti_index",
        &[
            "jti_id",
            "session_id",
            "jti",
            "user_id",
            "session_epoch",
            "status",
            "issued_at",
            "expires_at",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "audit_log",
        &[
            "id",
            "user_id",
            "action",
            "resource",
            "decision",
            "reason",
            "card_id",
            "event_type",
            "source_ip",
            "request_id",
            "domain_id",
            "tenant_id",
            "detail",
            "created_at",
        ],
    ),
    (
        "mq_idempotent_log",
        &["id", "message_type", "message_id", "status", "created_at"],
    ),
    (
        "pending_compensation",
        &[
            "id",
            "entity_id",
            "op_type",
            "error_msg",
            "status",
            "retry_count",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "audit_quarantine",
        &[
            "id",
            "identity_key",
            "message_id",
            "message_type",
            "raw_payload",
            "source_queue",
            "source_exchange",
            "source_routing_key",
            "retry_count",
            "attempts",
            "replay_attempts",
            "failure_reason",
            "status",
            "replay_lease_owner",
            "replay_lease_token",
            "replay_lease_token_hash",
            "replay_lease_generation",
            "replay_operation_id_hash",
            "replay_requested_by",
            "replay_requested_at",
            "replay_lease_expires_at",
            "first_failed_at",
            "last_failed_at",
            "quarantined_at",
            "replayed_at",
        ],
    ),
    (
        "alert_rule",
        &[
            "id",
            "tenant_id",
            "name",
            "metric",
            "condition_op",
            "threshold",
            "duration_seconds",
            "severity",
            "enabled",
            "created_at",
        ],
    ),
    (
        "notification_channel",
        &[
            "id",
            "tenant_id",
            "name",
            "channel_type",
            "config",
            "enabled",
            "created_at",
        ],
    ),
    (
        "monitor_metric_snapshot",
        &[
            "id",
            "service_name",
            "metric_type",
            "metric_value",
            "collected_at",
            "created_at",
        ],
    ),
    (
        "monitor_alert_history",
        &[
            "id",
            "tenant_id",
            "rule_id",
            "rule_name",
            "metric_type",
            "actual_value",
            "severity",
            "status",
            "triggered_at",
            "resolved_at",
            "created_at",
        ],
    ),
    (
        "monitor_activity_log",
        &[
            "id",
            "tenant_id",
            "event_type",
            "title",
            "detail",
            "level",
            "source_service",
            "occurred_at",
            "created_at",
        ],
    ),
];

const REQUIRED_SCHEMA_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("al_message_outbox", "PRIMARY", &["message_id"], true),
    (
        "al_message_outbox",
        "uk_al_message_queue_message",
        &["queue_name", "message_id"],
        true,
    ),
    (
        "al_message_outbox",
        "idx_al_message_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "al_message_outbox",
        "idx_al_message_lease",
        &["status", "lease_expires_at", "message_id"],
        false,
    ),
    (
        "al_message_outbox",
        "idx_al_message_ordering",
        &["queue_name", "ordering_key", "status", "created_at"],
        false,
    ),
    (
        "al_message_outbox",
        "idx_al_message_operation",
        &["operation_id", "message_type"],
        false,
    ),
    (
        "al_message_outbox",
        "idx_al_message_tenant",
        &["tenant_id", "queue_name", "created_at"],
        false,
    ),
    ("audit_log", "PRIMARY", &["id"], true),
    ("audit_log", "idx_al_user", &["user_id"], false),
    ("audit_log", "idx_al_action", &["action"], false),
    ("audit_log", "idx_al_created", &["created_at"], false),
    ("audit_log", "idx_al_event_type", &["event_type"], false),
    ("audit_log", "idx_al_tenant", &["tenant_id"], false),
    ("audit_log", "idx_al_card", &["card_id"], false),
    ("audit_log", "idx_al_decision", &["decision"], false),
    ("mq_idempotent_log", "PRIMARY", &["id"], true),
    (
        "mq_idempotent_log",
        "uk_mq_msg",
        &["message_type", "message_id"],
        true,
    ),
    ("pending_compensation", "PRIMARY", &["id"], true),
    ("pending_compensation", "idx_status", &["status"], false),
    ("pending_compensation", "idx_entity", &["entity_id"], false),
    ("rule_set", "PRIMARY", &["rule_set_id"], true),
    ("rule_set", "uk_rule_set_code", &["code"], true),
    (
        "rule_set",
        "idx_rule_set_source",
        &["source_type", "source_id"],
        false,
    ),
    ("rule_set_entry", "PRIMARY", &["entry_id"], true),
    (
        "rule_set_entry",
        "idx_rule_set_entry",
        &["rule_set_id", "enabled", "priority"],
        false,
    ),
    // rule_set_snapshot PRIMARY/uk/idx entries were removed together with the
    // REQUIRED_SCHEMA_COLUMNS entry: the table is decommissionable via
    // 20260827000002 and must not be required after the drop.
    ("rule_set_projection_audit", "PRIMARY", &["audit_id"], true),
    (
        "rule_set_projection_audit",
        "uk_rsp_audit_event_generation",
        &["event_id", "source_generation", "change_type"],
        true,
    ),
    (
        "rule_set_projection_audit",
        "idx_rsp_audit_rule_set_generation",
        &["rule_set_id", "source_generation"],
        false,
    ),
    (
        "rule_set_projection_audit",
        "idx_rsp_audit_operation",
        &["operation_id"],
        false,
    ),
    // rule_set_snapshot_manifest PRIMARY/idx entries were removed together with
    // the REQUIRED_SCHEMA_COLUMNS entry: the table is decommissionable via
    // 20260827000002 and must not be required after the drop.
    ("card_rule_set_ref", "PRIMARY", &["id"], true),
    (
        "card_rule_set_ref",
        "uk_card_rule_set",
        &["card_id", "rule_set_id"],
        true,
    ),
    ("card_rule_set_ref", "idx_crsr_card", &["card_id"], false),
    (
        "card_rule_set_ref",
        "idx_crsr_rule_set",
        &["rule_set_id"],
        false,
    ),
    (
        "authorization_projection_head",
        "PRIMARY",
        &["head_id"],
        true,
    ),
    (
        "authorization_projection_head",
        "uk_aph_aggregate",
        &["aggregate_type", "aggregate_id"],
        true,
    ),
    (
        "authorization_projection_outbox",
        "PRIMARY",
        &["outbox_id"],
        true,
    ),
    (
        "authorization_projection_outbox",
        "uk_apob_event",
        &["event_id"],
        true,
    ),
    (
        "authorization_projection_outbox",
        "uk_apob_generation_sequence",
        &[
            "aggregate_type",
            "aggregate_id",
            "source_generation",
            "sequence_number",
        ],
        true,
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_lease",
        &["status", "lease_expires_at", "outbox_id"],
        false,
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_aggregate",
        &["aggregate_type", "aggregate_id", "source_generation"],
        false,
    ),
    ("audit_quarantine", "PRIMARY", &["id"], true),
    (
        "audit_quarantine",
        "uk_aq_identity_key",
        &["identity_key"],
        true,
    ),
    (
        "audit_quarantine",
        "idx_aq_status",
        &["status", "quarantined_at", "id"],
        false,
    ),
    (
        "audit_quarantine",
        "idx_aq_replay_lease",
        &["status", "replay_lease_expires_at", "id"],
        false,
    ),
    (
        "audit_quarantine",
        "idx_aq_replay_request",
        &["status", "replay_requested_at", "id"],
        false,
    ),
    ("alert_rule", "PRIMARY", &["id"], true),
    ("alert_rule", "idx_ar_tenant", &["tenant_id", "id"], false),
    ("notification_channel", "PRIMARY", &["id"], true),
    (
        "notification_channel",
        "idx_nc_tenant",
        &["tenant_id", "id"],
        false,
    ),
    ("monitor_metric_snapshot", "PRIMARY", &["id"], true),
    (
        "monitor_metric_snapshot",
        "idx_mms_service",
        &["service_name"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_type",
        &["metric_type"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_collected",
        &["collected_at"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_service_type",
        &["service_name", "metric_type"],
        false,
    ),
    ("monitor_alert_history", "PRIMARY", &["id"], true),
    (
        "monitor_alert_history",
        "idx_mah_tenant",
        &["tenant_id", "id"],
        false,
    ),
    ("monitor_alert_history", "idx_mah_rule", &["rule_id"], false),
    (
        "monitor_alert_history",
        "idx_mah_status",
        &["status"],
        false,
    ),
    (
        "monitor_alert_history",
        "idx_mah_severity",
        &["severity"],
        false,
    ),
    (
        "monitor_alert_history",
        "idx_mah_triggered",
        &["triggered_at"],
        false,
    ),
    ("monitor_activity_log", "PRIMARY", &["id"], true),
    (
        "monitor_activity_log",
        "idx_mal_tenant",
        &["tenant_id", "id"],
        false,
    ),
    (
        "monitor_activity_log",
        "idx_mal_event_type",
        &["event_type"],
        false,
    ),
    ("monitor_activity_log", "idx_mal_level", &["level"], false),
    (
        "monitor_activity_log",
        "idx_mal_source",
        &["source_service"],
        false,
    ),
    (
        "monitor_activity_log",
        "idx_mal_occurred",
        &["occurred_at"],
        false,
    ),
];

const REQUIRED_SCHEMA_INDEX_ALIASES: &[(&str, &str, &str)] = &[
    ("rule_set_snapshot", "uk_rule_set_snapshot", "uk_snapshot"),
    (
        "authorization_projection_head",
        "uk_aph_aggregate",
        "uk_test_projection_head",
    ),
    (
        "authorization_projection_head",
        "uk_aph_aggregate",
        "uk_projection_head",
    ),
    (
        "authorization_projection_outbox",
        "uk_apob_event",
        "uk_test_apob_event",
    ),
    (
        "authorization_projection_outbox",
        "uk_apob_generation_sequence",
        "uk_test_apob_generation_sequence",
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_pending",
        "idx_test_apob_pending",
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_lease",
        "idx_test_apob_lease",
    ),
    (
        "authorization_projection_outbox",
        "idx_apob_aggregate",
        "idx_test_apob_aggregate",
    ),
];

fn schema_index_candidates(table: &str, index: &str) -> Vec<String> {
    let mut candidates = vec![index.to_owned()];
    for (alias_table, canonical, alias) in REQUIRED_SCHEMA_INDEX_ALIASES {
        if *alias_table == table && *canonical == index {
            candidates.push((*alias).to_owned());
        }
    }
    candidates
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchemaColumnContract {
    table: &'static str,
    name: &'static str,
    column_type: &'static str,
    not_null: bool,
    default: Option<&'static str>,
    charset: Option<&'static str>,
    collation: Option<&'static str>,
}

const fn incremental_scalar_column(
    table: &'static str,
    name: &'static str,
    column_type: &'static str,
    not_null: bool,
    default: Option<&'static str>,
) -> SchemaColumnContract {
    SchemaColumnContract {
        table,
        name,
        column_type,
        not_null,
        default,
        charset: None,
        collation: None,
    }
}

const fn incremental_text_column(
    table: &'static str,
    name: &'static str,
    column_type: &'static str,
    not_null: bool,
    default: Option<&'static str>,
) -> SchemaColumnContract {
    SchemaColumnContract {
        table,
        name,
        column_type,
        not_null,
        default,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    }
}

const MONITOR_SCHEMA_COLUMN_CONTRACT: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "alert_rule",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "tenant_id",
        column_type: "BINARY(16)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "name",
        column_type: "VARCHAR(255)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "metric",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "condition_op",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: Some(">="),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "threshold",
        column_type: "DOUBLE",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "duration_seconds",
        column_type: "INT",
        not_null: true,
        default: Some("60"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "severity",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("WARNING"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "enabled",
        column_type: "TINYINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "alert_rule",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "tenant_id",
        column_type: "BINARY(16)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "name",
        column_type: "VARCHAR(255)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "channel_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("EMAIL"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "config",
        column_type: "JSON",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "enabled",
        column_type: "TINYINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "notification_channel",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "service_name",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "metric_type",
        column_type: "VARCHAR(64)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "metric_value",
        column_type: "DOUBLE",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "collected_at",
        column_type: "TIMESTAMP",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_metric_snapshot",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "tenant_id",
        column_type: "BINARY(16)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "rule_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "rule_name",
        column_type: "VARCHAR(255)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "metric_type",
        column_type: "VARCHAR(64)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "actual_value",
        column_type: "DOUBLE",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "severity",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("WARNING"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "status",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("triggered"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "triggered_at",
        column_type: "TIMESTAMP",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "resolved_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_alert_history",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "tenant_id",
        column_type: "BINARY(16)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "event_type",
        column_type: "VARCHAR(64)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "title",
        column_type: "VARCHAR(255)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "detail",
        column_type: "TEXT",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "level",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: Some("info"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "source_service",
        column_type: "VARCHAR(128)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "occurred_at",
        column_type: "TIMESTAMP",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "monitor_activity_log",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
];

const AUDIT_QUARANTINE_REPLAY_LEASE_GENERATION_CONTRACT: SchemaColumnContract =
    SchemaColumnContract {
        table: "audit_quarantine",
        name: "replay_lease_generation",
        column_type: "BIGINT UNSIGNED",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    };

const RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT: SchemaColumnContract =
    SchemaColumnContract {
        table: "rule_set_snapshot",
        name: "projection_generation",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    };

const SNAPSHOT_VALIDITY_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "permission_rule_snapshot",
        name: "valid_from",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "permission_rule_snapshot",
        name: "valid_to",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "rule_set_snapshot",
        name: "valid_from",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "rule_set_snapshot",
        name: "valid_to",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
];

// These columns participate in durable projection uniqueness or in the
// generation gate. Presence-only checks are insufficient here: a nullable
// outbox key would make MySQL UNIQUE indexes permit duplicate events containing
// NULL, and a nullable generation would let an old snapshot look comparable to
// a proven head. Other baseline columns intentionally retain their historical
// compatibility-only contracts below.
const RULE_SET_PROJECTION_EVENT_KEY_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "authorization_projection_head",
        name: "aggregate_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_projection_head",
        name: "aggregate_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_head",
        name: "source_generation",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_head",
        name: "revoke_fence",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_outbox",
        name: "event_id",
        column_type: "VARCHAR(64)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_projection_outbox",
        name: "aggregate_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_projection_outbox",
        name: "aggregate_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_outbox",
        name: "source_generation",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_outbox",
        name: "sequence_number",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
];

// These contracts intentionally mirror the two supported TrustGraph shapes:
// the immutable full_schema_v4 baseline and the Rust migration's CREATE shape.
// Existing tables are never rewritten between the two shapes.
const TRUSTGRAPH_BASELINE_COLUMN_CONTRACT: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "sod_policy",
        name: "policy_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "policy_name",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "description",
        column_type: "VARCHAR(512)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "conflict_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "resource_type",
        column_type: "VARCHAR(64)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "action_code",
        column_type: "VARCHAR(32)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "permission_a",
        column_type: "VARCHAR(128)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "permission_b",
        column_type: "VARCHAR(128)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "condition_script",
        column_type: "VARCHAR(1024)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "limit_count",
        column_type: "INT",
        not_null: false,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "limit_window",
        column_type: "VARCHAR(32)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "status",
        column_type: "VARCHAR(16)",
        not_null: false,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "created_at",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "updated_at",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "violation_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "policy_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "policy_name",
        column_type: "VARCHAR(128)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "card_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "user_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "operator_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "violation_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "details_json",
        column_type: "JSON",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "blocked",
        column_type: "TINYINT(1)",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "created_at",
        column_type: "DATETIME",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "user_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "status",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "granted_by",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "granted_reason",
        column_type: "VARCHAR(255)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "created_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "updated_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
];

const TRUSTGRAPH_SOURCE_COLUMN_CONTRACT: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "sod_policy",
        name: "policy_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "policy_name",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "description",
        column_type: "TEXT",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "conflict_type",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: Some("STATIC"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "resource_type",
        column_type: "VARCHAR(64)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "action_code",
        column_type: "VARCHAR(64)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "permission_a",
        column_type: "VARCHAR(256)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "permission_b",
        column_type: "VARCHAR(256)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "condition_script",
        column_type: "TEXT",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "status",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "limit_count",
        column_type: "INT",
        not_null: false,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "limit_window",
        column_type: "VARCHAR(32)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_policy",
        name: "updated_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "violation_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "policy_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "policy_name",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "card_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "user_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "operator_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "violation_type",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: Some("STATIC"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "details_json",
        column_type: "TEXT",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "blocked",
        column_type: "TINYINT(1)",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "sod_violation",
        name: "created_at",
        column_type: "TIMESTAMP",
        not_null: false,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "user_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "status",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "granted_by",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "granted_reason",
        column_type: "VARCHAR(255)",
        not_null: false,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_MIGRATION_COLLATION),
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "created_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "identity_global_admin",
        name: "updated_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
];

const TRUSTGRAPH_BASELINE_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("sod_policy", "PRIMARY", &["policy_id"], true),
    ("sod_policy", "uk_policy_name", &["policy_name"], true),
    ("sod_policy", "idx_conflict_type", &["conflict_type"], false),
    ("sod_violation", "PRIMARY", &["violation_id"], true),
    ("sod_violation", "idx_policy", &["policy_id"], false),
    ("sod_violation", "idx_card", &["card_id"], false),
    ("sod_violation", "idx_user", &["user_id"], false),
    ("identity_global_admin", "PRIMARY", &["id"], true),
    (
        "identity_global_admin",
        "uk_identity_global_admin_user_id",
        &["user_id"],
        true,
    ),
    (
        "identity_global_admin",
        "idx_identity_global_admin_status",
        &["status"],
        false,
    ),
];

const TRUSTGRAPH_BASELINE_READY_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("sod_policy", "PRIMARY", &["policy_id"], true),
    ("sod_policy", "uk_policy_name", &["policy_name"], true),
    ("sod_policy", "idx_conflict_type", &["conflict_type"], false),
    ("sod_policy", "idx_sod_status", &["status"], false),
    ("sod_violation", "PRIMARY", &["violation_id"], true),
    ("sod_violation", "idx_policy", &["policy_id"], false),
    ("sod_violation", "idx_card", &["card_id"], false),
    ("sod_violation", "idx_user", &["user_id"], false),
    ("identity_global_admin", "PRIMARY", &["id"], true),
    (
        "identity_global_admin",
        "uk_identity_global_admin_user_id",
        &["user_id"],
        true,
    ),
    (
        "identity_global_admin",
        "idx_identity_global_admin_status",
        &["status"],
        false,
    ),
];

const TRUSTGRAPH_SOURCE_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("sod_policy", "PRIMARY", &["policy_id"], true),
    ("sod_policy", "idx_sod_type", &["conflict_type"], false),
    ("sod_policy", "idx_sod_status", &["status"], false),
    ("sod_violation", "PRIMARY", &["violation_id"], true),
    ("sod_violation", "idx_sv_policy", &["policy_id"], false),
    ("sod_violation", "idx_sv_card", &["card_id"], false),
    ("identity_global_admin", "PRIMARY", &["id"], true),
    (
        "identity_global_admin",
        "uk_identity_global_admin_user_id",
        &["user_id"],
        true,
    ),
    (
        "identity_global_admin",
        "idx_identity_global_admin_status",
        &["status"],
        false,
    ),
];

const TRUSTGRAPH_SOURCE_FOREIGN_KEYS: &[(&str, &str, &str, &str, &str, &str)] = &[(
    "sod_violation",
    "fk_sod_violation_policy",
    "policy_id",
    "sod_policy",
    "policy_id",
    "CASCADE",
)];
/// Read-only inspection for historical fixtures. Never provisions a database.
pub async fn connect_and_validate_schema(database_url: &str) -> Result<MySqlPool, MigrationError> {
    let pool = mysql_pool_options()
        .connect_with(mysql_connection_options(database_url)?)
        .await
        .map_err(|e| MigrationError::Failed(format!("connect: {e}")))?;

    for column in AUTH_FAMILY_SESSION_COLUMNS {
        let metadata = inspect_historical_column(&pool, column).await?;
        if historical_column_action(metadata.as_ref(), column) != HistoricalColumnAction::Skip {
            return Err(MigrationError::Failed(format!(
                "invalid legacy column {}.{}",
                column.table, column.name
            )));
        }
    }
    match inspect_trustgraph_runtime_schema(&pool).await? {
        TrustgraphRuntimeSchemaState::Source => {}
        TrustgraphRuntimeSchemaState::BaselineReady
        | TrustgraphRuntimeSchemaState::Baseline {
            status_index_present: true,
        } => ensure_trustgraph_runtime_baseline_ready(&pool).await?,
        _ => {
            return Err(MigrationError::Failed(
                "incomplete historical TrustGraph schema".into(),
            ))
        }
    }
    validate_schema_contract(&pool).await?;
    Ok(pool)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonitorSchemaState {
    Missing,
    Partial,
    Complete,
}

fn classify_monitor_schema_state(present_tables: usize) -> MonitorSchemaState {
    match present_tables {
        0 => MonitorSchemaState::Missing,
        present if present == MONITOR_SCHEMA_TABLES.len() => MonitorSchemaState::Complete,
        _ => MonitorSchemaState::Partial,
    }
}

async fn inspect_monitor_schema_state(
    pool: &MySqlPool,
) -> Result<MonitorSchemaState, MigrationError> {
    let mut present_tables = 0_usize;
    for table in MONITOR_SCHEMA_TABLES {
        let table_count = metadata_count(
            sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_EXISTS_SQL)
                .bind(table)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!("inspect monitor schema table {table}: {e}"))
                })?,
            "inspect monitor schema table",
        )?;
        if table_count > 1 {
            return Err(MigrationError::Failed(format!(
                "monitor schema table {table} has ambiguous metadata"
            )));
        }
        present_tables += table_count as usize;
    }
    Ok(classify_monitor_schema_state(present_tables))
}

pub async fn validate_monitor_schema_contract(pool: &MySqlPool) -> Result<(), MigrationError> {
    for table in MONITOR_SCHEMA_TABLES {
        validate_table_contract(
            pool,
            table,
            MYSQL_SCHEMA_CHARSET,
            MYSQL_SCHEMA_COLLATION,
            Some("InnoDB"),
        )
        .await?;
    }
    // Both exact checks below cover missing, changed and extra entries. Do not
    // issue a second set of per-column and per-index queries on every boot.

    if !schema_columns_match(pool, MONITOR_SCHEMA_COLUMN_CONTRACT).await? {
        return Err(MigrationError::Failed(
            "monitor schema has incompatible column metadata, order or unexpected columns; refusing automatic ALTER/DROP"
                .into(),
        ));
    }
    if !schema_indexes_match(pool, MONITOR_SCHEMA_REPAIR_INDEXES).await? {
        return Err(MigrationError::Failed(
            "monitor schema has incompatible index shape or unexpected indexes; refusing automatic ALTER/DROP"
                .into(),
        ));
    }
    Ok(())
}

async fn validate_incremental_projection_archive_table_contract(
    pool: &MySqlPool,
    table: &str,
    lineage_recorded: Option<bool>,
    invalidation_recorded: Option<bool>,
    owned_execution_recorded: Option<bool>,
    manifest_v3_recorded: Option<bool>,
) -> Result<(), MigrationError> {
    let columns: Vec<SchemaColumnContract> = INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
        .iter()
        .filter(|expected| expected.table == table)
        .copied()
        .collect();
    let indexes = incremental_projection_resolved_index_contract(pool, table).await?;
    if columns.is_empty() || indexes.is_empty() {
        return Err(MigrationError::Failed(format!(
            "incremental projection archive contract has no complete definition for table {table}"
        )));
    }

    validate_table_contract(
        pool,
        table,
        MYSQL_SCHEMA_CHARSET,
        MYSQL_SCHEMA_COLLATION,
        Some("InnoDB"),
    )
    .await?;
    // Exact per-column type/null/default validation of the original creator
    // columns; the additive tail is layered on top by the resolver below.
    validate_schema_columns(pool, &columns).await?;
    validate_indexes(pool, &indexes).await?;

    // Resolved runtime contract: creator columns first, then each additive tail
    // in migration order. A missing tail is tolerated only while its migration
    // is pending; once recorded, the exact column is required.
    if !schema_columns_match(
        pool,
        &incremental_projection_resolved_column_contract(table, &columns),
    )
    .await?
    {
        validate_lineage_fence_tail_state(
            pool,
            table,
            &columns,
            lineage_recorded,
            invalidation_recorded,
            owned_execution_recorded,
            manifest_v3_recorded,
        )
        .await?;
    }
    if !schema_indexes_match(pool, &indexes).await? {
        return Err(MigrationError::Failed(format!(
            "incremental projection archive table {table} has incompatible index shape or unexpected indexes; refusing automatic ALTER/DROP"
        )));
    }
    Ok(())
}

/// Build the runtime-resolved column contract for one archive table: creator
/// columns first, then additive columns in migration order.
fn incremental_projection_resolved_column_contract(
    table: &str,
    base_columns: &[SchemaColumnContract],
) -> Vec<SchemaColumnContract> {
    let mut resolved = Vec::with_capacity(base_columns.len() + 14);
    resolved.extend_from_slice(base_columns);
    for expected in AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS {
        if expected.table == table {
            resolved.push(*expected);
        }
    }
    for expected in DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_COLUMN_CONTRACTS {
        if expected.table == table {
            resolved.push(*expected);
        }
    }
    for expected in PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS {
        if expected.table == table {
            resolved.push(*expected);
        }
    }
    if table == "authorization_projection_manifest" {
        resolved.extend_from_slice(AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS);
    }
    resolved
}

/// Ordered actual column names of one table (`information_schema.COLUMNS`
/// ordered by `ORDINAL_POSITION`, binary-decoded).
async fn ordered_table_column_names(
    pool: &MySqlPool,
    table: &str,
) -> Result<Vec<String>, MigrationError> {
    let rows: Vec<SchemaColumnOrderRow> = sqlx::query_as(SCHEMA_COLUMN_ORDER_SQL)
        .bind(table)
        .fetch_all(pool)
        .await
        .map_err(|e| MigrationError::Failed(format!("inspect schema column order {table}: {e}")))?;
    rows.into_iter()
        .map(|(name, ordinal)| {
            let name = metadata_text("COLUMN_NAME", &name, table, "<order>")?;
            let _ = metadata_u64("ORDINAL_POSITION", &ordinal, table, &name)?;
            Ok(name)
        })
        .collect()
}

/// Fail-closed state resolution for additive archive tails. The creator column
/// block must remain intact; each declared tail may be absent only while its
/// migration is pending, and any present tail must have the exact declared
/// order/type/default. Unknown or reordered tail columns are never repaired.
async fn validate_lineage_fence_tail_state(
    pool: &MySqlPool,
    table: &str,
    base_columns: &[SchemaColumnContract],
    lineage_recorded: Option<bool>,
    invalidation_recorded: Option<bool>,
    owned_execution_recorded: Option<bool>,
    manifest_v3_recorded: Option<bool>,
) -> Result<(), MigrationError> {
    let actual = ordered_table_column_names(pool, table).await?;
    validate_resolved_archive_column_order(
        table,
        base_columns,
        &actual,
        lineage_recorded,
        invalidation_recorded,
        owned_execution_recorded,
        manifest_v3_recorded,
    )?;
    for expected in incremental_projection_resolved_column_contract(table, base_columns)
        .iter()
        .skip(base_columns.len())
        .take(actual.len() - base_columns.len())
    {
        validate_schema_column_exact(pool, expected).await?;
    }
    Ok(())
}

fn validate_resolved_archive_column_order(
    table: &str,
    base_columns: &[SchemaColumnContract],
    actual: &[String],
    lineage_recorded: Option<bool>,
    invalidation_recorded: Option<bool>,
    owned_execution_recorded: Option<bool>,
    manifest_v3_recorded: Option<bool>,
) -> Result<(), MigrationError> {
    let lineage_tail: Vec<&SchemaColumnContract> =
        AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS
            .iter()
            .filter(|expected| expected.table == table)
            .collect();
    let invalidation_tail: Vec<&SchemaColumnContract> =
        DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_COLUMN_CONTRACTS
            .iter()
            .filter(|expected| expected.table == table)
            .collect();
    let owned_execution_tail: Vec<&SchemaColumnContract> =
        PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS
            .iter()
            .filter(|expected| expected.table == table)
            .collect();
    let manifest_v3_tail: Vec<&SchemaColumnContract> =
        AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS
            .iter()
            .filter(|expected| expected.table == table)
            .collect();
    let declared_tail: Vec<&SchemaColumnContract> = lineage_tail
        .iter()
        .chain(invalidation_tail.iter())
        .chain(owned_execution_tail.iter())
        .chain(manifest_v3_tail.iter())
        .copied()
        .collect();

    if actual.len() < base_columns.len()
        || actual[..base_columns.len()]
            .iter()
            .zip(base_columns)
            .any(|(name, expected)| name != expected.name)
    {
        return Err(MigrationError::Failed(format!(
            "incremental projection archive table {table} has incompatible column order or unexpected columns; refusing automatic ALTER/DROP"
        )));
    }
    let tail = &actual[base_columns.len()..];
    for (position, name) in tail.iter().enumerate() {
        let Some(expected) = declared_tail.get(position) else {
            return Err(MigrationError::Failed(format!(
                "incremental projection archive table {table} has incompatible column order or unexpected columns; refusing automatic ALTER/DROP"
            )));
        };
        if name != expected.name {
            return Err(MigrationError::Failed(format!(
                "incremental projection archive table {table} has incompatible column order or unexpected columns; refusing automatic ALTER/DROP"
            )));
        }
    }
    if tail.len() > declared_tail.len() {
        return Err(MigrationError::Failed(format!(
            "incremental projection archive table {table} has more columns than the resolved additive contract allows; refusing automatic ALTER/DROP"
        )));
    }
    if lineage_recorded == Some(true) && tail.len() < lineage_tail.len() {
        return Err(MigrationError::Failed(format!(
            "migration 20260827000001 is recorded but table {table} lacks its declared lineage/revoke-fence columns; refusing to replay or recreate recorded history"
        )));
    }
    if invalidation_recorded == Some(true)
        && tail.len() < lineage_tail.len() + invalidation_tail.len()
    {
        return Err(MigrationError::Failed(format!(
            "migration 20260914000001 is recorded but table {table} lacks its declared invalidation column; refusing to replay or recreate recorded history"
        )));
    }
    if owned_execution_recorded == Some(true)
        && tail.len() < lineage_tail.len() + invalidation_tail.len() + owned_execution_tail.len()
    {
        return Err(MigrationError::Failed(format!(
            "migration {PROJECTION_OWNED_EXECUTION_VERSION} is recorded but table {table} lacks its declared owned-execution columns; refusing to replay or recreate recorded history"
        )));
    }
    if !manifest_v3_tail.is_empty() {
        let previous_tail_len = declared_tail.len() - manifest_v3_tail.len();
        if tail.len() > previous_tail_len && tail.len() != declared_tail.len() {
            return Err(MigrationError::Failed(
                "authorization manifest v3 columns are partially present; refusing partial seal schema".to_owned(),
            ));
        }
        if manifest_v3_recorded == Some(true) && tail.len() != declared_tail.len() {
            return Err(MigrationError::Failed(format!(
                "migration {AUTHORIZATION_PROJECTION_MANIFEST_V3_VERSION} is recorded but manifest seal columns are missing; refusing to replay recorded history"
            )));
        }
    }
    Ok(())
}

async fn validate_incremental_projection_archive_schema_contract(
    pool: &MySqlPool,
) -> Result<(), MigrationError> {
    let lineage_recorded = Some(authorization_projection_lineage_fence_recorded(pool).await?);
    let invalidation_recorded =
        Some(delta_event_published_evidence_invalidation_recorded(pool).await?);
    let owned_execution_recorded = Some(projection_owned_execution_recorded(pool).await?);
    let manifest_v3_recorded = Some(authorization_projection_manifest_v3_recorded(pool).await?);
    for table in INCREMENTAL_PROJECTION_ARCHIVE_TABLES {
        validate_incremental_projection_archive_table_contract(
            pool,
            table,
            lineage_recorded,
            invalidation_recorded,
            owned_execution_recorded,
            manifest_v3_recorded,
        )
        .await?;
    }
    Ok(())
}

/// Whether 20260827000001 is durably recorded as successfully executed.
///
/// A missing migration-history table means no explicit migration run ever
/// happened yet, so the version is simply not recorded (`false`); absent rows
/// must never be invented from schema shape alone.
async fn authorization_projection_lineage_fence_recorded(
    pool: &MySqlPool,
) -> Result<bool, MigrationError> {
    if !migration_history_table_exists(pool).await? {
        return Ok(false);
    }
    Ok(recorded_successful_versions(pool)
        .await?
        .contains(&AUTHORIZATION_PROJECTION_LINEAGE_FENCE_VERSION))
}

async fn delta_event_published_evidence_invalidation_recorded(
    pool: &MySqlPool,
) -> Result<bool, MigrationError> {
    if !migration_history_table_exists(pool).await? {
        return Ok(false);
    }
    Ok(recorded_successful_versions(pool)
        .await?
        .contains(&DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_VERSION))
}

async fn projection_owned_execution_recorded(pool: &MySqlPool) -> Result<bool, MigrationError> {
    if !migration_history_table_exists(pool).await? {
        return Ok(false);
    }
    Ok(recorded_successful_versions(pool)
        .await?
        .contains(&PROJECTION_OWNED_EXECUTION_VERSION))
}

async fn migration_history_table_exists(pool: &MySqlPool) -> Result<bool, MigrationError> {
    let value: Vec<u8> = sqlx::query_scalar(SCHEMA_TABLE_EXISTS_SQL)
        .bind("_sqlx_migrations")
        .fetch_one(pool)
        .await
        .map_err(|e| MigrationError::Failed(format!("inspect migration history table: {e}")))?;
    Ok(metadata_count(value, "inspect migration history table")? == 1)
}

async fn validate_cross_city_table_contract(
    pool: &MySqlPool,
    table: &str,
) -> Result<(), MigrationError> {
    let columns: Vec<SchemaColumnContract> = CROSS_CITY_SCHEMA_COLUMN_CONTRACTS
        .iter()
        .filter(|expected| expected.table == table)
        .copied()
        .collect();
    let indexes: Vec<(&str, &str, &[&str], bool)> = CROSS_CITY_SCHEMA_INDEXES
        .iter()
        .filter(|(index_table, _, _, _)| *index_table == table)
        .copied()
        .collect();
    if columns.is_empty() || indexes.is_empty() {
        return Err(MigrationError::Failed(format!(
            "cross-city schema contract has no complete definition for table {table}"
        )));
    }

    validate_table_contract(
        pool,
        table,
        MYSQL_SCHEMA_CHARSET,
        MYSQL_SCHEMA_COLLATION,
        Some("InnoDB"),
    )
    .await?;
    validate_schema_columns(pool, &columns).await?;
    validate_indexes(pool, &indexes).await?;
    // Exact whole-shape check on top of the per-column/per-index validation:
    // the live table must match the creator contract exhaustively and in
    // declared order - extra unknown columns, extra unexpected indexes,
    // reordered columns, or any shape drift refuse outright. CREATE IF NOT
    // EXISTS cannot repair drift, so no automatic ALTER/DROP is attempted
    // here; recovery is an explicit, reviewed migration-recovery action.
    if !schema_columns_match(pool, &columns).await? {
        return Err(MigrationError::Failed(format!(
            "cross-city table {table} has incompatible or extra column drift (unknown columns, unexpected order, or shape drift); refusing automatic ALTER/DROP"
        )));
    }
    if !schema_indexes_match(pool, &indexes).await? {
        return Err(MigrationError::Failed(format!(
            "cross-city table {table} has incompatible index shape or unexpected extra indexes; refusing automatic ALTER/DROP"
        )));
    }
    Ok(())
}

async fn validate_cross_city_schema_contract(pool: &MySqlPool) -> Result<(), MigrationError> {
    for table in CROSS_CITY_SCHEMA_TABLES {
        validate_cross_city_table_contract(pool, table).await?;
    }
    Ok(())
}

/// Validate the opt-in Chat runtime's pinned durable send-intent tables.
/// This is a read-only gate and never creates or repairs missing proof tables.
pub async fn validate_chat_delivery_intent_schema(pool: &MySqlPool) -> Result<(), MigrationError> {
    for table in CHAT_DELIVERY_INTENT_TABLES {
        validate_chat_delivery_intent_table_contract(pool, table).await?;
    }
    Ok(())
}

async fn validate_chat_delivery_intent_table_contract(
    pool: &MySqlPool,
    table: &str,
) -> Result<(), MigrationError> {
    let columns: Vec<SchemaColumnContract> = CHAT_DELIVERY_INTENT_COLUMNS
        .iter()
        .filter(|expected| expected.table == table)
        .copied()
        .collect();
    let indexes: Vec<(&str, &str, &[&str], bool)> = CHAT_DELIVERY_INTENT_INDEXES
        .iter()
        .filter(|(index_table, _, _, _)| *index_table == table)
        .copied()
        .collect();
    if columns.is_empty() || indexes.is_empty() {
        return Err(MigrationError::Failed(format!(
            "Chat delivery-intent contract has no complete definition for table {table}"
        )));
    }
    validate_table_contract(
        pool,
        table,
        MYSQL_SCHEMA_CHARSET,
        MYSQL_SCHEMA_COLLATION,
        Some("InnoDB"),
    )
    .await?;
    validate_schema_columns(pool, &columns).await?;
    validate_indexes(pool, &indexes).await?;
    if !schema_columns_match(pool, &columns).await? || !schema_indexes_match(pool, &indexes).await?
    {
        return Err(MigrationError::Failed(format!(
            "Chat delivery-intent table {table} has incompatible extra or reordered metadata; refusing automatic ALTER/DROP"
        )));
    }
    Ok(())
}

async fn validate_cross_city_runtime_proof_table_contract(
    pool: &MySqlPool,
    table: &str,
) -> Result<(), MigrationError> {
    let columns: Vec<SchemaColumnContract> = CROSS_CITY_RUNTIME_PROOF_COLUMNS
        .iter()
        .filter(|expected| expected.table == table)
        .copied()
        .collect();
    let indexes: Vec<(&str, &str, &[&str], bool)> = CROSS_CITY_RUNTIME_PROOF_INDEXES
        .iter()
        .filter(|(index_table, _, _, _)| *index_table == table)
        .copied()
        .collect();
    if columns.is_empty() || indexes.is_empty() {
        return Err(MigrationError::Failed(format!(
            "cross-city runtime proof contract has no complete definition for table {table}"
        )));
    }
    validate_table_contract(
        pool,
        table,
        MYSQL_SCHEMA_CHARSET,
        MYSQL_SCHEMA_COLLATION,
        Some("InnoDB"),
    )
    .await?;
    validate_schema_columns(pool, &columns).await?;
    validate_indexes(pool, &indexes).await?;
    if !schema_columns_match(pool, &columns).await? {
        return Err(MigrationError::Failed(format!(
            "cross-city runtime proof table {table} has incompatible or extra column drift; refusing automatic ALTER/DROP"
        )));
    }
    if !schema_indexes_match(pool, &indexes).await? {
        return Err(MigrationError::Failed(format!(
            "cross-city runtime proof table {table} has incompatible or extra index drift; refusing automatic ALTER/DROP"
        )));
    }
    Ok(())
}

/// Enabled-only cross-city schema and durable authority preflight. Default-off
/// deployments remain unaffected; an enabled runtime calls this before it loads
/// keys, scopes, or starts workers. A flag outside {0,1}, an empty authority
/// registry, or missing proof evidence is a startup refusal.
pub async fn validate_cross_city_runtime_schema(pool: &MySqlPool) -> Result<(), MigrationError> {
    // This public validator is called only after the default-off runtime gate
    // has resolved to Enabled. Keep both durable creator slices together here;
    // ordinary service schema validation must not touch either optional slice.
    validate_cross_city_schema_contract(pool).await?;
    for table in CROSS_CITY_RUNTIME_PROOF_TABLES {
        validate_cross_city_runtime_proof_table_contract(pool, table).await?;
    }

    validate_cross_city_authority_scope_rows(pool).await?;
    Ok(())
}

async fn validate_cross_city_authority_scope_rows(pool: &MySqlPool) -> Result<(), MigrationError> {
    let invalid_flag = sqlx::query(
        "SELECT 1 FROM authorization_cross_city_authority_scope \
         WHERE authoritative NOT IN (0, 1) OR authoritative IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        MigrationError::Failed(format!(
            "validate cross-city authority-scope row flags: {error}"
        ))
    })?;
    if invalid_flag.is_some() {
        return Err(MigrationError::Failed(
            "cross-city authority scope contains an authoritative flag outside {0,1}".into(),
        ));
    }
    let authoritative_row = sqlx::query(
        "SELECT 1 FROM authorization_cross_city_authority_scope \
         WHERE authoritative = 1 LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        MigrationError::Failed(format!(
            "inspect cross-city authoritative scope registry: {error}"
        ))
    })?;
    if authoritative_row.is_none() {
        return Err(MigrationError::Failed(
            "cross-city runtime has no explicitly authoritative scope rows".into(),
        ));
    }
    Ok(())
}

const MONITOR_SCHEMA_REPAIR_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("alert_rule", "PRIMARY", &["id"], true),
    ("alert_rule", "idx_ar_tenant", &["tenant_id", "id"], false),
    ("notification_channel", "PRIMARY", &["id"], true),
    (
        "notification_channel",
        "idx_nc_tenant",
        &["tenant_id", "id"],
        false,
    ),
    ("monitor_metric_snapshot", "PRIMARY", &["id"], true),
    (
        "monitor_metric_snapshot",
        "idx_mms_service",
        &["service_name"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_type",
        &["metric_type"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_collected",
        &["collected_at"],
        false,
    ),
    (
        "monitor_metric_snapshot",
        "idx_mms_service_type",
        &["service_name", "metric_type"],
        false,
    ),
    ("monitor_alert_history", "PRIMARY", &["id"], true),
    (
        "monitor_alert_history",
        "idx_mah_tenant",
        &["tenant_id", "id"],
        false,
    ),
    ("monitor_alert_history", "idx_mah_rule", &["rule_id"], false),
    (
        "monitor_alert_history",
        "idx_mah_status",
        &["status"],
        false,
    ),
    (
        "monitor_alert_history",
        "idx_mah_severity",
        &["severity"],
        false,
    ),
    (
        "monitor_alert_history",
        "idx_mah_triggered",
        &["triggered_at"],
        false,
    ),
    ("monitor_activity_log", "PRIMARY", &["id"], true),
    (
        "monitor_activity_log",
        "idx_mal_tenant",
        &["tenant_id", "id"],
        false,
    ),
    (
        "monitor_activity_log",
        "idx_mal_event_type",
        &["event_type"],
        false,
    ),
    ("monitor_activity_log", "idx_mal_level", &["level"], false),
    (
        "monitor_activity_log",
        "idx_mal_source",
        &["source_service"],
        false,
    ),
    (
        "monitor_activity_log",
        "idx_mal_occurred",
        &["occurred_at"],
        false,
    ),
];

const RULE_SET_SNAPSHOT_MANIFEST_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "rule_set_snapshot_manifest",
        "PRIMARY",
        &["rule_set_id", "projection_generation"],
        true,
    ),
    (
        "rule_set_snapshot_manifest",
        "idx_rssm_event",
        &["event_id"],
        false,
    ),
    (
        "rule_set_snapshot_manifest",
        "idx_rssm_operation",
        &["operation_id"],
        false,
    ),
];

const INCREMENTAL_PROJECTION_ARCHIVE_TABLES: &[&str] = &[
    "authorization_grant_revision",
    "authorization_delta_event",
    "authorization_impact_plan",
    "authorization_impact_plan_item",
    "authorization_projection_manifest",
    "authorization_projection_segment",
    "authorization_projection_manifest_segment",
    "authorization_projection_current",
    "authorization_archive_outbox",
    "authorization_archive_manifest",
];

const INCREMENTAL_PROJECTION_ARCHIVE_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "authorization_grant_revision",
        "PRIMARY",
        &["revision_id"],
        true,
    ),
    (
        "authorization_grant_revision",
        "uk_agr_revision_version",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "grant_id",
            "revision_no",
        ],
        true,
    ),
    (
        "authorization_grant_revision",
        "idx_agr_revision_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "revision_no"],
        false,
    ),
    (
        "authorization_grant_revision",
        "idx_agr_revision_card",
        &["tenant_id", "card_id", "revision_no"],
        false,
    ),
    (
        "authorization_grant_revision",
        "idx_agr_revision_tombstone",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "is_tombstone",
            "revision_no",
        ],
        false,
    ),
    (
        "authorization_grant_revision",
        "idx_agr_revision_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_grant_revision",
        "idx_agr_revision_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_delta_event",
        "PRIMARY",
        &["delta_event_id"],
        true,
    ),
    (
        "authorization_delta_event",
        "uk_ade_event",
        &["event_id"],
        true,
    ),
    (
        "authorization_delta_event",
        "uk_ade_target_version",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "grant_id",
            "target_version",
        ],
        true,
    ),
    (
        "authorization_delta_event",
        "idx_ade_aggregate",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "target_version",
        ],
        false,
    ),
    (
        "authorization_delta_event",
        "idx_ade_card",
        &["tenant_id", "card_id", "target_version"],
        false,
    ),
    (
        "authorization_delta_event",
        "idx_ade_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "authorization_delta_event",
        "idx_ade_lease",
        &["status", "lease_expires_at", "delta_event_id"],
        false,
    ),
    (
        "authorization_delta_event",
        "idx_ade_operation",
        &["operation_id"],
        false,
    ),
    ("authorization_impact_plan", "PRIMARY", &["plan_id"], true),
    (
        "authorization_impact_plan",
        "uk_aip_event",
        &["event_id"],
        true,
    ),
    (
        "authorization_impact_plan",
        "uk_aip_target_generation",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "target_generation",
        ],
        true,
    ),
    (
        "authorization_impact_plan",
        "idx_aip_aggregate",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "target_generation",
        ],
        false,
    ),
    (
        "authorization_impact_plan",
        "idx_aip_card",
        &["tenant_id", "card_id", "target_generation"],
        false,
    ),
    (
        "authorization_impact_plan",
        "idx_aip_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "authorization_impact_plan",
        "idx_aip_lease",
        &["status", "lease_expires_at", "plan_id"],
        false,
    ),
    (
        "authorization_impact_plan",
        "idx_aip_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_impact_plan_item",
        "PRIMARY",
        &["item_id"],
        true,
    ),
    (
        "authorization_impact_plan_item",
        "uk_aipi_plan_key",
        &["plan_id", "projection_key"],
        true,
    ),
    (
        "authorization_impact_plan_item",
        "idx_aipi_plan_status",
        &["plan_id", "status", "item_id"],
        false,
    ),
    (
        "authorization_impact_plan_item",
        "idx_aipi_aggregate",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "target_version",
        ],
        false,
    ),
    (
        "authorization_impact_plan_item",
        "idx_aipi_card",
        &["tenant_id", "card_id", "target_version"],
        false,
    ),
    (
        "authorization_impact_plan_item",
        "idx_aipi_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_impact_plan_item",
        "idx_aipi_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_projection_manifest",
        "PRIMARY",
        &["manifest_id"],
        true,
    ),
    (
        "authorization_projection_manifest",
        "uk_apm_generation",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        true,
    ),
    (
        "authorization_projection_manifest",
        "uk_apm_digest",
        &["tenant_id", "manifest_digest"],
        true,
    ),
    (
        "authorization_projection_manifest",
        "idx_apm_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        false,
    ),
    (
        "authorization_projection_manifest",
        "idx_apm_card",
        &["tenant_id", "card_id", "generation"],
        false,
    ),
    (
        "authorization_projection_manifest",
        "idx_apm_status",
        &["status", "lease_expires_at", "manifest_id"],
        false,
    ),
    (
        "authorization_projection_manifest",
        "idx_apm_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_projection_manifest",
        "idx_apm_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_projection_segment",
        "PRIMARY",
        &["segment_id"],
        true,
    ),
    (
        "authorization_projection_segment",
        "uk_aps_content",
        &["tenant_id", "content_digest"],
        true,
    ),
    (
        "authorization_projection_segment",
        "idx_aps_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "segment_id"],
        false,
    ),
    (
        "authorization_projection_segment",
        "idx_aps_card",
        &["tenant_id", "card_id", "segment_id"],
        false,
    ),
    (
        "authorization_projection_segment",
        "idx_aps_semantic",
        &["tenant_id", "semantic_hash", "compiler_version"],
        false,
    ),
    (
        "authorization_projection_segment",
        "idx_aps_status",
        &["status", "segment_id"],
        false,
    ),
    (
        "authorization_projection_manifest_segment",
        "PRIMARY",
        &["reference_id"],
        true,
    ),
    (
        "authorization_projection_manifest_segment",
        "uk_apms_ordinal",
        &["manifest_id", "segment_ordinal"],
        true,
    ),
    (
        "authorization_projection_manifest_segment",
        "uk_apms_segment",
        &["manifest_id", "segment_id"],
        true,
    ),
    (
        "authorization_projection_manifest_segment",
        "idx_apms_manifest",
        &["tenant_id", "manifest_id", "generation"],
        false,
    ),
    (
        "authorization_projection_manifest_segment",
        "idx_apms_segment",
        &["tenant_id", "segment_id"],
        false,
    ),
    (
        "authorization_projection_manifest_segment",
        "idx_apms_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        false,
    ),
    (
        "authorization_projection_manifest_segment",
        "idx_apms_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_projection_manifest_segment",
        "idx_apms_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_projection_current",
        "PRIMARY",
        &["pointer_id"],
        true,
    ),
    (
        "authorization_projection_current",
        "uk_apc_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id"],
        true,
    ),
    (
        "authorization_projection_current",
        "idx_apc_generation",
        &[
            "tenant_id",
            "aggregate_type",
            "aggregate_id",
            "current_generation",
        ],
        false,
    ),
    (
        "authorization_projection_current",
        "idx_apc_card",
        &["tenant_id", "card_id", "current_generation"],
        false,
    ),
    (
        "authorization_projection_current",
        "idx_apc_manifest",
        &["manifest_id"],
        false,
    ),
    (
        "authorization_projection_current",
        "idx_apc_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_projection_current",
        "idx_apc_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "PRIMARY",
        &["archive_outbox_id"],
        true,
    ),
    (
        "authorization_archive_outbox",
        "uk_aao_event",
        &["event_id"],
        true,
    ),
    (
        "authorization_archive_outbox",
        "uk_aao_generation",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        true,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_card",
        &["tenant_id", "card_id", "generation"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_lease",
        &["status", "lease_expires_at", "archive_outbox_id"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_manifest",
        &["manifest_id"],
        false,
    ),
    (
        "authorization_archive_outbox",
        "idx_aao_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "PRIMARY",
        &["archive_manifest_id"],
        true,
    ),
    (
        "authorization_archive_manifest",
        "uk_aam_generation",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        true,
    ),
    (
        "authorization_archive_manifest",
        "uk_aam_archive_digest",
        &["tenant_id", "archive_digest"],
        true,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_aggregate",
        &["tenant_id", "aggregate_type", "aggregate_id", "generation"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_card",
        &["tenant_id", "card_id", "generation"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_status",
        &["status", "archived_at", "archive_manifest_id"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_manifest",
        &["manifest_id"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_event",
        &["event_id"],
        false,
    ),
    (
        "authorization_archive_manifest",
        "idx_aam_operation",
        &["operation_id"],
        false,
    ),
];

const INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "revision_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "tenant_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "card_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "aggregate_type",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "aggregate_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "grant_id",
        // Canonical text form of a typed GrantId UUID (lowercase hyphenated).
        column_type: "CHAR(36)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "revision_no",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "operation_id",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "event_id",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "status",
        column_type: "VARCHAR(32)",
        not_null: true,
        default: Some("ACTIVE"),
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "is_tombstone",
        column_type: "TINYINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "grant_payload",
        column_type: "JSON",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "semantic_hash",
        column_type: "BINARY(32)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "dependency_hash",
        column_type: "BINARY(32)",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "compiler_version",
        column_type: "VARCHAR(64)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "created_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_grant_revision",
        name: "updated_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
    incremental_scalar_column(
        "authorization_delta_event",
        "delta_event_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "grant_id",
        // Canonical text form of a typed GrantId UUID (lowercase hyphenated).
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "event_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "base_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "target_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "source_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "before_image_json",
        "JSON",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "before_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "delta_json",
        "JSON",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "attempts",
        "INT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "next_attempt_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_delta_event",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_delta_event",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column("authorization_impact_plan", "plan_id", "BIGINT", true, None),
    incremental_scalar_column(
        "authorization_impact_plan",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "base_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "target_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "base_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "target_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "attempts",
        "INT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "next_attempt_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_impact_plan",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "item_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "plan_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "projection_key",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "item_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "grant_id",
        // Canonical text form of a typed GrantId UUID (lowercase hyphenated).
        "CHAR(36)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "base_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "target_version",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "before_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "after_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_impact_plan_item",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_impact_plan_item",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "source_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "projected_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "manifest_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "status",
        "VARCHAR(32)",
        true,
        Some("BUILDING"),
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_manifest",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "segment_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_projection_segment",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "content_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_segment",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_segment",
        "segment_format",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "row_count",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "byte_size",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "segment_payload",
        "MEDIUMBLOB",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_segment",
        "status",
        "VARCHAR(32)",
        true,
        Some("READY"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_segment",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "reference_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "segment_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest_segment",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "segment_ordinal",
        "INT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "content_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest_segment",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest_segment",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_manifest_segment",
        "status",
        "VARCHAR(32)",
        true,
        Some("READY"),
    ),
    incremental_scalar_column(
        "authorization_projection_manifest_segment",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "pointer_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_projection_current",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "current_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_current",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_current",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_current",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_projection_current",
        "status",
        "VARCHAR(32)",
        true,
        Some("READY"),
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_projection_current",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_projection_current",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "archive_outbox_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "archive_key",
        "VARCHAR(512)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "attempts",
        "INT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "next_attempt_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "archived_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_archive_outbox",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_archive_outbox",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "archive_manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "card_id",
        "BIGINT",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "manifest_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "event_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "operation_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "archive_key",
        "VARCHAR(512)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "archive_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "semantic_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "dependency_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "status",
        "VARCHAR(32)",
        true,
        Some("STAGED"),
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "cas_version",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "archived_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_archive_manifest",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_archive_manifest",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
];

const AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "authorization_projection_manifest",
        name: "parent_manifest_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_manifest",
        name: "revoke_fence",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_current",
        name: "revoke_fence",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_current",
        name: "revoke_fence_proven",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_archive_outbox",
        name: "archived_revoke_fence",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_archive_manifest",
        name: "archived_revoke_fence",
        column_type: "BIGINT",
        not_null: true,
        default: Some("0"),
        charset: None,
        collation: None,
    },
];

const DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_COLUMN_CONTRACTS: &[SchemaColumnContract] =
    &[SchemaColumnContract {
        table: "authorization_delta_event",
        name: "invalidates_published_evidence",
        column_type: "TINYINT",
        not_null: true,
        default: Some("1"),
        charset: None,
        collation: None,
    }];

const AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "authorization_projection_manifest",
        name: "manifest_digest_version",
        column_type: "SMALLINT UNSIGNED",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "authorization_projection_manifest",
        name: "sealed_at",
        column_type: "DATETIME",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
];

const RULE_SET_SNAPSHOT_MANIFEST_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "rule_set_id",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "projection_generation",
        column_type: "BIGINT",
        not_null: true,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "status",
        column_type: "VARCHAR(16)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "tenant_id",
        column_type: "BIGINT",
        not_null: false,
        default: None,
        charset: None,
        collation: None,
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "event_id",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "operation_id",
        column_type: "VARCHAR(128)",
        not_null: true,
        default: None,
        charset: Some(MYSQL_SCHEMA_CHARSET),
        collation: Some(MYSQL_SCHEMA_COLLATION),
    },
    SchemaColumnContract {
        table: "rule_set_snapshot_manifest",
        name: "committed_at",
        column_type: "DATETIME",
        not_null: true,
        default: Some("CURRENT_TIMESTAMP"),
        charset: None,
        collation: None,
    },
];

// Cross-city durable schema (20260831000002): Rust-owned creator tables for
// the default-off cross-city subsystem. The schema stores only durable state;
// the operation/vote/city-state/gate state machines, the closed decision set,
// and every transition rule stay owned by the astral-types cross_city
// contracts - the database intentionally carries no CHECK constraints for
// them. Foreign keys are intentionally omitted (see the migration header):
// cross-city evidence must stay queryable after related rows expire, and the
// future repository enforces consistency via its own transactions plus
// generation/token fences instead of cascading DDL.
const CROSS_CITY_SCHEMA_TABLES: &[&str] = &[
    "authorization_cross_city_operation",
    "authorization_cross_city_vote",
    "authorization_cross_city_city_state",
    "authorization_cross_city_gate",
    "authorization_cross_city_outbox",
    "authorization_cross_city_inbox",
];

const CROSS_CITY_SCHEMA_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "authorization_cross_city_operation",
        "PRIMARY",
        &["operation_id"],
        true,
    ),
    (
        "authorization_cross_city_operation",
        "idx_acco_state_expiry",
        &["state", "expires_at", "operation_id"],
        false,
    ),
    (
        "authorization_cross_city_operation",
        "idx_acco_home_city",
        &["home_city", "state", "operation_id"],
        false,
    ),
    (
        "authorization_cross_city_operation",
        "idx_acco_scope_target",
        &["scope_digest", "target_generation"],
        false,
    ),
    (
        "authorization_cross_city_vote",
        "PRIMARY",
        &["vote_id"],
        true,
    ),
    (
        "authorization_cross_city_vote",
        "uk_accv_node",
        &["operation_id", "city_id", "node_id"],
        true,
    ),
    (
        "authorization_cross_city_vote",
        "uk_accv_nonce",
        &["operation_id", "nonce"],
        true,
    ),
    (
        "authorization_cross_city_vote",
        "idx_accv_decision",
        &["operation_id", "decision", "city_id"],
        false,
    ),
    (
        "authorization_cross_city_city_state",
        "PRIMARY",
        &["state_id"],
        true,
    ),
    (
        "authorization_cross_city_city_state",
        "uk_accc_operation_city",
        &["operation_id", "city_id"],
        true,
    ),
    (
        "authorization_cross_city_city_state",
        "idx_accc_phase_lease",
        &["phase", "lease_expires_at", "state_id"],
        false,
    ),
    (
        "authorization_cross_city_city_state",
        "idx_accc_city",
        &["city_id", "operation_id"],
        false,
    ),
    (
        "authorization_cross_city_gate",
        "PRIMARY",
        &["gate_id"],
        true,
    ),
    (
        "authorization_cross_city_gate",
        "uk_accg_scope",
        &["tenant_id", "aggregate_type", "aggregate_id"],
        true,
    ),
    (
        "authorization_cross_city_gate",
        "idx_accg_state",
        &["state", "updated_at", "gate_id"],
        false,
    ),
    (
        "authorization_cross_city_gate",
        "idx_accg_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_cross_city_outbox",
        "PRIMARY",
        &["message_id"],
        true,
    ),
    (
        "authorization_cross_city_outbox",
        "idx_accob_pending",
        &["status", "next_attempt_at", "created_at"],
        false,
    ),
    (
        "authorization_cross_city_outbox",
        "idx_accob_lease",
        &["status", "lease_expires_at", "message_id"],
        false,
    ),
    (
        "authorization_cross_city_outbox",
        "idx_accob_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_cross_city_outbox",
        "idx_accob_source",
        &["source_city_id", "phase"],
        false,
    ),
    (
        "authorization_cross_city_outbox",
        "idx_accob_destination",
        &["destination_city_id", "phase"],
        false,
    ),
    (
        "authorization_cross_city_inbox",
        "PRIMARY",
        &["message_id"],
        true,
    ),
    (
        "authorization_cross_city_inbox",
        "idx_accib_lease",
        &["status", "lease_expires_at", "message_id"],
        false,
    ),
    (
        "authorization_cross_city_inbox",
        "idx_accib_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_cross_city_inbox",
        "idx_accib_source",
        &["source_city_id", "phase"],
        false,
    ),
];

/// Exact runtime column contracts for the six cross-city creator tables. The
/// closed operation-state / decision / gate vocabularies, the two-city
/// agreement rule, and all signature verification stay in astral-types; these
/// contracts pin only the durable column shapes the repository relies on.
const CROSS_CITY_RUNTIME_PROOF_TABLES: &[&str] = &[
    "authorization_cross_city_node_key",
    "authorization_cross_city_vote_reservation",
    "authorization_cross_city_commit_receipt",
    "authorization_cross_city_operation_activation",
    "authorization_cross_city_authority_scope",
];

const CROSS_CITY_RUNTIME_PROOF_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "authorization_cross_city_node_key",
        "PRIMARY",
        &["node_key_id"],
        true,
    ),
    (
        "authorization_cross_city_node_key",
        "uk_accnk_identity",
        &["city_id", "node_id", "node_epoch"],
        true,
    ),
    (
        "authorization_cross_city_node_key",
        "idx_accnk_revoked",
        &["revoked", "node_key_id"],
        false,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "PRIMARY",
        &["reservation_id"],
        true,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "uk_accvr_replay_key",
        &[
            "city_id",
            "node_id",
            "node_epoch",
            "nonce",
            "evidence_digest",
        ],
        true,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "idx_accvr_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "PRIMARY",
        &["receipt_id"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "uk_acccr_node",
        &["operation_id", "city_id", "node_id"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "uk_acccr_nonce",
        &["operation_id", "nonce"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "idx_acccr_operation_city",
        &["operation_id", "city_id", "decision"],
        false,
    ),
    (
        "authorization_cross_city_operation_activation",
        "PRIMARY",
        &["operation_id"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "PRIMARY",
        &["scope_id"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "uk_accas_city_scope",
        &["city_id", "scope_digest"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "idx_accas_scope",
        &["scope_digest", "authoritative"],
        false,
    ),
];

const CROSS_CITY_RUNTIME_PROOF_COLUMNS: &[SchemaColumnContract] = &[
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "node_key_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_node_key",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_node_key",
        "node_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "node_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "public_key",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "revoked",
        "TINYINT(1)",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "registered_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_node_key",
        "revoked_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_node_key",
        "revoked_reason",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote_reservation",
        "reservation_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote_reservation",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote_reservation",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote_reservation",
        "node_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote_reservation",
        "node_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote_reservation",
        "nonce",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote_reservation",
        "evidence_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote_reservation",
        "reserved_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "receipt_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "node_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "node_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "decision",
        "VARCHAR(16)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "proposal_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "evidence_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "target_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "coordinator_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "nonce",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_commit_receipt",
        "signature",
        "VARCHAR(4096)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_commit_receipt",
        "observed_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_text_column(
        "authorization_cross_city_operation_activation",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "agreement_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "commit_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "scope_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "target_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "coordinator_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation_activation",
        "minted_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_authority_scope",
        "scope_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_authority_scope",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_authority_scope",
        "scope_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_authority_scope",
        "authoritative",
        "TINYINT(1)",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_authority_scope",
        "registered_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
];

const ASYNC_OPERATION_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    ("async_operation", "PRIMARY", &["task_id"], true),
    (
        "async_operation",
        "idx_async_operation_owner_status",
        &["requester_user_id", "status", "updated_at"],
        false,
    ),
    (
        "async_operation",
        "idx_async_operation_anchor",
        &["authorization_target_card_id", "task_id"],
        false,
    ),
    (
        "async_operation_item",
        "PRIMARY",
        &["task_id", "card_id"],
        true,
    ),
    (
        "async_operation_item",
        "uk_async_operation_item_operation",
        &["operation_id"],
        true,
    ),
    (
        "async_operation_item",
        "idx_async_operation_item_status",
        &["task_id", "status", "card_id"],
        false,
    ),
];

const LOCAL_SCOPE_SEQUENCE_COLUMN_CONTRACT: SchemaColumnContract =
    incremental_scalar_column("al_message_outbox", "scope_sequence", "BIGINT", false, None);

const LOCAL_SCOPE_COUNTER_COLUMNS: &[SchemaColumnContract] = &[
    incremental_text_column(
        "al_message_scope_counter",
        "scope_key",
        "VARCHAR(400)",
        true,
        None,
    ),
    incremental_scalar_column(
        "al_message_scope_counter",
        "last_sequence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "al_message_scope_counter",
        "updated_at",
        "DATETIME(6)",
        true,
        Some("CURRENT_TIMESTAMP(6)"),
    ),
];

const LOCAL_SCOPE_COUNTER_INDEXES: &[(&str, &str, &[&str], bool)] =
    &[("al_message_scope_counter", "PRIMARY", &["scope_key"], true)];

const REVIEW_SCHEMA_REPAIR_INDEXES: &[(&str, &str, &[&str], bool)] = &[
    (
        "al_message_outbox",
        "idx_al_message_scope_order",
        &["queue_name", "ordering_key", "scope_sequence"],
        false,
    ),
    ("al_message_scope_counter", "PRIMARY", &["scope_key"], true),
    ("org_scope_operation", "PRIMARY", &["operation_id"], true),
    // Existing indexes are reasserted here because 20261003000003 may repair a
    // same-name missing index after its creator has already been recorded.
    (
        "authorization_cross_city_node_key",
        "PRIMARY",
        &["node_key_id"],
        true,
    ),
    (
        "authorization_cross_city_node_key",
        "uk_accnk_identity",
        &["city_id", "node_id", "node_epoch"],
        true,
    ),
    (
        "authorization_cross_city_node_key",
        "idx_accnk_revoked",
        &["revoked", "node_key_id"],
        false,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "PRIMARY",
        &["reservation_id"],
        true,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "uk_accvr_replay_key",
        &[
            "city_id",
            "node_id",
            "node_epoch",
            "nonce",
            "evidence_digest",
        ],
        true,
    ),
    (
        "authorization_cross_city_vote_reservation",
        "idx_accvr_operation",
        &["operation_id"],
        false,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "PRIMARY",
        &["receipt_id"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "uk_acccr_node",
        &["operation_id", "city_id", "node_id"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "uk_acccr_nonce",
        &["operation_id", "nonce"],
        true,
    ),
    (
        "authorization_cross_city_commit_receipt",
        "idx_acccr_operation_city",
        &["operation_id", "city_id", "decision"],
        false,
    ),
    (
        "authorization_cross_city_operation_activation",
        "PRIMARY",
        &["operation_id"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "PRIMARY",
        &["scope_id"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "uk_accas_city_scope",
        &["city_id", "scope_digest"],
        true,
    ),
    (
        "authorization_cross_city_authority_scope",
        "idx_accas_scope",
        &["scope_digest", "authoritative"],
        false,
    ),
];

const CROSS_CITY_SCHEMA_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    // authorization_cross_city_operation
    incremental_text_column(
        "authorization_cross_city_operation",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "scope_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "request_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "mutation_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "base_frontier_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "base_source_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "base_revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "target_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "target_revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "proposal_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_operation",
        "compiler_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_operation",
        "policy_version",
        "VARCHAR(64)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_operation",
        "home_city",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "coordinator_epoch",
        "BIGINT",
        true,
        Some("1"),
    ),
    incremental_text_column(
        "authorization_cross_city_operation",
        "state",
        "VARCHAR(32)",
        true,
        Some("PROPOSED"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "agreement_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "expires_at",
        "DATETIME",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_operation",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_operation",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    // authorization_cross_city_vote
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "vote_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "node_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "node_epoch",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "decision",
        "VARCHAR(16)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "proposal_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "frontier_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "mutation_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "evidence_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "nonce",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_vote",
        "signature",
        "VARCHAR(4096)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "expires_at",
        "DATETIME",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_vote",
        "observed_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    // authorization_cross_city_city_state
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "state_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_city_state",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_city_state",
        "city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_city_state",
        "phase",
        "VARCHAR(32)",
        true,
        Some("PROPOSED"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "local_base_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "commit_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "pointer_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "certificate_digest",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_city_state",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_city_state",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_city_state",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    // authorization_cross_city_gate
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "gate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "tenant_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_gate",
        "aggregate_type",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "aggregate_id",
        "BIGINT",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_gate",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "certificate_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "target_generation",
        "BIGINT",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "revoke_fence",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_cross_city_gate",
        "state",
        "VARCHAR(32)",
        true,
        Some("BLOCKED"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "content_hash",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_gate",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    // authorization_cross_city_outbox
    incremental_text_column(
        "authorization_cross_city_outbox",
        "message_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "source_city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "destination_city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "phase",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "payload_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "payload",
        "MEDIUMBLOB",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "attempts",
        "INT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "next_attempt_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_outbox",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "created_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_outbox",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    // authorization_cross_city_inbox
    incremental_text_column(
        "authorization_cross_city_inbox",
        "message_id",
        "VARCHAR(128)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "operation_id",
        "CHAR(36)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "source_city_id",
        "VARCHAR(191)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "phase",
        "VARCHAR(32)",
        true,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "payload_digest",
        "BINARY(32)",
        true,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "status",
        "VARCHAR(32)",
        true,
        Some("PENDING"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "attempts",
        "INT",
        true,
        Some("0"),
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "lease_owner",
        "VARCHAR(128)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "lease_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "lease_expires_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "received_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "processed_at",
        "DATETIME",
        false,
        None,
    ),
    incremental_text_column(
        "authorization_cross_city_inbox",
        "last_error",
        "VARCHAR(512)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_cross_city_inbox",
        "updated_at",
        "DATETIME",
        true,
        Some("CURRENT_TIMESTAMP"),
    ),
];

const PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS: &[SchemaColumnContract] = &[
    incremental_scalar_column(
        "authorization_delta_event",
        "execution_attempts",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "execution_failures",
        "BIGINT",
        true,
        Some("0"),
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "execution_episode_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "failure_recorded_token_hash",
        "BINARY(32)",
        false,
        None,
    ),
    incremental_scalar_column(
        "authorization_delta_event",
        "execution_accounting_version",
        "INT",
        true,
        Some("1"),
    ),
];

fn matching_parenthesis(value: &str, open: usize) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut depth = 0_u32;
    let mut index = open;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(delimiter) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == delimiter {
                if bytes.get(index + 1) == Some(&delimiter) {
                    index += 2;
                    continue;
                }
                quote = None;
            }
            index += 1;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            quote = Some(byte);
        } else if byte == b'(' {
            depth += 1;
        } else if byte == b')' {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

async fn schema_table_exists(pool: &MySqlPool, table: &str) -> Result<bool, MigrationError> {
    let count = metadata_count(
        sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_EXISTS_SQL)
            .bind(table)
            .fetch_one(pool)
            .await
            .map_err(|e| MigrationError::Failed(format!("inspect schema table {table}: {e}")))?,
        "inspect schema table preflight",
    )?;
    Ok(count == 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustgraphRuntimeSchemaState {
    Missing,
    Partial,
    Baseline { status_index_present: bool },
    BaselineReady,
    Source,
    Unsupported,
}

async fn inspect_trustgraph_runtime_schema(
    pool: &MySqlPool,
) -> Result<TrustgraphRuntimeSchemaState, MigrationError> {
    let mut present = 0_u8;
    for table in TRUSTGRAPH_RUNTIME_TABLES {
        let count = metadata_count(
            sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_EXISTS_SQL)
                .bind(table.table)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!(
                        "inspect TrustGraph runtime table {}: {e}",
                        table.table
                    ))
                })?,
            "inspect TrustGraph runtime table",
        )?;
        if count > 1 {
            return Err(MigrationError::Failed(format!(
                "TrustGraph runtime table {} has ambiguous metadata",
                table.table
            )));
        }
        present += count as u8;
    }
    if present == 0 {
        return Ok(TrustgraphRuntimeSchemaState::Missing);
    }
    if present != TRUSTGRAPH_RUNTIME_TABLES.len() as u8 {
        return Ok(TrustgraphRuntimeSchemaState::Partial);
    }

    for table in TRUSTGRAPH_RUNTIME_TABLES {
        validate_table_contract(
            pool,
            table.table,
            table.charset,
            table.collation,
            Some("InnoDB"),
        )
        .await?;
    }

    let baseline_columns = schema_columns_match(pool, TRUSTGRAPH_BASELINE_COLUMN_CONTRACT).await?;
    let source_columns = schema_columns_match(pool, TRUSTGRAPH_SOURCE_COLUMN_CONTRACT).await?;
    let baseline_indexes = schema_indexes_match(pool, TRUSTGRAPH_BASELINE_INDEXES).await?;
    let baseline_ready_indexes =
        schema_indexes_match(pool, TRUSTGRAPH_BASELINE_READY_INDEXES).await?;
    let source_indexes = schema_indexes_match(pool, TRUSTGRAPH_SOURCE_INDEXES).await?;
    let no_foreign_keys = schema_foreign_keys_match(pool, "sod_violation", &[]).await?;
    let source_foreign_keys =
        schema_foreign_keys_match(pool, "sod_violation", TRUSTGRAPH_SOURCE_FOREIGN_KEYS).await?;
    let other_tables_have_no_foreign_keys = schema_foreign_keys_match(pool, "sod_policy", &[])
        .await?
        && schema_foreign_keys_match(pool, "identity_global_admin", &[]).await?;

    if baseline_columns && no_foreign_keys && other_tables_have_no_foreign_keys && baseline_indexes
    {
        return Ok(TrustgraphRuntimeSchemaState::Baseline {
            status_index_present: false,
        });
    }
    if baseline_columns
        && no_foreign_keys
        && other_tables_have_no_foreign_keys
        && baseline_ready_indexes
    {
        return Ok(TrustgraphRuntimeSchemaState::BaselineReady);
    }
    if source_columns && source_indexes && source_foreign_keys && other_tables_have_no_foreign_keys
    {
        return Ok(TrustgraphRuntimeSchemaState::Source);
    }
    Ok(TrustgraphRuntimeSchemaState::Unsupported)
}

async fn ensure_trustgraph_runtime_baseline_ready(pool: &MySqlPool) -> Result<(), MigrationError> {
    if inspect_trustgraph_runtime_schema(pool).await? != TrustgraphRuntimeSchemaState::BaselineReady
    {
        return Err(MigrationError::Failed(
            "full_schema_v4 TrustGraph baseline repair did not produce the exact supported ready contract".into(),
        ));
    }
    let null_rows = metadata_count(
        sqlx::query_scalar::<_, Vec<u8>>(TRUSTGRAPH_BASELINE_RUNTIME_NULLS_SQL)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                MigrationError::Failed(format!(
                    "inspect TrustGraph baseline runtime nullability: {e}"
                ))
            })?,
        "inspect TrustGraph baseline runtime nullability",
    )?;
    if null_rows != 0 {
        return Err(MigrationError::Failed(format!(
            "full_schema_v4 TrustGraph baseline contains {null_rows} NULL value(s) in fields required by Rust runtime decoding; repair the data explicitly before rerunning"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HistoricalColumnMetadata {
    column_type: String,
    nullable: String,
    default: Option<String>,
    charset: Option<String>,
    collation: Option<String>,
    after: String,
    position_deferred: bool,
    position_matches: bool,
}

// Tuple order is the SELECT projection order in
// HISTORICAL_COLUMN_METADATA_SQL: name, type, nullability, default,
// character set, collation, ordinal position. Keep numeric metadata as bytes;
// MySQL 5.7/8 may report different signedness for information_schema fields.
type HistoricalColumnMetadataRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Vec<u8>,
);

type HistoricalColumnPositionRow = (Option<Vec<u8>>, Option<Vec<u8>>, Vec<u8>, Option<Vec<u8>>);

impl HistoricalColumnMetadata {
    fn action(&self, expected: &HistoricalColumnSpec) -> HistoricalColumnAction {
        let type_matches = normalize_column_definition(&self.column_type)
            == normalize_column_definition(expected.column_type);
        let nullable_matches =
            self.nullable
                .eq_ignore_ascii_case(if expected.not_null { "NO" } else { "YES" });
        let default_matches = column_default_matches(self.default.as_deref(), expected.default);
        let character_metadata_matches = validate_character_metadata(
            &self.column_type,
            self.charset.as_deref(),
            self.collation.as_deref(),
            expected,
        );
        if !type_matches || !nullable_matches || !default_matches || !character_metadata_matches {
            HistoricalColumnAction::Fail
        } else if self.position_deferred {
            HistoricalColumnAction::Deferred
        } else if !self.position_matches || !self.after.eq_ignore_ascii_case(expected.after) {
            HistoricalColumnAction::Fail
        } else {
            HistoricalColumnAction::Skip
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoricalColumnAction {
    Add,
    Skip,
    Deferred,
    Fail,
}

fn historical_column_action(
    metadata: Option<&HistoricalColumnMetadata>,
    expected: &HistoricalColumnSpec,
) -> HistoricalColumnAction {
    metadata.map_or(HistoricalColumnAction::Add, |metadata| {
        metadata.action(expected)
    })
}

fn is_character_type(column_type: &str) -> bool {
    let type_name = column_type
        .split(['(', ' ', '\t'])
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(
        type_name.as_str(),
        "CHAR" | "VARCHAR" | "TINYTEXT" | "TEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET"
    )
}

fn metadata_name_is_present(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

fn validate_character_metadata(
    column_type: &str,
    charset: Option<&str>,
    collation: Option<&str>,
    expected: &HistoricalColumnSpec,
) -> bool {
    if is_character_type(column_type) {
        charset == expected.charset && collation == expected.collation
    } else {
        !metadata_name_is_present(charset) && !metadata_name_is_present(collation)
    }
}

fn normalize_column_definition(definition: &str) -> String {
    definition
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase()
}

fn metadata_text(
    field: &str,
    value: &[u8],
    table: &str,
    column: &str,
) -> Result<String, MigrationError> {
    String::from_utf8(value.to_vec()).map_err(|_| {
        MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: failed to decode {field} metadata"
        ))
    })
}

fn metadata_optional_name(
    field: &str,
    value: Option<&[u8]>,
    table: &str,
    column: &str,
) -> Result<Option<String>, MigrationError> {
    value
        .map(|value| metadata_text(field, value, table, column))
        .transpose()
        .map(|value| value.filter(|value| !value.is_empty()))
}

fn metadata_u64(
    field: &str,
    value: &[u8],
    table: &str,
    column: &str,
) -> Result<u64, MigrationError> {
    let text = metadata_text(field, value, table, column)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: invalid {field} numeric metadata"
        )));
    }
    text.parse::<u64>().map_err(|_| {
        MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: {field} numeric metadata overflows u64"
        ))
    })
}

fn metadata_count(value: Vec<u8>, context: &str) -> Result<u64, MigrationError> {
    let text = String::from_utf8(value).map_err(|_| {
        MigrationError::Failed(format!("{context}: failed to decode numeric metadata"))
    })?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MigrationError::Failed(format!(
            "{context}: invalid numeric metadata"
        )));
    }
    text.parse::<u64>()
        .map_err(|_| MigrationError::Failed(format!("{context}: numeric metadata overflows u64")))
}

fn metadata_optional_u64(
    value: Option<Vec<u8>>,
    context: &str,
) -> Result<Option<u64>, MigrationError> {
    value
        .map(|value| metadata_count(value, context))
        .transpose()
}

async fn inspect_historical_column(
    pool: &MySqlPool,
    expected: &HistoricalColumnSpec,
) -> Result<Option<HistoricalColumnMetadata>, MigrationError> {
    let table = expected.table;
    let column = expected.name;
    let row: Option<HistoricalColumnMetadataRow> = sqlx::query_as(HISTORICAL_COLUMN_METADATA_SQL)
        .bind(table)
        .bind(column)
        .fetch_optional(pool)
        .await
        .map_err(|e| {
            MigrationError::Failed(format!("inspect historical column {table}.{column}: {e}"))
        })?;

    let Some((name, column_type, nullable, default, charset, collation, ordinal_position)) = row
    else {
        return Ok(None);
    };
    let ordinal_position = metadata_u64("ORDINAL_POSITION", &ordinal_position, table, column)?;
    let name = metadata_text("COLUMN_NAME", &name, table, column)?;
    let column_type = metadata_text("COLUMN_TYPE", &column_type, table, column)?;
    let nullable = metadata_text("IS_NULLABLE", &nullable, table, column)?;
    if !nullable.eq_ignore_ascii_case("YES") && !nullable.eq_ignore_ascii_case("NO") {
        return Err(MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: unknown IS_NULLABLE metadata"
        )));
    }
    let default = default
        .as_deref()
        .map(|value| metadata_text("COLUMN_DEFAULT", value, table, column))
        .transpose()?;
    let charset = metadata_optional_name("CHARACTER_SET_NAME", charset.as_deref(), table, column)?;
    let collation = metadata_optional_name("COLLATION_NAME", collation.as_deref(), table, column)?;

    if name != column {
        return Err(MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: metadata name mismatch"
        )));
    }
    if !validate_character_metadata(
        &column_type,
        charset.as_deref(),
        collation.as_deref(),
        expected,
    ) {
        return Err(MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: character metadata is unknown or incompatible"
        )));
    }

    let previous_row: Option<HistoricalColumnPositionRow> =
        sqlx::query_as(HISTORICAL_COLUMN_POSITION_SQL)
            .bind(expected.after)
            .bind(table)
            .bind(column)
            .fetch_optional(pool)
            .await
            .map_err(|e| {
                MigrationError::Failed(format!(
                    "inspect historical column position {table}.{column}: {e}"
                ))
            })?;
    let (previous_name, previous_position, current_position, expected_position) =
        previous_row.ok_or_else(|| {
            MigrationError::Failed(format!(
                "inspect historical column position {table}.{column}: metadata is missing or incompatible"
            ))
        })?;
    let previous_name = previous_name
        .as_deref()
        .map(|value| metadata_text("COLUMN_NAME", value, table, column))
        .transpose()?
        .unwrap_or_default();
    let previous_position = metadata_optional_u64(
        previous_position,
        &format!("inspect historical column {table}.{column}: previous ORDINAL_POSITION"),
    )?;
    let expected_position = metadata_optional_u64(
        expected_position,
        &format!("inspect historical column {table}.{column}: expected ORDINAL_POSITION"),
    )?;
    let current_position =
        metadata_u64("current ORDINAL_POSITION", &current_position, table, column)?;
    if current_position == 0 {
        return Err(MigrationError::Failed(format!(
            "inspect historical column position {table}.{column}: current position is zero"
        )));
    }

    // Position mismatches are returned as metadata and classified by the exact
    // contract matcher. This allows the explicitly supported baseline shape to
    // be checked without weakening drift rejection.
    let position_deferred = expected_position.is_none();
    let position_matches = position_deferred
        || (previous_position.is_some()
            && previous_position.and_then(|position| position.checked_add(1))
                == Some(current_position)
            && previous_name.eq_ignore_ascii_case(expected.after));

    if ordinal_position != current_position {
        return Err(MigrationError::Failed(format!(
            "inspect historical column {table}.{column}: ordinal position metadata is inconsistent"
        )));
    }

    Ok(Some(HistoricalColumnMetadata {
        column_type,
        nullable,
        default,
        charset,
        collation,
        after: previous_name,
        position_deferred,
        position_matches,
    }))
}

async fn recorded_successful_versions(pool: &MySqlPool) -> Result<HashSet<i64>, MigrationError> {
    let versions: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM _sqlx_migrations WHERE success = 1 ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| MigrationError::Failed(format!("inspect successful migration versions: {e}")))?;
    Ok(versions.into_iter().collect())
}

fn identity_fence_column_contracts() -> Vec<SchemaColumnContract> {
    IDENTITY_CREDENTIAL_FENCE_COLUMNS
        .iter()
        .map(|column| SchemaColumnContract {
            table: column.table,
            name: column.name,
            column_type: column.column_type,
            not_null: column.not_null,
            default: column.default,
            charset: column.charset,
            collation: column.collation,
        })
        .collect()
}

async fn validate_review_table_engine(pool: &MySqlPool, table: &str) -> Result<(), MigrationError> {
    let count = metadata_count(
        sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_ENGINE_CONTRACT_SQL)
            .bind(table)
            .bind("InnoDB")
            .fetch_one(pool)
            .await
            .map_err(|error| MigrationError::Failed(format!("inspect {table} engine: {error}")))?,
        "inspect review table engine",
    )?;
    if count != 1 {
        return Err(MigrationError::Failed(format!(
            "missing or non-InnoDB review table {table}; explicit migration/recovery required"
        )));
    }
    Ok(())
}

async fn validate_review_runtime_schema(pool: &MySqlPool) -> Result<(), MigrationError> {
    for table in [
        "user_local_credential",
        "auth_device_session",
        "user_mfa",
        "mfa_attempt_log",
        "al_message_outbox",
        "al_message_scope_counter",
    ]
    .into_iter()
    .chain(ASYNC_OPERATION_TABLES.iter().copied())
    {
        validate_review_table_engine(pool, table).await?;
    }
    validate_schema_columns(pool, &identity_fence_column_contracts()).await?;
    validate_indexes(pool, IDENTITY_CREDENTIAL_FENCE_INDEXES).await?;
    crate::session_state_repository::validate_identity_credential_fence_schema(pool)
        .await
        .map_err(MigrationError::Failed)?;
    validate_schema_column_exact(pool, &LOCAL_SCOPE_SEQUENCE_COLUMN_CONTRACT).await?;
    validate_schema_columns(pool, LOCAL_SCOPE_COUNTER_COLUMNS).await?;
    validate_indexes(pool, LOCAL_SCOPE_COUNTER_INDEXES).await?;
    validate_indexes(pool, &REVIEW_SCHEMA_REPAIR_INDEXES[..1]).await?;
    validate_schema_columns(pool, ASYNC_OPERATION_COLUMNS).await?;
    validate_indexes(pool, ASYNC_OPERATION_INDEXES).await?;
    let invalid: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM user_local_credential WHERE credential_version <= 0 LIMIT 1")
            .fetch_optional(pool)
            .await
            .map_err(|error| {
                MigrationError::Failed(format!("inspect credential revision domain: {error}"))
            })?;
    if invalid.is_some() {
        return Err(MigrationError::Failed(
            "invalid credential revision requires explicit recovery".into(),
        ));
    }
    Ok(())
}

pub async fn validate_schema_contract(pool: &MySqlPool) -> Result<(), MigrationError> {
    match inspect_monitor_schema_state(pool).await? {
        MonitorSchemaState::Missing => {
            return Err(MigrationError::Failed("monitor schema is missing".into()));
        }
        MonitorSchemaState::Partial => {
            return Err(MigrationError::Failed(
                "monitor schema is partially present; refusing to accept an incomplete creator-only schema"
                    .into(),
            ));
        }
        MonitorSchemaState::Complete => validate_monitor_schema_contract(pool).await?,
    }
    validate_contract(pool, REQUIRED_SCHEMA_COLUMNS).await?;
    validate_schema_column_exact(pool, &AUDIT_QUARANTINE_REPLAY_LEASE_GENERATION_CONTRACT).await?;
    for expected in RULE_SET_PROJECTION_EVENT_KEY_COLUMN_CONTRACTS {
        validate_schema_column_exact(pool, expected).await?;
    }
    validate_decommissionable_snapshot_column_contracts(pool).await?;
    // rule_set_snapshot_manifest is decommissionable via 20260827000002: its
    // exact column/index contracts only apply while the table is still present
    // (same conditional pre-drop enforcement as the two legacy snapshot tables).
    if schema_table_exists(pool, "rule_set_snapshot_manifest").await? {
        validate_schema_columns(pool, RULE_SET_SNAPSHOT_MANIFEST_COLUMN_CONTRACTS).await?;
        validate_indexes(pool, RULE_SET_SNAPSHOT_MANIFEST_INDEXES).await?;
    }
    validate_incremental_projection_archive_schema_contract(pool).await?;
    validate_manifest_v3_runtime(pool).await?;
    // Cross-city schema is optional and default-off. Its enabled-only runtime
    // admission validates creator and proof tables in
    // `validate_cross_city_runtime_schema`; ordinary service startup never probes it.
    // auth_internal_request_guard 是 Redis-free 网关/Identity 重放与幂等路径的
    // durable 互斥表（迁移 20261001000001）：缺表/缺列/唯一键漂移必须在启动期
    // fail-early，由 session_state_repository 的契约检查统一裁决。
    crate::session_state_repository::validate_auth_internal_request_guard_schema(pool)
        .await
        .map_err(MigrationError::Failed)?;
    validate_review_runtime_schema(pool).await?;
    crate::validate_projection_owned_schema(pool)
        .await
        .map_err(|error| MigrationError::Failed(error.to_string()))?;
    validate_indexes(pool, REQUIRED_SCHEMA_INDEXES).await?;
    // Archive tables validate over the RESOLVED index contract: post-creator
    // additions (10.D-2 claim-gate support index) are required once recorded
    // and tolerated while their migration is still pending.
    for table in INCREMENTAL_PROJECTION_ARCHIVE_TABLES {
        validate_indexes(
            pool,
            &incremental_projection_resolved_index_contract(pool, table).await?,
        )
        .await?;
    }
    Ok(())
}

/// The legacy snapshot tables and rule_set_snapshot_manifest are
/// decommissionable via 20260827000002. After that migration has dropped them
/// their exact column contracts no longer apply; while a table is still present
/// it keeps its exact historical contract, so a drifted or partially repaired
/// legacy table still fails closed instead of being waved through as "optional".
async fn validate_decommissionable_snapshot_column_contracts(
    pool: &MySqlPool,
) -> Result<(), MigrationError> {
    if schema_table_exists(pool, RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT.table).await? {
        validate_schema_column_exact(pool, &RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT)
            .await?;
    }
    for expected in SNAPSHOT_VALIDITY_COLUMN_CONTRACTS {
        if schema_table_exists(pool, expected.table).await? {
            validate_schema_column_exact(pool, expected).await?;
        }
    }
    Ok(())
}

async fn schema_index_exists(
    pool: &MySqlPool,
    table: &str,
    index: &str,
) -> Result<bool, MigrationError> {
    for candidate in schema_index_candidates(table, index) {
        let (index_count, _, _): (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>) =
            sqlx::query_as(SCHEMA_INDEX_STATS_SQL)
                .bind(table)
                .bind(&candidate)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!(
                        "inspect schema index {table}.{index} before cutover backfill: {e}"
                    ))
                })?;
        if metadata_count(index_count, "inspect schema index existence")? != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn validate_table_contract(
    pool: &MySqlPool,
    table: &str,
    charset: &str,
    collation: &str,
    engine: Option<&str>,
) -> Result<(), MigrationError> {
    let table_count = metadata_count(
        sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_CONTRACT_SQL)
            .bind(table)
            .bind(charset)
            .bind(collation)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                MigrationError::Failed(format!("inspect schema table contract {table}: {e}"))
            })?,
        "inspect schema table contract",
    )?;
    if table_count != 1 {
        return Err(MigrationError::Failed(format!(
            "schema contract has missing or incompatible table {table}"
        )));
    }
    if let Some(engine) = engine {
        let engine_count = metadata_count(
            sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_ENGINE_CONTRACT_SQL)
                .bind(table)
                .bind(engine)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!("inspect schema table engine {table}: {e}"))
                })?,
            "inspect schema table engine",
        )?;
        if engine_count != 1 {
            return Err(MigrationError::Failed(format!(
                "schema contract has incompatible engine for {table}; expected {engine}"
            )));
        }
    }
    Ok(())
}

async fn schema_columns_match(
    pool: &MySqlPool,
    expected: &[SchemaColumnContract],
) -> Result<bool, MigrationError> {
    // Fetch definitions and ordinals in the same statement, so a column is
    // never paired with a position read at a different point in time.
    const COLUMNS: &str = "SELECT CAST(COLUMN_NAME AS BINARY), CAST(COLUMN_TYPE AS BINARY), \
        CAST(IS_NULLABLE AS BINARY), CAST(COLUMN_DEFAULT AS BINARY), \
        CAST(CHARACTER_SET_NAME AS BINARY), CAST(COLLATION_NAME AS BINARY), \
        CAST(ORDINAL_POSITION AS BINARY) FROM information_schema.COLUMNS \
        WHERE CAST(TABLE_SCHEMA AS BINARY) = CAST(DATABASE() AS BINARY) \
          AND CAST(TABLE_NAME AS BINARY) = CAST(? AS BINARY) ORDER BY ORDINAL_POSITION";
    let tables: HashSet<_> = expected.iter().map(|column| column.table).collect();
    for table in tables {
        let rows = sqlx::query_as(COLUMNS)
            .bind(table)
            .fetch_all(pool)
            .await
            .map_err(|e| MigrationError::Failed(format!("inspect schema columns {table}: {e}")))?;
        if !ordered_columns_match(table, rows, expected)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn ordered_columns_match(
    table: &str,
    rows: Vec<HistoricalColumnMetadataRow>,
    expected: &[SchemaColumnContract],
) -> Result<bool, MigrationError> {
    let mut columns = expected.iter().filter(|column| column.table == table);
    for (position, (name, ty, nullable, default, charset, collation, ordinal)) in
        rows.into_iter().enumerate()
    {
        let Some(column) = columns.next() else {
            return Ok(false);
        };
        let name = metadata_text("COLUMN_NAME", &name, table, column.name)?;
        if metadata_u64("ORDINAL_POSITION", &ordinal, table, &name)? != position as u64 + 1 {
            return Ok(false);
        }
        let default = default
            .as_deref()
            .map(|value| metadata_text("COLUMN_DEFAULT", value, table, column.name))
            .transpose()?;
        if !schema_column_contract_matches(
            &name,
            &metadata_text("COLUMN_TYPE", &ty, table, column.name)?,
            &metadata_text("IS_NULLABLE", &nullable, table, column.name)?,
            default.as_deref(),
            metadata_optional_name("CHARACTER_SET_NAME", charset.as_deref(), table, column.name)?
                .as_deref(),
            metadata_optional_name("COLLATION_NAME", collation.as_deref(), table, column.name)?
                .as_deref(),
            column,
        ) {
            return Ok(false);
        }
    }
    Ok(columns.next().is_none())
}

async fn schema_indexes_match(
    pool: &MySqlPool,
    expected: &[(&str, &str, &[&str], bool)],
) -> Result<bool, MigrationError> {
    let mut tables = HashSet::new();
    for (table, _, _, _) in expected {
        tables.insert(*table);
    }
    for table in tables {
        let rows: Vec<SchemaIndexMetadataRow> = sqlx::query_as(SCHEMA_INDEX_METADATA_SQL)
            .bind(table)
            .fetch_all(pool)
            .await
            .map_err(|e| {
                MigrationError::Failed(format!("inspect TrustGraph indexes {table}: {e}"))
            })?;
        let actual: Vec<(String, bool, u64, String)> = rows
            .into_iter()
            .map(|(name, non_unique, position, column, sub_part, expression)| {
                let non_unique = match metadata_count(non_unique, "TrustGraph index uniqueness")? {
                    0 => false,
                    1 => true,
                    _ => return Err(MigrationError::Failed(format!(
                        "invalid NON_UNIQUE for table {table}"
                    ))),
                };
                if sub_part.is_some() || expression.is_some() {
                    return Err(MigrationError::Failed(format!(
                        "inspect TrustGraph index {table}: prefix or expression key parts are unsupported"
                    )));
                }
                Ok((
                    metadata_text("INDEX_NAME", &name, table, "<index>")?,
                    non_unique,
                    metadata_count(position, "TrustGraph index position")?,
                    column
                        .as_deref()
                        .map(|column| metadata_text("COLUMN_NAME", column, table, "<index>"))
                        .transpose()?
                        .ok_or_else(|| MigrationError::Failed(format!(
                            "inspect TrustGraph index {table}: expression key part has no column"
                        )))?,
                ))
            })
            .collect::<Result<_, MigrationError>>()?;
        if !schema_index_rows_match(table, actual, expected) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn schema_index_rows_match(
    table: &str,
    mut actual: Vec<(String, bool, u64, String)>,
    expected: &[(&str, &str, &[&str], bool)],
) -> bool {
    actual.sort();
    let mut expected_rows = Vec::new();
    for (_, index, columns, unique) in expected.iter().filter(|(owner, _, _, _)| *owner == table) {
        for (position, column) in columns.iter().enumerate() {
            expected_rows.push((
                (*index).to_owned(),
                !*unique,
                position as u64 + 1,
                (*column).to_owned(),
            ));
        }
    }
    expected_rows.sort();
    actual == expected_rows
}

async fn schema_foreign_keys_match(
    pool: &MySqlPool,
    table: &str,
    expected: &[(&str, &str, &str, &str, &str, &str)],
) -> Result<bool, MigrationError> {
    let rows: Vec<SchemaForeignKeyMetadataRow> = sqlx::query_as(SCHEMA_FOREIGN_KEY_LIST_SQL)
        .bind(table)
        .fetch_all(pool)
        .await
        .map_err(|e| {
            MigrationError::Failed(format!("inspect TrustGraph foreign keys {table}: {e}"))
        })?;
    let actual: Vec<(String, String, String, String, String)> = rows
        .into_iter()
        .map(
            |(name, column, referenced_table, referenced_column, delete_rule)| {
                Ok((
                    metadata_text("CONSTRAINT_NAME", &name, table, "<foreign-key>")?,
                    metadata_text("COLUMN_NAME", &column, table, "<foreign-key>")?,
                    metadata_text(
                        "REFERENCED_TABLE_NAME",
                        &referenced_table,
                        table,
                        "<foreign-key>",
                    )?,
                    metadata_text(
                        "REFERENCED_COLUMN_NAME",
                        &referenced_column,
                        table,
                        "<foreign-key>",
                    )?,
                    metadata_text("DELETE_RULE", &delete_rule, table, "<foreign-key>")?,
                ))
            },
        )
        .collect::<Result<_, MigrationError>>()?;
    let expected = expected
        .iter()
        .map(
            |(_, constraint, column, referenced_table, referenced_column, delete_rule)| {
                (
                    (*constraint).to_owned(),
                    (*column).to_owned(),
                    (*referenced_table).to_owned(),
                    (*referenced_column).to_owned(),
                    (*delete_rule).to_owned(),
                )
            },
        )
        .collect::<Vec<_>>();
    Ok(actual == expected)
}

type SchemaColumnMetadataRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
type SchemaColumnOrderRow = (Vec<u8>, Vec<u8>);
type SchemaIndexMetadataRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
type SchemaForeignKeyMetadataRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn normalize_column_default(value: &str) -> String {
    let mut normalized = normalize_column_definition(value);
    loop {
        let wraps_whole_value = normalized.starts_with('(')
            && normalized.ends_with(')')
            && matching_parenthesis(&normalized, 0) == Some(normalized.len() - 1);
        if !wraps_whole_value {
            return normalized;
        }
        normalized = normalized[1..normalized.len() - 1].trim().to_owned();
    }
}

fn column_default_matches(actual: Option<&str>, expected: Option<&str>) -> bool {
    match (actual, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            normalize_column_default(actual) == normalize_column_default(expected)
        }
        _ => false,
    }
}

fn schema_column_contract_matches(
    name: &str,
    column_type: &str,
    nullable: &str,
    default: Option<&str>,
    charset: Option<&str>,
    collation: Option<&str>,
    expected: &SchemaColumnContract,
) -> bool {
    name == expected.name
        && normalize_column_definition(column_type)
            == normalize_column_definition(expected.column_type)
        && nullable.eq_ignore_ascii_case(if expected.not_null { "NO" } else { "YES" })
        && column_default_matches(default, expected.default)
        && if is_character_type(column_type) {
            charset == expected.charset && collation == expected.collation
        } else {
            !metadata_name_is_present(charset) && !metadata_name_is_present(collation)
        }
}

async fn validate_schema_column_exact(
    pool: &MySqlPool,
    expected: &SchemaColumnContract,
) -> Result<(), MigrationError> {
    let metadata: Option<SchemaColumnMetadataRow> = sqlx::query_as(SCHEMA_COLUMN_METADATA_SQL)
        .bind(expected.table)
        .bind(expected.name)
        .fetch_optional(pool)
        .await
        .map_err(|e| {
            MigrationError::Failed(format!(
                "inspect strict schema column {}.{}: {e}",
                expected.table, expected.name
            ))
        })?;
    let Some((name, column_type, nullable, default, charset, collation)) = metadata else {
        return Err(MigrationError::Failed(format!(
            "strict schema contract is missing {}.{}; expected COLUMN_TYPE={}, IS_NULLABLE=NO, COLUMN_DEFAULT=0, CHARACTER_SET_NAME/COLLATION_NAME NULL or empty; refusing automatic ALTER/DROP",
            expected.table, expected.name, expected.column_type
        )));
    };

    let name = metadata_text("COLUMN_NAME", &name, expected.table, expected.name)?;
    let column_type = metadata_text("COLUMN_TYPE", &column_type, expected.table, expected.name)?;
    let nullable = metadata_text("IS_NULLABLE", &nullable, expected.table, expected.name)?;
    let default = default
        .as_deref()
        .map(|value| metadata_text("COLUMN_DEFAULT", value, expected.table, expected.name))
        .transpose()?;
    let charset = metadata_optional_name(
        "CHARACTER_SET_NAME",
        charset.as_deref(),
        expected.table,
        expected.name,
    )?;
    let collation = metadata_optional_name(
        "COLLATION_NAME",
        collation.as_deref(),
        expected.table,
        expected.name,
    )?;

    if !schema_column_contract_matches(
        &name,
        &column_type,
        &nullable,
        default.as_deref(),
        charset.as_deref(),
        collation.as_deref(),
        expected,
    ) {
        return Err(MigrationError::Failed(format!(
            "strict schema contract drift at {}.{}; expected COLUMN_TYPE={}, IS_NULLABLE=NO, COLUMN_DEFAULT=0, CHARACTER_SET_NAME/COLLATION_NAME NULL or empty, found COLUMN_TYPE={column_type:?}, IS_NULLABLE={nullable:?}, COLUMN_DEFAULT={default:?}, CHARACTER_SET_NAME={charset:?}, COLLATION_NAME={collation:?}; refusing automatic ALTER/DROP",
            expected.table, expected.name, expected.column_type
        )));
    }
    Ok(())
}

async fn validate_schema_columns(
    pool: &MySqlPool,
    required: &[SchemaColumnContract],
) -> Result<(), MigrationError> {
    for expected in required {
        let metadata: Option<SchemaColumnMetadataRow> = sqlx::query_as(SCHEMA_COLUMN_METADATA_SQL)
            .bind(expected.table)
            .bind(expected.name)
            .fetch_optional(pool)
            .await
            .map_err(|e| {
                MigrationError::Failed(format!(
                    "inspect schema column {}.{}: {e}",
                    expected.table, expected.name
                ))
            })?;
        let Some((name, column_type, nullable, default, charset, collation)) = metadata else {
            return Err(MigrationError::Failed(format!(
                "schema contract is missing required column {}.{}",
                expected.table, expected.name
            )));
        };
        let name = metadata_text("COLUMN_NAME", &name, expected.table, expected.name)?;
        let column_type =
            metadata_text("COLUMN_TYPE", &column_type, expected.table, expected.name)?;
        let nullable = metadata_text("IS_NULLABLE", &nullable, expected.table, expected.name)?;
        let default = default
            .as_deref()
            .map(|value| metadata_text("COLUMN_DEFAULT", value, expected.table, expected.name))
            .transpose()?;
        let charset = metadata_optional_name(
            "CHARACTER_SET_NAME",
            charset.as_deref(),
            expected.table,
            expected.name,
        )?;
        let collation = metadata_optional_name(
            "COLLATION_NAME",
            collation.as_deref(),
            expected.table,
            expected.name,
        )?;
        let metadata_matches = name == expected.name
            && normalize_column_definition(&column_type)
                == normalize_column_definition(expected.column_type)
            && nullable.eq_ignore_ascii_case(if expected.not_null { "NO" } else { "YES" })
            && column_default_matches(default.as_deref(), expected.default)
            && if is_character_type(&column_type) {
                charset.as_deref() == expected.charset && collation.as_deref() == expected.collation
            } else {
                !metadata_name_is_present(charset.as_deref())
                    && !metadata_name_is_present(collation.as_deref())
            };
        if !metadata_matches {
            return Err(MigrationError::Failed(format!(
                "schema contract has incompatible column {}.{}",
                expected.table, expected.name
            )));
        }
    }
    Ok(())
}

async fn validate_contract(
    pool: &MySqlPool,
    required: &[(&str, &[&str])],
) -> Result<(), MigrationError> {
    for (table, columns) in required {
        let table_count = metadata_count(
            sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_TABLE_EXISTS_SQL)
                .bind(table)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!("inspect schema table {table}: {e}"))
                })?,
            "inspect schema table",
        )?;
        if table_count != 1 {
            return Err(MigrationError::Failed(format!(
                "schema contract is missing required table {table}"
            )));
        }

        for column in *columns {
            let column_count = metadata_count(
                sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_COLUMN_EXISTS_SQL)
                    .bind(table)
                    .bind(column)
                    .fetch_one(pool)
                    .await
                    .map_err(|e| {
                        MigrationError::Failed(format!(
                            "inspect schema column {table}.{column}: {e}"
                        ))
                    })?,
                "inspect schema column",
            )?;
            if column_count != 1 {
                return Err(MigrationError::Failed(format!(
                    "schema contract is missing required column {table}.{column}"
                )));
            }
        }
    }
    Ok(())
}

async fn validate_indexes(
    pool: &MySqlPool,
    required: &[(&str, &str, &[&str], bool)],
) -> Result<(), MigrationError> {
    for (table, index, columns, unique) in required {
        // Match the index by bound identifiers and inspect only numeric
        // metadata. This is the same VARBINARY-safe approach as table/column
        // validation, while the per-position checks retain exact index shape.
        let mut matched_candidate = None;
        for candidate in schema_index_candidates(table, index) {
            let (index_count, min_non_unique, max_non_unique): (
                Vec<u8>,
                Option<Vec<u8>>,
                Option<Vec<u8>>,
            ) = sqlx::query_as(SCHEMA_INDEX_STATS_SQL)
                .bind(table)
                .bind(&candidate)
                .fetch_one(pool)
                .await
                .map_err(|e| {
                    MigrationError::Failed(format!("inspect schema index {table}.{index}: {e}"))
                })?;
            let index_count = metadata_count(index_count, "inspect schema index count")?;
            let min_non_unique =
                metadata_optional_u64(min_non_unique, "inspect schema index minimum NON_UNIQUE")?;
            let max_non_unique =
                metadata_optional_u64(max_non_unique, "inspect schema index maximum NON_UNIQUE")?;
            let expected_non_unique = u64::from(!*unique);
            let shape_matches = index_count == columns.len() as u64
                && min_non_unique == Some(expected_non_unique)
                && max_non_unique == Some(expected_non_unique);
            // A recognized canonical name takes precedence over compatibility
            // aliases. If it exists with the wrong shape, accepting a valid
            // alias would hide schema drift and leave the conflicting index in
            // place. Fail closed instead of silently selecting the alias.
            if candidate == *index && index_count != 0 && !shape_matches {
                return Err(MigrationError::Failed(format!(
                    "schema contract has missing or incompatible index {table}.{index}"
                )));
            }
            if !shape_matches {
                continue;
            }
            let mut columns_match = true;
            for (position, column) in columns.iter().enumerate() {
                let column_count = metadata_count(
                    sqlx::query_scalar::<_, Vec<u8>>(SCHEMA_INDEX_COLUMN_EXISTS_SQL)
                        .bind(table)
                        .bind(&candidate)
                        .bind((position as u64) + 1)
                        .bind(column)
                        .fetch_one(pool)
                        .await
                        .map_err(|e| {
                            MigrationError::Failed(format!(
                                "inspect schema index {table}.{index} column {column}: {e}"
                            ))
                        })?,
                    "inspect schema index column",
                )?;
                if column_count != 1 {
                    columns_match = false;
                    break;
                }
            }
            if !columns_match && candidate == *index {
                return Err(MigrationError::Failed(format!(
                    "schema contract has missing or incompatible index {table}.{index}"
                )));
            }
            if columns_match {
                matched_candidate = Some(candidate);
                break;
            }
        }
        if matched_candidate.is_none() {
            return Err(MigrationError::Failed(format!(
                "schema contract has missing or incompatible index {table}.{index}"
            )));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests;
