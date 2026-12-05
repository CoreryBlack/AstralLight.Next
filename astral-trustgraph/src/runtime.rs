//! AstralTrustGraph 启动入口
//!
//! ```bash
//! cargo run -p astral-trustgraph
//! # LISTEN_ADDR=0.0.0.0:9005 cargo run -p astral-trustgraph
//! ```

mod invalidation_transport;
mod superadmin_template;

use invalidation_transport::InvalidationTransportRuntime;

use std::future::IntoFuture;
use std::sync::Arc;

use axum::Router;
use lapin::Connection;
use policy_engine::PolicyEngine;

use astral_common::audit::{register_audit_db_writer, AuditDbWriter, AuditEntry};
use astral_common::config::{AppConfig, JwtValidationRole};
use astral_common::error::global_exception_handler;
use astral_common::middleware::gateway_signature::gateway_signature_middleware;
use astral_common::service::{register_mq_producer, AuditLogEvent, MqProducerRef};
use astral_db::org_scope_repository::{
    list_org_scope_managed_tenant_ids, missing_org_scope_tenant_allowlist_entries,
    validate_org_scope_schema_prerequisites, SqlxOrgScopeRepository,
};
use astral_db::probe_org_scope_gate;
use astral_db::OrgScopeGateState;
use astral_db::{connect_and_validate_schema_with_pool_options, validate_projection_owned_schema};
use astral_types::ResourceRegistry;

use crate::api;
use crate::repository::admin_group_repository::SqlxAdminGroupRepository;
use crate::repository::audit_log_repository::SqlxAuditLogRepository;
use crate::repository::card_template_repository::SqlxCardTemplateRepository;
use crate::repository::cross_org_grant_repository::SqlxCrossOrgGrantRepository;
use crate::repository::delegation_repository::SqlxDelegationRepository;
use crate::repository::department_repository::SqlxDepartmentRepository;
use crate::repository::domain_repository::SqlxDomainRepository;
use crate::repository::global_admin_repository::SqlxGlobalAdminRepository;
use crate::repository::grading_repository::SqlxGradingRepository;
use crate::repository::hit_stat_repository::SqlxHitStatRepository;
use crate::repository::inheritance_config_repository::SqlxInheritanceConfigRepository;
use crate::repository::level_repository::SqlxLevelRepository;
use crate::repository::level_template_repository::SqlxLevelTemplateRepository;
use crate::repository::permission_action_repository::SqlxPermissionActionRepository;
use crate::repository::permission_request_repository::SqlxPermissionRequestRepository;
use crate::repository::platform_package_repository::SqlxPlatformPackageRepository;
use crate::repository::projection_repository::SqlxProjectionRepository;
use crate::repository::resource_type_repository::{
    load_registry_rows, ResourceTypeRepository, SqlxResourceTypeRepository,
};
use crate::repository::rule_repository::SqlxRuleRepository;
use crate::repository::rule_set_repository::SqlxRuleSetRepository;
use crate::repository::sod_repository::SqlxSodRepository;
use crate::repository::template_repository::SqlxTemplateRepository;
use crate::repository::tenant_repository::SqlxTenantRepository;
use crate::repository::user_card_repository::SqlxUserCardRepository;
use crate::service::approval_service::ApprovalService;
use crate::service::audit_replay_worker::{
    start_worker as start_audit_replay_worker, AuditReplayProducerSlot, AuditReplayWorkerHandle,
};
use crate::service::authorization_archive_worker::{
    shutdown_authorization_archive_worker, start_authorization_archive_worker,
    AuthorizationArchiveWorkerHandle, SHUTDOWN_JOIN_TIMEOUT_SECS,
};
use crate::service::authorization_projector::{
    parse_projector_scheduling_mode, parse_projector_tenants, parse_projector_worker_count,
    shutdown_authorization_projector, start_authorization_projector,
    validate_partition_worker_budget, AuthorizationProjectorConfig, AuthorizationProjectorHandle,
    ProjectorHealthShared, ProjectorSchedulingMode,
};
use crate::service::cross_city_runtime_wiring::{
    resolve_cross_city_start_from_env, start_cross_city_runtime, CrossCityStartDecision,
};
use crate::service::delegation_expiry_worker::{
    parse_delegation_expiry_config, shutdown_delegation_expiry_worker,
    start_delegation_expiry_worker, DelegationExpiryWorkerHandle,
};
use crate::service::delegation_service::DelegationWriteService;
use crate::service::invalidation_runtime::{
    bootstrap_mq_with_bounded_retry, close_owned_connection, parse_invalidation_fanout_enabled,
    start_invalidation_fanout_runtime, start_local_projection_supervisor, ChannelLiveness,
    FanoutWiring, FrozenInvalidationDeliveryConfig, InvalidationFanoutRuntime, MqConnectionAttempt,
    RabbitMqRuntime, RuntimeTaskHandle, ENV_INVALIDATION_FANOUT_ENABLED, MQ_BOOTSTRAP_BACKOFF_CAP,
    MQ_BOOTSTRAP_MAX_ATTEMPTS,
};
use crate::service::level_template_service::LevelTemplateService;
use crate::service::org_scope_projector::{
    org_scope_projector_shutdown_timeout, parse_org_scope_projector_config,
    shutdown_org_scope_projector, start_org_scope_projector, OrgScopeProjectorEnvRaw,
    OrgScopeProjectorHandle, ENV_BACKOFF_CAP_SECS, ENV_BATCH_PER_TENANT, ENV_EVENT_DEADLINE_MS,
    ENV_LEASE_SECS, ENV_MAX_ATTEMPTS, ENV_POLL_SECS, ENV_PROPAGATE_BATCH_LIMIT, ENV_TENANTS,
};
use crate::service::personal_permission_service::PersonalPermissionService;
use crate::service::projection_worker::{
    shutdown_projection_worker, spawn_worker, ProjectionWorkerHandle,
};
use crate::service::rule_set_write_service::RuleSetWriteService;
use crate::service::rule_write_service::{RuleWriteService, SqlxGrantSodValidator};
use crate::service::template_service::TemplateService;
use crate::service::tenant_service::TenantService;
use crate::service::user_card_service::UserCardService;
use crate::AppState;

#[derive(Default)]
struct RuntimeWorkerOwnership(Vec<tokio::task::AbortHandle>);

impl Drop for RuntimeWorkerOwnership {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

struct TransportOwners {
    invalidation_fanout_runtime: Option<InvalidationTransportRuntime>,
    local_invalidation_relay: Option<astral_mq::consumers::LocalInvalidationRelayHandle>,
    local_stop_tx: tokio::sync::watch::Sender<bool>,
    local_owner_tasks: Vec<RuntimeTaskHandle>,
    rabbit_runtime: Option<RabbitMqRuntime>,
}

struct WorkerOwners<'a> {
    authority_source_outcome_runtime:
        &'a mut Option<astral_db::authority_source_runtime::AuthoritySourceOutcomeRuntimeHandle>,
    audit_replay_worker: Option<AuditReplayWorkerHandle>,
    org_scope_projector: Option<OrgScopeProjectorHandle>,
    delegation_expiry_worker: DelegationExpiryWorkerHandle,
    authorization_archive_worker: AuthorizationArchiveWorkerHandle,
    authorization_projector: AuthorizationProjectorHandle,
    projection_worker: ProjectionWorkerHandle,
}

async fn consume_local_until_stopped(
    mut receiver: astral_mq::local_bus::LocalReceiver,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() {
            receiver.close();
            break;
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    receiver.close();
                    break;
                }
            }
            delivery = receiver.recv() => {
                let Some(delivery) = delivery else { return; };
                let result = astral_mq::consumers::dispatch_local_delivery(&delivery).await;
                delivery.complete(result);
            }
        }
    }
    while let Some(delivery) = receiver.recv().await {
        let result = astral_mq::consumers::dispatch_local_delivery(&delivery).await;
        delivery.complete(result);
    }
}

struct TrustGraphAuditDbWriter {
    pool: sqlx::MySqlPool,
}

#[async_trait::async_trait]
impl AuditDbWriter for TrustGraphAuditDbWriter {
    async fn insert_audit(&self, entry: &AuditEntry) -> Result<(), String> {
        astral_db::insert_audit_log(&self.pool, entry)
            .await
            .map_err(|e| e.to_string())
    }
}

struct TrustGraphMqProducer {
    inner: astral_mq::producer::Producer,
}

#[async_trait::async_trait]
impl MqProducerRef for TrustGraphMqProducer {
    async fn publish_audit_log(&self, event: AuditLogEvent) -> Result<(), String> {
        self.inner
            .publish_audit_log(astral_mq::producer::AuditLogPayload {
                user_id: event.user_id,
                card_id: event.card_id,
                action: event.action,
                resource: event.resource,
                decision: event.decision,
                reason: event.reason,
                event_type: event.event_type,
                source_ip: event.source_ip,
                request_id: event.request_id,
                domain_id: event.domain_id,
                tenant_id: event.tenant_id,
                // producer detail（例如 ORG_SCOPE provenance JSON）随消息透传；
                // consumer 仅在非空白时落库，否则回退 messageId 关联文本。
                detail: event.detail,
            })
            .await
            .map_err(|e| e.to_string())
    }

    async fn publish_login_event(
        &self,
        user_id: i64,
        login_type: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        success: bool,
    ) -> Result<(), String> {
        self.inner
            .publish_login_event(astral_mq::producer::LoginEventPayload {
                user_id,
                card_id: None,
                login_type: login_type.to_string(),
                ip_address: ip_address.map(str::to_string),
                user_agent: user_agent.map(str::to_string),
                success,
            })
            .await
            .map_err(|e| e.to_string())
    }
}

pub async fn run() -> anyhow::Result<()> {
    let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:9005".into());
    run_with_listen_addr(&addr).await
}

pub async fn run_with_listen_addr(addr: &str) -> anyhow::Result<()> {
    let (signal_failure_tx, signal_failure_rx) = tokio::sync::oneshot::channel();
    let result = run_with_listen_addr_and_shutdown(addr, shutdown_signal(signal_failure_tx)).await;
    finish_after_signal_failure(result, signal_failure_rx.await)
}

pub async fn run_with_listen_addr_and_shutdown<F>(addr: &str, shutdown: F) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    run_with_listen_addr_and_shutdown_and_drain(addr, shutdown, std::future::ready(())).await
}

pub async fn run_with_listen_addr_and_shutdown_and_drain<F, D>(
    addr: &str,
    shutdown: F,
    producers_drained: D,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    let config = AppConfig::from_files_for("application", JwtValidationRole::Gateway)?;
    run_with_config_and_listen_addr_and_shutdown_and_drain(
        config,
        addr,
        shutdown,
        producers_drained,
    )
    .await
}

/// memory—v1
pub async fn run_with_config_and_listen_addr_and_shutdown_and_drain<F, D>(
    config: AppConfig,
    addr: &str,
    shutdown: F,
    producers_drained: D,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    config.validate_listener_for(JwtValidationRole::Gateway)?;
    astral_common::middleware::permission_check_shared::validate_path_map(
        crate::api::permission_check::TRUSTGRAPH_PATH_RESOURCE_MAP,
        "trustgraph",
    )?;

    // Prometheus 指标独立绑定 loopback，避免进入 Gateway 签名与授权 Router。
    // recorder 或监听失败只禁用观测，绝不改变 TrustGraph 的启动或 fail-closed 语义。
    if let Some(metrics_addr) =
        astral_common::metrics_runtime::metrics_listen_addr("127.0.0.1:9102")
    {
        match astral_common::metrics_runtime::install_prometheus_recorder() {
            Ok(handle) => {
                astral_common::metrics_runtime::spawn_metrics_server(metrics_addr, handle);
            }
            Err(error) => {
                tracing::error!(error = %error, "prometheus recorder install failed; /metrics disabled")
            }
        }
    }

    let reg = ResourceRegistry::global();
    tracing::info!(
        "ResourceRegistry initialized: {} resource types",
        reg.count()
    );
    // Gateway 验签服务必须显式声明 Gateway 角色；角色缺失、过短或占位密钥
    // 一律在配置加载时 fail-closed，不能回退到默认 loader。
    let config = Arc::new(config);
    crate::repository::invalidation_repository::install_origin_region(config.region_id.clone())
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    // ORG_SCOPE 部署旗标：由 AppConfig 在启动期经 astral-common 共享严格解析器
    // （parse_org_scope_enabled）一次性解析并冻结；非法值已在配置加载处
    // fail-closed 拒绝启动。组织路由门、org 治理元授权与 api/rules 检查端点
    // 共用同一份冻结值，default-off 语义不变。
    let org_scope_enabled = config.org_scope_enabled;
    tracing::info!(
        org_scope_enabled,
        "ORG_SCOPE deployment state frozen at startup"
    );
    // ORG_SCOPE projector 启动配置（Phase 2 default-off）：唯一门禁是上面冻结的
    // 共享 org_scope_enabled 旗标（与组织路由门、org 治理元授权共用同一份冻结值，
    // 绝不引入第二个开关）。旗标开启时，在任何 DB 连接、任何 worker 启动之前，
    // 先对既有 OrgScopeProjectorEnvRaw 的全部字段做一次显式启动 env 快照，再交
    // 既有纯函数解析器 fail-fast 校验——tenant 列表缺失/空白由解析器 validate
    // 阶段拒绝（"list is empty"，绝不静默空转吞积压），任何非法值都在任何 ORG
    // 任务与任何既有 worker 启动之前拒绝进程启动（此处无任何已启动任务，无需
    // 回滚）。旗标关闭时：不读专属 env、不解析、不留下任何 ORG 配置状态。解析
    // 结果在此冻结；实际启动点（委托到期对账 worker 之后）使用这份预校验配置，
    // start 在 spawn 前还会再次 validate（双重 fail-closed）。
    let org_scope_projector_config = if org_scope_enabled {
        let env_raw = OrgScopeProjectorEnvRaw {
            tenants: std::env::var(ENV_TENANTS).ok(),
            poll_interval_secs: std::env::var(ENV_POLL_SECS).ok(),
            claim_lease_seconds: std::env::var(ENV_LEASE_SECS).ok(),
            max_event_attempts: std::env::var(ENV_MAX_ATTEMPTS).ok(),
            backoff_cap_seconds: std::env::var(ENV_BACKOFF_CAP_SECS).ok(),
            events_per_tenant_cycle: std::env::var(ENV_BATCH_PER_TENANT).ok(),
            event_deadline_ms: std::env::var(ENV_EVENT_DEADLINE_MS).ok(),
            propagate_batch_limit: std::env::var(ENV_PROPAGATE_BATCH_LIMIT).ok(),
        };
        match parse_org_scope_projector_config(&env_raw) {
            Ok(config) => Some(config),
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "ORG_SCOPE_PROJECTOR_CONFIG_INVALID",
                    "invalid org scope projector configuration; refusing startup before \
                     any worker spawned"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    } else {
        None
    };
    // 失效 fanout 部署旗标（P3/P4 per-node Rabbit fanout，default-off）：与
    // ORG_SCOPE 旗标同一严格 bool 契约（unset/空白/false → off；精确 true →
    // on；其他任何值 fail-closed 拒绝启动）。旗标在 DB 连接与任何 worker 启动
    // 之前解析冻结，且只门禁 Rabbit 传输分支（Local 传输的 LocalBus-only
    // supervisor 无条件装配，见 local 分支注释——缺装配 hub 永远 Suspect）。
    // NodeIdentity（Rabbit 分支用）由冻结的 region/node 配置派生并在此校验，
    // 非法值在零 worker 状态下拒绝启动（无需回滚）；Local 分支在同一冻结
    // 配置上独立派生并校验自己的 identity。
    let invalidation_fanout_enabled = {
        let raw = std::env::var(ENV_INVALIDATION_FANOUT_ENABLED).ok();
        match parse_invalidation_fanout_enabled(raw.as_deref()) {
            Ok(enabled) => {
                tracing::info!(
                    invalidation_fanout_enabled = enabled,
                    "invalidation fanout deployment state frozen at startup"
                );
                enabled
            }
            Err(error) => {
                tracing::error!(
                    error_code = "INVALIDATION_FANOUT_CONFIG_INVALID",
                    "invalid ASTRAL_INVALIDATION_FANOUT_ENABLED value; refusing startup \
                     before any worker spawn"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    };
    let invalidation_node_identity = if invalidation_fanout_enabled {
        match astral_mq::NodeIdentity::try_from_parts(
            config.region_id.clone(),
            config.node_id.clone(),
        ) {
            Ok(identity) => Some(identity),
            Err(error) => {
                tracing::error!(
                    error_code = "INVALIDATION_FANOUT_IDENTITY_INVALID",
                    "invalid fanout node identity from frozen region/node config; \
                     refusing startup before any worker spawn"
                );
                return Err(anyhow::anyhow!(
                    "invalid invalidation fanout node identity: {error}"
                ));
            }
        }
    } else {
        None
    };
    // 跨城授权 P4 部署决策（default-off，启动期冻结）：与失效 fanout 同一严格
    // 契约——`ASTRAL_CROSS_CITY_ENABLED` 缺省/false 解析为 Disabled（除本次
    // 纯 env 读取外零 IO）；显式启用但任一必需配置缺失/非法/越界在此
    // fail-closed 拒绝启动（任何 DB 连接、任何 worker 之前）。解析结果冻结一次，
    // 实际启动点（bind 成功后、serve 之前）只消费这份决策，绝不重复读 env。
    let cross_city_start_decision = match resolve_cross_city_start_from_env() {
        Ok(CrossCityStartDecision::Disabled) => {
            tracing::info!(
                "cross-city runtime disabled (default-off); startup stays a dormant no-op \
                 with zero I/O"
            );
            CrossCityStartDecision::Disabled
        }
        Ok(decision @ CrossCityStartDecision::Enabled(_)) => {
            tracing::info!(
                "cross-city runtime enablement resolved; durable startup admission runs \
                 after bind, before serve"
            );
            decision
        }
        Err(error) => {
            tracing::error!(
                error = %error,
                error_code = "CROSS_CITY_CONFIG_REFUSED",
                "invalid cross-city enablement configuration; refusing startup before any \
                 DB connection or worker spawn"
            );
            return Err(anyhow::anyhow!("cross-city configuration refused: {error}"));
        }
    };
    // 读链规模化：连接池扩容（默认 max_connections=80 / acquire 5s 快速失败，
    // env ASTRAL_DB_MAX_CONNECTIONS / ASTRAL_DB_ACQUIRE_TIMEOUT_SECS 可覆盖，
    // 解析规则见 AppConfig::resolved_db_max_connections；非法配置启动失败）。
    // 启动校验契约与 connect_and_validate_schema 完全一致（见 astral-db）。
    let invalidation_delivery =
        FrozenInvalidationDeliveryConfig::from_app_config(&config).map_err(anyhow::Error::msg)?;
    let invalidation_delivery_context = invalidation_delivery
        .as_ref()
        .map(FrozenInvalidationDeliveryConfig::delivery_context);
    if let Some(context) = &invalidation_delivery_context {
        astral_mq::consumers::set_session_revocation_delivery((**context).clone())
            .map_err(anyhow::Error::msg)?;
    }
    let db = connect_and_validate_schema_with_pool_options(
        &config.database_url,
        config
            .resolved_db_max_connections()
            .map_err(anyhow::Error::msg)?,
        config
            .resolved_db_acquire_timeout()
            .map_err(anyhow::Error::msg)?,
    )
    .await?;
    validate_projection_owned_schema(&db)
        .await
        .map_err(anyhow::Error::msg)?;
    let registry_rows = SqlxResourceTypeRepository::new(db.clone())
        .list_registry()
        .await?;
    load_registry_rows(&registry_rows)?;
    let integration_config = RouterIntegrationConfig::from_env().map_err(anyhow::Error::msg)?;
    if integration_config.is_enabled() {
        astral_db::validate_integration_mapping_schema(&db).await?;
        astral_db::validate_auth_internal_request_guard_schema(&db)
            .await
            .map_err(anyhow::Error::msg)?;
    }
    register_audit_db_writer(Arc::new(TrustGraphAuditDbWriter { pool: db.clone() }));

    // ORG_SCOPE enabled 模式的运行期 schema + allowlist coverage 门（只读）：
    // 旗标开启时，在任何 worker/路由装配之前确认 schema 存在，并读取全部当前
    // org_scope_node 租户。frozen ASTRAL_ORG_SCOPE_TENANTS 必须覆盖每一个管理态
    // 单元；遗漏会让其 outbox 永久无人消费，故拒绝启动而不是静默 fail-closed 停滞。
    // 新建/挂靠到尚未列入 frozen allowlist 的租户也由治理 service 拒绝，运维须先
    // 更新 allowlist 并重启。本检查不把单个 tenant probe、空 outbox 或 inactive
    // node 当作覆盖证明。旗标关闭时不探测、不产生任何 ORG 读写。
    if let Some(org_scope_config) = &org_scope_projector_config {
        validate_org_scope_schema_prerequisites(&db)
            .await
            .map_err(|error| {
                tracing::error!(
                    error = %error,
                    error_code = "ORG_SCOPE_SCHEMA_PREREQUISITES_REJECTED",
                    "enabled ORG_SCOPE startup lacks the required source/index contracts"
                );
                anyhow::anyhow!(
                    "enabled ORG_SCOPE startup requires the complete org schema and membership-cap indexes: {error}"
                )
            })?;
        let Some(first_tenant) = org_scope_config.tenants.first().copied() else {
            // 解析器 validate 已保证非空；此处仅作防御性 fail-closed。
            tracing::error!(
                error_code = "ORG_SCOPE_PROJECTOR_CONFIG_INVALID",
                "org scope projector configuration carries no tenants; refusing startup"
            );
            return Err(anyhow::anyhow!(
                "org scope projector configuration carries no tenants"
            ));
        };
        match probe_org_scope_gate(&db, first_tenant).await {
            OrgScopeGateState::TenantUnmanaged | OrgScopeGateState::TenantManaged { .. } => {
                tracing::info!(
                    first_tenant,
                    "org scope schema gate passed for the enabled ORG_SCOPE projector"
                );
            }
            OrgScopeGateState::SchemaUnmanaged | OrgScopeGateState::Pending => {
                tracing::error!(
                    error_code = "ORG_SCOPE_SCHEMA_GATE_REJECTED",
                    first_tenant,
                    "org scope schema gate rejected the enabled ORG_SCOPE projector \
                     (schema unmanaged or probe pending); refusing startup"
                );
                return Err(anyhow::anyhow!(
                    "org scope schema gate rejected enabled ORG_SCOPE startup: \
                     org_scope schema is not confirmed present; apply the explicit \
                     org scope migration before enabling ASTRAL_ORG_SCOPE_ENABLED"
                ));
            }
        }
        let managed_tenants = list_org_scope_managed_tenant_ids(&db)
            .await
            .map_err(|error| {
                tracing::error!(
                    error = %error,
                    error_code = "ORG_SCOPE_ALLOWLIST_COVERAGE_UNAVAILABLE",
                    "cannot prove ORG_SCOPE tenant allowlist coverage; refusing startup"
                );
                anyhow::anyhow!(
                    "cannot prove ORG_SCOPE tenant allowlist coverage before startup: {error}"
                )
            })?;
        let missing_tenants =
            missing_org_scope_tenant_allowlist_entries(&org_scope_config.tenants, &managed_tenants);
        if !missing_tenants.is_empty() {
            tracing::error!(
                error_code = "ORG_SCOPE_ALLOWLIST_INCOMPLETE",
                configured_tenants = ?org_scope_config.tenants,
                missing_tenants = ?missing_tenants,
                "enabled ORG_SCOPE projector allowlist omits managed tenants; refusing startup"
            );
            return Err(anyhow::anyhow!(
                "ASTRAL_ORG_SCOPE_TENANTS omits managed tenant(s) {:?}; update the frozen allowlist and restart before enabling ORG_SCOPE",
                missing_tenants
            ));
        }
        tracing::info!(
            configured_tenants = ?org_scope_config.tenants,
            managed_tenant_count = managed_tenants.len(),
            "ORG_SCOPE schema and tenant allowlist coverage gates passed"
        );
    }

    let org_scope_tenant_allowlist = org_scope_projector_config
        .as_ref()
        .map(|config| config.tenants.clone())
        .unwrap_or_default();

    // Runtime only validates adopted source facts; initialization and registry
    // changes require an explicitly approved source operation before startup.
    if let Err(error) = init_superadmin_template(&db, reg).await {
        tracing::error!(
            error = %error,
            error_code = "SUPERADMIN_INIT_FAILED",
            "superadmin template initialization failed; refusing startup"
        );
        return Err(error);
    }

    // 共享 PolicyEngine 实例
    let engine = Arc::new(PolicyEngine::new());
    tracing::info!("PolicyEngine initialized for hit stats collection");

    // 注册 TrustGraph 数据范围规则（DataScopeRuleProvider）
    crate::api::tenants::register_trustgraph_data_scope_rules();

    let message_transport = config.message_transport().map_err(anyhow::Error::msg)?;
    if matches!(
        message_transport,
        astral_common::config::MessageTransport::Rabbit
    ) && !invalidation_fanout_enabled
    {
        return Err(anyhow::anyhow!(
            "Rabbit transport requires ASTRAL_INVALIDATION_FANOUT_ENABLED=true; typed authorization invalidation has no supported consumer when fanout is disabled"
        ));
    }
    let rabbitmq_url = config.rabbitmq_url.clone();
    let dlq_quarantine_db = db.clone();

    // 共享 route-map 启动校验已在 metrics、worker、consumer 和 router 装配前完成。
    // Pure config gates must run before the first background worker starts, so
    // an invalid tenant/topology/budget value cannot return with work still
    // live. The authority source outcome reconciliation runtime (provider
    // present only) is the first background worker started after these gates
    // and is therefore last in the reverse shutdown sequence.
    //
    // 新 Rust-owned 版本化授权投影 worker（authorization_delta_event 队列的唯一
    // 消费者；写 20260825000002/20260827000001 新表，不触碰旧 head/outbox 职责）。
    // tenant 范围由部署配置注入：空列表 = 保持空闲并告警（记录在案的 slice-1 缺口）；
    // 混入任何非法 token（空段/非数字/非正数/超范围）一律启动失败，绝不 filter_map
    // 静默丢弃导致"半配置"租户范围；重复 id 由解析器去重。
    let projector_tenants = {
        let raw_tenants = std::env::var("ASTRAL_PROJECTOR_TENANTS").unwrap_or_default();
        match parse_projector_tenants(&raw_tenants) {
            Ok(tenants) => tenants,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "PROJECTOR_TENANTS_INVALID",
                    "invalid ASTRAL_PROJECTOR_TENANTS configuration; refusing startup"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    };
    // 多租户重设计 Phase 1（设计稿 §3）：调度拓扑与并行 worker 数由部署显式
    // 配置；默认 tenant-serial（已验收行为）。非法值启动失败，绝不静默降级。
    let projector_scheduling_mode = {
        let raw = std::env::var("ASTRAL_PROJECTOR_SCHEDULING_MODE").unwrap_or_default();
        match parse_projector_scheduling_mode(&raw) {
            Ok(mode) => mode,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "PROJECTOR_SCHEDULING_MODE_INVALID",
                    "invalid ASTRAL_PROJECTOR_SCHEDULING_MODE configuration; refusing startup"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    };
    let projector_worker_count = {
        let raw = std::env::var("ASTRAL_PROJECTOR_WORKER_COUNT").unwrap_or_default();
        match parse_projector_worker_count(&raw) {
            Ok(count) => count,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "PROJECTOR_WORKER_COUNT_INVALID",
                    "invalid ASTRAL_PROJECTOR_WORKER_COUNT configuration; refusing startup"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    };
    if projector_scheduling_mode == ProjectorSchedulingMode::Partitioned {
        // Q2 启动守卫：worker 数必须落进共享连接池预算（每 worker 2 连接上限）。
        let pool_max_connections = db.options().get_max_connections();
        if let Err(error) =
            validate_partition_worker_budget(projector_worker_count, pool_max_connections)
        {
            tracing::error!(
                error = %error,
                error_code = "PROJECTOR_WORKER_BUDGET_INVALID",
                "partitioned projector configuration exceeds the shared pool budget; refusing startup"
            );
            return Err(anyhow::anyhow!(error));
        }
    }
    let delegation_expiry_worker_config = {
        let poll_raw = std::env::var("ASTRAL_DELEGATION_EXPIRY_POLL_SECS").ok();
        let batch_raw = std::env::var("ASTRAL_DELEGATION_EXPIRY_BATCH").ok();
        match parse_delegation_expiry_config(poll_raw.as_deref(), batch_raw.as_deref()) {
            Ok(config) => config,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "DELEGATION_EXPIRY_WORKER_CONFIG_INVALID",
                    "invalid delegation expiry worker configuration; refusing startup before any worker spawn"
                );
                return Err(anyhow::anyhow!(error));
            }
        }
    };

    // Authority trust-root is public verification material only. A partial or
    // malformed deployment is a startup error. Strict mode keeps positive
    // authorization closed when the provider is absent; configuration loading
    // rejects durable-only mode for production listeners.
    let authorization_fence_provider = astral_db::authority_provider_from_env(db.clone())
        .await
        .map_err(|error| {
            anyhow::anyhow!("authorization authority trust-root configuration invalid: {error}")
        })?;
    let authorization_read_surface = astral_db::ensure_authorization_read_surface(
        config.authorization_read_profile,
        db.clone(),
        config.org_scope_enabled,
        config.authority_runtime_mode.requires_authority(),
        authorization_fence_provider.clone(),
        None,
    )
    .map_err(|error| anyhow::anyhow!("authorization read surface unavailable: {error}"))?;
    let _authorization_read_surface = authorization_read_surface;
    // Authority source outcome reconciliation runtime（V7）：worker 序列中最先
    // 启动，因此按严格逆序在关闭尾段最后停止——位于 HTTP/request drain、
    // tracked batch producers drain 与 owned transport 关闭之后。provider 缺席
    // 时保持既有 fail-closed 行为：不启动、不产生正向就绪信号。运行 UUID 每
    // 进程任务一个、全程稳定；每条恢复路径的批次、lease、尝试上限与 service/
    // database allowlist 由 provider/quorum 和对应 worker 配置持有，本装配
    // 不引入第二套配置，也不持有任何 authority 私有材料。
    let mut authority_source_outcome_runtime = authorization_fence_provider
        .clone()
        .map(astral_db::authority_source_runtime::spawn_authority_source_outcome_runtime);
    // 第二批：规则/规则集/委托 repository + service 装配（副作用执行器共享连接池）
    let rule_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => SqlxRuleRepository::new_with_delivery_context(db.clone(), context.clone()),
        None => SqlxRuleRepository::new(db.clone()),
    });
    let rule_set_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxRuleSetRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxRuleSetRepository::new(db.clone()),
    });
    let delegation_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxDelegationRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxDelegationRepository::new(db.clone()),
    });
    let admin_group_repository: Arc<
        dyn crate::repository::admin_group_repository::AdminGroupRepository,
    > = Arc::new(SqlxAdminGroupRepository::new(db.clone()));
    let grant_sod_validator = Arc::new(SqlxGrantSodValidator::new(db.clone()));
    let rule_write_service = Arc::new(RuleWriteService::new(
        rule_repository.clone(),
        grant_sod_validator.clone(),
    ));
    let rule_set_write_service = Arc::new(RuleSetWriteService::new(rule_set_repository.clone()));
    let delegation_service = Arc::new(DelegationWriteService::new(delegation_repository.clone()));

    // 第五批：审批/模板 repository + service 装配
    let permission_request_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxPermissionRequestRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxPermissionRequestRepository::new(db.clone()),
    });
    let template_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxTemplateRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxTemplateRepository::new(db.clone()),
    });
    let approval_service = Arc::new(ApprovalService::new(permission_request_repository.clone()));
    let template_service = Arc::new(TemplateService::new(template_repository.clone()));
    let level_template_repository = Arc::new(SqlxLevelTemplateRepository::new(db.clone()));
    let user_card_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxUserCardRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxUserCardRepository::new(db.clone()),
    });
    let level_template_service =
        Arc::new(LevelTemplateService::new(level_template_repository.clone()));
    let user_card_service = Arc::new(UserCardService::new(user_card_repository.clone()));
    let personal_permission_service = Arc::new(PersonalPermissionService::new(
        rule_repository.clone(),
        grant_sod_validator,
    ));

    // 第六批：租户 repository + service 装配
    let tenant_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxTenantRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxTenantRepository::new(db.clone()),
    });
    let tenant_service = Arc::new(TenantService::new(tenant_repository.clone()));

    let audit_replay_producer = AuditReplayProducerSlot::new();

    // 内部测试控制面默认关闭；仅在显式配置额外 token 后注册，仍须经过
    // Gateway 签名与 PolicyEngine 授权。生产 S15 观察接口独立走 monitor:read；
    // worker 身份、liveness 与声明的 prerequisites 不证明 durable completion
    // 或故障场景通过，Rust coordinator 按实际采集证据保留未证明项。
    let test_control = api::test_control::TestControlConfig::from_env();

    // 投影 worker 监督健康共享态（F5 修复 1d）：state 构造先于 projector
    // 启动，用 OnceLock 槽位在启动成功后补写；未启动则保持为空。
    let projector_health_slot: Arc<std::sync::OnceLock<Arc<ProjectorHealthShared>>> =
        Arc::new(std::sync::OnceLock::new());

    let global_admin_repository = Arc::new(match &invalidation_delivery_context {
        Some(context) => {
            SqlxGlobalAdminRepository::new_with_delivery_context(db.clone(), context.clone())
        }
        None => SqlxGlobalAdminRepository::new(db.clone()),
    });

    let state = AppState {
        config: config.clone(),
        db: db.clone(),
        engine,
        projector_health: projector_health_slot.clone(),
        // 第一批纯 CRUD 模块 Repository 装配（对齐 Java Infrastructure Mapper）
        domain_repository: Arc::new(SqlxDomainRepository::new(db.clone())),
        level_repository: Arc::new(SqlxLevelRepository::new(db.clone())),
        grading_repository: Arc::new(SqlxGradingRepository::new(db.clone())),
        card_template_repository: Arc::new(SqlxCardTemplateRepository::new(db.clone())),
        global_admin_repository,
        cross_org_grant_repository: Arc::new(SqlxCrossOrgGrantRepository::new(db.clone())),
        rule_repository,
        rule_set_repository,
        delegation_repository,
        admin_group_repository,
        rule_write_service,
        rule_set_write_service,
        delegation_service,
        // 第四批：剩余纯 CRUD 模块 Repository 装配
        department_repository: Arc::new(SqlxDepartmentRepository::new(db.clone())),
        platform_package_repository: Arc::new(SqlxPlatformPackageRepository::new(db.clone())),
        inheritance_config_repository: Arc::new(SqlxInheritanceConfigRepository::new(db.clone())),
        permission_action_repository: Arc::new(SqlxPermissionActionRepository::new(db.clone())),
        resource_type_repository: Arc::new(SqlxResourceTypeRepository::new(db.clone())),
        audit_log_repository: Arc::new(SqlxAuditLogRepository::new(db.clone())),
        sod_repository: Arc::new(SqlxSodRepository::new(db.clone())),
        hit_stat_repository: Arc::new(SqlxHitStatRepository::new(db.clone())),
        permission_request_repository,
        template_repository,
        approval_service,
        template_service,
        level_template_repository,
        user_card_repository,
        level_template_service,
        user_card_service,
        personal_permission_service,
        memory_v1_governance_commit: Arc::new(
            crate::service::memory_v1_governance_commit::FailClosedMemoryV1GovernanceCommitPort,
        ),
        memory_v1_deny_proof: Arc::new(
            crate::service::memory_v1_governance_commit::FailClosedMemoryV1DenyProofPort,
        ),
        authorization_fence_provider,
        tenant_repository,
        tenant_service,
        audit_replay_producer: audit_replay_producer.clone(),
        test_control: test_control.clone(),
        org_scope_enabled,
        org_scope_tenant_allowlist,
    };

    // 纯配置门已上移至任何后台 worker 启动之前（authority provider/状态装配
    // 之前）：非法 tenant/topology/budget 值只在零后台任务时拒绝启动。worker
    // 启动序列：authority source outcome reconciliation runtime（provider 存在
    // 时最先）→ 旧 ELIGIBILITY projection worker → 新投影 worker → 归档 →
    // 委托到期对账 → ORG_SCOPE projector → 审计回放；关闭按严格逆序执行。
    // 权限投影 durable worker (legacy ELIGIBILITY outbox) starts only after
    // every pure projector configuration gate has passed.
    let mut worker_ownership = RuntimeWorkerOwnership::default();
    let projection_worker: ProjectionWorkerHandle = {
        let projection_repo = Arc::new(SqlxProjectionRepository::new(db.clone()));
        spawn_worker(db.clone(), projection_repo)
    };
    worker_ownership
        .0
        .push(projection_worker.join.abort_handle());

    let authorization_projector: AuthorizationProjectorHandle = start_authorization_projector(
        db.clone(),
        AuthorizationProjectorConfig {
            tenants: projector_tenants.clone(),
            scheduling_mode: projector_scheduling_mode,
            worker_count: projector_worker_count,
            ..Default::default()
        },
    );
    let _authorization_projector_ownership = authorization_projector.ownership_guard();
    // F5 修复 1d：监督健康共享态接入 stats 端点（启动成功后补写槽位）。
    let _ = projector_health_slot.set(authorization_projector.health.clone());

    // 归档 worker：与 projector 共享同一份 fail-fast 解析出的 tenant 列表
    // （archive intent 只可能来自这些 tenant 的 publication，绝不引入第二套配置）。
    // 空列表时保持空闲并告警；claim_lease_seconds 等配置非法时构造器在 spawn 前
    // 返回显式配置错误（无任务启动、无持久/外部副作用），进程拒绝启动。启动顺序：
    // 旧 projection worker → 新投影 worker → 归档 worker → 委托到期对账 worker
    // → ORG_SCOPE projector（仅 org_scope_enabled 旗标开启时）→ 审计回放 worker，
    // 关闭严格逆序 cancel→join（旧 projection worker 最早启动，因此在关闭序列
    // 最后 join）。
    let authorization_archive_worker: AuthorizationArchiveWorkerHandle =
        match start_authorization_archive_worker(
            db.clone(),
            crate::service::authorization_archive_worker::AuthorizationArchiveConfig {
                tenants: projector_tenants.clone(),
                ..Default::default()
            },
        ) {
            Ok(handle) => handle,
            Err(error) => {
                tracing::error!(
                    error = %error,
                    error_code = "AUTH_ARCHIVE_WORKER_CONFIG_INVALID",
                    "invalid authorization archive worker configuration; refusing startup"
                );
                // 归档 worker 尚未启动；已启动的两个投影 owner 仍须有界关闭。
                let mut failures = Vec::new();
                let projector_report = shutdown_authorization_projector(
                    authorization_projector,
                    std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                )
                .await;
                if let Err(failure) = projector_report.summary {
                    failures.push(failure.to_string());
                }
                let projection_report = shutdown_projection_worker(
                    projection_worker,
                    std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                )
                .await;
                if let Err(failure) = projection_report.summary {
                    failures.push(failure.to_string());
                }
                if let Some(failure) =
                    stop_authority_source_outcome_runtime(authority_source_outcome_runtime.take())
                        .await
                {
                    failures.push(failure);
                }
                if !failures.is_empty() {
                    return Err(anyhow::anyhow!(
                        "archive worker startup failed: {error}; rollback failed: {}",
                        failures.join("; ")
                    ));
                }
                return Err(anyhow::anyhow!(error));
            }
        };

    worker_ownership
        .0
        .push(authorization_archive_worker.join.abort_handle());
    // 委托到期对账 worker：唯一职责是周期性调用
    // DelegationWriteService::reconcile_expired_delegations（显式有界批次，
    // 单条候选 = 单个 source transaction；不复制 SQL、不新增 source mutation，
    // 事务内无网络/MQ/cache）。候选发现跨租户（permission_delegation 源表暂无
    // tenant_id 列，不改 schema/索引）；每条候选的收敛在各自事务内以锁定端点
    // 卡重新证明 tenant/domain 归属，缺失即 fail-closed。默认 60s 轮询 / 批次
    // 64（硬上限 500）；env 覆盖值非法时在 spawn 前启动失败。
    let delegation_expiry_worker: DelegationExpiryWorkerHandle =
        match start_delegation_expiry_worker(
            state.delegation_service.clone(),
            delegation_expiry_worker_config,
        ) {
            Ok(handle) => handle,
            Err(error) => {
                let mut failures = Vec::new();
                let archive_report = shutdown_authorization_archive_worker(
                    authorization_archive_worker,
                    std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                )
                .await;
                if let Err(failure) = archive_report.summary {
                    failures.push(failure.to_string());
                }
                let projector_report = shutdown_authorization_projector(
                    authorization_projector,
                    std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                )
                .await;
                if let Err(failure) = projector_report.summary {
                    failures.push(failure.to_string());
                }
                let projection_report = shutdown_projection_worker(
                    projection_worker,
                    std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                )
                .await;
                if let Err(failure) = projection_report.summary {
                    failures.push(failure.to_string());
                }
                if let Some(failure) =
                    stop_authority_source_outcome_runtime(authority_source_outcome_runtime.take())
                        .await
                {
                    failures.push(failure);
                }
                if !failures.is_empty() {
                    return Err(anyhow::anyhow!(
                        "delegation expiry startup failed: {error}; rollback failed: {}",
                        failures.join("; ")
                    ));
                }
                return Err(anyhow::anyhow!(error));
            }
        };

    worker_ownership
        .0
        .push(delegation_expiry_worker.join.abort_handle());
    // ORG_SCOPE outbox 投影 worker 启动点：配置已在启动最前端（旗标冻结之后、
    // 任何 DB 连接/worker 之前）fail-fast 解析并冻结为 org_scope_projector_config；
    // 此处仅当该配置存在（旗标开启）时以预校验配置启动唯一消费者，旗标关闭时
    // 不 spawn、不注册关闭责任（保持 None）。start 在 spawn 前还会再次 validate
    // （双重 fail-closed）。启动顺序：旧 projection worker → 新投影 worker →
    // 归档 worker → 委托到期对账 worker → ORG_SCOPE projector → 审计回放 worker；
    // 关闭严格逆序 cancel→bounded join。start 失败（仅剩 spawn 前身份校验）发生
    // 在任何 ORG 任务启动之前：按启动逆序回滚已启动 worker 后拒绝启动（见
    // rollback_started_workers_after_org_scope_failure）。
    let org_scope_projector: Option<OrgScopeProjectorHandle> = match org_scope_projector_config {
        Some(config) => {
            match start_org_scope_projector(
                Arc::new(SqlxOrgScopeRepository::new(db.clone())),
                config,
            ) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    tracing::error!(
                        error = %error,
                        error_code = "ORG_SCOPE_PROJECTOR_START_INVALID",
                        "org scope projector failed to start; refusing startup"
                    );
                    if let Some(failure) = rollback_started_workers_after_org_scope_failure(
                        &mut authority_source_outcome_runtime,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    )
                    .await
                    {
                        return Err(anyhow::anyhow!(failure));
                    }
                    return Err(anyhow::anyhow!(error));
                }
            }
        }
        None => None,
    };

    if let Some(handle) = &org_scope_projector {
        worker_ownership.0.push(handle.join.abort_handle());
    }
    let audit_replay_worker: Option<AuditReplayWorkerHandle> = if matches!(
        message_transport,
        astral_common::config::MessageTransport::Rabbit
    ) {
        Some(start_audit_replay_worker(
            db.clone(),
            audit_replay_producer.clone(),
        ))
    } else {
        None
    };

    if let Some(handle) = &audit_replay_worker {
        worker_ownership.0.push(handle.join.abort_handle());
    }
    // 注入 audit.log consumer 的 DB pool for either local or Rabbit handlers.
    astral_mq::consumers::set_audit_log_db(db.clone());

    // 传输装配（表达式：分支内局部句柄通过元组返回到函数作用域，保证
    // RAII 句柄存活到 bind 失败 / 回滚 / 正常关闭的全部路径）。
    // - Local：audit/invalidation owner 消费循环持有 RuntimeTaskHandle
    //  （Drop abort；进程关闭即静止），不再 fire-and-forget。
    // - Rabbit：MQ bootstrap 从 fire-and-forget（无限重试 + pending 永驻
    //  keepalive 任务）改为有界启动（MQ_BOOTSTRAP_MAX_ATTEMPTS 次 + capped
    //  backoff）；每次尝试持有 owned 连接，失败/放弃必须 close（未知连接结果
    //  绝不留活连接）；成功后连接由 RabbitMqRuntime 持有到本函数作用域结束
    //  （RAII 覆盖 bind 失败/启动失败回滚/正常关闭），keepalive 任务被所有权
    //  取代。幂等后端使用 durable DB store；Audit/DLQ 消费语义保持不变。
    // - 失效 fanout runtime（旗标开启时）在两个分支各自装配恰好一次；启动
    //  失败按启动逆序回滚已启动 worker 后拒绝启动。
    let (local_stop_tx, local_stop_rx) = tokio::sync::watch::channel(false);
    let (
        rabbit_runtime,
        invalidation_fanout_runtime,
        mut local_invalidation_relay,
        local_owner_tasks,
    ): (
        Option<RabbitMqRuntime>,
        Option<InvalidationFanoutRuntime>,
        Option<astral_mq::consumers::LocalInvalidationRelayHandle>,
        Vec<RuntimeTaskHandle>,
    ) = if matches!(
        message_transport,
        astral_common::config::MessageTransport::Local
    ) {
        let bus = match astral_mq::local_bus::global_local_bus() {
            Some(bus) => bus,
            None => {
                return Err(rollback_started_transport_and_workers(
                    anyhow::anyhow!(
                        "local transport requires a composite runtime-installed LocalBus"
                    ),
                    TransportOwners {
                        invalidation_fanout_runtime: None,
                        local_invalidation_relay: None,
                        local_stop_tx,
                        local_owner_tasks: Vec::new(),
                        rabbit_runtime: None,
                    },
                    WorkerOwners {
                        authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                        audit_replay_worker,
                        org_scope_projector,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    },
                )
                .await);
            }
        };
        let audit_receiver = match bus.register(
            astral_mq::config::QUEUE_AUDIT_LOG,
            astral_mq::local_bus::LocalOwner::TrustGraph,
        ) {
            Ok(receiver) => receiver,
            Err(error) => {
                return Err(rollback_started_transport_and_workers(
                    anyhow::Error::msg(error.to_string()),
                    TransportOwners {
                        invalidation_fanout_runtime: None,
                        local_invalidation_relay: None,
                        local_stop_tx,
                        local_owner_tasks: Vec::new(),
                        rabbit_runtime: None,
                    },
                    WorkerOwners {
                        authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                        audit_replay_worker,
                        org_scope_projector,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    },
                )
                .await);
            }
        };
        let local_audit_consumer = RuntimeTaskHandle::spawn(
            "trustgraph-local-audit-consumer",
            consume_local_until_stopped(audit_receiver, local_stop_rx.clone()),
        );
        let invalidation_receiver = match bus.register(
            astral_mq::config::QUEUE_AUTHORIZATION_INVALIDATION,
            astral_mq::local_bus::LocalOwner::AuthorizationInvalidation,
        ) {
            Ok(receiver) => receiver,
            Err(error) => {
                return Err(rollback_started_transport_and_workers(
                    anyhow::Error::msg(error.to_string()),
                    TransportOwners {
                        invalidation_fanout_runtime: None,
                        local_invalidation_relay: None,
                        local_stop_tx,
                        local_owner_tasks: vec![local_audit_consumer],
                        rabbit_runtime: None,
                    },
                    WorkerOwners {
                        authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                        audit_replay_worker,
                        org_scope_projector,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    },
                )
                .await);
            }
        };
        let local_invalidation_consumer = RuntimeTaskHandle::spawn(
            "trustgraph-local-invalidation-consumer",
            consume_local_until_stopped(invalidation_receiver, local_stop_rx),
        );
        // 本地恢复 relay（source commit 直发路径）：句柄持有到函数作用域，
        // 正常关闭 cancel→有界 join；Drop 即信号+abort（agent921 新签名落地）。
        let relay_handle = astral_mq::consumers::spawn_local_invalidation_relay(
            db.clone(),
            bus.clone(),
            format!("trustgraph-invalidation-relay-{}", uuid::Uuid::new_v4()),
        );
        crate::api::side_effects::init_local_mq_producer(
            bus.clone(),
            state.config.region_id.clone(),
        );
        register_mq_producer(Arc::new(TrustGraphMqProducer {
            inner: astral_mq::producer::Producer::new_local(
                bus.clone(),
                state.config.region_id.clone(),
            ),
        }));
        // 失效 fanout（Local 传输，无条件装配 LocalBus-only supervisor）：
        // 单机 Local 传输下 hub 健康监督是默认必需品——warm 后 strict 门只有
        // owners_ready 实际监控 + 周期 durable 对账才能清门，缺装配会让 hub
        // 永远 Suspect、内存 evidence 永不 serve。ASTRAL_INVALIDATION_FANOUT_
        // ENABLED 只门禁 Rabbit 传输分支；Local 分支不启动 relay/inbox（跨节点
        // Rabbit 语义），default-off 关闭的只是跨节点 fanout。NodeIdentity 从
        // 启动期冻结的 region/node 配置派生并在此校验（非法值拒绝启动），不
        // 依赖 fanout 旗标可选 identity。
        let local_fanout = {
            // 二次 warm 证明（composite main 在 spawn services 前已 warm 过一次）：
            // 本装配的 warm 发生在 listener bind 之前（shape test 钉住），此时
            // TrustGraph HTTP 未 serve、不存在本 runtime 的在途写请求；warmup
            // 期间 hub 读面 defer 到 durable（fail-closed），writer lease 由
            // composite 持有，strict 门保持到 reconcile 证明 durable——与 warm
            // 快照竞态的在途写入由首次 reconcile 补齐后才清门，绝不以旧内存
            // evidence serve。standalone Local 模式下本 warm 是唯一一次 warm。
            let identity = match astral_mq::NodeIdentity::try_from_parts(
                state.config.region_id.clone(),
                state.config.node_id.clone(),
            ) {
                Ok(identity) => identity,
                Err(error) => {
                    return Err(rollback_started_transport_and_workers(
                        anyhow::anyhow!("invalid local-bus fanout node identity: {error}"),
                        TransportOwners {
                            invalidation_fanout_runtime: None,
                            local_invalidation_relay: Some(relay_handle),
                            local_stop_tx,
                            local_owner_tasks: vec![
                                local_audit_consumer,
                                local_invalidation_consumer,
                            ],
                            rabbit_runtime: None,
                        },
                        WorkerOwners {
                            authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                            audit_replay_worker,
                            org_scope_projector,
                            delegation_expiry_worker,
                            authorization_archive_worker,
                            authorization_projector,
                            projection_worker,
                        },
                    )
                    .await);
                }
            };
            match start_local_projection_supervisor(
                db.clone(),
                bus.clone(),
                identity,
                state.authorization_fence_provider.clone(),
            ) {
                Ok(runtime) => Some(runtime),
                Err(failure) => {
                    tracing::error!(
                        error_code = "INVALIDATION_FANOUT_START_FAILED",
                        "invalidation fanout runtime failed to start; refusing startup"
                    );
                    return Err(rollback_started_transport_and_workers(
                        anyhow::anyhow!("invalidation fanout runtime failed to start: {failure}"),
                        TransportOwners {
                            invalidation_fanout_runtime: None,
                            local_invalidation_relay: Some(relay_handle),
                            local_stop_tx,
                            local_owner_tasks: vec![
                                local_audit_consumer,
                                local_invalidation_consumer,
                            ],
                            rabbit_runtime: None,
                        },
                        WorkerOwners {
                            authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                            audit_replay_worker,
                            org_scope_projector,
                            delegation_expiry_worker,
                            authorization_archive_worker,
                            authorization_projector,
                            projection_worker,
                        },
                    )
                    .await);
                }
            }
        };
        (
            None,
            local_fanout,
            Some(relay_handle),
            vec![local_audit_consumer, local_invalidation_consumer],
        )
    } else {
        let rabbit_liveness = ChannelLiveness::new();
        let rabbit_runtime = match bootstrap_mq_with_bounded_retry(
            RabbitMqBootstrapAttempt {
                rabbitmq_url: rabbitmq_url.clone(),
                quarantine_db: dlq_quarantine_db.clone(),
                audit_replay_producer: audit_replay_producer.clone(),
                liveness: rabbit_liveness,
                owned_connection: None,
            },
            MQ_BOOTSTRAP_MAX_ATTEMPTS,
            MQ_BOOTSTRAP_BACKOFF_CAP,
        )
        .await
        {
            Ok(runtime) => runtime,
            Err(failure) => {
                tracing::error!(
                    error_code = "MQ_BOOTSTRAP_EXHAUSTED",
                    max_attempts = MQ_BOOTSTRAP_MAX_ATTEMPTS,
                    "rabbit mq bootstrap exhausted the bounded retry budget; refusing startup"
                );
                return Err(rollback_started_transport_and_workers(
                    anyhow::anyhow!("rabbit mq bootstrap failed after bounded retries: {failure}"),
                    TransportOwners {
                        invalidation_fanout_runtime: None,
                        local_invalidation_relay: None,
                        local_stop_tx,
                        local_owner_tasks: Vec::new(),
                        rabbit_runtime: None,
                    },
                    WorkerOwners {
                        authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                        audit_replay_worker,
                        org_scope_projector,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    },
                )
                .await);
            }
        };
        // 失效 fanout（Rabbit 传输）：旗标开启时安装 hub + warm + markSuspect
        // strict 门 + 每节点 topology/relay/inbox + 2s reconcile supervisor；
        // 清门需要「owned 连接实际可用 + 心跳新鲜 + durable 全量对账成功」。
        let rabbit_fanout = if invalidation_fanout_enabled {
            let identity = invalidation_node_identity
                .clone()
                .expect("fanout node identity is validated before any worker starts");
            match start_invalidation_fanout_runtime(
                db.clone(),
                FanoutWiring::Rabbit {
                    connection: rabbit_runtime.connection_handle(),
                    liveness: rabbit_runtime.liveness(),
                },
                identity,
                state.authorization_fence_provider.clone(),
            )
            .await
            {
                Ok(runtime) => Some(runtime),
                Err(failure) => {
                    tracing::error!(
                        error_code = "INVALIDATION_FANOUT_START_FAILED",
                        "invalidation fanout runtime failed to start; refusing startup"
                    );
                    return Err(rollback_started_transport_and_workers(
                        anyhow::anyhow!("invalidation fanout runtime failed to start: {failure}"),
                        TransportOwners {
                            invalidation_fanout_runtime: None,
                            local_invalidation_relay: None,
                            local_stop_tx,
                            local_owner_tasks: Vec::new(),
                            rabbit_runtime: Some(rabbit_runtime),
                        },
                        WorkerOwners {
                            authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                            audit_replay_worker,
                            org_scope_projector,
                            delegation_expiry_worker,
                            authorization_archive_worker,
                            authorization_projector,
                            projection_worker,
                        },
                    )
                    .await);
                }
            }
        } else {
            None
        };
        (Some(rabbit_runtime), rabbit_fanout, None, Vec::new())
    };
    let mut invalidation_fanout_runtime = Some(InvalidationTransportRuntime::new(
        invalidation_fanout_runtime,
    ));
    let mut invalidation_transport_lifecycle = None;
    if let Some(context) = &invalidation_delivery_context {
        let owner = invalidation_fanout_runtime
            .as_mut()
            .expect("invalidation owner is retained until shutdown");
        if let Err(failure) = owner
            .start_delivery(&config, context, db.clone(), rabbit_runtime.as_ref())
            .await
        {
            return Err(rollback_started_transport_and_workers(
                anyhow::anyhow!("invalidation delivery startup failed: {failure}"),
                TransportOwners {
                    invalidation_fanout_runtime: invalidation_fanout_runtime.take(),
                    local_invalidation_relay: local_invalidation_relay.take(),
                    local_stop_tx,
                    local_owner_tasks,
                    rabbit_runtime,
                },
                WorkerOwners {
                    authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                    audit_replay_worker,
                    org_scope_projector,
                    delegation_expiry_worker,
                    authorization_archive_worker,
                    authorization_projector,
                    projection_worker,
                },
            )
            .await);
        }
        if let Err(failure) = owner
            .wait_until_ready(std::time::Duration::from_secs(15))
            .await
        {
            return Err(rollback_started_transport_and_workers(
                anyhow::anyhow!("invalidation delivery readiness failed: {failure}"),
                TransportOwners {
                    invalidation_fanout_runtime: invalidation_fanout_runtime.take(),
                    local_invalidation_relay: local_invalidation_relay.take(),
                    local_stop_tx,
                    local_owner_tasks,
                    rabbit_runtime,
                },
                WorkerOwners {
                    authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                    audit_replay_worker,
                    org_scope_projector,
                    delegation_expiry_worker,
                    authorization_archive_worker,
                    authorization_projector,
                    projection_worker,
                },
            )
            .await);
        }
        invalidation_transport_lifecycle = owner.lifecycle();
    }

    // 将 /main/api/v1 下的所有路由合并到一个子路由，
    // 并在其上应用权限检查中间件（对齐 Java PermissionAspect.enforce()）
    let app = build_router(state, integration_config);

    tracing::info!(addr = %addr, "trustgraph service starting");

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(error) => {
            return Err(rollback_started_transport_and_workers(
                error.into(),
                TransportOwners {
                    invalidation_fanout_runtime: invalidation_fanout_runtime.take(),
                    local_invalidation_relay: local_invalidation_relay.take(),
                    local_stop_tx,
                    local_owner_tasks,
                    rabbit_runtime,
                },
                WorkerOwners {
                    authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                    audit_replay_worker,
                    org_scope_projector,
                    delegation_expiry_worker,
                    authorization_archive_worker,
                    authorization_projector,
                    projection_worker,
                },
            )
            .await);
        }
    };
    // 跨城 P4 runtime（唯一运行入口，default-off）：bind 成功后、serve 之前恰好
    // 启动一次，RAII 句柄持有到 graceful shutdown。Disabled → dormant 句柄
    // （零 IO、零任务）。Enabled 路径 fail-closed：一次性 durable 启动许可
    // （node key / authoritative scope 注册表缺失即拒绝；本装配绝不注册密钥
    // 或授权）→ 真实 lapin 传输（publisher confirm）→ 有界 outbox relay +
    // inbound worker；broker confirm 只是 outbox 传输语义，绝不充当 activation
    // proof（activation 仅由双城 durable commit receipts 铸造）。启动失败按
    // 启动严格逆序回滚（fanout → 本地 relay → 既有 worker）后拒绝进程启动，
    // 不留半运行状态。
    let mut cross_city_runtime =
        match start_cross_city_runtime(db.clone(), cross_city_start_decision).await {
            Ok(handle) => {
                tracing::info!(
                    active = handle.is_active(),
                    "cross-city runtime start resolved (active=true: enabled workers running; \
                 active=false: default-off dormant with zero I/O)"
                );
                Some(handle)
            }
            Err(failure) => {
                tracing::error!(
                    error = %failure,
                    error_code = "CROSS_CITY_RUNTIME_START_FAILED",
                    "cross-city runtime failed to start; refusing startup"
                );
                return Err(rollback_started_transport_and_workers(
                    anyhow::anyhow!("cross-city runtime failed to start: {failure}"),
                    TransportOwners {
                        invalidation_fanout_runtime: invalidation_fanout_runtime.take(),
                        local_invalidation_relay: local_invalidation_relay.take(),
                        local_stop_tx,
                        local_owner_tasks,
                        rabbit_runtime,
                    },
                    WorkerOwners {
                        authority_source_outcome_runtime: &mut authority_source_outcome_runtime,
                        audit_replay_worker,
                        org_scope_projector,
                        delegation_expiry_worker,
                        authorization_archive_worker,
                        authorization_projector,
                        projection_worker,
                    },
                )
                .await);
            }
        };
    let shutdown_invalidation_transport_lifecycle = invalidation_transport_lifecycle.clone();
    let (serve_stop_tx, serve_stop_rx) = tokio::sync::oneshot::channel();
    let (drain_started_tx, mut drain_started_rx) = tokio::sync::oneshot::channel();
    let server_result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown => {}
                _ = serve_stop_rx => {}
            }
            if let Some(lifecycle) = shutdown_invalidation_transport_lifecycle {
                lifecycle.begin_shutdown();
            }
            if let Some(hub) = astral_db::memory_projection_hub() {
                hub.mark_runtime_owner_failed("trustgraph runtime shutting down");
            }
            let _ = drain_started_tx.send(());
        })
        .into_future();
    tokio::pin!(server_result);
    let server_result: anyhow::Result<()> = tokio::select! {
        result = &mut server_result => {
            if let Some(hub) = astral_db::memory_projection_hub() {
                hub.mark_runtime_owner_failed("trustgraph HTTP owner stopped");
            }
            if let Some(lifecycle) = invalidation_transport_lifecycle.as_ref() {
                lifecycle.begin_shutdown();
            }
            result.map_err(Into::into)
        },
        _ = &mut drain_started_rx => {
            match tokio::time::timeout(std::time::Duration::from_secs(30), &mut server_result).await {
                Ok(result) => result.map_err(Into::into),
                Err(_) => Err(anyhow::anyhow!("TrustGraph HTTP drain timed out; handler outcomes unknown")),
            }
        }
        failure = async {
            match cross_city_runtime.as_mut() {
                Some(handle) => handle.wait_for_failure().await,
                None => std::future::pending().await,
            }
        } => {
            if let Some(hub) = astral_db::memory_projection_hub() {
                hub.mark_runtime_owner_failed("cross-city required worker stopped");
            }
            let _ = serve_stop_tx.send(());
            match tokio::time::timeout(
                std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                &mut server_result,
            ).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::error!(%error, "server shutdown after cross-city failure"),
                Err(_) => tracing::error!("server shutdown after cross-city failure timed out"),
            }
            Err(anyhow::anyhow!("cross-city runtime worker failed: {failure}"))
        }
        death = async {
            match authority_source_outcome_runtime.as_mut() {
                Some(handle) => handle.wait_for_death().await,
                None => std::future::pending().await,
            }
        } => {
            // Required reconciliation runtime death fails readiness closed via
            // the existing hub owner-failure API; no blanket clears, and the
            // hub never returns to serving on this path.
            if let Some(hub) = astral_db::memory_projection_hub() {
                hub.mark_runtime_owner_failed(format!(
                    "code=trustgraph.authority_source_outcome_runtime_death;reason={death}"
                ));
            }
            let _ = serve_stop_tx.send(());
            match tokio::time::timeout(
                std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                &mut server_result,
            ).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::error!(%error, "server shutdown after authority source outcome runtime death"),
                Err(_) => tracing::error!("server shutdown after authority source outcome runtime death timed out"),
            }
            Err(anyhow::anyhow!(
                "authority source outcome reconciliation runtime died: {death}"
            ))
        }
        failure = async {
            match invalidation_transport_lifecycle.as_ref() {
                Some(lifecycle) => lifecycle.wait_for_failure().await,
                None => std::future::pending().await,
            }
        } => {
            if let Some(hub) = astral_db::memory_projection_hub() {
                hub.mark_runtime_owner_failed(format!(
                    "code=trustgraph.invalidation_transport_owner_death;reason={failure}"
                ));
            }
            let _ = serve_stop_tx.send(());
            match tokio::time::timeout(
                std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
                &mut server_result,
            ).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::error!(%error, "server shutdown after invalidation transport owner death"),
                Err(_) => tracing::error!("server shutdown after invalidation transport owner death timed out"),
            }
            Err(anyhow::anyhow!(
                "invalidation transport owner died after readiness: {failure}"
            ))
        }
    };
    let batch_shutdown_result = api::async_tracker::tracker()
        .shutdown_tasks(std::time::Duration::from_secs(30))
        .await;
    // 关闭严格逆序：跨城 runtime 最后启动 → 最先关闭（有界 join；worker Err/
    // join 超时与既有 worker 一样转为进程错误，绝不静默吞掉断流状态）。dormant
    // 句柄零任务，报告恒为完成+空。随后才是 fanout、本地 relay 与既有 worker。
    let cross_city_shutdown_report = cross_city_runtime
        .take()
        .map(|handle| handle.shutdown(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS)));
    let server_result = match cross_city_shutdown_report {
        Some(report) => {
            let report = report.await;
            if !report.completed_within_bound {
                tracing::error!(
                    "cross-city runtime workers did not stop within the shutdown bound"
                );
                Err(anyhow::anyhow!(
                    "cross-city runtime shutdown did not complete within the bound"
                ))
            } else if let Some(failure) = report
                .outcomes
                .iter()
                .find_map(|outcome| outcome.as_ref().err())
            {
                tracing::error!(reason = %failure, "cross-city runtime worker failed");
                Err(anyhow::anyhow!(
                    "cross-city runtime worker failed: {failure}"
                ))
            } else {
                server_result
            }
        }
        None => server_result,
    };
    let delivery_shutdown_report = match invalidation_fanout_runtime.as_mut() {
        Some(transport) => {
            transport
                .shutdown_transport(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS))
                .await
        }
        None => Ok(()),
    };
    // Fanout and recovery producers drain before Local receivers or Rabbit close.
    // Early-return rollback retains the runtime's abort-on-drop ownership.
    let fanout_shutdown_report = match invalidation_fanout_runtime.as_mut() {
        Some(fanout) => Some(
            fanout
                .shutdown_fanout(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS))
                .await,
        ),
        None => None,
    };
    // Local 传输：本地恢复 relay 启动先于 fanout 装配，按严格逆序在 fanout
    // 之后、既有 worker 之前静止：cancel（标记 hub suspect）→ 有界 join；
    // 超时/异常转为进程错误，绝不静默。
    let local_relay_shutdown_report = match local_invalidation_relay.take() {
        Some(relay) => {
            relay.cancel();
            Some(relay.join().await)
        }
        None => None,
    };
    // 正常关闭：启动逆序逐个 cancel→bounded join（审计回放 → ORG_SCOPE
    // projector（仅旗标开启时）→ 委托到期对账 → 归档 → 新投影 → 旧投影 worker）。
    // join 超时/panic/Err 都会让进程退出码显式失败，绝不静默吞掉断流状态；
    // 归档 worker 的运行统计在关闭时打印，供对账观测。
    let worker_result = if let Some(worker) = audit_replay_worker {
        Some(shutdown_audit_replay_worker(worker, "graceful-shutdown").await)
    } else {
        None
    };
    // ORG_SCOPE projector：启动顺序在委托到期对账 worker 之后、审计回放之前，
    // 按关闭严格逆序在审计回放之后、委托到期对账之前 cancel→bounded join；
    // 旗标关闭时从未启动，None 直接跳过（run 统计由 worker 自身关闭时打印，
    // 供对账观测）。
    let org_scope_report = match org_scope_projector {
        Some(handle) => {
            let org_scope_shutdown_timeout = org_scope_projector_shutdown_timeout(&handle);
            Some(shutdown_org_scope_projector(handle, org_scope_shutdown_timeout).await)
        }
        None => None,
    };
    // 委托到期对账 worker：启动逆序第三位（ORG_SCOPE projector 之后、归档之前）。
    let delegation_expiry_report = shutdown_delegation_expiry_worker(
        delegation_expiry_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    let archive_report = shutdown_authorization_archive_worker(
        authorization_archive_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Ok(archive_summary) = &archive_report.summary {
        tracing::info!(
            claimed = archive_summary.intents_claimed,
            archived = archive_summary.intents_archived,
            resumed = archive_summary.intents_resumed,
            retried = archive_summary.intents_retried,
            quarantined = archive_summary.intents_quarantined,
            unknown = archive_summary.intents_unknown,
            budget_exhausted = archive_summary.intents_budget_exhausted,
            no_work_cycles = archive_summary.no_work_cycles,
            "authorization archive worker final run summary"
        );
    }
    let projector_report = shutdown_authorization_projector(
        authorization_projector,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Err(projector_failure) = &projector_report.summary {
        tracing::error!(reason = %projector_failure, "authorization projector failed to stop cleanly");
    }
    // 旧 projection worker：启动顺序第一位（审计回放之前），按关闭严格逆序在
    // 最后 cancel→bounded join；join 超时/panic 与其他 worker 一样转为进程错误。
    let projection_worker_report = shutdown_projection_worker(
        projection_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    let producer_drain_result =
        tokio::time::timeout(std::time::Duration::from_secs(4_200), producers_drained).await;
    let mut local_consumer_failures = Vec::new();
    if let Err(failure) = delivery_shutdown_report {
        local_consumer_failures.push(failure);
    }
    if producer_drain_result.is_err() {
        local_consumer_failures
            .push("TrustGraph producer drain barrier timed out; outcome unknown".into());
    }
    let audit_result = astral_common::audit::drain_owned_audit_tasks(
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    let _ = local_stop_tx.send(true);
    if let Err(failure) = batch_shutdown_result {
        local_consumer_failures.push(failure.to_string());
    }
    if let Err(failure) = audit_result {
        local_consumer_failures.push(failure);
    }
    if let Some(transport) = invalidation_fanout_runtime.take() {
        if let Err(failure) = transport
            .shutdown(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS))
            .await
        {
            local_consumer_failures.push(failure);
        }
    }
    for task in local_owner_tasks {
        if let Err(failure) = task
            .shutdown_join(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS))
            .await
        {
            local_consumer_failures.push(failure);
        }
    }
    if let Some(runtime) = rabbit_runtime {
        if let Err(failure) = runtime
            .shutdown(std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS))
            .await
        {
            local_consumer_failures.push(failure);
        }
    }
    // Authority source outcome reconciliation runtime：worker 序列中最先启动，
    // 按严格逆序最后停止——位于 HTTP/request drain、tracked batch producers
    // drain、owned audit drain 与本地 consumer/Rabbit 关闭之后。有界 graceful
    // drain：在途 cycle 受 <=10s deadline 约束；未知取消只会留下 durable lease
    // pending，绝不重放 source。失败与 panic 一律转为进程错误，绝不静默。
    if let Some(handle) = authority_source_outcome_runtime.take() {
        if let Err(failure) = handle
            .shutdown(astral_db::authority_source_runtime::SOURCE_OUTCOME_SHUTDOWN_JOIN_TIMEOUT)
            .await
        {
            local_consumer_failures.push(failure);
        }
    }
    if !local_consumer_failures.is_empty() {
        return Err(anyhow::anyhow!(
            "local consumer drain failed: {}",
            local_consumer_failures.join("; ")
        ));
    }
    // fanout runtime：最后启动 → 关闭失败最先转为进程错误（严格逆序）。
    if let Some(Err(failure)) = &fanout_shutdown_report {
        return Err(anyhow::anyhow!(
            "invalidation fanout runtime shutdown failed: {failure}"
        ));
    }
    if let Some(Err(failure)) = &local_relay_shutdown_report {
        return Err(anyhow::anyhow!(
            "local invalidation relay shutdown failed: {failure}"
        ));
    }
    if let Some(Err(error)) = worker_result {
        return Err(anyhow::anyhow!(error));
    }
    if let Some(report) = org_scope_report {
        if let Err(failure) = report.summary {
            return Err(anyhow::anyhow!(
                "org scope projector shutdown failed: {failure}"
            ));
        }
    }
    if let Err(delegation_expiry_failure) = delegation_expiry_report.summary {
        return Err(anyhow::anyhow!(
            "delegation expiry worker shutdown failed: {delegation_expiry_failure}"
        ));
    }
    if let Err(archive_failure) = archive_report.summary {
        return Err(anyhow::anyhow!(
            "authorization archive worker shutdown failed: {archive_failure}"
        ));
    }
    projector_report
        .summary
        .map_err(|failure| anyhow::anyhow!("authorization projector shutdown failed: {failure}"))?;
    if let Err(projection_worker_failure) = projection_worker_report.summary {
        return Err(anyhow::anyhow!(
            "source-correlation worker shutdown failed: {projection_worker_failure}"
        ));
    }
    server_result?;

    Ok(())
}

/// Startup-frozen SDK integration configuration used by the TrustGraph router.
///
/// Loading this value does not validate the database schema or start workers.
pub struct RouterIntegrationConfig(
    Option<Arc<crate::service::integration_authorization::IntegrationConfig>>,
);

impl RouterIntegrationConfig {
    /// memory—v1: Router assembly without integration routes, independent of the
    /// process environment (for explicitly composed in-process routers).
    pub fn disabled() -> Self {
        Self(None)
    }

    /// Load and validate the same integration settings as the standalone runtime.
    /// The host must separately perform all applicable startup and schema gates.
    ///
    /// memory—v1
    pub fn from_env() -> Result<Self, &'static str> {
        crate::service::integration_authorization::IntegrationConfig::from_env().map(Self)
    }

    /// Whether integration routes are configured and their schema gates apply.
    ///
    /// memory—v1
    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }
}

/// Assemble the same TrustGraph router used by the standalone runtime.
///
/// The state and integration configuration must be startup-frozen and the host
/// must retain the existing listener, schema, worker, and readiness gates.
/// Constructing a router does not authorize opening a listener.
///
/// memory—v1
pub fn build_router(state: AppState, integration_config: RouterIntegrationConfig) -> Router {
    // 将 /main/api/v1 下的所有路由合并到一个子路由，
    // 并在其上应用权限检查中间件（对齐 Java PermissionAspect.enforce()）
    let api_routes = Router::new()
        .merge(api::rules::rule_routes())
        .merge(api::rule_sets::rule_set_routes())
        .merge(api::audit::audit_routes())
        .merge(api::audit_replay::audit_replay_routes())
        .merge(api::simulation::simulation_routes())
        .merge(api::approval::approval_routes())
        .merge(api::templates::template_routes())
        .merge(api::delegation::delegation_routes())
        .merge(api::stats::stats_routes())
        .merge(api::authorization_observations::authorization_observation_routes())
        .merge(api::sod::sod_routes())
        .merge(api::tenants::tenant_routes())
        .merge(api::platform_packages::platform_package_routes())
        .merge(api::departments::department_routes())
        .merge(api::personal_permissions::personal_permission_routes())
        .merge(api::inheritance::inheritance_routes())
        .merge(api::cross_org_grants::cross_org_grant_routes())
        // DomainControl 拆分后的 7 个独立模块
        .merge(api::domains::domain_routes())
        .merge(api::resource_types::resource_type_routes())
        .merge(api::permission_actions::permission_action_routes())
        .merge(api::user_levels::user_level_routes())
        .merge(api::user_gradings::user_grading_routes())
        .merge(api::level_templates::level_template_routes())
        .merge(api::user_cards::user_card_routes())
        .merge(api::card_templates::card_template_routes())
        .merge(api::global_admin::global_admin_routes())
        .merge(api::emergency::emergency_routes())
        .merge(api::governance_routes::governance_routes())
        // 内部测试控制面（默认不注册任何路由；启用后仅只读 worker-id 探针）
        .merge(api::test_control::test_control_routes(
            state.test_control.as_ref(),
        ));
    let api_routes = if state.org_scope_enabled {
        api_routes
            .merge(api::org_authorities::org_authority_edge_routes())
            .merge(api::org_authorities::org_unit_card_routes())
            .merge(api::org_authorities::org_membership_routes())
            .merge(api::org_authorities::org_scope_request_routes())
    } else {
        api_routes
    }
    .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        api::permission_check::permission_check_middleware,
    ));

    let integration_routes: Router<AppState> = match integration_config.0 {
        Some(config) => api::integrations::routes(Arc::new(
            crate::service::integration_authorization::IntegrationAuthorizationService {
                db: state.db.clone(),
                engine: state.engine.clone(),
                config,
                org_scope_enabled: state.org_scope_enabled,
                authority_provider: state.authorization_fence_provider.clone(),
                authority_required: state.config.authority_runtime_mode.requires_authority(),
            },
        ))
        .with_state(()),
        None => Router::new(),
    };
    Router::new()
        .nest("/main/api/v1", api_routes)
        .merge(integration_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            gateway_signature_middleware,
        ))
        .layer(axum::middleware::from_fn(global_exception_handler))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

async fn shutdown_audit_replay_worker(
    worker: AuditReplayWorkerHandle,
    phase: &str,
) -> Result<(), String> {
    worker.cancellation.cancel();
    let mut join = worker.join;
    match tokio::time::timeout(
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
        &mut join,
    )
    .await
    {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(format!(
            "audit replay worker failed during {phase}: {error}"
        )),
        Ok(Err(error)) => Err(format!(
            "audit replay worker join failed during {phase}: {error}"
        )),
        Err(_) => {
            join.abort();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut join).await;
            Err(format!(
                "audit replay worker shutdown timed out during {phase}; durable outcome unknown"
            ))
        }
    }
}

async fn shutdown_signal(signal_failure: tokio::sync::oneshot::Sender<String>) {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => Ok(()),
            Err(error) => {
                tracing::warn!(%error, "failed to install Ctrl-C handler");
                Err(error.to_string())
            }
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
                Ok(())
            }
            Err(error) => {
                tracing::warn!(%error, "failed to install terminate handler");
                Err(error.to_string())
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<Result<(), String>>();

    let result = tokio::select! {
        result = ctrl_c => result,
        result = terminate => result,
    };
    if let Err(reason) = result {
        let _ = signal_failure.send(reason);
    }
}

fn finish_after_signal_failure(
    result: anyhow::Result<()>,
    signal_failure: Result<String, tokio::sync::oneshot::error::RecvError>,
) -> anyhow::Result<()> {
    match signal_failure {
        Ok(reason) => match result {
            Ok(()) => Err(anyhow::anyhow!(
                "TrustGraph shutdown signal failed: {reason}"
            )),
            Err(error) => {
                Err(error.context(format!("TrustGraph shutdown signal also failed: {reason}")))
            }
        },
        Err(_) => result,
    }
}

/// Authority source outcome reconciliation runtime 的失败路径停止点：worker
/// 序列中最先启动，因此在每条回滚序列中最后有界停止。在途 cycle 受 <=10s
/// deadline 约束；超时/失败/panic 一律转为返回错误，绝不静默。provider 缺席
/// （None，strict gate 下 provider 缺失即启动失败）恒为完成。回滚保留前序
/// 关闭失败，同时继续执行此最后停止点；Drop 只覆盖取消与提前退出兜底。
/// 中断 cycle 留在 unknown-leased 态，恢复先对账，绝不重放 source。
async fn stop_authority_source_outcome_runtime(
    handle: Option<astral_db::authority_source_runtime::AuthoritySourceOutcomeRuntimeHandle>,
) -> Option<String> {
    match handle {
        Some(handle) => handle
            .shutdown(astral_db::authority_source_runtime::SOURCE_OUTCOME_SHUTDOWN_JOIN_TIMEOUT)
            .await
            .err(),
        None => None,
    }
}

async fn rollback_started_transport_and_workers(
    startup_error: anyhow::Error,
    transport_owners: TransportOwners,
    workers: WorkerOwners<'_>,
) -> anyhow::Error {
    let TransportOwners {
        mut invalidation_fanout_runtime,
        local_invalidation_relay,
        local_stop_tx,
        local_owner_tasks,
        rabbit_runtime,
    } = transport_owners;
    let WorkerOwners {
        authority_source_outcome_runtime,
        audit_replay_worker,
        org_scope_projector,
        delegation_expiry_worker,
        authorization_archive_worker,
        authorization_projector,
        projection_worker,
    } = workers;
    let mut failures = Vec::new();
    let shutdown_timeout = std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS);

    // Startup rollback consumes the transport owners in strict reverse order.
    if let Some(fanout) = invalidation_fanout_runtime.as_mut() {
        if let Err(failure) = fanout.shutdown_transport(shutdown_timeout).await {
            failures.push(format!("invalidation fanout shutdown failed: {failure}"));
        }
    }
    if let Some(relay) = local_invalidation_relay {
        relay.cancel();
        if let Err(failure) = relay.join().await {
            failures.push(format!(
                "local invalidation relay shutdown failed: {failure}"
            ));
        }
    }
    if let Some(transport) = invalidation_fanout_runtime.take() {
        if let Err(failure) = transport.shutdown(shutdown_timeout).await {
            failures.push(format!(
                "invalidation connection shutdown failed: {failure}"
            ));
        }
    }
    if let Err(failure) = local_stop_tx.send(true) {
        failures.push(format!("local stop signal failed: {failure:?}"));
    }
    for task in local_owner_tasks {
        if let Err(failure) = task.shutdown_join(shutdown_timeout).await {
            failures.push(format!("local runtime task shutdown failed: {failure}"));
        }
    }
    if let Some(runtime) = rabbit_runtime {
        if let Err(failure) = runtime.shutdown(shutdown_timeout).await {
            failures.push(format!("Rabbit runtime shutdown failed: {failure}"));
        }
    }
    if let Some(failure) = rollback_started_workers_after_mq_bootstrap_failure(
        authority_source_outcome_runtime,
        audit_replay_worker,
        org_scope_projector,
        delegation_expiry_worker,
        authorization_archive_worker,
        authorization_projector,
        projection_worker,
    )
    .await
    {
        failures.push(failure);
    }

    if failures.is_empty() {
        startup_error
    } else {
        startup_error.context(format!(
            "TrustGraph startup rollback failed: {}",
            failures.join("; ")
        ))
    }
}

/// ORG_SCOPE projector 启动点失败后的已启动 worker 回滚：按启动严格逆序
/// cancel→bounded join（委托到期对账 → 归档 → 新投影 → 旧 projection worker →
/// authority source outcome runtime，均为 ORG_SCOPE projector 启动点之前的
/// 任务）。任一 worker 未干净停止（join 超时/panic/Err）都作为首要失败返回
/// 并转为进程错误，绝不静默吞掉；全部干净停止返回 None。与 main 既有失败分支
/// 共用同一 SHUTDOWN_JOIN_TIMEOUT_SECS 有界超时。
async fn rollback_started_workers_after_org_scope_failure(
    authority_source_outcome_runtime: &mut Option<
        astral_db::authority_source_runtime::AuthoritySourceOutcomeRuntimeHandle,
    >,
    delegation_expiry_worker: DelegationExpiryWorkerHandle,
    authorization_archive_worker: AuthorizationArchiveWorkerHandle,
    authorization_projector: AuthorizationProjectorHandle,
    projection_worker: ProjectionWorkerHandle,
) -> Option<String> {
    let mut failures = Vec::new();
    let delegation_expiry_report = shutdown_delegation_expiry_worker(
        delegation_expiry_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Err(failure) = delegation_expiry_report.summary {
        tracing::error!(
            reason = %failure,
            "delegation expiry worker did not stop cleanly after \
             org scope projector startup failure"
        );
        failures.push(format!(
            "delegation expiry worker shutdown failed after org scope projector \
             startup failure: {failure}"
        ));
    }
    let archive_report = shutdown_authorization_archive_worker(
        authorization_archive_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Err(failure) = archive_report.summary {
        tracing::error!(
            reason = %failure,
            "authorization archive worker did not stop cleanly after \
             org scope projector startup failure"
        );
        failures.push(format!(
            "authorization archive worker shutdown failed after org scope \
             projector startup failure: {failure}"
        ));
    }
    let projector_report = shutdown_authorization_projector(
        authorization_projector,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Err(failure) = projector_report.summary {
        tracing::error!(
            reason = %failure,
            "authorization projector did not stop cleanly after \
             org scope projector startup failure"
        );
        failures.push(format!(
            "authorization projector shutdown failed after org scope projector \
             startup failure: {failure}"
        ));
    }
    let projection_worker_report = shutdown_projection_worker(
        projection_worker,
        std::time::Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS),
    )
    .await;
    if let Err(failure) = projection_worker_report.summary {
        tracing::error!(
            reason = %failure,
            "source-correlation worker did not stop cleanly after \
             org scope projector startup failure"
        );
        failures.push(format!(
            "source-correlation worker shutdown failed after org scope projector \
             startup failure: {failure}"
        ));
    }
    // Authority source outcome runtime 在 worker 序列中最先启动，回滚序列
    // 最后有界停止；前序失败不跳过该停止点。
    if let Some(failure) =
        stop_authority_source_outcome_runtime(authority_source_outcome_runtime.take()).await
    {
        failures.push(failure);
    }
    (!failures.is_empty()).then(|| failures.join("; "))
}

/// MQ bootstrap / 失效 fanout 启动点失败后的已启动 worker 回滚：按启动严格
/// 逆序 cancel→bounded join（审计回放 → ORG_SCOPE projector（仅旗标开启时）
/// → 委托到期对账 → 归档 → 新投影 → 旧 projection worker → authority source
/// outcome runtime）。任一 worker 未干净停止都作为首要失败返回并转为进程
/// 错误，绝不静默吞掉；全部干净停止返回 None。审计回放 worker 仅 Rabbit 传输
/// 启动（Local 传输为 None）。后五名 worker 复用 ORG_SCOPE 回滚 helper 的
/// 逆序与有界 join（其内部错误文案沿用 ORG 上下文，不影响失败语义与逆序契约）。
async fn rollback_started_workers_after_mq_bootstrap_failure(
    authority_source_outcome_runtime: &mut Option<
        astral_db::authority_source_runtime::AuthoritySourceOutcomeRuntimeHandle,
    >,
    audit_replay_worker: Option<AuditReplayWorkerHandle>,
    org_scope_projector: Option<OrgScopeProjectorHandle>,
    delegation_expiry_worker: DelegationExpiryWorkerHandle,
    authorization_archive_worker: AuthorizationArchiveWorkerHandle,
    authorization_projector: AuthorizationProjectorHandle,
    projection_worker: ProjectionWorkerHandle,
) -> Option<String> {
    let mut failures = Vec::new();
    if let Some(worker) = audit_replay_worker {
        if let Err(failure) = shutdown_audit_replay_worker(worker, "mq-bootstrap-failure").await {
            tracing::error!(
                reason = %failure,
                "audit replay worker did not stop cleanly after \
                 mq bootstrap failure"
            );
            failures.push(format!(
                "audit replay worker shutdown failed after mq bootstrap \
                 failure: {failure}"
            ));
        }
    }
    if let Some(handle) = org_scope_projector {
        let org_scope_shutdown_timeout = org_scope_projector_shutdown_timeout(&handle);
        let org_scope_report =
            shutdown_org_scope_projector(handle, org_scope_shutdown_timeout).await;
        if let Err(failure) = org_scope_report.summary {
            tracing::error!(
                reason = %failure,
                "org scope projector did not stop cleanly after \
                 mq bootstrap failure"
            );
            failures.push(format!(
                "org scope projector shutdown failed after mq bootstrap \
                 failure: {failure}"
            ));
        }
    }
    if let Some(failure) = rollback_started_workers_after_org_scope_failure(
        authority_source_outcome_runtime,
        delegation_expiry_worker,
        authorization_archive_worker,
        authorization_projector,
        projection_worker,
    )
    .await
    {
        failures.push(failure);
    }
    (!failures.is_empty()).then(|| failures.join("; "))
}

/// Rabbit MQ bootstrap 的 owned 尝试：每次 open 持有全新连接；open 失败或被
/// 放弃时由 bootstrap 循环调用 close_owned 关闭全部 owned 连接资源（未知/失败
/// 结果绝不留活连接）；每次尝试独立记账，无跨尝试预算残留。成功后连接移交
/// RabbitMqRuntime 持有到函数作用域结束（RAII），keepalive 任务被所有权取代。
struct RabbitMqBootstrapAttempt {
    rabbitmq_url: String,
    quarantine_db: sqlx::MySqlPool,
    audit_replay_producer: AuditReplayProducerSlot,
    liveness: ChannelLiveness,
    owned_connection: Option<Arc<Connection>>,
}

#[async_trait::async_trait]
impl MqConnectionAttempt for RabbitMqBootstrapAttempt {
    type Runtime = RabbitMqRuntime;

    async fn open(&mut self) -> Result<RabbitMqRuntime, String> {
        // 上一次尝试的残留（若有）已由 close_owned 清空；防御性再置空。
        self.owned_connection = None;
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Connection::connect(
                &self.rabbitmq_url,
                lapin::ConnectionProperties::default().enable_auto_recover(),
            ),
        )
        .await
        .map_err(|_| "TrustGraph Rabbit connect timed out".to_owned())?
        .map_err(|_| "TrustGraph Rabbit connect failed".to_owned())?;
        // lapin 4 的 Connection 不可 Clone：Arc 共享（fanout wiring / inbox
        // 重连闭包经由 Arc 克隆使用同一连接），所有权仍归本尝试。
        self.owned_connection = Some(Arc::new(conn));
        let channel = {
            let conn = self
                .owned_connection
                .as_ref()
                .expect("owned connection registered above");
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                init_mq_consumers(
                    conn,
                    &self.quarantine_db,
                    self.audit_replay_producer.clone(),
                ),
            )
            .await
            .map_err(|_| "TrustGraph Rabbit consumer setup timed out".to_owned())?
            .map_err(|_| "TrustGraph Rabbit consumer setup failed".to_owned())?
        };
        let owned = self
            .owned_connection
            .take()
            .expect("owned connection held above");
        self.liveness.mark_alive();
        Ok(RabbitMqRuntime::from_bootstrap(
            owned,
            channel,
            self.liveness.clone(),
        ))
    }

    async fn close_owned(&mut self, reason: &str) {
        if let Some(conn) = self.owned_connection.take() {
            close_owned_connection(conn, reason).await;
        }
        self.liveness.mark_dead();
    }
}

/// 在已连接的 owned 连接上完成 Rabbit 消费面初始化：durable DB 幂等后端
/// （migration preflight：表缺失/池不可用一律启动失败）、声明全部交换机/队列/
/// DLX 绑定、注入 producer、启动 TrustGraph 独占的 audit/DLQ 消费者（旧语义
/// 保持不变）并装配审计回放 producer 槽位。连接所有权留在调用方（bootstrap
/// 尝试），不再 spawn keepalive 任务。
async fn init_mq_consumers(
    conn: &Connection,
    quarantine_db: &sqlx::MySqlPool,
    audit_replay_producer: AuditReplayProducerSlot,
) -> Result<lapin::Channel, Box<dyn std::error::Error>> {
    // The durable DB store is the sole MQ idempotency backend.
    astral_mq::consumer::init_idempotency_db(quarantine_db.clone()).await?;
    // 1. 声明通道并启用 publisher confirms
    let channel = conn.create_channel().await?;
    astral_mq::producer::Producer::enable_confirms(&channel).await?;
    tracing::info!("Connected to RabbitMQ");

    // 2. 声明所有交换机、队列和 DLX 绑定
    astral_mq::config::declare_all(&channel).await?;
    tracing::info!("All MQ queues declared");

    // 2.5 初始化全局 MQ producer。审计通过 common 适配器发送，CARD 权限刷新仅由
    // durable projection worker 携带 source_generation/revoke_fence 发布。
    crate::api::side_effects::init_mq_producer(channel.clone());
    // Publisher confirms are enabled on this exact channel above; only publish
    // this producer after all declarations/consumers below complete successfully.
    // The slot is a cloneable lock hand-off, so no OnceLock or borrowed channel
    // escapes this bootstrap step.
    let audit_replay_producer_instance = astral_mq::producer::Producer::new(channel.clone());
    register_mq_producer(Arc::new(TrustGraphMqProducer {
        inner: astral_mq::producer::Producer::new(channel.clone()),
    }));

    // 启动 TrustGraph 独占的 audit.log 消费者。
    // DLQ 消费者先于业务消费者启动，保证死信消息可被重投/告警闭环。
    astral_mq::consumers::start_dlq_consumers(
        &channel,
        astral_mq::consumers::DlqOwner::TrustGraph,
        Some(quarantine_db.clone()),
    )
    .await?;
    astral_mq::consumers::start_audit_log_consumer(&channel).await?;
    if !audit_replay_producer
        .set(audit_replay_producer_instance)
        .await
    {
        return Err("audit replay producer slot was already initialized".into());
    }
    Ok(channel)
}

/// Validate adopted source state before starting workers or accepting requests.
async fn init_superadmin_template(
    db: &sqlx::MySqlPool,
    reg: &astral_types::ResourceRegistry,
) -> anyhow::Result<()> {
    superadmin_template::validate(db, reg).await
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn local_consumer_cooperative_shutdown_closes_admission() {
        let bus = astral_mq::local_bus::LocalBus::new(Default::default()).unwrap();
        let receiver = bus
            .register(
                astral_mq::config::QUEUE_AUDIT_LOG,
                astral_mq::local_bus::LocalOwner::TrustGraph,
            )
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let handle = super::RuntimeTaskHandle::spawn(
            "local-stop-test",
            super::consume_local_until_stopped(receiver, stop_rx),
        );
        stop_tx.send(true).unwrap();
        handle
            .shutdown_join(std::time::Duration::from_secs(1))
            .await
            .expect("closed local receiver must stop cooperatively");
        assert!(!bus.owners_ready());
    }

    #[tokio::test]
    async fn runtime_cancellation_aborts_all_registered_recovery_tasks() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(signal) = self.0.take() {
                    let _ = signal.send(());
                }
            }
        }
        let mut owner = super::RuntimeWorkerOwnership::default();
        let mut completions = Vec::new();
        for _ in 0..5 {
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
            let join = tokio::spawn(async move {
                let _drop = DropSignal(Some(dropped_tx));
                let _ = ready_tx.send(());
                std::future::pending::<()>().await;
            });
            owner.0.push(join.abort_handle());
            ready_rx.await.unwrap();
            completions.push(dropped_rx);
        }
        drop(owner);
        for completion in completions {
            tokio::time::timeout(std::time::Duration::from_secs(1), completion)
                .await
                .expect("runtime cancellation must not detach recovery tasks")
                .expect("recovery task Drop must be observed");
        }
    }

    #[test]
    fn every_started_recovery_worker_has_runtime_drop_ownership() {
        let source = production_source();
        for name in [
            "projection_worker",
            "authorization_archive_worker",
            "delegation_expiry_worker",
        ] {
            assert!(source.contains(&format!("{name}.join.abort_handle()")));
        }
        assert!(source.contains("if let Some(handle) = &org_scope_projector"));
        assert!(source.contains("if let Some(handle) = &audit_replay_worker"));
        assert!(source.contains("authorization_projector.ownership_guard()"));
    }

    #[test]
    fn projector_pure_config_gates_precede_first_worker_spawn() {
        let source = production_source();
        // 首个后台 worker 是 authority source outcome reconciliation runtime
        // （provider 存在时）；纯配置门必须先于它，provider 构造先于旧
        // projection worker。
        let first_worker = source
            .find("let mut authority_source_outcome_runtime = authorization_fence_provider")
            .expect("authority source outcome runtime spawn must remain in startup");
        let provider_construction = source
            .find("let authorization_fence_provider =")
            .expect("authority provider construction must remain in startup");
        let legacy_worker = source
            .find("let projection_worker: ProjectionWorkerHandle")
            .expect("legacy worker must remain in startup");
        for gate in [
            "let projector_tenants = {",
            "let projector_scheduling_mode = {",
            "let projector_worker_count = {",
            "validate_partition_worker_budget(projector_worker_count, pool_max_connections)",
            "let delegation_expiry_worker_config = {",
        ] {
            let position = source
                .find(gate)
                .expect("projector config gate must remain");
            assert!(position < first_worker, "{gate} must precede worker spawn");
        }
        assert!(first_worker < legacy_worker);
        assert!(provider_construction < legacy_worker);
        let archive_config_rejection = source
            .find("AUTH_ARCHIVE_WORKER_CONFIG_INVALID")
            .expect("archive config rejection must remain");
        let archive_shutdown = source[archive_config_rejection..]
            .find("shutdown_authorization_projector(")
            .map(|offset| archive_config_rejection + offset)
            .expect("archive rejection must stop the authorization projector");
        assert!(first_worker < archive_config_rejection);
        // 归档拒绝路径必须按序停止：新投影 worker → authority source outcome
        // runtime（worker 序列最先启动者最后停止）。
        let archive_authority_stop = source[archive_shutdown..]
            .find("stop_authority_source_outcome_runtime(authority_source_outcome_runtime.take())")
            .map(|offset| archive_shutdown + offset)
            .expect("archive rejection must stop the authority source outcome runtime");
        assert!(archive_shutdown < archive_authority_stop);
        assert!(source.contains("rollback_started_workers_after_org_scope_failure"));
    }

    #[test]
    fn authority_source_outcome_runtime_is_stopped_last_on_every_rollback_path() {
        let source = production_source();
        let rollback_body = source
            .find("async fn rollback_started_transport_and_workers(")
            .expect("transport rollback helper must remain");
        let rollback_body_end = source[rollback_body..]
            .find("\n}\n")
            .map(|offset| rollback_body + offset)
            .expect("transport rollback helper must have a bounded body");
        let rollback_body_text = &source[rollback_body..rollback_body_end];
        let fanout_stop = rollback_body_text
            .find("if let Some(fanout) = invalidation_fanout_runtime.as_mut()")
            .expect("rollback must stop fanout first");
        let relay_stop = rollback_body_text
            .find("if let Some(relay) = local_invalidation_relay")
            .expect("rollback must stop local relay after fanout");
        let local_signal_stop = rollback_body_text
            .find("local_stop_tx.send(true)")
            .expect("rollback must signal local consumers");
        let local_tasks_stop = rollback_body_text
            .find("for task in local_owner_tasks")
            .expect("rollback must stop local tasks");
        let rabbit_stop = rollback_body_text
            .find("if let Some(runtime) = rabbit_runtime")
            .expect("rollback must stop Rabbit after local tasks");
        let worker_stop = rollback_body_text
            .find("rollback_started_workers_after_mq_bootstrap_failure(")
            .expect("rollback must stop the existing worker chain");
        let authority_stop = rollback_body_text
            .rfind("authority_source_outcome_runtime,\n        audit_replay_worker,")
            .expect("worker rollback must retain authority runtime ownership");
        assert!(fanout_stop < relay_stop);
        assert!(relay_stop < local_signal_stop && local_signal_stop < local_tasks_stop);
        assert!(local_tasks_stop < rabbit_stop && rabbit_stop < worker_stop);
        assert!(worker_stop < authority_stop);
        assert!(rollback_body_text.contains("failures.push(failure)"));
        assert!(rollback_body_text.contains("failures.join(\"; \")"));
        assert!(rollback_body_text.contains("startup_error.context("));
        assert!(!rollback_body_text.contains("tokio::spawn"));

        for marker in [
            "local transport requires a composite runtime-installed LocalBus",
            "invalid local-bus fanout node identity: {error}",
            "invalidation fanout runtime failed to start: {failure}",
            "rabbit mq bootstrap failed after bounded retries: {failure}",
            "cross-city runtime failed to start: {failure}",
        ] {
            assert!(
                source.contains(marker),
                "missing original startup error: {marker}"
            );
        }

        // Existing worker rollback still stops the authority source outcome runtime last.
        let worker_rollback = source
            .find("async fn rollback_started_workers_after_org_scope_failure(")
            .expect("worker rollback helper must remain");
        let worker_rollback_end = source[worker_rollback..]
            .find("\n}\n")
            .map(|offset| worker_rollback + offset)
            .expect("worker rollback helper must have a bounded body");
        let worker_rollback_text = &source[worker_rollback..worker_rollback_end];
        let projection_stop = worker_rollback_text
            .find("shutdown_projection_worker(")
            .expect("worker rollback must stop the legacy worker");
        let authority_runtime_stop = worker_rollback_text
            .find("stop_authority_source_outcome_runtime(authority_source_outcome_runtime.take())")
            .expect("worker rollback must stop authority last");
        assert!(projection_stop < authority_runtime_stop);
    }

    #[test]
    fn producer_drain_timeout_does_not_skip_remaining_owned_shutdown() {
        let source = production_source();
        let barrier = source
            .find("let producer_drain_result =")
            .expect("producer drain must retain its result");
        let terminal = source[barrier..]
            .find("if !local_consumer_failures.is_empty()")
            .map(|offset| barrier + offset)
            .expect("shutdown failures must be reported after owned tasks stop");
        let drain = &source[barrier..terminal];
        assert!(drain.contains("TrustGraph producer drain barrier timed out; outcome unknown"));
        for phase in [
            "drain_owned_audit_tasks(",
            "for task in local_owner_tasks",
            "if let Some(runtime) = rabbit_runtime",
            "if let Some(handle) = authority_source_outcome_runtime.take()",
        ] {
            assert!(
                drain.contains(phase),
                "missing owned shutdown phase: {phase}"
            );
        }
        assert!(!drain.contains("return "));
        assert!(!drain.contains("?"));
    }

    fn production_source() -> &'static str {
        // 守卫测试使用含 \n 的多行锚串；Windows 下 core.autocrlf 检出为
        // CRLF 时 include_str! 会嵌入 \r\n，使所有多行锚串失配（并非真实
        // 源码漂移）。归一化行尾后再截掉测试模块，使断言与检出配置无关。
        static NORMALIZED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        NORMALIZED.get_or_init(|| {
            include_str!("runtime.rs")
                .replace("\r\n", "\n")
                .split("#[cfg(test)]")
                .next()
                .expect("production source must precede tests")
                .to_string()
        })
    }

    /// memory—v1
    #[test]
    fn all_main_api_routes_are_inside_both_security_layers() {
        let source = production_source();
        let caller = source
            .find("let app = build_router(state, integration_config);")
            .expect("standalone runtime must use the reusable router");
        assert!(source[caller..]
            .contains("let listener = match tokio::net::TcpListener::bind(addr).await"));
        let router = source
            .split("pub fn build_router(")
            .nth(1)
            .expect("router constructor must remain in production source")
            .split("async fn shutdown_audit_replay_worker(")
            .next()
            .unwrap();
        let routes_start = router
            .find("let api_routes = Router::new()")
            .expect("main API router must remain explicit");
        let source = router;
        let nest = source[routes_start..]
            .find(".nest(\"/main/api/v1\", api_routes)")
            .map(|offset| routes_start + offset)
            .expect("main API router must stay under its canonical prefix");
        let permission_layer = source[routes_start..nest]
            .find("api::permission_check::permission_check_middleware")
            .expect("all merged API routes must cross permission middleware");
        let gateway_layer = source[nest..]
            .find("gateway_signature_middleware")
            .expect("the nested main API router must cross gateway verification");
        assert!(permission_layer > 0);
        assert!(gateway_layer > 0);
        assert!(source.contains("state.test_control.as_ref()"));
        assert!(source.contains("if state.org_scope_enabled"));
        assert!(source.contains("match integration_config.0"));
        let mut outer_layers = &source[nest..];
        for layer in [
            ".merge(integration_routes)",
            "gateway_signature_middleware",
            "global_exception_handler",
            "TraceLayer::new_for_http()",
            ".with_state(state)",
        ] {
            let position = outer_layers.find(layer).expect(layer);
            outer_layers = &outer_layers[position + layer.len()..];
        }

        let merge_block = &source[routes_start..nest];
        let expected_merges = [
            "rules::rule_routes",
            "rule_sets::rule_set_routes",
            "audit::audit_routes",
            "audit_replay::audit_replay_routes",
            "simulation::simulation_routes",
            "approval::approval_routes",
            "templates::template_routes",
            "delegation::delegation_routes",
            "stats::stats_routes",
            "authorization_observations::authorization_observation_routes",
            "sod::sod_routes",
            "tenants::tenant_routes",
            "platform_packages::platform_package_routes",
            "departments::department_routes",
            "personal_permissions::personal_permission_routes",
            "inheritance::inheritance_routes",
            "cross_org_grants::cross_org_grant_routes",
            "domains::domain_routes",
            "resource_types::resource_type_routes",
            "permission_actions::permission_action_routes",
            "user_levels::user_level_routes",
            "user_gradings::user_grading_routes",
            "level_templates::level_template_routes",
            "user_cards::user_card_routes",
            "card_templates::card_template_routes",
            "global_admin::global_admin_routes",
            "emergency::emergency_routes",
            "governance_routes::governance_routes",
            "test_control::test_control_routes",
            "org_authorities::org_authority_edge_routes",
            "org_authorities::org_unit_card_routes",
            "org_authorities::org_membership_routes",
            "org_authorities::org_scope_request_routes",
        ];
        assert_eq!(
            merge_block.matches(".merge(api::").count(),
            expected_merges.len()
        );
        for route_factory in expected_merges {
            assert!(
                merge_block.contains(&format!(".merge(api::{route_factory}")),
                "route factory escaped the protected main API router: {route_factory}"
            );
        }
    }

    #[test]
    fn startup_superadmin_validation_delegates_to_the_read_only_owner() {
        let source = production_source();
        let validation = source
            .split("async fn init_superadmin_template(")
            .nth(1)
            .expect("startup adoption validator must remain");
        assert!(validation.contains("superadmin_template::validate(db, reg).await"));
        assert!(!validation.contains(".execute("));
        assert!(!validation.contains(".create_rule_set_from_template("));
        assert!(!validation.contains("RuleSetMutationContext::system("));
    }

    #[test]
    fn startup_superadmin_owner_preserves_action_coverage_without_source_writes() {
        let source = include_str!("runtime/superadmin_template.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(
            production.contains("matches!(action.as_str(), \"create\" | \"update\" | \"delete\")")
        );
        assert!(production.contains("fields.action_code.as_deref() == Some(\"write\")"));
        assert!(production.contains("actual_entries != expected_entries"));
        assert!(production.contains("tx.rollback().await?"));
        assert!(!production.contains("INSERT INTO"));
        assert!(!production.contains("DELETE FROM"));
        assert!(!production.contains(".commit("));
    }

    #[test]
    fn mq_bootstrap_tracing_never_formats_credential_sources() {
        let source = production_source();
        let mq_start = source
            .find("let audit_replay_worker: Option<AuditReplayWorkerHandle>")
            .expect("MQ bootstrap block must remain");
        let mq_end = source[mq_start..]
            .find("// 将 /main/api/v1 下的所有路由合并到一个子路由")
            .map(|offset| mq_start + offset)
            .expect("MQ bootstrap block must have a stable end marker");
        let init_start = source
            .find("async fn init_mq_consumers(")
            .expect("MQ initializer must remain");
        let init_end = source[init_start..]
            .find("async fn init_superadmin_template(")
            .map(|offset| init_start + offset)
            .expect("MQ initializer must have a stable end marker");
        let blocks = [&source[mq_start..mq_end], &source[init_start..init_end]];

        let tracing_calls = blocks
            .iter()
            .flat_map(|block| {
                let mut calls = Vec::new();
                let mut offset = 0;
                while let Some(relative_start) = block[offset..].find("tracing::") {
                    let start = offset + relative_start;
                    let relative_end = block[start..]
                        .find(';')
                        .expect("tracing invocation must end with a semicolon");
                    let end = start + relative_end + 1;
                    calls.push(&block[start..end]);
                    offset = end;
                }
                calls
            })
            .collect::<Vec<_>>();

        assert_eq!(tracing_calls.len(), 5, "review every MQ tracing call");
        for call in tracing_calls {
            for forbidden in [
                "rabbitmq_url",
                "mq_url",
                "error =",
                "%error",
                "?error",
                "%e",
                "?e",
                ".to_string()",
            ] {
                assert!(
                    !call.contains(forbidden),
                    "MQ tracing must not format credential sources: {call}"
                );
            }
        }
        assert!(source.contains("tracing::info!(\"Connected to RabbitMQ\")"));
        assert!(!source.contains("Connected to RabbitMQ at"));
        // fire-and-forget 无限重试已替换为有界 bootstrap：失败不再以 `.ok()`
        // 吞掉后盲目循环，而是 close owned 连接、按 capped backoff 有限重试，
        // 预算耗尽即拒绝启动。
        assert!(
            !blocks[0].contains(".await\n                .ok();"),
            "the fire-and-forget init loop must not come back"
        );
        assert!(blocks[0].contains("MQ_BOOTSTRAP_EXHAUSTED"));
        assert!(blocks[0].contains("rollback_started_transport_and_workers("));
        assert!(blocks[0].contains("MQ_BOOTSTRAP_MAX_ATTEMPTS"));
    }

    #[test]
    fn org_scope_config_gate_and_schema_guard_precede_any_worker_spawn() {
        let source = production_source();
        // 唯一配置门禁：冻结的共享 org_scope_enabled 旗标。env 快照必须在门内
        // 读取，且配置解析必须发生在 DB 连接与 any worker spawn 之前（非法配置
        // 在零 worker 状态下拒绝启动，无需回滚）。
        let config_gate = source
            .find("let org_scope_projector_config = if org_scope_enabled {")
            .expect("org scope projector config must be gated by the frozen shared flag");
        let db_connect = source
            .find("let db = connect_and_validate_schema_with_pool_options(")
            .expect("DB connect must remain on the startup path");
        let first_worker = source
            .find("let projection_worker: ProjectionWorkerHandle")
            .expect("source-correlation worker startup must remain");
        assert!(config_gate < db_connect && db_connect < first_worker);
        let flag_off = source[config_gate..]
            .find("} else {\n        None\n    };")
            .map(|offset| config_gate + offset)
            .expect("flag-off path must keep ORG config state absent");
        let config_gate_block = &source[config_gate..flag_off];
        assert!(config_gate_block.contains("std::env::var(ENV_TENANTS)"));
        assert!(config_gate_block.contains("parse_org_scope_projector_config(&env_raw)"));
        assert!(
            !source[..config_gate].contains("std::env::var(ENV_"),
            "ORG_SCOPE env snapshot must not be read before the flag gate"
        );
        // enabled 模式 schema 门：DB 连接之后、任何 worker spawn 之前执行；
        // 先验证完整 ORG source/index 合同，再按首个 allowlist tenant 探测管理态。
        let schema_prerequisites = source
            .find("validate_org_scope_schema_prerequisites(&db)")
            .expect("enabled-mode schema prerequisites must remain");
        let schema_guard = source
            .find("probe_org_scope_gate(&db, first_tenant)")
            .expect("enabled-mode schema gate probe must remain");
        assert!(db_connect < schema_prerequisites);
        assert!(schema_prerequisites < schema_guard && schema_guard < first_worker);
        assert!(
            source.contains("ORG_SCOPE_SCHEMA_PREREQUISITES_REJECTED"),
            "incomplete ORG source/index contracts must reject enabled startup"
        );
        assert!(
            source.contains("OrgScopeGateState::SchemaUnmanaged | OrgScopeGateState::Pending => {"),
            "SchemaUnmanaged/Pending must be rejected by the schema gate"
        );
        assert!(
            source.contains(
                "OrgScopeGateState::TenantUnmanaged | OrgScopeGateState::TenantManaged { .. } => {"
            ),
            "TenantUnmanaged/TenantManaged must be admitted by the schema gate"
        );
        // Schema presence alone cannot prove that all managed outbox work has an
        // owner. Before any worker starts, read every node (including inactive
        // nodes), reject an unavailable coverage read, and reject an incomplete
        // frozen allowlist. The same frozen list must be copied into AppState.
        let coverage_gate = source
            .find("let managed_tenants = list_org_scope_managed_tenant_ids(&db)")
            .expect("enabled-mode startup must enumerate every managed tenant");
        let frozen_allowlist = source
            .find("let org_scope_tenant_allowlist = org_scope_projector_config")
            .expect("startup must derive one frozen allowlist for AppState");
        assert!(schema_guard < coverage_gate && coverage_gate < frozen_allowlist);
        assert!(frozen_allowlist < first_worker);
        let coverage_block = &source[coverage_gate..frozen_allowlist];
        assert!(coverage_block.contains("missing_org_scope_tenant_allowlist_entries("));
        assert!(coverage_block.contains("ORG_SCOPE_ALLOWLIST_COVERAGE_UNAVAILABLE"));
        assert!(coverage_block.contains("ORG_SCOPE_ALLOWLIST_INCOMPLETE"));
        assert!(source.contains("org_scope_tenant_allowlist,"));
        // 唯一启动点：消费预校验配置 + 生产 repository 装配，恰好启动一次；
        // 旗标关闭路径保持 None，不产生任何 ORG 状态。
        assert_eq!(
            source.matches("start_org_scope_projector(").count(),
            1,
            "org scope projector must be started exactly once"
        );
        let start_gate = source
            .find("let org_scope_projector: Option<OrgScopeProjectorHandle> = match org_scope_projector_config {")
            .expect("org scope projector start must consume the prevalidated config");
        let start_block_end = source[start_gate..]
            .find("// 注入 audit.log consumer 的 DB pool")
            .map(|offset| start_gate + offset)
            .expect("audit replay startup comment must follow the org start block");
        let start_block = &source[start_gate..start_block_end];
        assert!(start_block.contains("start_org_scope_projector("));
        assert!(start_block.contains("SqlxOrgScopeRepository::new(db.clone())"));
        assert!(start_block.contains("None => None,"));
    }

    #[test]
    fn org_scope_projector_lifecycle_follows_strict_reverse_startup_order() {
        let source = production_source();
        // 启动顺序：委托到期对账 → ORG_SCOPE projector → 审计回放。
        let delegation_expiry_start = source
            .find("let delegation_expiry_worker: DelegationExpiryWorkerHandle")
            .expect("delegation expiry worker startup must remain");
        let org_start = source
            .find("let org_scope_projector: Option<OrgScopeProjectorHandle>")
            .expect("org scope projector startup must remain");
        let audit_replay_start = source
            .find("let audit_replay_worker: Option<AuditReplayWorkerHandle>")
            .expect("audit replay worker startup must remain");
        assert!(delegation_expiry_start < org_start && org_start < audit_replay_start);

        // 正常关闭顺序（严格逆序）：审计回放 → ORG_SCOPE projector → 委托到期
        // 对账 → 归档 → 新投影 → 旧 projection worker，且 ORG 关闭失败必须转为
        // 进程错误。
        let normal_shutdown = source
            .find("let worker_result = if let Some(worker) = audit_replay_worker")
            .expect("normal shutdown sequence must remain");
        let org_shutdown = source[normal_shutdown..]
            .find("shutdown_org_scope_projector(")
            .map(|offset| normal_shutdown + offset)
            .expect("org scope projector shutdown must follow audit replay join");
        let delegation_expiry_shutdown = source[org_shutdown..]
            .find("shutdown_delegation_expiry_worker(")
            .map(|offset| org_shutdown + offset)
            .expect("delegation expiry shutdown must follow org scope projector shutdown");
        let archive_shutdown = source[delegation_expiry_shutdown..]
            .find("shutdown_authorization_archive_worker(")
            .map(|offset| delegation_expiry_shutdown + offset)
            .expect("archive shutdown must follow delegation expiry shutdown");
        let projector_shutdown = source[archive_shutdown..]
            .find("shutdown_authorization_projector(")
            .map(|offset| archive_shutdown + offset)
            .expect("authorization projector shutdown must follow archive shutdown");
        assert!(source[projector_shutdown..].contains("shutdown_projection_worker("));
        assert!(
            source[normal_shutdown..].contains("org scope projector shutdown failed: {failure}")
        );

        // bind 失败共用 transport + worker rollback helper；helper 内部仍按审计、ORG、委托顺序关闭。
        let bind_shutdown = source
            .split("let listener = match tokio::net::TcpListener::bind(addr).await")
            .nth(1)
            .unwrap()
            .split("// 跨城 P4 runtime")
            .next()
            .unwrap();
        assert!(bind_shutdown.contains("rollback_started_transport_and_workers("));
        let mq_rollback = source
            .split("async fn rollback_started_workers_after_mq_bootstrap_failure(")
            .nth(1)
            .unwrap()
            .split("\n}\n")
            .next()
            .unwrap();
        let audit_stop = mq_rollback.find("shutdown_audit_replay_worker(").unwrap();
        let org_stop = mq_rollback.find("shutdown_org_scope_projector(").unwrap();
        let delegation_tail = mq_rollback
            .find("rollback_started_workers_after_org_scope_failure(")
            .unwrap();
        assert!(audit_stop < org_stop && org_stop < delegation_tail);
        assert!(!mq_rollback.contains("return Some("));

        // ORG_SCOPE projector 启动点失败回滚：按启动逆序 cancel→join 已启动的
        // 委托到期对账 → 归档 → 新投影 → 旧 projection worker。
        let rollback = source
            .find("async fn rollback_started_workers_after_org_scope_failure(")
            .expect("org scope projector startup-failure rollback helper must remain");
        let rollback_body_end = source[rollback..]
            .find("\n}\n")
            .map(|offset| rollback + offset)
            .expect("rollback helper must have a bounded body");
        let rollback_body = &source[rollback..rollback_body_end];
        let rollback_delegation = rollback_body
            .find("shutdown_delegation_expiry_worker(")
            .expect("rollback must stop the delegation expiry worker first");
        let rollback_archive = rollback_body
            .find("shutdown_authorization_archive_worker(")
            .expect("rollback must stop the archive worker second");
        let rollback_projector = rollback_body
            .find("shutdown_authorization_projector(")
            .expect("rollback must stop the authorization projector third");
        let rollback_projection_worker = rollback_body
            .find("shutdown_projection_worker(")
            .expect("rollback must stop the source-correlation worker last");
        assert!(
            rollback_delegation < rollback_archive
                && rollback_archive < rollback_projector
                && rollback_projector < rollback_projection_worker
        );
    }

    #[test]
    fn signal_registration_failure_is_retained_as_runtime_error() {
        let result =
            super::finish_after_signal_failure(Ok(()), Ok("ctrl-c registration failed".into()));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("ctrl-c registration failed"));
    }

    #[test]
    fn cross_city_runtime_is_wired_once_with_default_off_gate_and_reverse_order_shutdown() {
        let source = production_source();
        // 启动期冻结：跨城决策解析必须在 DB 连接之前——enabled 但配置非法在
        // 零 IO / 零 worker 状态下拒绝启动；Disabled 保持零 IO dormant。
        let decision = source
            .find("let cross_city_start_decision = match resolve_cross_city_start_from_env()")
            .expect("cross-city start decision must be resolved once from frozen env");
        let db_connect = source
            .find("let db = connect_and_validate_schema_with_pool_options(")
            .expect("DB connect must remain on the startup path");
        assert!(
            decision < db_connect,
            "cross-city decision freezes before any I/O"
        );
        // 唯一启动点：bind 成功后、serve 之前恰好一次（Default-off 走 dormant
        // 句柄；启用路径为 durable 启动许可 + 真实传输）；RAII 句柄持有到关闭。
        assert_eq!(
            source.matches("start_cross_city_runtime(").count(),
            1,
            "cross-city runtime must be started exactly once by the outer runtime"
        );
        let bind = source
            .find("let listener = match tokio::net::TcpListener::bind(addr).await")
            .expect("listener bind must remain the gate before serve");
        let start = source
            .find("start_cross_city_runtime(")
            .expect("cross-city start call must remain");
        let serve = source
            .find("let server_result = axum::serve(listener, app)")
            .expect("axum serve must remain");
        assert!(
            bind < start && start < serve,
            "cross-city starts after bind, before serve"
        );
        // 关闭严格逆序：跨城最后启动 → 最先关闭；worker Err / join 超时转进程错误。
        let cross_city_shutdown = source
            .find("let cross_city_shutdown_report = cross_city_runtime")
            .expect("cross-city shutdown must remain first in the graceful sequence");
        let fanout_shutdown = source
            .find("let fanout_shutdown_report = match invalidation_fanout_runtime.as_mut()")
            .expect("fanout shutdown must remain");
        assert!(
            cross_city_shutdown < fanout_shutdown,
            "cross-city runtime shuts down before the fanout runtime (strict reverse order)"
        );
        assert!(source.contains("cross-city runtime shutdown did not complete within the bound"));
        assert!(source.contains("cross-city runtime worker failed: {failure}"));
        assert!(source.contains("handle.wait_for_failure().await"));
        assert!(source.contains("serve_stop_tx.send(())"));
        // 启动失败：按启动逆序回滚（fanout → 本地 relay → 既有 worker）后拒绝启动。
        let start_failure = source
            .find("CROSS_CITY_RUNTIME_START_FAILED")
            .expect("cross-city start failure must refuse startup");
        assert!(
            source[start_failure..].contains("rollback_started_transport_and_workers("),
            "cross-city start failure must roll back every already-owned runtime"
        );
        assert!(source.contains("cross-city runtime failed to start: {failure}"));
    }

    #[test]
    fn invalidation_transport_is_ready_before_http_serve_and_supervised_afterward() {
        let source = production_source();
        let start = source
            .find(".start_delivery(&config")
            .expect("invalidation transport must start through the TG owner");
        let ready = source[start..]
            .find("wait_until_ready(std::time::Duration::from_secs(15))")
            .map(|offset| start + offset)
            .expect("transport readiness must be bounded before serving");
        let serve = source
            .find("let server_result = axum::serve(listener, app)")
            .expect("HTTP serve must remain explicit");
        assert!(start < ready && ready < serve);
        assert!(source.contains("lifecycle.wait_for_failure().await"));
        assert!(source.contains("trustgraph.invalidation_transport_owner_death"));
        assert!(source.contains("lifecycle.begin_shutdown();"));
    }

    #[test]
    fn invalidation_owner_death_closes_admission_before_http_stop() {
        let source = production_source();
        let failure = source
            .find("failure = async {\n            match invalidation_transport_lifecycle.as_ref()")
            .expect("transport lifecycle must be watched");
        let branch = &source[failure..];
        let suspect = branch
            .find("mark_runtime_owner_failed")
            .expect("transport owner death must close positive authorization");
        let stop = branch
            .find("serve_stop_tx.send(())")
            .expect("transport owner death must stop HTTP");
        assert!(suspect < stop);
    }

    #[test]
    fn delivery_shutdown_precedes_fanout_and_http_owner_closes_admission() {
        let source = production_source();
        let delivery = source.find("let delivery_shutdown_report = match").unwrap();
        let fanout = source.find("let fanout_shutdown_report = match").unwrap();
        let connection = source[fanout..]
            .find("invalidation_fanout_runtime.take()")
            .unwrap()
            + fanout;
        assert!(delivery < fanout && fanout < connection);
        let http = source
            .split("result = &mut server_result => {")
            .nth(1)
            .unwrap();
        let close = http.find("mark_runtime_owner_failed").unwrap();
        let result = http.find("result.map_err(Into::into)").unwrap();
        assert!(close < result);
    }

    #[test]
    fn local_transport_supervision_is_unconditional_rabbit_stays_flag_gated() {
        let source = production_source();
        let local_comment = source
            .find("// 失效 fanout（Local 传输，无条件装配 LocalBus-only supervisor）")
            .expect("local transport must unconditionally assemble the LocalBus supervisor");
        let local_start = source
            .find("let local_fanout = {")
            .expect("local transport must unconditionally assemble the LocalBus supervisor");
        let rabbit_gate = source
            .find("let rabbit_fanout = if invalidation_fanout_enabled {")
            .expect("rabbit fanout must stay strictly flag-gated (default-off)");
        let local_block = &source[local_comment..rabbit_gate];
        assert!(local_start < rabbit_gate);
        assert!(
            !local_block.contains("if invalidation_fanout_enabled"),
            "LocalBus supervision must not depend on the fanout flag (hub would stay \
             Suspect forever and in-memory evidence would never serve)"
        );
        assert!(local_block.contains("NodeIdentity::try_from_parts("));
        assert!(
            local_block.contains("state.config.region_id.clone()")
                && local_block.contains("state.config.node_id.clone()"),
            "local identity must derive from the frozen region/node config, not the \
             fanout-optional identity"
        );
        assert!(local_block.contains("start_local_projection_supervisor"));
        assert!(
            !local_block.contains("FanoutWiring::LocalBus"),
            "the already-warmed local branch must use the supervisor-only entry"
        );
        assert!(
            !local_block.contains("FanoutWiring::Rabbit"),
            "the local branch must stay LocalBus-only (no Rabbit relay/inbox)"
        );
        assert_eq!(
            source.matches("start_invalidation_fanout_runtime(").count(),
            1,
            "only the flag-gated Rabbit branch uses the full fanout start"
        );
        // Local supervisor reuses the composite warm; it must not promise a
        // second warm or clear the mirror before durable reconcile.
        let bind = source
            .find("let listener = match tokio::net::TcpListener::bind(addr).await")
            .expect("listener bind must remain the gate before serve");
        assert!(local_start < bind);
        assert!(local_block.contains("start_local_projection_supervisor"));
    }
}

#[cfg(test)]
mod config_role_tests {
    /// 启动路径必须显式声明 Gateway 角色；不能回退到默认 loader，避免绕过
    /// gateway.hmac_secret 的强制校验。
    #[test]
    fn startup_loads_config_with_explicit_gateway_role() {
        let source = include_str!("runtime.rs");
        assert!(
            source.contains("JwtValidationRole::Gateway"),
            "startup must declare the Gateway validation role explicitly"
        );
        assert!(
            source.contains("from_files_for("),
            "startup must use the role-explicit loader"
        );
        assert!(
            !source.contains("AppConfig::from_files(\"application\")"),
            "the default config loader must not come back on the startup path"
        );
    }
}
