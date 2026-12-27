# Rust 迁移与运维

## 新库初始化

**BREAKING CHANGE**　本构建起删除 `astral-migrate`、`apply_migrations`、`school_tenant_cutover_report`、V4 数据库导入和 V6 迁移目录。停止使用旧基准建库脚本。新环境将 `ASTRAL_UNIFIED_DATABASE_URL` 指向独立空库，使用 `cargo run --locked -p astral-db --bin astral-unified-fresh-schema`。该命令只建表，初始治理、见证和节点准入仍需单独完成。

初始化与测试 Compose 依次使用[统一授权](../../astral-db/fresh-schema/unified_authorization.sql)、[监控](../../astral-db/fresh-schema/monitor.sql)和[监控操作](../../astral-db/fresh-schema/monitor_operation.sql)。[见证库](../../astral-db/fresh-schema/unified_authorization_witness.sql)与主库隔离。创建中断时停止启动并核对已创建对象，重新使用独立空库。回退时恢复原构建与配套数据库，禁止向当前库混装旧表。

[保留业务定义](../../astral-db/historical-business/)与 [V4 业务参考](../sql/paused_business.sql.disabled)仅记录尚未替换的业务与历史依赖，部分外键指向已退役对象。构建和启动均不执行这些文件。历史集成测试需要原有隔离夹具，旧库只读校验无法通过时停止。没有数据迁移、自动删表或旧授权回退。

## 设计与历史资料

- [SDK 身份映射迁移与恢复](SDK身份映射迁移与恢复_V1.0.md)
- [主线统一授权迁移方案（草案）](主线统一授权迁移方案_V0.1.md)：新分布式双卡模型的迁移前置、独立 SQL 草案、失败对账和恢复；当前代码和真实依赖验证未完成，不构成采用或执行授权。
- [Rust 后端迁移架构决策](Rust后端迁移架构决策_V1.0.md)：包含唯一 `WorkerOwned` additive schema、lane/receipt 证明与 stop/reconcile 回退合同，以及 §2.5 的历史 v3 immutable migration artifact、§2.6 的 **CURRENT V6** 完整规则集视图与 breaking-change adoption notice。升级前须 offline inventory/preflight、调用方/数据形状核对、必要的派生状态 rebuild 和 postcondition 验证；回退为停止新执行者、reconcile UNKNOWN，再恢复基线 `62b4349`。文档不声称环境迁移、数据库表删除或 rollback 已执行；历史 SQL/checksum、migration ID 与报告不改写。V6 software contract includes WorkerOwned receipt observation, canonical RuleSet/condition fields, strict JWT `roles` array, tenant-query Result APIs, exact-snapshot password mutation, actor-scoped template update and the removal of fabricated domain/tenant DTO fields; details live in normative Rust standard §15.8. Test counts and command results belong in the task evidence, not this normative navigation entry; real MySQL/RabbitMQ, migration and deployment require their own executed postconditions.
- [ORG_SCOPE 迁移与回滚操作手册](ORG_SCOPE迁移与回滚操作手册_V0.1.md)
- [Rust/Java 等价适配状态](Rust迁移Java等价适配状态_2026-08-05.md)

迁移不是普通重试任务。执行真实迁移前必须遵循根目录 `AGENTS.md` 的 preflight、备份/恢复或 forward-fix、postcondition、审计和人工终审要求。文档本身不构成迁移执行证据。
