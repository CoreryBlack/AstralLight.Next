# Rust Documentation

This directory contains documentation selected for the standalone Rust backend repository.

## Engineering

- [Rust 后端编码规范](规范/Rust后端编码规范_V1.0.md)
- [统一消息协议与智能层消息规范](规范/统一消息协议与智能层消息规范_2026-03-18.md)
- [统一接口路径规范](规范/统一接口路径规范_V5.md)
- [License and publication policy](../LEGAL.md)
- [Commercial license negotiation template](../COMMERCIAL-LICENSE.md)
- [Contribution and licensing policy](../CONTRIBUTING.md)
- [Feature revenue participation template](../FEATURE-REVENUE-AGREEMENT.md)

## API Reference

- [后端接口参考 V1](API/后端接口参考_V1.md): current Rust HTTP routes, Gateway exposure, authentication boundaries, and configuration-gated endpoints.

## Technical Analysis and Measurements

- [技术专题解析与架构取舍（2026-10-25）](技术专题解析与架构取舍_2026-10-25.md): Java-to-Rust migration boundaries, framework/data/MQ choices, authorization-engine topology, and canonical-vs-legacy projection roles. Design records and current implementation evidence are distinguished.
- [授权执行期能力曲线（2026-10-25）](实验/基准测试/授权执行期能力曲线_20261025.md): a local release-mode `PolicyEngine::evaluate()` CPU matrix with an explicitly limited historical comparison; not HTTP QPS, live integration, or production capacity.
- [授权执行期能力曲线与优化演进（2026-11-01）](实验/基准测试/授权执行期能力曲线_20261101.md): historical ceiling, V1–V4 optimization evolution, measured gains/regressions, owner-sharing attribution, and current architectural limits; CPU-only evidence, not production capacity.

## Architecture

- [节点可信时间与 chrony 部署](迁移/主线统一授权迁移方案_V0.1.md#节点可信时间与-chrony-部署) 覆盖宿主多源配置、启动等待、运行期失时隔离及恢复。
- [DarkStar 分布式代际栅栏与单进程组合节点](架构/Rust架构设计/Rust主线统一访问控制与分布式简化设计_V0.1.md#分布式访问控制) 说明当前授权、增量发布和交付边界。部署与恢复参见[组合节点合同](迁移/主线统一授权迁移方案_V0.1.md#代际栅栏-v03-的组合节点)。
- [Rust architecture index](架构/Rust架构设计/README.md)
- [项目架构与接口图集](架构/图集/index.html): 22 个组件、279 条 endpoint 全集与单接口调用链。
- [Access-control overview and adjustment route](架构/Rust架构设计/Rust访问控制总览与调整路线_V1.0.md)
- [Projection snapshots and version fences](架构/Rust架构设计/Rust权限投影快照与版本栅栏_V1.0.md)
- [Incremental rebuild and realtime authorization boundary](架构/Rust架构设计/Rust增量重建与实时授权边界_V1.0.md)
- [Multi-tenant organization scope](架构/Rust架构设计/Rust多租户聚合分区与组织层级设计_V0.1.md)
- [Dual-card identity and authorization context](架构/Rust架构设计/Rust双卡身份与授权上下文_V1.0.md)
- [Gateway chain](架构/Rust架构设计/Rust-Gateway当前实际链路与解耦对照设计_V1.0.md)
- [Rule and ruleset semantics](架构/Rust架构设计/Rust权限判定与规则集语义_V1.0.md)
- [Arbiter and GlobalAdmin governance](架构/Rust架构设计/RustArbiter与GlobalAdmin治理链_V1.0.md)

## Capability Inventory

- [技术能力与储备清单](技术能力与储备清单.md): 唯一静态能力/技术储备总览，含 54 项逐项证据核验、清单外能力与验收边界。储备和架构主题的实质分析按专题链接进入[架构设计索引](架构/Rust架构设计/README.md)；原 54 项是逐项盘点，不代表每项都有独立长篇详解；清单不报告运行性能分数。

## SDK Integration

- [统一 SDK 接入](SDK接入V1.md) covers protected reads, business writes and recovery across the SDK, Axum and MySQL host adapter.
- [SDK 实施证据](SDK接入V1_实施证据.md): five-chain review, isolated verification commands, ignored tests and acceptance limits.

## Migration and Operations

- [Migration index](迁移/README.md)
- [Rust migration architecture decision](迁移/Rust后端迁移架构决策_V1.0.md)
- [ORG_SCOPE migration and rollback runbook](迁移/ORG_SCOPE迁移与回滚操作手册_V0.1.md)

## Schema

- [Unified authorization](../astral-db/fresh-schema/unified_authorization.sql), [Monitor](../astral-db/fresh-schema/monitor.sql) and [Monitor operations](../astral-db/fresh-schema/monitor_operation.sql) are the ordered inputs for `astral-unified-fresh-schema` and test Compose. See [database setup](迁移/README.md) for the separate witness and historical fixtures.

## Tests and Evidence

- [AAIF Issue 22 证据包](issue-22/README.md) 收录 14 批历史档案、29 份 0.3.1 记录、三节点故障与授时复测及 RFC 3161 离线复核入口。

All tracked Rust test assets are published with the standalone workspace: crate unit/integration tests, organization-scope and projection integration tests, policy-engine oracle fixtures, benchmarks, test runners, migration preflight checks, the local login probe, and historical integration-test reports. Reports are historical artifacts only; current verification must be rerun from the target checkout with the required isolated infrastructure.

- Workspace/check entry point: [`../scripts/run-tests.sh`](../scripts/run-tests.sh)
- Organization-scope preflight: [`../scripts/org_scope_preflight.sh`](../scripts/org_scope_preflight.sh)
- Integration compose file: [`../docker-compose.test.yml`](../docker-compose.test.yml)
- Login probe: [`../test_login.ps1`](../test_login.ps1)
- Historical reports: [`../integration_test_result_20260707_174605.txt`](../integration_test_result_20260707_174605.txt), [`../integration_test_result_20260707_192539.txt`](../integration_test_result_20260707_192539.txt), [`../integration_test_result_20260707_193124.txt`](../integration_test_result_20260707_193124.txt)

## Authorization Validation Code

- [Validation tools and read-only probes](authorization-validation/tools/README_READONLY_PROBES.md)
- [Validation protocol](authorization-validation/VALIDATION_PROTOCOL.md)
- [Bounded safety-model inputs](authorization-validation/formal/README.md)
- [Implementation coverage and limits](authorization-validation/IMPLEMENTATION_MAP.md)
- [Distributed validation harness](实验/分布式测试/rust-s15/README.md)
- [Comparison benchmark orchestration](../tests-suite/bench/) (moved from 实验/基准测试/scripts)
- [Retired Java comparison baseline (archive)](../tests-suite/archive/java-baseline/benchmark-java/README.md)

The sources above are published for local validation and reruns. Historical run
records, credentials, host routing, binaries, and generated results are intentionally
excluded. Live runs remain subject to `AGENTS.md` status and approval gates.

## License boundary

The default license for project-owned material is [`AGPL-3.0-or-later`](../LICENSE). Commercial alternatives are described in [`COMMERCIAL-LICENSE.md`](../COMMERCIAL-LICENSE.md) and [`LEGAL.md`](../LEGAL.md). Third-party dependencies and copied evaluation material retain their own licenses and notices.
