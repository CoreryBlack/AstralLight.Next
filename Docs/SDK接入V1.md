# SDK 分布式接入与请求生命周期

## 当前接入

分布式宿主调用 [astral_single_node::distributed::serve](../astral-single-node/src/distributed.rs)，显式传入 `Some(HostedSdk { registrations, preflight_budget })`。每个节点均在监听前检查同一份[业务注册表](../astral-trustgraph/src/service/unified_bootstrap_authority/sdk_business_registry.rs)和实际业务所有者。未提供注册表时关闭 SDK 业务入口。以下均为 POST，路径前缀为 `/main/api/v1`。

| 路径 | 用途 |
| --- | --- |
| `/sdk-mapping-changes`、`/sdk-mapping-changes/reconcile` | 按部署声明治理映射并核对未知结果 |
| `/sdk-business-reads` | 在受保护的读取过程中复核权限 |
| `/sdk-business-operations`、`/sdk-business-operations/reconcile` | 同一写入权威内执行业务，提交未知时按原操作标识对账 |

**方案 A 的执行边界**　启用 SDK 或映射治理的每个组合节点必须显式配置独立业务写端。

| 环境变量 | 内容 |
| --- | --- |
| `ASTRAL_SDK_BUSINESS_DATABASE_URL` | 宿主提供的业务库连接，禁止写入仓库和日志 |
| `ASTRAL_SDK_BUSINESS_DATABASE_NAME` | 固定业务库名 |
| `ASTRAL_SDK_BUSINESS_SERVER_ID` | 已批准业务主库的 server UUID |

业务写端使用[新库 DDL](../astral-db/fresh-schema/unified_authorization.sql)中的 `unified_auth_sdk_*` 表和 `unified_auth_sensitive_read_audit`，业务数据、操作账本和业务审计必须在同一 InnoDB 事务内提交。应用映射、nonce、恢复票据由该写端管理。执行端不得在事务外产生不可撤销效果。服务端的用户、会话、身份卡、租户关系、策略证据取自请求绑定的内存根和签发节点。授权归档库或见证库不可用时不降级到历史读取。

[请求效果](../astral-trustgraph/src/service/unified_bootstrap_authority/sdk_effect.rs)在实际提交前获得全依赖资格并将意图写入本地 WAL。节点观察到关闭后禁止新的旧代际提交。已经发出的提交即使请求取消也由栅栏继续持有。结果未知时只按原操作键核对已暂存的唯一行，无法核对就保持阻塞。禁止通过重放、超时、旧主恢复或自动换主解除。外部独立执行端未接入同序确认时不能启用。

每份 `EFFECT_DRAIN` 绑定提案、打开位置、节点和启动实例。每个依赖范围统计接纳、提交、回滚次数和最高序号，复合操作按涉及的不同范围计数。归档后用 [VerifiedFact](../astral-generation/src/archive.rs) 的 `verify_effect` 核对意图和结果，用 `verify_drain` 复算决定簿 `BLOCKED` 的摘要。缺少持有者、重复节点或更换实例均无法通过。这里信任节点按协议采集业务结果，签名不能独立证明外部系统已执行。节点未正常退出且无法可靠隔离时，保持相关变更阻塞。

独立签名决定与旧 Identity 映射端点已删除。WebSocket 连接本身没有持续授权，每次受保护操作都须走已注册的读写合同。未注册业务保持关闭。

## 宿主接入

每个应用在启动时从可信注册配置构造一次 [ApplicationBinding](../astral-sdk-axum/src/lib.rs)。调用 `ApplicationBinding::new` 时传入清单、应用密钥 ID 和签名密钥。清单决定应用 ID，构造时校验路由歧义并固定清单摘要。客户端通过 `ClientConfig` 固定服务端验签公钥及其 ID。部署使用 HTTPS，回环明文只供显式开启的隔离测试。

1. 用实际请求的 `Parts`、已认证的 `AuthenticatedActor`、业务所有者提供的 `UnifiedResourceFacts` 和稳定操作 ID 构造 `UnifiedRequestBuildInput`。同一请求中的 subject、会话标识和 Gateway 令牌必须来自同一身份。目标为正十进制 ID，版本号是未耗尽的非零 `u64`。租户和属主须经过可信映射，旧 domain 字段会被拒绝。
2. 使用 [UnifiedBusinessClient](../astral-sdk-axum/src/business.rs) 的 `read` 或 `write`。两者只解析一次清单路由，并持有原请求、身份和目标的引用直至签名。若宿主自行传入已构造的候选，使用 `UnifiedSigningInput` 对照实际请求重新核验，失败返回 `UnifiedSigningError`。读仅接收 GET 和 HEAD，正文和语义元数据必须为空。写须提交实际正文以及影响业务含义的前置条件。路径含原始查询串，清单中的命名参数须等于目标 ID。
3. [统一写入](../astral-sdk/src/prepared_write.rs)在网络派发前由宿主 `UnifiedWriteRecoveryStore::claim_once` 持久登记应用、操作 ID、操作摘要与原请求摘要。新建成功且回读完全一致才可发送一次。非 Axum 宿主对已签名的写包调用 `PreparedUnifiedWrite::new` 和消费自身的 `dispatch`。所有进程须共享同一业务操作命名空间和可靠写端。
4. 读取成功只交付已核对签名、请求、审计 ID 和有效期的正文。写入成功只返回本次业务结果的签名观察。禁止把回执用于后续操作或在客户端再次执行业务。读取不确定时保持 PENDING，写入不确定时保持 UNKNOWN。只有与原路由、原请求字节和审计 ID 相符的有效拒绝签名才能确认 DENY。
5. 取消、超时、重复键或结果未知时，加载**原先持久登记的记录**。用原操作者的有效令牌调用 `UnifiedWriteRecoveryClaim::observe`。使用 [MySQL 宿主适配器](../astral-sdk-mysql/src/lib.rs) 时可直接调用 `observe_original`。重复申请返回的候选摘要可能属于新尝试，不能代替原记录。缺失凭据、查无结果或无法验证时保持未知，禁止自动重发。

## 验证公共 SDK

[请求生命周期集成测试](../astral-sdk-axum/tests/sdk_lifecycle.rs)直接调用公共 SDK。用 `cargo test --locked -p astral-sdk-axum --test sdk_lifecycle` 单独执行，也可通过 `cargo test --workspace` 运行。测试清单中的 `sdk-lifecycle` 属于 M5。

- 对象和集合按目标、租户、版本分别检查。对象移出范围后，旧版本的读写都要拒绝。
- WebSocket 握手、帧写入和出站读取分别授权。撤权后，已有连接上的下一帧和重连握手都要拒绝。
- 相同操作 ID 的并发申请只能登记一次。响应丢失后只能用原摘要对账，另一个宿主的重试摘要不能代替原记录。

回环服务使用临时密钥、内存登记和有界队列。正式业务仍须提供经注册的真实所有者、持久登记、同事务业务变更和审计。真实停库、节点排空及恢复需独立验证。

## BREAKING CHANGE

本工作树版本起，调用方与服务端须一同构建和启用。旧签名域、单独签名决定、单独转发裸请求的路由和允许凭证消费逻辑已移除。

| 退役入口 | 现用入口 |
| --- | --- |
| V1 的请求与决定 DTO、统一版独立签名决定、`authorize` 与 `authorize_unified` | 带执行路径签名的业务读和写，按对应响应合同验签 |
| `AuthorizationLayer`、授权扩展、读端本地消费 ALLOW | `ApplicationBinding::new`、`UnifiedBusinessClient::read`，业务端持有效果所有权 |
| `UnifiedReadSigningInput`、`UnifiedWriteSigningInput` 及各自的签名错误 | `UnifiedSigningInput`、`UnifiedSigningError`，语义前置条件统一用 `metadata` 传入 |
| 绕过宿主登记的直接写入、Axum 独有写入生命周期 | `astral_sdk::PreparedUnifiedWrite`、`UnifiedWriteRecoveryStore` 和原操作对账 |
| 旧平台决定审计写入 | 业务读审计、写入账本和拒绝审计，按请求和操作关联 |
| 独立的业务样例工作区与专属支持包 | 主工作区 `astral-sdk-axum` 的 `sdk_lifecycle` 测试，宿主通过公共 SDK 接入 |
| 旧身份映射的运行时导出 | 统一应用、主体、租户映射治理。历史永久绑定的离线 E4/M5 夹具仅在测试构建使用 |

切换时停止接收新写入，排空并对账旧尝试，再以同一构建更新应用与所有节点。禁止混用签名域。若无法完成，关闭 SDK 业务入口、保留原账本并整体恢复已验证的构建和配置。不得通过启用旧决定接口或重放未知请求恢复。

执行边界及验证记录见[实施证据](SDK接入V1_实施证据.md)。
