# SDK 接入 V1

V1 已实现平台独立 SDK、默认关闭的远程准入和最小身份映射管理，另有 `integrations/` 下独立 Chat/Learn 公共 SDK consumer samples。样板只是示例/测试应用，不是生产 `astral-chat` / `astral-learn` 服务或 HTTP/WebSocket API 的替代品；这些生产 runtime crates 与 Gateway routes/proxies 已退役并已从本 checkout 物理移除。本文不是生产开户、迁移或切流验收记录。验证状态见 [实施证据](SDK接入V1_实施证据.md)。

Chat/Learn 样板使用本文的旧 V1 DTO 和决策消费方式，**尚未迁移到分布式统一 edition**。不得把它们的本地乐观提交或 V1 决策当作新版同 writer 业务提交、PolicyEngine 最终复核或生产接入证明；新版候选接口和未完成条件见第 3 节及[主线迁移方案](迁移/主线统一授权迁移方案_V0.1.md)。

## 1. 必须建立的映射

```text
(app_id, issuer, subject) -> existing platform_user -> identity_card
```

第三方保留原业务数据库、本地账号、用户 ID 和密码。平台管理员把业务主体绑定到已有平台用户和身份卡，不按邮箱/手机号/名称自动合并，不自动建用户或卡。映射本身不发放 `user_card`，更不把旧角色转换为授权。

正式接入仍需平台 Access 会话、Gateway 验签后的 PlatformUser 双卡，以及有效用户卡资格和 published evidence。缺映射、停用/撤销、源用户或身份卡无效时拒绝；AppUser identity-only、机器主体、客户端自报卡和角色不能回退放行。现有第三方 OAuth/OIDC/token-exchange 保持 `OAUTH_DISABLED`，V1 不增加任意 IdP。

`app_id` 为最多 64 字节的小写 ASCII 标识，以字母开头；issuer/subject 为 1..256 字节可见 ASCII。合法 tuple 按字节精确比较，不 trim、case-fold 或 Unicode normalization；不符合 V1 的输入直接拒绝。

## 2. 接入顺序

1. 管理员批准应用 ID、公钥、issuer、资源/动作 manifest 和外部 tenant/domain 到平台范围的映射。每个资源只有一个应用 owner；平台内置资源不能由应用接管，应用资源必须是非内置资源并已在 ResourceRegistry 中显式注册。注册不授予规则或权限。
2. 使用集中路由声明生成 manifest，批准其 digest/revision。SDK 无自注册和自扩权入口。配置启动期冻结，修改应用或密钥、撤销应用须停用准入并更新批准配置/重启；映射停用则由数据库读取即时复核。
3. 在 Identity 的受保护管理入口预置已有身份映射。管理入口经 Gateway、PolicyEngine、ACTIVE GlobalAdmin，仓储事务内再次锁定管理员状态。
4. 业务认证适配器从可信本地会话给出 external subject、平台 token ID 和平台 Bearer。不能把业务客户端的身份头当成可信事实。
5. 业务 resolver 从本地权威数据提供 target、tenant/domain、owner 和 revision。应用私钥及 resolver 是接入方信任边界，SDK 无法证明被攻陷的业务服务没有谎报自己的数据。
6. SDK 请求远程完整准入，验签结果后业务在本地短事务/CAS 中复检事实再提交。不持锁等待 RPC。版本变化必须重新授权。

## 3. 已实现的组件

| 组件 | 职责 |
|---|---|
| `astral-sdk-contracts` | 严格 wire DTO、manifest、摘要、Ed25519 请求/决策签名 |
| `astral-sdk` | 有界 HTTPS 客户端、Bearer、签名和请求绑定验证、当前时钟复核 |
| `astral-sdk-axum` | 异步 actor/facts resolver、集中拦截、显式公开路由、一次性 proof extension |
| Identity / astral-db | 最小映射、前向状态、revision CAS、operation ledger 和事务内审计 |
| TrustGraph | 应用批准范围、nonce、当前会话/映射、PolicyEngine、SoD、原 fence、准入评估审计 |
| `integrations/` | 独立 SDK 消费 workspace，不依赖平台数据库、引擎或 MQ crate |

SDK manifests 使用具体依赖版本而不继承平台 workspace。许可保持 `AGPL-3.0-or-later`，未发布 crates，也未变更许可；第三方接入需遵守 [现有许可边界](../LEGAL.md)。

分布式统一 edition 另有尚未上线的 `SdkClient::authorize_and_read_unified` 候选组合：在本次调用内发起在线裁决，只有当前 ALLOW 才有界获取业务 owner 的只读快照，再核对实际上下文与快照事实。获取快照必须取消安全，不得预先持锁跨网络请求，返回的对象须在本地读取结束前持续保护同一事实；本接口不处理业务写入。它依赖真实平台在该次在线请求中完成权威最终复核，无法证明第三方 owner、写者围栏、时钟或跨节点部署，也不意味着统一 SDK 路由已开放。该新增接口与 Rust 用例尚未统一编译和测试，具体迁移见[主线方案](迁移/主线统一授权迁移方案_V0.1.md)。

统一授权写入另有未上线候选：`ApplicationBinding::prepare_unified_write` 从当前应用的实际请求和本地主体准备一次性对象，`dispatch` 使用宿主提供的持久 store 先声明恢复身份，再派发请求。底层 `SdkClient::execute_unified_business_write` 将业务正文、语义条件及已签名请求单次发送；收到与原 operation 匹配的审计拒绝时返回 `Denied { audit_id }`，该拒绝只描述本次尝试。其他不明结果保留原 app/operation，以 `observe_unified_business_recovery` 查询，不能自动重放。SDK 无法保证宿主 store 的持久性或主体和事实真实。对应候选 Gateway 和 TrustGraph 路由均未默认挂载，只有经审查、使用同一 writer 事务且覆盖全部写者的真实业务 owner 才能接入；现有仓内 owner 只是测试夹具，候选代码和 Rust 用例尚未编译或测试，不具备生产采用证据。

**BREAKING CHANGE，未发布统一 edition**：`PreparedUnifiedWrite::dispatch` 现要求传入宿主实现的 `UnifiedWriteRecoveryStore` 和有界 claim 超时。该 store 必须以 app/operation 唯一持久化业务操作摘要和原请求摘要，并在同一 writer 独立核对；只有本次新建且已确认时返回相同 claim。已有记录、冲突、未知或超时不得发送业务请求，后续必须按原操作对账，不能自动重放。`PreparedUnifiedWriteError` 各变体均携带原始 claim，可经 `recovery_claim()` 读取；它只是对账身份，不证明 claim 或业务写入已提交。取消 future 不会返回错误，宿主必须在派发前保存 claim 或能从持久存储恢复；取消发生在派发之后时，业务请求可能已发出。store 的实现、持久性及全部写者围栏仍由宿主保证。仓内调用方迁移至新签名和错误结构；外部宿主须实现该接口并更新枚举匹配。回滚前停用写入口、排空请求并对账已 claim 的操作，再整体恢复匹配的 SDK 与服务；直接调用底层 `SdkClient::execute_unified_business_write` 的宿主仍须自行实现等价持久门。代码和 Rust 用例尚未编译或运行。

独立可选 crate `astral-sdk-mysql` 提供 `MySqlUnifiedWriteRecoveryStore` 候选实现，宿主显式传入固定 app、受检 writer 和 MySQL 连接池；`open` 只读检查表结构与迁移标记，不执行建表。`claim_once` 串行竞争固定操作键，事务提交后重新读取精确摘要；`load` 用于宿主重新启动后找回原身份，调用者必须自行认证和限制访问。缺失、超时或提交未知不能视为可重放；固定上限为每个独立宿主命名空间 8192 条，不自动删除或归档。SQL 草案见 [SDK 宿主 claim 增量](../astral-db/sdk-host-migrations/20261210000001_sdk_host_claim.sql)：实际执行前需单独审批、确认空命名空间、备份/恢复方案、权限及单主和 DDL 围栏。该 crate、SQL 和隔离 Rust 用例均未编译或运行，不能据此宣称持久性或真实业务接入已验证。

宿主也可使用 `observe_original(&client, operation_id, &access_token)`：它先读取原 claim，再用原摘要发起一次只读对账，并区分宿主存储错误和服务端对账结果。宿主必须先认证本地调用者，服务端还会校验当前会话与原操作者；返回观察不允许重放或执行新写入。此入口尚未编译或测试。

SDK 另有尚未上线的同 writer 受保护读取候选：`ApplicationBinding::prepare_unified_read` 核对实际请求和宿主主体后构造仅供本次业务读取使用的独立签名，再以 `dispatch` 指定输出大小上限。当前 GET/HEAD 不接受正文或任何影响业务语义的额外 metadata；宿主须如实识别影响结果的条件。服务端对目标、策略及业务读取持同事务锁，并在敏感审计提交及独立核对后，以独立决策密钥签署正文摘要、原请求、审计和有效期。SDK 验签并复核关联与时限后才交付字节；请求失败可能返回可用于核查的 audit ID。此功能需要真实业务 reader 在同 writer 内按引擎范围过滤数据和受控的全部写者；候选路由未默认挂载，跨数据库、生产拓扑与测试仍未完成。

宿主可显式构造 `CandidateUnifiedSdkBusinessGateway` 和固定的 `CandidateUnifiedSdkBusinessRegistry`，为每个应用注入准入、业务 owner、读写能力、对账 reader 和决策签名密钥；同一注册表最多 64 个应用。注册表要求各应用的 app/owner 密钥互不相同，且不与任何应用的 platform challenge 或决策签名密钥重合；同一受信平台角色可在应用间复用密钥。注册表中的应用编号只用于选择预先配置的处理器，处理器仍逐次核验 Gateway 会话、应用签名和授权；写能力必须配套原操作对账。回环明文连接须显式开启，其他连接要求 HTTPS。该组装不会自行启动监听或验证真实 owner、全部写者、其他注册表之间的密钥隔离和部署条件，候选实现及双应用隔离用例仍待统一编译和测试。

Axum 宿主可调用 `ApplicationBinding::build_unified_request`，从实际请求的 method/完整路径、已认证 actor、可信 owner facts 和稳定 operation ID 构造统一版候选；动作来自唯一匹配的 manifest 路由，request ID 与 nonce 由系统随机源分别生成。随后仍须交给 `prepare_unified_read` 或 `prepare_unified_write`，绑定实际正文和全部影响语义的条件。构建不签发权限，不证明 actor、facts 或 owner 实现真实；宿主必须自管稳定 operation ID 和恢复身份。该入口及读写用例草案尚未编译或运行。

统一分布式服务还提供显式宿主启动入口：TrustGraph 的 `run_unified_with_sdk_and_shutdown_and_drain` 接收已固定注册清单并在监听前用自身权威完成预检，Gateway 的 `run_unified_with_sdk_and_shutdown` 用现有 access profile 和 Gateway key 装配三条路径。调用方须按部署方案同时配置两端；原启动入口仍不自动装配 SDK，非统一分布式 profile 拒绝这两个入口。这些入口仍是待统一验证的候选，接入真实业务前必须审查同 writer owner、全部写者、密钥与故障恢复。

也可由 TrustGraph 的 `run_unified_with_sdk_configs_and_shutdown_and_drain` 接收固定 `UnifiedSdkBusinessRegistrationConfig`：平台使用自身统一 authority 的数据库、Gateway key 和治理公钥创建准入对象，再在监听前检查全部注册。业务宿主仍须提供经审批的应用 manifest、密钥和目标地址，以及真实的同 writer reader/writer 和对账实现；该配置不会自动发现或证明它们。

统一 edition 的写入合同草案 `SignedUnifiedWriteIntent` 使用独立签名域绑定原始业务正文、影响操作语义的 owner 元数据及实际主体、路径、操作和目标事实。owner 必须从实际请求和受保护的业务状态构造这些输入，且完整包含条件头等影响写入语义的元数据。工作树已有持久防重放、同 writer 策略复核和 UNKNOWN 对账的候选实现，但尚未完成真实业务接入、统一编译和测试，也未开放写路由；验签成功不能作为业务写入许可。

`SignedUnifiedWriteBundle` 将同一次 V2 授权请求和独立签名的写入意图组合，检查两者完全一致，并使用部署固定的应用密钥与 manifest、实际请求上下文、正文和元数据逐项校验。接收端必须在反序列化前按 `MAX_UNIFIED_WRITE_BUNDLE_BYTES` 限制原始输入；该上限不包含业务正文。操作指纹保留原会话与目标版本，不随请求 nonce 等尝试字段变化，但不表示可以重试未知提交，也不能代替持久操作记录。平台候选链可接收该组合，但尚未接入真实业务写入处理器或生产路由，也未统一编译和测试。

Axum 宿主可使用 `ApplicationBinding::sign_unified_write` 构造这一候选组合；它将实际 HTTP 方法和完整路径、应用绑定、认证 actor、操作 ID、目标事实与所给正文及元数据交叉核对。宿主仍须保证认证 actor 和目标事实来自可信来源，正文来自同一请求，元数据覆盖所有影响语义的条件；该方法不发送请求或执行授权及提交。

**BREAKING CHANGE，未发布统一 edition**：候选 `SdkClient::observe_unified_business_recovery` 现在必须传入原 app/operation、原业务操作摘要、客户端原授权请求摘要和当前访问令牌；摘要须来自原始持久 claim。服务端核对已验证 V2 票据中的对应摘要，冲突保持 `Pending`，不得当作另一笔成功；客户端原请求摘要独立于服务端策略请求摘要。V1 票据不能自动转为 V2，升级前须停用并对账未决操作。响应签名绑定完整恢复请求；`Pending` 应保留原操作及可用审计 ID，不能据此自动重放。仓内调用方已迁移，外部调用方须按新签名和请求字段更新；旧查询不再接受。生效于采用本版代码，回滚前停用写入和恢复入口、排空并对账原操作，再整体恢复匹配的 Gateway、TrustGraph、SDK 和合同版本。成功结果仅表示平台在某一时点核对到相关记录，不证明原 COMMIT 的准确时间，也不授予新写入权限。该接口和对应候选路由尚未统一编译或测试，生产运行时未开放。

写入和恢复的成功响应使用固定决策密钥签名，覆盖路径、精确请求摘要、操作结果和短有效期；SDK 在返回观察前验证签名及关联。恢复调用保留原 app/operation，每次调用由 SDK 生成新的随机查询标识，随机源不可用时不会发送查询。恢复响应的有效期还受本次会话和策略期限限制；签名只说明来源与历史观察，不证明提交时刻或允许后续写入。

业务读取和写入的确定拒绝也由相同固定权威密钥签名，并绑定原请求、路径、审计 ID 和拒绝有效期。SDK 仅在签名、唯一审计头、无缓存与时限均匹配时报告 `Denied`；没有签名或核验失败时保持 `Pending`/`Unknown`，不得把响应头本身当成审计凭据。旧无签名 403 与新版候选 SDK 不兼容，代码及用例尚未统一测试。

## 4. HTTP 契约

```text
POST /main/api/v1/integrations/authorization-decisions
Content-Type: application/json
Authorization: Bearer <platform-access-token>
```

请求/决策 DTO 使用 snake_case；外层平台 `ApiResponse` 和启动应用配置使用 camelCase。未知字段拒绝。签名域固定为 `astral-sdk-authorization-request-v1` / `astral-sdk-authorization-decision-v1`，并绑定固定准入端点，不依靠可由客户端扩大版本的字段。

请求为 `{ request, signature }`，request 必含 app_id、key_id、manifest_digest、revision（manifest revision）、request_id、nonce、timestamp（Unix 毫秒）、session_token_id、subject、method/path（业务请求）、action、operation_id 和 facts。facts 包含 resource_type、target_id、external_tenant_id/domain_id、owner、revision 和 operation。无平台 user/card/role/PolicyContext 或 Global classification 字段。

决策包含 request_digest、facts_digest、request_id、精确 scope、mapping_revision、outcome、reason、issued_at_ms/expires_at_ms。请求摘要间接绑定 action、operation ID、nonce、清单和完整事实。只有 `Allow` 可以消费，`Deny`/`Pending` 即使在 HTTP 200 内也不放行。协议失败用 400/401/403/503；SDK 只接受 HTTP 200 且 success=true、code=200、traceId=request_id 的签名数据。

- 请求/响应最多 64 KiB，manifest 最多 32 KiB/128 路由，启动配置最多 256 KiB/64 应用/每应用 256 个范围。
- target 是应用本地正十进制 i64，不允许前导零；无通用 opaque ID 或批量对象语义。
- resolver 必须指定单路径参数如 `/{id}`；`permits_request` 同时核对 route/resource/action/operation 和 path 参数等于 facts.target_id。重叠声明拒绝。
- collection 绑定明确范围 ID 和范围 revision，平台只使用类型级权限 `target_id=None`，业务再按精确范围过滤；单对象 grant 不能扩成全表许可。collection 不接受 owner。
- V1 同 tenant/domain，不隐式扩为跨组织。Axum adapter 暂不接受 query；集合分页/查询过滤不在 V1 通用合同内。
- 决策 TTL 最多 5 秒，未来签发和到达过期边界即拒绝；请求时钟偏差最多 30 秒。SDK 在网络前、响应后和消费前读取实际时钟。
- 默认 HTTPS，禁重定向、自动重试和 ALLOW 缓存；SDK 客户端总超时可显式配置在 1 毫秒至 30 秒内。HTTP 仅显式测试 opt-in 且回环 IP 字面量，loopback 不继承代理配置。V1 平台准入限时 5 秒，两个 resolver 各限时 2 秒；分布式统一授权的候选链和更长超时不能延长签名请求或决策本身的有效期。

远程授权与业务提交不是同一个事务。有效期不能消除跨系统撤销窗口，不能承诺零窗口或全局 exactly-once。非 Clone proof 只保证同一内存对象不重复消费；消息/业务一致性由稳定 operation ID、业务摘要和本地 CAS/ledger 负责。

## 5. Rust / Axum 接入

SDK 客户端使用 `ClientConfig::new(endpoint, timeout, response_limit, decision_key_id, decision_public_key)` 和 `SdkClient::new`。每次构建并签署 AuthorizationRequest，再调用：

```rust
let proof = client.authorize(&signed_request, &access_token).await?;
proof.require_allow_current(&signed_request.request)?;
// Local owner now rechecks facts/revision and applies its transaction/CAS.
```

只需检查后退出的用例可调用按值 `consume_allow(proof, request)`。写业务不能用这一步替代本地事实复检。

Axum 按路由组集中装配 `AuthorizationLayer::new`，实现 `ActorResolver` 和 `ResourceFactsResolver`。事实 resolver 接收 method/URI/headers 的 `ResourceRequest`，不跨 await 借用请求 body；body-only 目标/通用批量写不在 V1 自动适配范围。先组装全部业务路由，再一次应用 layer；不能在 layer 后合并未保护的业务 Router。

handler 用 `AuthorizedRequestExtension::take()` 获取一次性 `{ request, proof }`，在本地事务前 `require_allow_current` 和事实 CAS。所有写请求必须提供稳定 `x-operation-id`，中间件不会用随机 ID 替代；读请求可自动生成标识。`x-request-id` 缺省自动生成，nonce 使用操作系统随机源。

公开路由通过 `public_route(method, exact_path)` 显式登记，只允许 GET/HEAD/OPTIONS、无动态参数/通配符/与保护路由重叠。未声明路由和方法拒绝。特殊动作显式声明，普通动作可使用小型 read/create/update/delete 映射。课程样板的 publish 操作映射已注册的 `course_record:update`，不凭空新增 publish 动作；这只是样板授权声明，不表示存在生产课程服务 route。

完整示例见 [Learn Axum 测试](../integrations/learn/tests/axum.rs)；WebSocket/后台逐目标调用见 [Chat WebSocket 测试](../integrations/chat/tests/websocket.rs)。

## 6. 映射管理和恢复

外部管理入口：

```text
POST /api/v1/auth/integrations/identity-mappings
PUT  /api/v1/auth/integrations/identity-mappings/status
```

创建 DTO 使用 appId/issuer/subject/userId/identityCardId/operationId；这些平台 ID 仅用于受保护管理员操作，不在 SDK 授权请求中。状态 DTO 使用 expectedRevision、status=`DISABLED`/`REVOKED` 和稳定 operationId。永久唯一绑定不 rebind，不重新 ACTIVE。

映射、完成 ledger 和审计同事务；操作相同重放返回已提交 revision，内容或 actor 不同为冲突。400 输入错误，409 CAS/操作冲突，404 无映射，503 依赖未知；未知 COMMIT 返回 `IDENTITY_MAPPING_OUTCOME_UNKNOWN`、原 operationId 和 reconcileRequired，不自动重试。管理停用源身份/管理员并发失败默认拒绝。

feature 默认关闭。Identity 用 `ASTRAL_SDK_IDENTITY_MAPPING_ENABLED`，TrustGraph 用 `ASTRAL_SDK_INTEGRATION_ENABLED`、`ASTRAL_SDK_APPLICATIONS_JSON`、`ASTRAL_SDK_DECISION_KEY_ID`、`ASTRAL_SDK_DECISION_SEED_HEX`。JSON 应用字段 appId/keyId/publicKeyHex/issuer/manifest/tenantBindings；范围字段 externalTenantId/externalDomainId/tenantId/domainId。密钥通过环境或 secret store 注入，仓库不保存实际密钥和连接串。

启用时做只读表形状、字节唯一索引/FK、事务引擎（包括 audit_log）和 request guard preflight，不自动迁移。新增 migration 进入显式迁移链，但不进入默认运行时 required schema；feature-off 运行时不读新表。迁移必须另获批准，见 [迁移与恢复](迁移/SDK身份映射迁移与恢复_V1.0.md)。

## 7. 审计及样板边界

平台在最终复核后记录签名候选 `ASSESSED`，审计等待后的状态漂移记录 `INVALIDATED` PENDING 并拒绝旧 ALLOW。所有记录绑定 request/decision/facts digest；审计不证明响应已送达，更不证明业务提交。`audit_log` 没有 request/phase 唯一约束，因此准入审计是单次尝试、未知结果先对账，不宣称 exactly-once；对账按事件类型、requestId、requestDigest、phase，不仅靠 operationId。无可信上下文时只记脱敏拒绝日志，不能伪造用户审计。

`integrations/` 下独立 Learn/Chat SDK 样板以有界内存 ledger 记录本地提交的 operation ID、request/facts digest；真实业务需在自己的事务/outbox 中持久化这些证据。Learn 样板覆盖课程发布、父范围 revision、精确列表和授权期间对象迁移；Chat 样板覆盖握手、逐目标消息、出站范围、撤销、重连、背压和去重。签名 fixture、loopback HTTP、Axum 和真实 loopback WebSocket 测试只证明样板合同，不证明真实映射/数据库/投影的部署成功。

生产 `astral-chat`、`astral-learn` runtime crates 和 Gateway routes/proxies 已退役并已从本 checkout 物理移除；独立 SDK 样板保留，但不构成完整服务迁移、生产 API 或独立部署。真实 MySQL/MQ、崩溃恢复、跨节点、迁移和部署未执行；未知审计/COMMIT 与撤销窗口仍需受保护环境验收。
