# Issue 22 · AL.Next 证据包

这里保存 [AAIF 工作组 Issue 22](https://github.com/aaif/wg-identity-and-trust/issues/22) 的项目方合成实验。记录采用 [aaif-aad-case-record/0.3.1](aad221501/case-record.schema.json)。先看[六项补充记录](aad221501/index.json)，再按需查[历史案例](aad221142/current/index.json)和[复测结果](aad221419/acceptance.log)。

## 批次和适用范围

[早期实验档案](history/README.md)按采购、撤权、同秒争议、进程恢复和 M9 对照整理了 14 批、1,659 份材料。对照旧结果时请同时查看当时的失败与复核记录。下表按时间列出后续四个实验批次。

| 批次 | 内容 | 核对入口 |
| --- | --- | --- |
| aad331909208 | 2 份 case 和 5 份 statement。显式安装本地围栏的对照组未付款。另一组发生付款时撤权尚未提交。组合进程的诊断付款返回 UNKNOWN。 | [初测索引](aad331909208/index.json) · [组合流程](aad331909208/current/al-next/statement-composite.json) · [顺序](aad331909208/current/al-next/statement-ordering.json) · [运行清单](aad331909208/run.json) |
| aad221142 | 16 份记录，含 11 份 case、5 份 statement。历史失败及未决状态按当时的观察保留。 | [索引](aad221142/current/index.json) · [采购审批](aad221142/current/al-next/case-2.json) · [同秒争议](aad221142/current/al-next/statement-case-3b.json) · [组织分工](aad221142/evidence/organization.json) |
| aad221419 | 31 项复测通过，含故障、节点、授权和对照测试。 | [逐项结果](aad221419/acceptance.log) · [原始摘要](aad221419/evidence.sha256) |
| aad221501 | 补充 6 份记录。33 个不同名称的测试通过，含 11 个授权库与见证库同时暂停的场景。 | [清单](aad221501/manifest.json) · [事件](aad221501/coverage.json) · [运行二进制摘要](aad221501/raw/final.sha256) |

四个批次有重叠，不能合计为独立测试数。原记录中的 revision 指向当次实验的源码子集，不能据此认定后续构建已经重测。分布式试验使用单台 Linux 主机上的独立进程，真实 MySQL、RabbitMQ 及合成业务数据。组织职责采用实验分工，未连接真实企业或支付系统。没有验证三个物理故障域，也没有申报通用撤权时间上界。

## 六项补充

| 记录 | 本轮检验的条件 | 主要观察 |
| --- | --- | --- |
| [P0-1](aad221501/records/P0-1.json) | 原负责人不可用，两人竞争接手 | 同一前驱只接受一次接手。未接受时保留 HOLD 和原期限。 |
| [P0-2](aad221501/records/P0-2.json) | 提交转发前、写库确认后终止接收进程 | 用原业务写库和签名事实对账。一般性缺证依然是 UNKNOWN，不自动重放。 |
| [P0-3](aad221501/records/P0-3.json) | 换卡、换人和跨租户的独立复核 | 同一用户换卡不能充当另一位复核者。[测试摘录](aad221501/raw/roles.excerpt.txt)保留拒绝对照。 |
| [P1-1](aad221501/records/P1-1.json) | 后到证据与再次复核 | 保留首轮截止时的未知，第二轮单独记录，不回写原始判断。 |
| [P1-2](aad221501/records/P1-2.json) | 盲测和独立时间戳 | [2 份盲测](aad221501/blinded.json)及[9 份复核快照](aad221501/timestamps.json)分别附 RFC 3161 回执。仅证明签发时对应字节已经存在。 |
| [P1-3](aad221501/records/P1-3.json) | 通知发出、收到、安装、排空与激活 | T0 本地先收紧。T1 须有必要持有者排空证明。T2 对应新代际激活。发送成功不能证明全局生效。 |

[故障组](aad221501/raw/offFinal.log)含 10 项，[节点组](aad221501/raw/nodeFinal.log)含 7 项，[治理与 SDK 对照](aad221501/raw/ctrlFin.log)含 11 项，[授权组](aad221501/raw/grantFin.log)含 5 项。日志中 T1、T2 的数字是决定位置，不能当成耗时。

## 授时与三节点回归

多源 chrony 切换后的两次循环各包含 7 项节点测试和 10 项停库测试，部署门禁固化后又运行了一轮。共保留 51 次执行，含重复用例。各表依次列出运行标识、用例、成功标记、退出码和耗时。BEGIN 和 END 行记录当次执行的起止时间。

| 环境 | 节点流程 | 授权库与见证库停机 |
| --- | --- | --- |
| 切换后第一轮 | [cycleA](clock/chrony-aad221549/cycleA.txt) | [offB](clock/chrony-aad221549/offB.txt) |
| 切换后第二轮 | [cycleC](clock/chrony-aad221549/cycleC.txt) | [offD](clock/chrony-aad221549/offD.txt) |
| 门禁固化后 | [cycle](clock/chrony-gate-aad221618/cycle.txt) | [offB](clock/chrony-gate-aad221618/offB.txt) |

这是历史进程测试的摘要。500 ms 可信时间门限和 60 秒签名有效期保持不变。切换期间曾有采样连接退出异常，业务测试及采样文件分别复核。这里未附主机授时配置和连接日志，不能从这些表推导长期时钟精度。

## 如何复核

在本目录运行。需要已安装的 Rust 工具链、缓存过的锁定依赖及支持这些 TSA 证书的 OpenSSL。使用 OpenSSL 4.1.0 已复核。系统 LibreSSL 3.3.6 在这些回执上报 ESS 证书错误时，请检查实际调用的 openssl 版本及配置。

```sh
cargo run --offline --locked --manifest-path verify/Cargo.toml
```

[复核器](verify/src/main.rs)检查[本目录文件摘要](SHA256SUMS)、三批共 29 份记录的 schema 和索引、随包提供的原始引用、33 项日志、双库停复记录与 51 次授时回归的执行摘要，并验证 11 份时间戳的请求与快照。命令不联网，不写库，不重跑业务。复核使用包内的公开证书，信任锚仍需读者独立确认。没有证明历史吊销状态或组织判断正确性。

## 公开范围

初测的 [14 份引用材料](aad331909208/index.json)分别列出原件和公开件摘要。带有合成库名或实例标识的 10 份材料采用去标识副本。初测本地源码只保留摘要。原始记录中的 published_bundle 描述当时的包，不能把脱敏件当作原件。

保留原记录和原清单字节，`private_record` 的 URI 按各批次的原始包根目录解释。早期索引和清单在 [aad221142/current](aad221142/current)，历史复测在 [aad221419](aad221419)。原清单仍列有未随包提供的构建、源码和操作材料。复核器会明确列出记录所引用的未附原件，不把摘录算作原件哈希匹配。

- 各版 `engine.tar.gz` 和历史 `local-final.patch` 仅保留原摘要。
- `logs/mandates4.log` 和 `raw/roles.log` 分别提供[初轮](aad221142/raw/mandates4.excerpt.txt)与[补充轮](aad221501/raw/roles.excerpt.txt)测试段，去掉含本机路径的编译头。
- 历史失败保留[审批对照断言](aad221142/raw/aad221142_a_1.excerpt.txt)及[治理回执冲突](aad221142/raw/aad221142_finish_3.excerpt.txt)摘录，分别对应原始的 `raw/aad221142_a_1.log` 与 `raw/aad221142_finish_3.log`。
