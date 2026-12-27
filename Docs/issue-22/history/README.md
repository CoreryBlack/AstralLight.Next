# Issue 22 历史实验档案

从独立工作树的 `Docs/实验` 收录全部 `case-*` 与 `issue22*` 材料，包括被 Git 忽略的输出。按原批次、相对路径排序，保留失败、阻塞、空输出、复核和重试。源文件计数包含重复运行生成的文件，不能当作测试数。实验使用的版本、拓扑与观察时点各异，当前引擎的记录见[证据包首页](../README.md)。

## 按场景检索

| 批次 | 文件数 | 从哪里读起 |
| --- | ---: | --- |
| [采购与审批](case-2-2026-12-17.jsonl) | 16 | `README.md`、`Round2/README.md`、`readback.md`，核对寻源与审批边界 |
| [Case 3a](case-3a-2026-12-09.jsonl) | 1 | `test.log`，撤回最后一个确认、旧视图和恢复 |
| [Case 3b 初测](case-3b-2026-12-20.jsonl) | 27 | `README.md`，同秒撤权与付款的独立排序证据 |
| [完整路径](case-3b-full-2026-12-20.jsonl) | 49 | `REVIEW.md`，正常、缺证与对照组 |
| [端到端观测](case-3b-e2e-5bf629b8.jsonl) · [复核](case-3b-review-5bf629b8.jsonl) | 418 + 1 | 按路由和尝试号定位进程观测，再比对复核文稿 |
| [同秒缺证](case-3b-issue22.jsonl) | 40 | `STATUS.md`，保留首次尝试和后续结果 |
| [R1–R5](case-3b-r1-r5.jsonl) · [复核](case-3b-r1-r5-review.jsonl) | 174 + 7 | `SUMMARY.md` 与 `BINLOG_SUMMARY.md`，并发、见证、连续读取和重投 |
| [R2 进程恢复](case-3b-r2-process.jsonl) · [复核](case-3b-r2-review.jsonl) | 351 + 4 | `README.md`、`STATUS.md`，核对发布与安装间隙、重启 |
| [R4 重试](case-3b-r4-retry.jsonl) | 42 | `STATUS.md`，连接中断和重新执行的边界 |
| [修正后复测](case-3b-fix.jsonl) | 480 | `README.md`，自动暂停及进程恢复 |
| [与 M9 的对照](issue22-m9-comparison.jsonl) | 49 | `comparison.md`，分别核对双方实验口径。未发布的回复草稿仅保留摘要 |

## 读取和校验

[索引](index.json)给出每个 JSONL 文件的条数和发布方式。每行代表一个原文件，`path` 是原实验目录下的相对路径。解码 JSON 后读取 `content` 即可查看公开文本。历史文稿中的链接、命令和结果均指向当次实验，旧源码、脚本及建库入口不在此运行。这里的封装仅用于历史归档，不把早期记录追认为新版 0.3.1 测试。

- `source_sha256` 和 `bytes` 记录原件摘要与长度。随附文本用 `content_sha256` 对解码后的 UTF-8 字节另行校验。
- `verbatim` 表示公开文本与原件相同。合成的测试编号、测试时刻和公开技术资料可保留。
- `sanitized` 表示脱敏或节选。日志保留观察、错误和测试结论。环境路径、网络地址、主机标识、连接参数、二进制载荷和原始数据库事件内容已移除或替换。批次 UUID 使用保持格式的去标识值。相同的去标识 UUID 或 `ref-` 标记可用于本批材料内的关联。
- `digest-only` 表示只保留原件索引，例如旧实现、脚本、配置、清理记录和私人草稿。`empty` 表示原文件为零字节。两者均无公开正文。

[离线复核器](../verify/src/history.rs)检查目录索引、唯一相对路径、发布方式、文本摘要、结构化记录和常见敏感内容。持有原始材料时，可在[复核命令](../README.md#如何复核)前将环境变量 `ISSUE22_ORIGINALS` 指向原始 `Docs/实验`，额外核对完整文件集合、字节数和原件摘要。仅有公开包时无法独立复原被删节部分。
