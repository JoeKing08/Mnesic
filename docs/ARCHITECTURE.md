# Mnesic 现行架构总结（As-Built）

describes-truth-as-of: 见 git log —— 本文档为描述性总结，代码与 probe 套件是真理源；方向永不反转（上游 PCA 是规范，本文档是下游描述）。

## 三层归属

- **Pure Core**（`src/core/`）：业务无关分布式状态与协调内核——canonical 序列化、HLC、crypto 原语。永冻教义：core 只能向更通用纯化，不能为具体应用改。
- **Local-Offline Profile**（`src/profile/local-offline/`）：离线优先物理配置档——SQLite 存储、redaction、同步。
- **Memory 应用层**（`src/memory/`）：长期记忆库——bank、stream-store、distiller、retrieval、activation、MCP 服务面（stdio + streamableHTTP）、多库写入传播、收割协议。
- **Electron 控制台**（`electron/`）：零命令行桌面壳——编排现有 CLI/链，永不重新实现逻辑。

## 现行行为契约的真理源

- 内核导读（新人第一站）：`docs/specs/kernel-overview.md`
- 记忆银行行为：`docs/specs/stream-memory-v03.md`（probe 锚定实现总结）
- 记忆自动唤起：`docs/specs/memory-autopilot-v1.md`（probe 锚定实现总结）
- 多库写入/收割/export：probe 锁见 `test/stream-interlock.test.ts` MB-L*/HARVEST-L* 系列
- probe 引用完整性：`node scripts/spec-probe-lint.mjs`（CI 门禁）

## 与上游的关系

上游范式纲领在独立仓库 Poly-Consistency-Architecture（`docs/pca-paradigm.md`）——它规定"应该是什么"；本文档及 specs/ 下的实现总结说明"现在是什么"；CI 与测试套件守"绝不能破什么"。
