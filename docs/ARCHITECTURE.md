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
## 隧道信任转移声明（attack round-9 bite-H — 必须对 operator 可见）

remote 接入走云隧道时的真实信任形状，大白话：

- quick tunnel（cloudflared）与 ngrok 的 TLS 都**在第三方边缘终止**——cloudflare（或 ngrok）技术上能读到经过的一切：记忆条目（egress-redact 过但仍是记忆内容）与 capability token 本身（token 在 URL path 里，CDN access log 天然记录 URL path）。
- https 绿锁表示传输加密，**不表示信任边界内没有第三方**——呈现方式即信任暗示家族的典型案例，本声明就是矫正。
- egress-redact 保护的是 AI 宿主侧泄漏，隧道中转是另一个面，两件事不可混为一谈。
- operator 主权原则：产品不替 operator 决定接受第三方中转——价格必须亮在接线之前，选择权归 operator。介意者的出路：harness 系本地直连（不过任何第三方）、自备隧道/反向代理、或未来的 plan B 传输。

**记账中的长期债**：
1. end-to-end 加密层（记忆载荷在 MCP 层之上再加密，隧道边缘只见密文）——真解法，工程量大。
2. token-in-path 的日志暴露窗口：token 有效期=daemon 生命周期，窗口有限但存在；plan B 应考虑 token 出 path（header 化+宿主兼容性处理）。
3. self-hosted relay 传输——零第三方信任形状的终局方案。
