# Mnesic 记忆库

**细致的持久化长期记忆**——为任意能力的模型提供 detail×long-term 乘积同时成立的持久化记忆。建立在多态一致性架构（Poly-Consistency Architecture, PCA）通用分布式内核之上，纯 Node.js（`>= 22.18.0`）零第三方运行时依赖，跨平台（Windows / macOS / Linux）。

## 产品形态：黑板协作模型

多 agent 协作的唯一协调介质是**共享记忆库**——agent 之间不传消息、不搬信封，协作语义全部通过读写记忆完成（charter §12）。

- **细致**：存储层永不有损，压缩是可逆投影非破坏
- **长期**：存储只增不减，双时态（记录时间/有效时间）一等公民
- **被动注入**：记忆在模型看到输入前已在场——不依赖模型"想到要查"，弱模型同等受益
- **信任分层**：scan-time 密码学推导——owner_self / owner_delegated / device_verified / unverified，关键地板（850+）只信 YES/NO 逐字确认仪式
- **低侵入**：纯 MCP 接入零 hook 依赖——skill 纪律驱动 memory_turn/memory_close，网页端宿主同等受益

## 快速开始

```bash
npm install
npm run build
npm test
```

1. **MCP server 接入**（写入+召回+turn 协议）：客户端配置指向 `dist/src/memory/mcp-server.js`——服务器经 MCP 信道自教会使用纪律（initialize instructions + `memory_skill` 工具 + 按会话督促记账），无需手工安装任何文件；宿主带原生 skill 机制时，`skills/mns/SKILL.md` 可选手装作为双保险。纪律本体：每轮 `memory_turn`、会话收尾 `memory_close`，召回与暂存一枪完成
2. **设备委托**（每台机器一次）：`node dist/src/memory/delegate-init.js --home ~/.mns --days 90`
3. **多机同步**：`node dist/src/memory/memory-sync.js device|pin|export|import`

> hook 系（inject-shim/distill-shim）为废弃实验遗存，不进架构主线——proto2 纯 MCP 协议是唯一主通道（`docs/specs/memory-autopilot-v1.md`）。

**远程 MCP 接入**（wave-7，让网页端/远端宿主走 HTTP 而不是 stdio）：

- **推荐（零 VPS / 固定永久 URL）**：部署 [`deploy/cf-worker/`](deploy/cf-worker/README.md) 到个人 Cloudflare Workers Free 账号（基于 SQLite Durable Object + WebSocket Hibernation，免绑卡、无需域名、无需每次重启更换 Connector URL）：
  1. `cd deploy/cf-worker && npx wrangler login && npx wrangler deploy`
  2. `npx wrangler secret put` 写入设备令牌 `MNS_DEVICES_JSON` 与路由 `MNS_TUNNEL_ROUTES_JSON`（可选 Ed25519 公钥 `MNS_DEVICE_PUBKEYS_JSON`）
  3. 本地/移动端经出站反向隧道连向 `wss://<你的worker>.workers.dev/tunnel/connect`，网页端宿主一次性绑定 `https://<你的worker>.workers.dev/mcp/<route_id>/<label>/<cap_token>`
- **自建 VPS / 本机直连**：自有服务器可运行零依赖 `src/memory/relay-server.ts`（同一套 Reverse MCP 协议），或直接前置 TLS 反代启动本机 HTTP 端点：

```bash
node dist/src/memory/memory-sync.js remote-init --home ~/.mns --label default   # 每台主机一次
node dist/src/memory/mcp-http-server.js --home ~/.mns --port 8710             # 启动远程端点
```

**远程接入的诚实声明**（这些不是警告而是设计事实）：

- 远程端点默认只绑环回。跨机部署必须前置 TLS 反代；裸暴露需要显式 `--i-know-its-plaintext`，否则拒绝启动
- 所有经远程端点的写入**机制级封顶在 remote_delegated 信任档**——无论证书声称什么、无论签名人是谁，外部输入面的字节永远站不上设备信任层。这不是配置项
- witness 三命题的第三腿不可证：谁签的=通道密钥（真）、说了什么=载荷绑定（真）、**谁收到了=远程调用方（不可证——HTTP 没有回执签名）**。审计归因粒度=token label
- 传输子集（枚举否定面——读者要知道的是缺什么）：**不实现 SSE 流式会话、不实现会话恢复（无 Mcp-Session-Id 语义）、不实现 JSON-RPC batching、不实现 GET 升级**；仅 POST + application/json 无状态单发 JSON-RPC

完整使用文档：`docs/memory-bank-usage.md`。现行架构总结：`docs/ARCHITECTURE.md`。设计史档案：`docs/mnesic-architecture-baseline.md`（信封时代立项文献，已归档）。

## 三层结构

- `src/core/` — **PCA Pure Core（永冻层）**：通用分布式一致性内核——不可变账本、证书即提交、CALM 投影、fencing、信任证据。永不为应用层修改（charter §12.3）
- `src/profile/` — **可插拔 Profile 层（应用适配层）**：local-offline / online-consensus / shared-log-cloud-object / low-latency-directory 四套引擎实现
- `src/memory/` — **记忆库应用层**：MCP server、注入/提炼 shim、信任推导、检索、确认仪式、同步 CLI
- `test/fixtures/harness/` — 测试驱动 harness（原应用壳工作流逻辑，仅作 core/profile 测试负载形状，非产品面）

## 环境要求

- Node.js `>= 22.18.0`（CI 覆盖 22.x/24.x/26.x × 三平台）
- 运行时依赖：`0`
