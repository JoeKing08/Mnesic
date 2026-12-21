> **ARCHIVED（2026-12-21）—— 时代文档**：supergateway+ngrok 链路已被 `mns chain`（remote-chain.ts 一等公民 + cloudflared 零配置隧道）取代。本文保留作考古证据，操作指引以 `mns chain --help` 输出与 GUI 接入教学页为准。

# 远程 MCP 链路拉起手册（web 宿主接入）

本链路把 stdio 的 `mns mcp` 桥成 web 宿主（ChatGPT/Gemini 等）可达的 HTTPS MCP endpoint。
2026-12-16 三宿主实测链路：宿主 → ngrok(https 随机域名) → supergateway(streamableHttp, :8765) → stdio mns mcp。

## 组成

1. **mns mcp**（本 repo）：stdio MCP server，`--home <dir>` 指定记忆库目录。
2. **supergateway**（npm 包 `supergateway`）：stdio→streamableHttp 桥。
   `npx supergateway --stdio "node dist/src/memory/mcp-server.js --home ~/.mns-memory" --port 8765 --outputTransport streamableHttp`
3. **ngrok**（需 authtoken）：`ngrok http 8765` 出稳定 HTTPS URL。

## 宿主接入

- **ChatGPT**：chatgpt.com/plugins → 添加自定义 MCP 服务器 → 填 `https://<random>.ngrok-free.dev/mcp` →
  身份验证选 NONE（值大写）→ 勾风险 → 创建为插件 → 连接。免费账号可用。
- **Gemini**：gemini.google.com/customize/connectors → 填 MCP Server URL → Next →
  Additional settings 的 Client ID/secret 留空（可选 OAuth 字段）→ 风险复选框是自定义控件需手点 → Connect。
  连接后聊天里 @Mnesic Memory 调用。
- **OpenAI 连接器必须 streamableHttp 非 SSE**——supergateway 的 `--outputTransport` 别用错。

## 已知运维事实（实测台账）

- ngrok 免费账号隧道域名**每次随机变**——重启后连接器里的 URL 必须跟着手改。常驻域名要付费或换 tunnel 方案。
- 探针：`POST https://<random>.ngrok-free.dev/mcp` 直读可验证链路通不通（initialize 握手）。
- 进程全部依赖宿主机器存活——supergateway/ngrok 死了都要重拉；生产化需自托管 bridge（wave-4 之后的事）。

## Skill 分发

`skills/mns-memory/SKILL.md` 是宿主的记忆使用纪律。按各宿主自己的 skill/自定义指令机制安装：
- Claude 系：skill 目录或 project instructions 粘贴
- ChatGPT：自定义指令或 GPTs instructions（字符限制内需精简）
- Gemini：Gem 自定义指令
纪律全文在 skill 文件里，hosts 侧只需粘贴——远程 MCP 工具描述本身已携带关键操作规程（两级 critical 路径/lease 语义），skill 补的是纪律层。

## device key 暴露面收窄（wave-5 deployment 红利，S1 v1.0 签署裁定）

instance cert 链落地后 device key 签名频率从"每条记录"降到"每次进程启动"。
**不是离线化**——instance cert 会话级短命，每次进程启动都要 device key 当场签发，
离线 key=instance 无法自举=系统死。真实红利是暴露面收窄：

1. device key 保持在线可及，但**只用两种工具触碰它**：`mns sync init`/`delegate-init`/
   instance bootstrap——不要把 device 私钥复制进任何 agent 的 prompt 上下文或环境变量
2. 签名次数锐减的运维含义：key 使用审计可读——`trust-evidence/` 下的签发记录
   应当稀疏（进程启动频率量级）。发现密集签发=异常进程行为或 cert 滥用，立案
3. instance 私钥内存 only 是构造事实不是纪律：进程死亡=instance 死亡。
   不要试图持久化 instance key——它活着的意义就是会死
4. 轮替节奏建议：device key 按季度 rotate（retired 非 revoked——rotation 是
   正常路径，retroactive 一刀切是教义自杀）
