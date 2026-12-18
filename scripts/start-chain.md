# 远程 MCP 链路拉起手册（web 宿主接入）

本链路把 stdio 的 `memory-mcp` 桥成 web 宿主（ChatGPT/Gemini 等）可达的 HTTPS MCP endpoint。
2026-12-16 三宿主实测链路：宿主 → ngrok(https 随机域名) → supergateway(streamableHttp, :8765) → stdio memory-mcp。

## 组成

1. **memory-mcp**（本 repo）：stdio MCP server，`--home <dir>` 指定记忆库目录。
2. **supergateway**（npm 包 `supergateway`）：stdio→streamableHttp 桥。
   `npx supergateway --stdio "node dist/src/memory/mcp-server.js --home ~/.thp-memory" --port 8765 --outputTransport streamableHttp`
3. **ngrok**（需 authtoken）：`ngrok http 8765` 出稳定 HTTPS URL。

## 宿主接入

- **ChatGPT**：chatgpt.com/plugins → 添加自定义 MCP 服务器 → 填 `https://<random>.ngrok-free.dev/mcp` →
  身份验证选 NONE（值大写）→ 勾风险 → 创建为插件 → 连接。免费账号可用。
- **Gemini**：gemini.google.com/customize/connectors → 填 MCP Server URL → Next →
  Additional settings 的 Client ID/secret 留空（可选 OAuth 字段）→ 风险复选框是自定义控件需手点 → Connect。
  连接后聊天里 @Thp Memory 调用。
- **OpenAI 连接器必须 streamableHttp 非 SSE**——supergateway 的 `--outputTransport` 别用错。

## 已知运维事实（实测台账）

- ngrok 免费账号隧道域名**每次随机变**——重启后连接器里的 URL 必须跟着手改。常驻域名要付费或换 tunnel 方案。
- 探针：`POST https://<random>.ngrok-free.dev/mcp` 直读可验证链路通不通（initialize 握手）。
- 进程全部依赖宿主机器存活——supergateway/ngrok 死了都要重拉；生产化需自托管 bridge（wave-4 之后的事）。

## Skill 分发

`skills/thp-memory/SKILL.md` 是宿主的记忆使用纪律。按各宿主自己的 skill/自定义指令机制安装：
- Claude 系：skill 目录或 project instructions 粘贴
- ChatGPT：自定义指令或 GPTs instructions（字符限制内需精简）
- Gemini：Gem 自定义指令
纪律全文在 skill 文件里，hosts 侧只需粘贴——远程 MCP 工具描述本身已携带关键操作规程（两级 critical 路径/lease 语义），skill 补的是纪律层。
