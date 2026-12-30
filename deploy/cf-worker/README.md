# Cloudflare Workers 免费固定 URL 部署（零 VPS / 免绑卡）

将 Mnesic 的 **Reverse MCP Tunnel**（外连反向隧道）与**盲密文信箱**部署到你自己的 Cloudflare Workers Free 账号上：

- **永久固定 HTTPS URL**（`https://mns-relay.<你的子域>.workers.dev/mcp/<route_id>`）：桌面端/手机端重启或换网后自动重连，**不需要每次进 Gemini / Claude 网页端删除并重建 Connector**
- **无需 VPS、无需域名、无需绑卡**：基于 Cloudflare Workers Free 的 SQLite Durable Object + WebSocket Hibernation（空闲连接 0 GB-s 计费；不依赖需绑卡的 R2）
- **零信任哑管道**：Worker 不持有任何记忆库加密密钥，也无法伪造设备/owner 签名；所有远程写入依然在本地节点受 `remote_delegated` 信任档封顶

## 三步部署

### 1. 登录并部署 Worker

```bash
cd deploy/cf-worker
npx wrangler login
npx wrangler deploy
```

部署完成后记下 Wrangler 输出的固定域名，例如 `https://mns-relay.<subdomain>.workers.dev`。

### 2. 生成并写入 Secrets（每台设备一次）

生成高熵 `relay_token` 和 128-bit+ `route_id`（任意随机 32 字符 hex/base64url 即可）：

```bash
node -e "const c=require('crypto'); console.log('token:', c.randomBytes(24).toString('base64url')); console.log('route:', c.randomBytes(18).toString('base64url'));"
```

把生成的凭据写入 Worker Secret（不要提交到 Git）：

```bash
# 设备 ID -> 中继令牌（可填多台设备）
npx wrangler secret put MNS_DEVICES_JSON
# 输入示例：{"desktop-01":"<你的token>"}

# 路由 ID -> 目标设备 ID
npx wrangler secret put MNS_TUNNEL_ROUTES_JSON
# 输入示例：{"<你的route_id>":"desktop-01"}

# 可选（强烈推荐）：Ed25519 公钥挑战认证（SPKI base64）
npx wrangler secret put MNS_DEVICE_PUBKEYS_JSON
# 输入示例：{"desktop-01":"<设备SPKI公钥base64>"}
```

### 3. 本地节点发起出站反向隧道 + 网页端一次性绑定

1. 在本地设备初始化远程令牌（首次）：
   ```bash
   node dist/src/memory/memory-sync.js remote-init --home ~/.mns --label web-host
   ```
2. 启动本地出站隧道连向 `wss://mns-relay.<subdomain>.workers.dev/tunnel/connect`（内置每 25s 的 `tunnel:ping`/`tunnel:pong` 零计费休眠保活，桌面端与 Android `nodejs-mobile` 共用同一套 `RelayTunnelClient` 协议，无需暴露任何本地端口）：
   ```bash
   MNS_RELAY_TOKEN="<你的token>" node dist/src/memory/tunnel-cli.js connect \
     --home ~/.mns \
     --relay-url wss://mns-relay.<subdomain>.workers.dev/tunnel/connect \
     --relay-token-env MNS_RELAY_TOKEN \
     --tokens ~/.mns/remote-tokens.json
   ```
3. 在 Gemini / Claude / ChatGPT 网页端的 Custom MCP Connector 中填入一次性固定地址：
   ```text
   https://mns-relay.<subdomain>.workers.dev/mcp/<你的route_id>/<label>/<cap_token>
   ```

此后设备重启、休眠唤醒或 Wi-Fi/5G 切换时，本地节点自动以递增 `conn_epoch`（遇 `epoch_stale` 自动追齐）原子接管隧道，网页端 Connector 地址保持不变。盲密文信箱（`/mailbox/<device>`）默认单对象上限 4 MiB（适配 Durable Object SQLite BLOB 限制与 Worker 内存边界）、单设备总配额 64 MiB、7 天自动清理。

## 自建 VPS 替代方案

如果你已有自己的 Linux VPS（需要独立公网 IP 或完全脱离 Cloudflare），请直接运行内置的零依赖 Node.js 守护进程 `src/memory/relay-server.ts`（配置 `mcp_tunnel_port` + `tls_key`/`tls_cert`）。两者实现 100% 相同的 Reverse MCP Tunnel 线协议。
