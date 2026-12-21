# wave-7 产品化三件设计稿 v0.2（签署前草案，round-1修）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


状态：v0.1遭两HIGH三MEDIUM，全部核伪为真，本稿逐条修复。用户裁决：三件全做不排序、成品本地攒不push、hook不装。

## P-A npm 发包形态（v0.1无咬伤，原文保留）

1. **files 白名单已是最小面**：dist/src + skills。homeDir 密钥永不进包。
2. **prepublishOnly 门禁**：build + 全测试 + check:architecture，非绿不发。
3. **bin 缺口补全**：memory-attest 晋级第四 bin；memory-sync init 向导落地（建 homeDir/生成设备密钥/写 federation.json 骨架，纯本机）。
4. **版本纪律**：0.x minor 加机制 patch 修洞；README 诚实声明无 provenance。
5. 名称占用核查在真实发布时进行。

## P-B 内置 StreamableHTTP 远程 MCP

1. **传输**：MCP SDK 官方 StreamableHTTP transport，`memory-mcp-http --port <p>`。默认 bind 127.0.0.1，跨机暴露必须显式 `--host`。
2. **通道认证**：token 制。支持 `--token-label <name>`：每 label 独立 token 且在 pin 注册表登记独立条目 `remote-mcp-host-<label>`——**审计归因粒度=label**（round-1 M2修：单token单身份构造性归因塌陷，operator 不 label 才退化单条目）。token 支持文件形式 0600 权限（--token-file）或启动生成打印一次；两者互斥。无 token 配置=拒绝启动。token 永不进 git 进日志（打印输出除外）。
3. **信任面裁定（round-1 H1修——机制级封顶不是文档声明）**：
   - 远程调用方无设备身份。所有经远程 MCP 端点的写入，commit proof 由宿主设备私钥代签，proof 内携带 delegation cert，cert 的 scope 增加通道标记 `channel_class: 'remote-mcp'` 与 `channel_label`。
   - **tier 硬封顶进机制**：deriveMemoryTrustTier 新增 `remote_delegated` 档，排序位于 unverified_import 与 device_verified 之间；凡 delegation cert 携带 `channel_class: 'remote-mcp'` 者，无论 cert 声称何种 ceiling、无论 signer 是否 owner，tier 封顶为 remote_delegated——**外部输入面信任单调递减，provenance 教义不倒置**。封顶逻辑在 trust.ts 机制层实现，不在文档层声明。
   - witness 三命题在远程语境：谁签的=宿主设备（密码学真）/谁说了什么=载荷绑定（真）/谁收到了=远程调用方（**不可证**——HTTP 无回执签名）。第三条不可证写进 README 与端点自检输出。
   - P2 注册表同步登记 remote_delegated 封顶的消费闭合面。
   - 探针 red-green：构造 remote-mcp 通道 cert 代签写入→scan 导出 tier ≤ remote_delegated（红实证现状继承 owner_self/owner_delegated，绿实证封顶）。
4. **TLS**：内置不终结 TLS。非环回 bind 时必须显式加 `--i-know-its-plaintext` flag 否则拒绝启动（round-1 M3修：'无意明文暴露'这个配置不允许存在）；文档给 cloudflared 样例。
5. **写权限面**：远程 MCP 方法与 stdio 同面同一实现——不复制出第二条边。

## P-C GUI

1. **形态**：`memory-sync gui` 起本地 HTTP，环回-only bind 无 --host 选项（GUI 永远不许网络暴露——构造性取消）。
2. **环回认证（round-1 M1修——'环回即信任'拒绝）**：启动随机 URL 路径 token 打印一次+浏览器开完整 URL；Host 头非 127.0.0.1 即拒；带 Origin 的跨站预检一律拒。DNS rebinding 三件套。
3. **XSS 机制级三件套（round-1 H2修）**：①渲染禁 innerHTML 强制 textContent——lint grep 红线进 check:same-effect-path 或独立 GUI lint②响应头 CSP `default-src 'self'; script-src 'none'`③HTML 输出统一转义函数单源。探针：植入 script 标签的记忆渲染后 DOM 无 script 元素。
4. **默认只读**：第一版零写路径。未来写操作必须过 tier 门禁同一消费面——GUI 出生即登记 P2 注册表，不许成为第九消费者。
5. **GUI 无客户端 JS（澄清裁定）**：纯 server-side 渲染，零客户端脚本——script-src 'none' 与实现形状自洽，这是最硬姿势。页面交互只靠链接与表单 GET。
6. 零框架无构建链，原生 HTML/CSS。

## 三件共同的元纪律
- 全部成品本地攒，push 由用户明示。
- 新证据 artifact 类型出生即登记 P2 注册表。
- 远程 MCP 端点入参在 MCP 方法边界校验，与 stdio 版共用同一套方法实现（单源）。
