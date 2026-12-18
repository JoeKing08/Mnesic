# 记忆库使用指南（Memory Bank v1.1）

细致的持久化长期记忆——charter §11 的实现形态。零依赖、本地优先、可跨设备同步。

## 快速开始

### 1. 构建

```bash
npm run build
```

### 2. MCP server 接入（写入+召回）

`dist/src/memory/mcp-server.js` 是标准 MCP stdio server。Claude Desktop / Claude Code 配置：

```json
{
  "mcpServers": {
    "thp-memory": {
      "command": "node",
      "args": ["<repo>/dist/src/memory/mcp-server.js", "--home", "~/.thp-memory"]
    }
  }
}
```

五个工具：`memory_write` / `memory_update` / `memory_forget` / `memory_recall` / `memory_inject`，另加压缩两段 `memory_plan_compression` / `memory_project`。

### 3. 被动注入（核心差异化）

工具召回仍是"模型想起来才有记忆"。真正的被动注入走宿主钩子——以 Claude Code 为例，`settings.json`：

```json
{
  "hooks": {
    "UserPromptSubmit": [{
      "matcher": "",
      "hooks": [{
        "type": "command",
        "command": "node <repo>/dist/src/memory/inject-shim.js --home ~/.thp-memory"
      }]
    }]
  }
}
```

效果：你每次发消息，shim 先检索记忆库，相关记忆**在模型看到你消息之前**已注入上下文。模型不需要"想到去查"——弱模型同样受益。

**实证状态（2026-12-09）**：该链路已在真实 Claude Code（v2.1.x）上端到端验证——mock 模型端点抓包确认：过敏记忆全文+fencing+provenance+trust tier 出现在发往模型的 payload 中，无关输入零泄漏。两个接线注意点（都是真 e2e 抓出来的）：(1) command 里**不要嵌套引号**——需要包裹逻辑时用独立脚本文件，嵌套引号会导致钩子静默不触发；(2) print 模式（`claude -p`）钩子正常触发，`--bare` 才会跳过。

### 3.5 会话末提炼（可选，第三写入路径）

在 `hooks` 里再加 Stop 钩子，每次会话结束自动提炼持久价值事实落库：

```json
"Stop": [{
  "matcher": "",
  "hooks": [{
    "type": "command",
    "command": "node <repo>/dist/src/memory/distill-shim.js --home ~/.thp-memory"
  }]
}]
```

**成本门**：必须配置提炼端点（OpenAI 兼容 chat completions）才会启用——未配置时钩子诚实静默零副作用：

```bash
export THP_MEMORY_DISTILL_URL=https://api.openai.com/v1/chat/completions   # 或任何兼容端点
export THP_MEMORY_DISTILL_KEY=sk-...
export THP_MEMORY_DISTILL_MODEL=gpt-4o-mini   # 默认，可换
```

语义约束（纲领 §11.6）：提炼产物是**模型推断非用户陈述**——自动带 `distilled` 标签可机审；提炼前先查重（同一事实不会被记两遍）；只提炼持久价值事实（偏好/决定/修复/方向），不记寒暄瞬态。实证状态：真 Claude Code 全链验证（2026-12-09）——写入落地/成本门/去重三性质逐项锁定。

### 4. 语义增强（可选）

默认检索是零依赖词面+单字域桥+关键重要性地板。有 embedding endpoint 时启用语义融合（max(lexical, semantic)）：

```bash
export THP_MEMORY_EMBED_URL=https://api.openai.com/v1/embeddings
export THP_MEMORY_EMBED_KEY=sk-...
export THP_MEMORY_EMBED_MODEL=text-embedding-3-small  # 默认
```

endpoint 故障时自动降级词面检索且**注入块头部显式标注** `[memory recall path: lexical_fallback]`——回忆质量下降永远可见，绝不静默。

### 5. 跨设备同步

```bash
# 设备 A：导出（增量模式可选 skipArtifactPaths）
# 通过 API: exportSyncPackage(engine, 'memory', 'bank', outDir, { skipArtifactPaths })
# + bank.exportWrappedKeys({ targetDeviceId: <B的设备id>, recipientEncryptionPubB64: <B的加密公钥> })

# 设备 B：导入 + 解包密钥
# importSyncPackage(engineB, 'memory', 'bank', pkgDir)
# + bankB.importWrappedKeys(wraps)
```

原始密钥永不离设备——传输的是 X25519 包裹密钥（AAD 绑 memory/库/设备三重防重放）。信任钉入需带外或 trust evidence 准入；缺信任或缺密钥均 fail-closed。

## 语义纪律

- **写入即全细节**——不要预压缩，存储层永不有损
- **删除两级**：update=修订链（历史保留），forget=加密擦除（不可逆，级联投影同焚）
- **关键记忆标高 importance**（850+）：享受弱域地板召回（宫保鸡丁类场景），并为它们打上 trigger tags（如 饮食/食物/吃）
- **压缩可逆**：projection 只是视图，全量原文永远可展开

## 验收探针（花生测试）

会话一 `memory_write` 过敏记忆 → 全新会话/设备提问"我能吃花生酱吗" → 过敏记忆被动注入命中；遗忘后零召回。该探针锁定于 `test/memory-injection.test.ts` / `test/memory-sync.test.ts`。

## 验证级信任降格：delegate-init（推荐，一次性）

distiller 提炼写入默认只在「约定级」低于用户直述（distilled tag）。跑一次 operator 仪式后升级为**验证级**——scan 时可证明地区分，提炼物天花板 800 永不能骑关键地板（850）：

```bash
node <repo>/dist/src/memory/delegate-init.js --home ~/.thp-memory --days 90
```

产出 `<home>/delegate/`（子身份私钥+证书，0600 ACL）。distill-shim 自动拾取，无需改任何配置。90 天到期后重跑即可续期；吊销 = 在 trusted-keys 里把该设备标记 revoked（前向单向）。**委托私钥不要出现在不做提炼的机器上**——物理隔离即语义隔离。

## 多机多 agent 集群配方

架构答案先于配置：**分会话隔离是错误方向**（记忆的全部意义是跨会话），正确的分维度是——

| 维度 | 机制 | 何时用 |
|---|---|---|
| 领域/项目 | `spaceId` 多库 | personal / work / project-x 分离 |
| agent 身份 | sub-delegation tier | 区分「用户直述」与「agent 推断」 |
| 信任层级 | retrieval ceiling | 低信任来源帽 importance |

### 单机多 client（最常见）

同一 `--home` 挂进所有 client。所有写入落同库，所有召回共享全集——这正是你要的。

### 多机同步（PCA）

各机各挂各的 MCP server，各自 `--home`。同步走 `sync-package`：

1. 密钥包裹已通：记忆密钥按设备公钥 wrap，sync 包只带密文+wrapped keys
2. 任一机器写入后导出 delta package，其他机器导入即合并（immutable shard 天然幂等，重复导入零副作用）
3. 冲突语义诚实：跨机并发改同一条记忆 → scan 双 branch 露出标 `conflicted:true`，`resolveConflict` 显式消解——**永不静默选边**

### 每 agent 一库+联邦（多 agent 协作集群）

```
agent-a: --home ~/thp-agent-a    THP_MEMORY_BANKS=shared,a
agent-b: --home ~/thp-agent-b    THP_MEMORY_BANKS=shared,b
shared:  公共库（any agent 可读，写入走各自 sub-delegation 身份）
```

- `THP_MEMORY_BANKS` 召回跨库联扫（`scanAcrossBanks`），写入仍单库——归属清晰
- 每个 agent 的 distiller 持**各自** delegate-init 证书：scan 时不仅知道「这是推断非直述」，还知道「这是哪个 agent 的推断」（`delegate_device_id` 在 cert 里）
- 公共库的写入约定：只有 operator 直述或仪式确认的事实落 shared，agent 私有推断落自家库——这是约定级纪律，验证级执行靠 tier 帽值（owner_delegated 800 骑不了地板，骑地板的事实必然来自 operator）

### 检索覆盖闸的不对称风险披露（wave-1）

coverage 闸（锚定 lexical negative-control p90=0.198 取 0.2）的角色是**有机噪声卫生**
不是对抗判别——对抗噪声（共享高频词构造）与真命中在 coverage 维度数学上不可区分
（nc p99=1.0），对抗判别的责任在 zscore/entity/trust 三通道。风险结构不对称且两边
都是未知数：10% 有机噪声照常过闸（卫生不彻底是设计接受）；同时 coverage∈(0,0.2]
的**真命中会被切**——bench 测不出这个代价（dev gold 全有 union 其他通道兜底），
而 production 的 **lexical-only 退化模式**（embed endpoint 挂掉/未配置）里只有稀疏
词法重叠的真记忆会被 0.2 切断。此代价 bench 未测量，此处白纸黑字。

### 规模诚实边界

- 检索全扫描线性：几千条无压力，十万条级需索引工程（已知课题）
- 多机同步是**异步**合并非实时一致性——秒级延迟内两台机器召回结果可能不同，这是 PCA 拓扑的固有性质不是 bug

## YES/NO 确认升级仪式（唯一升级通道）

`delegate-init` 之后，凡经 MCP 的写入帽 800、永不骑关键地板（850）。升级的**唯一**通道是用户确认仪式：

1. AI 把记忆内容逐字给你看，问"确认这是你本人的意思吗？YES/NO"
2. 你**逐字大写**回 `YES`——小写、近似、沉默、模糊回答一律视为 NO
3. AI 调 `memory_confirm_upgrade`，该记忆重写为 owner_self（内容逐字不变——确认的就是那条事实本身，借机改写即仪式失效）

| 通道 | tier | 天花板 |
|---|---|---|
| operator 本地 memory-attest CLI | human_authority | 1000，可骑地板，仲裁 R1 优先 |
| YES 确认升级后 | owner_self | 1000，可骑地板 |
| MCP 写入（未确认） | owner_delegated | 800，永不骑地板 |
| distiller 提炼 | owner_delegated | 800，永不骑地板 |

### human_authority 与 memory-attest（wave-1 C 节）

human_authority 是比 owner_self 更高的仪式层级，**唯一 mint 通道是 operator 在 owner
设备本地运行 `memory-attest` CLI**——密钥物理在场本身就是这个 tier 的含义，任何 MCP
路径（包括上面的 YES 仪式）数学上永远 mint 不出它（host 模型不持有 owner 私钥）。
形态：`memory-sync attest --home <dir> <memory_id...>` 逐条展示内容、逐字 YES 确认；
批量超过 10 条时随机抽 2 条要求输入内容末 5 字（proof-of-reading——人类在第 30 条
起不再读是文献级现象，防盲签必须有机械抽查）。

**威胁模型边界如实披露（C-1d）**：human_authority 相对 owner_self 的**密码学增量
为零**——同一把 owner 密钥签名，tier 差的全部价值是仪式程序性（"一个真人确实读过
并确认了"这个行为事实）。device-resident malware 持有 owner 密钥即可 mint 任意
human_authority。请把你的安全想象严格限制在这个边界内：这个 tier 防伪的是"远程
模型/代理宿主"，不防伪"已控制你本机的恶意软件"。

设计诚实边界：此仪式防"蠢"不防"坏"——且对"坏"必须写实：**恶意模型伪造确认调用即完成升级，仪式对对抗性模型零防御**（800 帽被升级动作本身设计性绕过）。对抗性保证的唯一出路是未来的硬件绑定 ceremony；在那之前，注入块始终携带 trust tier 与来源标记——你可以看见每条注入记忆的信任出处，这是目前唯一的对抗性防线。仪式真正保证的是**蠢模型+模糊用户不会误升级**（非 YES 即 NO，fail-closed）。0.5B 小模型出错时失败方向是不升级而非乱升级。

## 回填仪式（接入前的历史记忆）

记忆库只覆盖接入之后的新记忆——接入前的历史需要**你显式触发一次回填仪式**（charter 路径四）。形态：AI 自己当执行者，不是工具替你翻文件。

在挂好 MCP 的会话里对 AI 说："执行 thp-memory 的 backfill prompt"（或直接调 prompts/get backfill 展开）。仪式是六步原子 checklist，弱模型也能机械执行：列出它能触及的记忆通道→逐通道逐条 memory_write（tag backfill+通道名）→逐通道汇报。server 侧容错兜底：重复自动吸收、格式错误回灌、信任帽防爆。

**回填后必做**：核对带 backfill 标签的条目（用 memory_recall 检索），重要的条目逐一过 YES/NO 确认升级（见上节）——回填内容是 owner_delegated 推断级（帽 800），只有经你确认才升 owner_self 够格骑地板。这是设计不是麻烦：AI 自述的记忆不等于你说过的话。

## 检索校准的形状边界（wave-3 实证披露）

query_length_class 分档与 single-token coverage cap 校准**主要适用于 latin query
形状**：CJK query 经 bigram tokenization 后几乎不存在 single-token 类（一个四字
实体名切成三个 bigram 即 multi-token），相关 cap 保护在中文场景**默认不适用**——
中文 single-entity 查询的噪声防护依赖 zscore/entity/importance 帽三通道。
这是 tokenizer 构造性事实不是校准缺失。

## secret 误入处置（wave-2 W2-5 裁定）

记忆库是 **lossless** 的——内容永远原文落盘，redaction 在此不适用（redact 即销毁，
与本库的存在理由矛盾）。因此 secret 类内容的裁定是两阶段：

1. **写入时检测**：内容命中内置 secret pattern（API key/连接串密码/JWT/PEM 私钥等）
   时，memory_write/update **拒绝**，只报 pattern 名（永不含 secret 本身）。
   operator 明确接受后以 `allow_secrets: true` 重写——内容**原文**存储并携带
   **永久性 secret_pattern_warning 标注**。
2. **标注的指路牌效应如实披露**：该标注随复制传播到所有 replica 的 scan 输出，
   攻击者读 scan 即可定位哪些记忆含 secret。我们选择诚实优先于隐蔽——
   你必须知道这一点再决定 allow_secrets。

**绞索结构与 remediation runbook**：secret 一旦写入，lossless 教条意味着它会被
复制**放大到全部 replica**，唯一擦除通道是 **owner-tier forget**（即时生效，
非 delegated 的 pending 通道）：

```
# 在 owner 设备上，用 attest CLI 的确认通道或直接 owner 签名 forget：
# 1. 若请求来自 delegated 路径：memory-sync attest --confirm-erasure 逐条确认
# 2. 紧急情况（secret 已泄露需立即销毁）：operator 直接调 memory_forget owner 通道
#    ——owner_self/human_authority 层级的 forget 即时 shred，无 pending 环节
```

注意窗口：复制延迟 + 在途 wrap 落地检测延迟 = secret 在 replica 上的存活窗口。
吊销语义诚实不完美——已运输的字节收不回，只能保证落地侧不再激活（W2-6
revision-aware 吊销保证：密钥包裹绑定封装时 revision 证据，pre-forget 的
在途包裹在落地侧被拒并审计标注 stale-wrap，永不复活已销毁的密钥）。

## embed cache 加密（wave-2 W2-3）

语义检索的嵌入向量缓存落盘时是 **AES-256-GCM 加密**的（明文的 content-hash→向量
映射是每个记忆的可逆语义指纹）。密钥派生自设备签名钥+独立命名空间域分隔符，
与记忆内容钥互不连坐。代价实测：200 条目规模 save ~11ms / load ~3ms 每次操作
（其中绝大部分是 JSON 序列化本身，加密本体 ~1ms）——交互检索噪声级。
诚实账目：加密是正确的默认行为，不申请性能数字的否决权，但代价对你可见。
