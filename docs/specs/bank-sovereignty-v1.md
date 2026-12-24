# 库的主权边界：劈库/迁移/领养（bank-sovereignty v1.0 设计定稿）

来源：用户种子（2026-12-22 凌晨）"重点是不要片！而是把库劈开变成多个库！"——不发明库内分片，用多库机制做组织单位。经小B议题书→小C round-1 六咬→round-2 收敛定稿。

## §0 教义
**库的组织边界和物理位置是 operator 主权领土**。三个投影同一条教义：劈库（组织边界）、自选放置（物理位置）、领养（operator 对库的持续所有权超越应用生死）。

## §1 考古事实（round-1 实证裁决）
- space 物理自含：namespaces/memory/spaces/<id>/ 独立 sqlite+blobs+history+lineage
- 密钥 per-space 隔离，rewrap 机制已在
- stream 是 home 全局单 store（StreamStore(homeDir) 唯一构造族，stream-store.ts 零 space 引用）
- 蒸馏是会话级单管线，产物在写入时刻按 targets 扇出进各库（MB-L3 实证扇出）
- federation 复制单位本来就是 bank（federation.json banks[] 闭集）
- **立法（咬一逼出的缺席教义）：stream 是 home 级审计轨，不属于任何库**。补写进 stream-memory-v03 §7

## §2 投影A 劈库：记忆身份跨 space 迁移
### 语义核心：move ≠ copy+forget（咬三——冠军咬）
forget 教义"这记忆不该存在于任何地方"，move 语义"该存在于那里而不是这里"——证据形状必须不同。forget 按 memory_id 全局路由全持有库，复用 forget 实现 move = tombstone 追杀副本进新家。
### relocate tombstone（证据语义家族新成员：同源异义 tombstone）
- 类型 relocated-to:X，语义"未遗忘，迁居X"，与 forgotten 分流
- 消费面四分流点 checklist（逐项 probe 锁）：scan / recall / 传播路由 / 去重
- 复制分类与 forget tombstone 同档（federation 传播级）——否则第三库副本不知迁居，旧位置副本继续服务（追杀问题镜像面）
- relocate 事件本身进 stream（出生证：复制分类=home 级审计轨事件不复制；封口=落笔即封；点火=relocate 仪式）——operator 主权动作必须留证
### 身份连续性（咬四）
- memory_id 跨 space 保留（去重/forget 路由/attestation 链三机器全依赖）；rewrap 不改 plaintext 故 content-hash 绑定不碎
- **AI 能复制内容，只有 operator 能搬身份**——记忆身份连续性操作是 operator 肉身主权。AI 组合技（write+forget）产物是新 id 新归因、证据链断——这是正确行为不是缺陷：身份连续性是 operator 主权资产，AI 物理上够不着
- relocate 不开 MCP 工具面，只走 CLI/GUI operator 仪式
### 信任分层（签署区）
- 搬进 vault 不升格，搬出 vault 不降格——分层是归因历史不是容器属性，容器永不改写归因
### 迁移协议（咬五）
- 两阶段唯一诚实形状（跨库无单事务地基）：copy+rewrap → verify → shred-source
- 迁移意图账本（harvest-ledger 同族，出生证：复制分类=home 级不复制；封口=每阶段落笔即封；点火=仪式+daemon 重启重放）
- 半成品=未完成意图不是腐败（多库时代同 id 两地是常态）；daemon 重启重放续传或回滚——绝不允许意图蒸发但身体搬了一半

## §3 投影B 自选放置：registry 非 symlink（round-2 裁断签署）
- bank-spaces.json 扩展 location 字段（绝对路径指向 home 外）；registry 显式声明机器可读，symlink 是隐身衣
- symlink 断裂=静默空目录→触发"绝不可静默重建空库"死刑；registry missing=loud 报错"库登记在 X 但够不着"
- 补丁①**registry rehome**：home 搬迁/换机后 location 全是死指针——领养仪式 checklist 含 rehome 行：检测到不可达进仪式引导 operator 重新指认，绝不静默 fallback 重建
- 补丁②**location 永不传播**：放哪个卷是纯本地决策——registry.location 显式标注 non-replicated；其他字段逐字段审（classification tier 传播待定）
- 补丁③**外部卷介质语义入文档**：库可用性挂在卷上——卷未挂载 missing loud；外部卷 fsync/掉电持久性不受 home durability 纪律保护，operator 放库到 U 盘=选择更弱持久性，诚实文档化不劝阻（operator 主权包括选择更弱的持久性）

## §4 投影C 领养：识别接管仪式
- home 自含身份+密钥+数据，机制上今天就能复活——缺的是仪式：init 向导检测到现成 home/space → 接管确认流
- **fencing 单方面交接**（咬六）：旧机死了没机会退役是真实场景——仪式不依赖旧机配合：epoch bump+旧 epoch 证据作废，新机单方面完成。witness 传承同构机制已在，缺仪式接线
- 无此步骤的换机=合法分身制造机（同 device_id 两机同活）

## §5 落地 checklist（实现期 probe 锁位）
1. relocate tombstone 类型+四消费面分流（scan/recall/传播路由/去重）——每项 probe
2. relocate 事件进 stream+迁移意图账本+daemon 重启重放 probe（崩溃注入：copy 后杀进程→重启续传/回滚）
3. registry location 字段+missing loud+rehome 仪式—— probe：location 指向不存在路径时 daemon 行为（绝不可静默重建）
4. location non-replicated lint（registry 序列化进 federation 面前过滤）
5. 领养仪式 fencing 交接 probe：无旧机配合完成 epoch bump
6. stream-memory-v03 §7 补立法条文（stream home 级审计轨）
7. AI 无 relocate 工具面 lint（MCP 工具清单 grep）

## round-3 trust 继承攻防裁决（2026-12-22）

wave-A 重执行形状服役，trust 继承独立 wave-B。关键实证（小B反咬两件，小C认罪修订）：
- commit-intent proof scopeOk 绑定三元组含 space_id——字节搬运后 proof 在目标库现役规则下判 forged，device_verified/owner_delegated 推导全灭（human_authority confirmation proof 只绑 content-hash 幸存）
- replication 是整库 bulk 粒度，relocate 是单记忆 selective——batch commit（forget cascade 原子多记录事务）使整 txn 字节搬运泄漏无关记录，选择性提取则 txn 结构重铸proof 绑定全碎
- wave-B 起跑线（小C预判非裁决）：tombstone 授权 scope 转译的 derive 规则一个面子同时吃两个反咬——目标库重新 commit+原证据链整链随行 evidence bundle，derive 遇 relocate tombstone 按源 scope 验证原 proof。evidence bundle 出生证三件套+转译防伪 probe 是开战首咬点
- wave-A 诚实形状签署：origin_trust_tier 纯展示冗余永不作 gating 输入——"破缺但响亮诚实，绝不撒谎"

## 状态
设计定稿。relocate tombstone/adopt 领养/rehome/registry location 本赛季已落地（probe 绿）；残余=wave-B trust 继承——执行状态以 docs/implementation-plan.md 为准。