# pipe-orchestration-wave6 v0.3 — 生产编排环设计稿（攻防态未签署）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## §1 第一问：编排者是不是 bank 公民（小C 咬②——设计稿第一节回答）

**裁定：编排环是纯管道搬运工，不是 bank 公民——零写路径，且这个"零"必须机械验证不靠纪律。**

论证：
- 编排环的职责是字节搬运（emit/ingest/dispatch）与证据传递（ack 发射），它对 memory 内容零语义零写入。若它写 bank，则它是 lease-holder 候选——fencing/lease/崩溃恢复全部语义瞬间压到一个基础设施 daemon 头上，基础设施的崩溃将污染它不该拥有的语义层。
- 不写 bank 的代价是什么？presence heartbeat——心跳是 instance 职责不是编排环职责；编排环搬运心跳但不制造心跳。mcp-server 已有的 5min beat 机制保持原位。
- 机械验证（v0.2 round-1 咬①修订）：黑名单词表被判死刑——bank 写面符号集随 core 演进漂移，手工维护词表=漂移源（§3 单源原则反噬自身）。改**白名单制**：orchestration 模块只许 import 列名符号（replication/presence/instance-cert/crypto-keys 的运输面函数），白名单之外的任何 import 即红。白名单抗漂移是安全工程老话：core 加新写入口时白名单**自动拒绝**它，零维护零静默失效。signoff manifest 证据类型新增 'import-whitelist'——lint 枚举 orchestration 模块全部 import 语句逐条核白名单。

## §2 deviceId 从哪来

device identity 已有（`loadOrCreateDeviceIdentity(homeDir)`——mcp-server/delegate-init 同款）。编排环的 receiver deviceId = 本机 device identity 的 device_id。sender 帧的 device_id 同源。无新身份类型引入——R2-2 之后 deviceId 是一等资源键，来源必须是已 pin 可验的身份体系不是配置文件里的字符串。

## §3 拓扑与 peer 集

首版拓扑：**显式 peer 清单**（operator 配置文件 `~/.thp-memory/federation.json`：`[{home/root, device_id, transport}]`）。peer 集与 pin 注册表的关系：peer 清单是**传输层寻址**（去哪找到对方），pin 注册表是**信任层准入**（来的东西信不信）。两者正交——`trustedDevices` 从 pin 注册表机械派生（loadTrustedDeviceKeys active 集），不是第二个手工清单（手工清单双写=漂移源）。
传输首版：**共享文件系统目录**（每台机器一个 egress 目录，peer 的 ingress 即对方的 egress——本地多机与 mounted-share 场景直接覆盖；ssh/网络传输是 transport 接口背后的后续适配器，首版不发明）。transport 抽象为一个函数面：`pull(egressDir) -> frames`, `push(frames, egressDir)`。

## §3.5 per-bank 作用域（v0.2 round-1 咬②——沉默不是选项）

**裁定：复制关系必须 per-(bank, peer) 对声明——设备级 peering 隐含全 bank 复制的语义被拒绝。**

攻击/事故构造（无攻击者纯配置现实）：device X 与 Y 为协作项目 bank-A 建 peering；X 上另有私人 bank-B。无作用域的编排环把 bank-B 字节忠实复制到 Y 的磁盘——复制机制太忠实反而是泄漏面。多 bank 不同协作圈是 PCA 黑板的默认形状不是边缘场景。

形状：federation.json 条目为 `{peer_device_id, transport, banks: [space_id, ...]}`——banks 是该 peer 可见的 space 闭集。三个机械纪律：
1. scan 侧按 bank 枚举 home（`namespaces/memory/spaces/<bank>`），emit 侧按 peer.banks 过滤 artifact 集——两侧共享同一份作用域事实（federation.json 单源，scan/emit 各自派生不另写配置）
2. 未在 federation.json 出现的 bank 零复制——默认闭集，缺席即拒绝（federation 准入形状与 trust 准入同构：默认不信任，显式才通行）
3. artifact_path → bank 归属的判定在 scan 层打标（space_root 枚举时已知），emit 路由纯查表无推导

## §3.6 egress 物理可读性诚实声明（v0.3 round-2 备注——silent 不是选项）

mounted-share 传输下 egress 目录对任何能 mount 它的人**物理可读**——banks 过滤控制的是**发射意图**不是**物理可达性**。缓解事实：bank 内容 at-rest 加密，管道搬的是密文，crypto-shredding 教义使密文泄漏 ≠ 明文泄漏。但**元数据泄漏是实打实的**：bank 存在性/活跃模式/artifact 尺寸时间线对物理读者全部可见。因此 transport 首版的信任模型明文声明：**egress 目录的物理访问边界即 federation 信任边界**——多 peer 异 bank 场景 operator 必须 per-peer 分 egress 目录，或接受元数据暴露。这是部署事实不是机制缺陷，但它必须在稿里逐字存在。

## §4 周期参数

- emit/ingest/dispatch 循环默认 60s（可配）。**lag 不等式显式化（v0.2 round-1 问①——签署条款入 manifest 不留 prose）**：复制 lag 上界 ≈ 循环周期(60s) + presence 窗口(5min) ≈ 6min；消费 lag 的是 scanLiveness 的 liveness 判定窗（freshWindowMs，生产默认 30min——mcp-server 调用点未覆写）。不等式：**lag 上界 6min < liveness 窗 30min，余量 5x**。配置条款：循环周期与 presence 窗若调整，必须维持 `cycle + window < freshWindowMs / 3`（余量不低于 3x——2x 以下 fencing 的 remote 判定开始吃 lag 噪声）。此不等式作为数值断言进 signoff manifest（machine-checkable 配置核对不是 prose 承诺）。
- 循环是 best-effort：单轮失败记 report 不杀 daemon——daemon 的价值是可用性（C3-1 教义直接适用：transport 层 fail-closed 只留给 ledger 自身腐败）。

## §5 witness 签名用哪个 instance

ack 签名需要 instance cert（MEDIUM-3 裁定）。编排环启动时 bootstrap 一个 **orchestrator 专用 instance**（`bootstrapInstance(deviceIdentity)`，cert scope 含 replication-witness）。instance 生命周期 = daemon 生命周期——死亡语义构造化教义直接适用：daemon 死亡 = cert 私钥死亡（memory-only），无需撤销仪式。重启 = 新 instance 新 cert——旧 ack 不重验（ack 语义在接收当下消费，v0.2 已裁定）。

## §6 崩溃恢复语义

- 编排环本身无状态——所有状态在 waterline ledger/ack ledger/quarantine 目录（崩溃一致性已由 spec §2 纪律覆盖：bytes fsync 后 ledger 才记）。
- 重启后第一行为：重新 scanArtifacts 全量 emit——waterline 驱动增量天然幂等，无需恢复仪式。这就是"重拉是最安全方向"的编排层投影。
- quorumAcked 的 registeredReceivers 输入 = **per-bank 派生的相关 peer 子集**（v0.3 round-2 硬咬——§3.5 修了一半的标准形状）：artifact 的 bank 归属（scan 层已打标）→ 查 federation.json 哪些 peer 的 banks 含此 bank → 该子集才是此 artifact 的法定注册表。反例即证据：若按全量 peer 计，banks 闭集不含此 bank 的 peer 永远收不到字节永远不可能 ack——quorum 永假，删除授权整体瘫痪。quorum 语义 = '全相关 peer' 不是 '全 peer'。**核销表条款：quorum 注册表派生与 emit 路由派生必须 grep 到同一函数源**（单源原则第三次显灵——registryFor(bank) 一个函数两处消费）。

## §7 retention sweep 接线（R1-3 同步落地声明）

编排环每轮循环尾部调用 retention sweep：presence/ctl 易腐类按签署教义删除——删除条件 = quorumAcked 或 TTL 死亡（易腐品豁免条款限类）。sweep 失败不杀循环（可用性方向）。

## §8 gcAckArtifacts 接线

每轮循环尾部调用 gcAckArtifacts——transient witness 的物理载体寿命对齐语义寿命（C5-2 仪式的生产活化）。

## §9 接入点

- `memory-sync federation start` —— daemon 化入口（前台进程首版，supervisor/systemd 是 operator 选择不是机制问题）。
- mcp-server 不内嵌编排环——关注点分离：mcp-server 是宿主接入面，编排环是设备级基础设施。两者可同机共存互不依赖。

## §10 signoff 核销表声明

本设计稿签署时，signoff manifest 同步交付——每条裁定给出 grep 证据模式或 manual 声明（§1 零写路径的反向 grep 是本次核销表的第一个新证据类型：缺席证据）。

## §3.7 device-global资源路由与删除授权（round-1复审修订，H1/H2修复）

裁定：presence流与ctl/ack artifact是**device-global资源**——其语义主体是设备
不是bank。路由规则：复制到**union registry**（federation.json中与本设备共享
至少一个bank的全部peer的device_id集——实践中即全体configured peer，但机械
派生不留解释空间）。理由：federation成员身份本身即信任边界（§3.6），任何共享
bank的peer都需要本设备的liveness与witness证据；零共享bank的peer是配置错误
不影响推导。

三条机械义务：
①emit：device-global扫描**每peer每周期恰好一次**，不随bank循环重复——帧集=
逐bank帧+每peer一次的device-global帧
②sweep：device-global artifact每周期单扫一次，quorum注册表=union registry；
per-bank artifact逐bank扫，registry=registryFor(bank)——两类资源两种法定人数，
物理分离互不借用
③quorum定义：unionRegistry(config)与registryFor(config,bank)是两个显式函数，
调用点按资源类型选择，禁止混用

lag不等式更正（M1）：assert改为 `PRESENCE_WINDOW_MS + 2*cycleMs < freshWindowMs/3`
——window项是presence段轮转窗口（5min），从presence机制**同源export读取**禁止
第二处硬编码。数值：300s+120s=420s<600s余量1.43x——签署稿的'5x余量'是错误
算术的合格证，正确余量入manifest

端到端闭环探针义务（H2）：双机fixture实证五环——artifact去程+ack回程+
waterline推进+quorum成立+删除授权点火。探针未绿前P0不算收盘
