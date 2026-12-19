# 多态一致性架构范式（Poly-Consistency Architecture, PCA）

> **文档层级**：本文件是 **范式级纲领**——PCA 作为通用分布式架构范式的独立规范，不属于任何单一应用。各下游应用文档（如 `docs/threadpass-architecture-baseline.md`）是本范式的**下游引用者**：它们可以为应用场景裁剪、举例与补充，但不得覆盖或削弱本文件的任何条款；冲突时以本文件为准。
>
> **章节编号说明**：§0.1.x 编号是历史稳定标识（原载于 ThreadPass 架构基线 §0.1，提纯后编号冻结保留）——代码与文档中的既有交叉引用（如 `0.1.2.6` 持平条款）全部指向本文件对应节。范式条款的稳定性优先于编号美观。
>
> **核心教义回顾**（用户钦定）：Core 不是"不能改"而是"不能为任一应用改"——只能朝更通用、更纯的方向演进；任何为方便特定应用层的 Core 改动都构成污染，必须拒绝。Profile 才是应用适配层。

## 适用范围与三层命名

PCA 规范的对象是**分布式状态与协调系统**的架构推演与实现约束——既覆盖事件型、历史可追溯且允许异步分叉的协同系统，也通过证明摊销（§0.1.2.2）与正交降档（§0.1.2.6）覆盖低延迟紧耦合与专用引擎性能持平场景。它不规定具体业务语义，不预设 AP/CP/Raft/CRDT/单写者等任何特定解法——它是**推导与验证这些解法的元架构**。

三层严格划分：

1. **通用分布式系统模型**（§0.1.1）：跨领域通用的八类基本约束与六步推演闭环——理论层。
2. **`Pure Core` + `Pluggable Profile` 契约**（§0.1.2/0.1.3）：可组合状态原语、PACELC 可调策略空间、正交降档矩阵、应用注册契约——架构层。
3. **参考应用映射**：异构应用（ThreadPass / WaveVM / PASM）作为通用性验收靶标——验证层，非规范主体。

## 范式条款正文

### 0.1.1 通用分布式架构模型、六步推演闭环与跨路径接缝契约

为避免将“通用底层规律”混同为“脱离业务与物理约束的单一万能实现架构”，本范式明确以下**三层严格划分与命名层次**：

1. **`Universal Distributed Systems Model`（通用分布式系统理论与架构推演模型）：** 跨领域通用，刻画任何分布式系统必然面对的八类基本约束与规律（计算实体、状态持有与复制、异步消息通信、时间与因果偏序、故障假设、一致性与协调边界、持久化与崩溃恢复、权限与信任来源），以及下文不预设 AP/CP/Raft/CRDT/单写者的六步可回退推演闭环。
2. **`Pure Core`（事件型通用分布式状态与协调内核 / Event-Oriented Distributed State & Coordination Kernel）：** 提供可组合状态原语（不可变事件、三关系图、CALM/`I-Confluence` 守卫、`Capability + Escrow` 授权、三态信箱、跨路径接缝契约），适用于事件型、历史可追溯且允许异步分叉的状态协同系统（如会话协同、分布式工作流与事件协调、离线优先协作存储）；微秒级紧耦合系统（如 WaveVM、PASM 实时模拟）经 0.1.2.2 证明摊销 Profile 共用同一 Core 语义与记录格式；0.1.2.6 进一步把 `ephemeral`+`deterministic` 非日志化低延迟状态与 `loss_tolerant` 域正交纳入（证据等级如实降档而非语义驱逐），落实**多态一致性架构（Poly-Consistency Architecture）**（见 0.1.2）。
3. **具体实现架构与参考应用：** 由特定业务语义、延迟预算、连通前提与故障模型推导出的配置档（Profile）与具体应用实例（如 `ThreadPass` 参考应用薄壳，或经证明摊销 Profile 接入同一 Core 的低延迟内存目录系统（如 WaveVM））。

**六步可回退迭代推演闭环：** 基于通用架构模型推演或演化任一分布式系统时，必须按以下六步闭环验证；若后一步选型违背第 1 步不变量，必须显式回退重选，不得以削弱安全性换取实现便利：

1. **定义语义与正确性：** 明确状态不变量、操作语义、Safety（不可违背的安全边界）、Liveness（最终推进条件）以及消费方允许观察到的中间/终结状态。
2. **建立物理与故障模型：** 明确节点规模、网络拓扑、延迟与带宽预算、时钟可信度、网络分区、崩溃失联及恶意/不可信主体边界。
3. **分析状态与操作性质：** 识别单调性、可交换性、幂等性、集合可合并性、不变量合流性（`I-Confluence`）、热点竞争度与因果依赖；是否可免协调取决于具体业务不变量与争用分布，应按实际操作性质分析，不凭经验比例预设。
4. **分配所有权与协调责任：** 决定哪些状态可无协调单调累积，哪些由单写者所有权局部加速，哪些通过 `Escrow` 预切额度在分区内安全运行，哪些互斥核必须经过同步共识或事后显式裁决。**事后显式裁决（Post-hoc Reconciliation）适用前提：** 仅当离线操作保持 `provisional` 待定状态、不产生受保护的不可逆外部副作用，或其副作用具备经验证的幂等性或确定性补偿机制时，方允许离线推进并留待事后裁决；对无法补偿的唯一性、全局资源守恒与不可逆外部副作用，**必须在副作用执行前**通过同步协调、`Escrow` 预切额度或目标资源自身的原子条件检查守住不变量。
5. **选择物理底盘与多路径执行架构：** 同一架构可依据差异可达十余个数量级的时间预算，显式分层承载**快速执行路径**（微秒~毫秒级本地或低延迟执行）、**持久化与复制路径**（异步日志、提交意图与独立副本校验）与**恢复与协调路径**（离线重构、并发分叉检测、授权核验与语义裁决）。
6. **推演故障、恢复与重配置：** 检验半写崩溃、网络分区、并发头、数据丢失、权限撤销与成员变更时是否仍死守第 1 步全部 Safety 不变量，否则回退调整前序步骤。

**跨路径接缝原语与契约（Cross-Path Seams & Contracts）：** 多时间预算执行路径并行存在时，致命正确性缺陷通常源于路径接缝。`docs/specs/universal-distributed-kernel.md` 必须为下列每项定义精确的前置条件、保证、失效行为与契约测试，禁止混淆不同隔离强度的机制：

1. **可见性与释放栅栏（Visibility & Release Barrier）：** 明确何时候选写操作才对活跃读路径或外部执行端可见，防止未完成持久化或未经独立证书校验的中间状态提前外泄（对应 `committed_pending_publish →` 独立可验证的 `Transaction Manifest` + `Transaction Finalization Certificate`〔含 `commit_intent_proof` 与 `publication_closure_proof`〕及外部投喂门禁 `Release Gate`）。
2. **单调代次栅栏（Fencing Token）：** 单调递增代次凭证（如 `fencing_epoch`、局部 `coordinator_epoch`）。**边界：Fencing Token 仅在被保护的目标资源实际校验并拒绝小于当前代次的写入时才提供硬隔离**，不单独跨无共识离线多副本提供全局防分叉保证；若底层介质本身不校验代次（如普通操作系统文件系统创建/重命名操作不识别 `fencing_epoch`），Profile 必须以**内容寻址/事务作用域的不可变首次创建独占写 + 可变权威库内 Fencing CAS 校验**闭合隔离，而不得假定数据库代次自动保护了文件创建。
3. **有界租约（Lease）：** 带有效期的临时所有权（如流写入预留、信箱重投租约），**显式依赖单调时钟有界假设、续租机制与过期安全回收规则**；契约须显式携带 **`clock_domain_id`**（所属时钟域）与 **`boot_epoch`**（用以识别系统重启导致的单调时钟基准重置）。系统挂起/休眠不改变 `boot_epoch` 且各操作系统单调时钟在挂起期间行为不一（部分暂停、部分继续推进），因此挂起恢复后时钟连续性无法判定时须将旧租约保守降级为 `unknown`，要求原所有者回权威库复验 `fencing_epoch`（禁止跨重启直接比较新旧单调时钟与遗留 `lease_until`）。**边界：`Lease` 仅在具有共同可信时钟域与明确仲裁权威的范围内提供过期判定，不作为跨离线设备的全局租约**；跨设备离线授权继续使用 `Escrow` 切分、不可变事实与冲突对账。
4. **建议性写者提示（Advisory Hint）：** 如 `active_writer_hint` / `baton_handoff`，明确属于 UX 防呆线索而非硬性隔离原语，本身不是分布式锁或 Fencing Token。
5. **跨路径失步诚实状态契约（Honest State & Degradation Contract）：** 协议层状态类型必须显式区分未决、降级、并发与未校验态，不得将中间态呈现为已终结一致（如 `local_committed` vs `disaster_redundant`、`incomplete_unverified_txn` / `untrusted_unverified_txn` / `broken_dependency_closure` / `partial_blobs_local_only` vs 完整已认证 `finalized`、`Lifecycle Observations` vs 可含 `concurrent`/`unknown` 的 `Lifecycle Projection`、`human_authority` vs `unverified_import`）。

**PACELC / CAP / CALM / I-Confluence 术语边界：**

- **CAP** 仅刻画网络发生分区（`P`）那一刻在**线性一致性（Linearizability）**与**可用性（Availability）**之间的刚性边界；无分区正常连通时性能延迟（`L`）与一致性（`C`）的权衡须使用 **PACELC** 精确表述，不得混入 CAP。
- **CALM 定理边界：** 纯单调逻辑可在满足消息传播等模型前提时实现协调自由的**汇合计算（Confluent Computation）**；若具体数据类型采用 CRDT 实现，须另行验证其**强最终一致（Strong Eventual Consistency, SEC）**契约与副本传播前提。上述保证均**不同于 CAP 线性一致性（Linearizability）**（分区期间节点 A 仍无法当场读到孤岛 B 的未同步写入）。
- **非单调不变量不可靠单纯追加满足：** 仅靠只追加不可变日志，无法自动满足全局唯一性（如同 `thread_id` 下双端同时指定不同唯一协调权威）或有界资源总量守恒（如超额扣减配额）。一切非单调全局不变量必须经由 **`I-Confluence` 验证、可切分的 `Escrow` 有界配额，或显式同步协调 / 事后 `fail-closed` 对账**加以约束。

**无偏向核心与有偏向配置档的显式边界（Profile Spectrum）：** 任何落地运行时都会基于物理约束做出取舍；默认离线优先实现不影响内核端口向其他部署形态演进。本架构严格区分**“同构事件型可插拔 Profile”**与**“跨领域方法论同源方向”**：

- **同构事件型可插拔物理配置档（共享 `Pure Core` 的 `StoragePort`、`Sync/TransportPort`、`Coordination/ConsensusPort` 代码级端口）：**
  - **`Local-Offline Profile`（当前默认首个落地配置档）：** 本地事务库 + 不可变事务分片 + 独立 `Transaction Manifest` / `Finalization Certificate` + 内容寻址 Blob + 介质无关离线同步 + `thp fsck` 多头对账（显式偏向零守护进程、极简运维与断网可用）。端到端同步包、接收端验证与设备信任传播见 `docs/specs/offline-sync-and-trust-propagation.md`。
  - **`Shared-Log / Cloud-Object Profile`（可选演进方向）：** 无状态计算 + 共享分布式日志或云端对象存储条件写（CAS）作为主持久化与定序后端，适合弹性云原生协同与跨端实时同步。
  - **`Online-Consensus Profile`（可选演进方向）：** 常驻多节点控制面 + 共识组 + 活跃租约自动选主，面向在线低延迟强定序与自动容错切换服务。
- **低延迟紧耦合 Profile（共享同一 `Pure Core` 语义与记录格式，热路径证明摊销）：**
  - **`Low-Latency Directory Profile`：** 面向微秒级高局部性内存目录 / 硬件共享状态系统（如 WaveVM）。热路径使用内存页目录、单一信任域内本地定序与按 epoch 边界的批量证书，所有权、成员、迁移与故障切换以 `certified` 事实进入同一 `Pure Core`（见 0.1.2.2）。热路径延迟预算须以各目标场景实测为准。

上述三类可选 Profile 的部署前提、事务映射、故障边界、迁移协议与验收门禁统一见 `docs/specs/alternative-profile-contracts.md`。

### 0.1.2 多态一致性架构（Poly-Consistency Architecture）：PACELC 可调策略空间与可插拔仲裁者

**范式定义与目标：** `Pure Core` 遵循**多态一致性架构（Poly-Consistency Architecture）**——一种架构选型无关的通用分布式范式。传统分布式系统往往在起步阶段就必须全局选定一种固定骨架（例如选定强一致共识、无主 Gossip 或共享日志），该流派的长板与短板随之锁死在整个系统上，后续调整权衡通常意味着重写骨架与迁移数据。

本框架将“固定骨架选型”拆解为**按操作类 / 资源类可调的 PACELC 策略空间**（PACELC 完整涵盖分区期 `P → C/A` 与正常连通期 `E → L/C` 两个维度，天然包含 CAP）：
- 同一套系统内，不同操作与资源可以独立调节分区侧重（`certified` 偏 C、`provisional` / `monotonic` 偏 A、`escrow` 预切额度）与连通期延迟档（`sync` 偏 C、`async_bounded` 偏 L），并按需组合仲裁者与传播通道；
- 所有侧重产出**同一种自证明记录格式**（区别仅在于是否附带仲裁证书），因此调整权衡只需改策略配置或替换 Profile，无需更换骨架或迁移数据。

ThreadPass、WaveVM、PASM 以及其他涉及分布式状态的项目，均可直接在这一策略空间中按业务需要组合策略与 Profile。

#### 0.1.2.1 五条结构性原则

1. **传播无关正确性（Propagation-Agnostic Correctness）：** 每条记录自证明，至少携带内容哈希、签名主体（设备 / 节点密钥）、因果前驱、适用的 `fencing_epoch` 与（若有）仲裁证书引用。接收方离线即可独立校验与幂等并合（按内容寻址去重），安全性不依赖投递顺序、路径或次数。Gossip、直推、拉取、Relay Tree、共享文件夹、可移动介质、RDMA 都是 `Sync/TransportPort` 的可选实现，只决定收敛速度，不影响安全性。
2. **控制事实与数据事实同一验证路径：** 授权、撤销、`fencing_epoch`、租约、成员变更、仲裁证书与业务数据事件使用同一追加记录格式和同一校验规则。Profile 可为性能将热数据走独立物理通道，但不引入第二套语义或绕过校验。
3. **按操作类声明 PACELC 一致性策略（Consistency Policy）：** `Canonical Event Registry` 中每个操作类或资源类必须声明以下分区侧重之一，未声明则拒绝入库：
   - **`monotonic`：** 满足 CALM / `I-Confluence` 的单调事实。免协调，分区期间可写，恢复后自动汇合。
   - **`certified`（分区期侧重 C）：** 仅当附带该资源当前 epoch 仲裁者签发的 **`Arbitration Certificate`** 时才生效；分区期间无法联络仲裁者的一侧按 `fail-closed` 拒写（仅在策略显式允许时降级为 `provisional`）。
   - **`provisional`（分区期侧重 A）：** 先以明确标注的 `provisional` 事实接受并对读方可见，恢复后由仲裁者补发证书或生成 `Conflict Receipt` 进入裁决；适用前提是该操作不产生不可补偿的不可逆外部副作用。
   - **`escrow`：** 预切有界额度。分区内可在额度内本地推进，超出额度即转为 `certified`。

   同时为正常连通期声明延迟档：`sync`（先取证书再生效，侧重 C）或 `async_bounded`（先本地生效、在声明的时间窗内补齐证书，超时按策略回滚或补偿，侧重 L）。
4. **可插拔仲裁者（`ArbiterPort`）：** `Pure Core` 只定义仲裁者接口，不绑定具体裁决方式。接口输入为待定 / 冲突事实集与资源当前 epoch，输出为签名的 `Arbitration Certificate` 或 `Conflict Receipt`。Profile 可按资源选用或组合：
   - **`HumanArbiter`**：经 `ConfirmationProof` 的真人授权（ThreadPass 默认实现）。凭证有效性的引擎层地板为：Ed25519 签名自洽 + 签名者为该命名空间当前 active 的 pinned 设备 + key material 一致（commit 路径强制，fsck scan 对 committed history 做 crypto-static 验签）；内容绑定（`content_sha256` 与被确认内容的相等性）属应用语义，由类型 verifier 承担。**尽职声明：采用 hmac-only 通道凭证的类型，其 verifier 必须自行验证 HMAC——引擎无法裁决 channel secret，verifier 不验即等同裸奔**（xiaoc 裁决记账 2026-12-11）；
   - **`OwnerLeaseArbiter`**：持有当前 `fencing_epoch` 与租约的单一所有者（适用于 WaveVM 页 / vCPU 所有权、PASM 的 Authority Cell Primary）；
   - **`QuorumArbiter`**：按资源组建的 k-of-n 签名门限证书，不要求全集群常驻 Leader；
   - **`DeterministicRuleArbiter`**：确定性合并规则（如基于 HLC 的确定性排序），适用于经证明满足 `I-Confluence` 的域。

   仲裁者成员、密钥与门限本身也是日志中的 `certified` 事实，重配置由旧 epoch 的仲裁者签发证书。
5. **作用域递归与授权链组合：** 每个资源 / 命名空间拥有各自的仲裁者与策略，委派通过 `Capability + Escrow` 授权链表达；多层组织或故障域隔离由仲裁作用域与授权链自然组合而成，无需预设固定层数或拓扑。

#### 0.1.2.2 延迟分层与证明摊销（覆盖微秒级紧耦合系统）

对 WaveVM 页一致性、PASM 实时物理这类微秒~毫秒级热路径，Profile 无需逐条签名或逐条持久化，可采用批量 Merkle 证明、按 tick / epoch 边界的检查点证书，或在单一信任域内（同一进程 / 内核模块 / 硬件）本地定序并由边界背书。任何跨信任域可见、进入持久化或触发外部副作用的状态，必须在 epoch 边界被证书覆盖并经可见性与释放栅栏放行；尚未被证书覆盖的热路径中间态按诚实状态契约标记为非终结。

#### 0.1.2.3 常见架构模式在策略空间中的对应落点（示例）

固定架构流派本质上是上述策略、仲裁者与物理通道的一组全局预设。以下仅举几种常见模式为例，说明它们在本框架中如何作为局部可调组合出现，而不再是必须整体二选一的系统骨架（不限于此五例，主从复制、Actor 模型、事件溯源、纯 CRDT 等同理）：

| 常见架构模式（示例） | 在本框架策略空间中的对应组合 | 适用其专用物理 Profile 的场景 |
| --- | --- | --- |
| 小控制面 + 大数据面（如 K8s / Kafka / Ceph） | 原则 2：同一记录与校验路径，物理通道按吞吐分流 | 数据量或带宽要求独立高速数据通道时，由 Profile 分流 |
| Multi-Raft + 自动分片（如 Spanner / TiDB / CockroachDB） | 原则 4：按资源选用 `QuorumArbiter` + `certified` | 需要任意跨行强一致事务且无法拆为单调规则或 Escrow 时，接入 `Online-Consensus Profile` |
| 存算分离 + 共享日志（如 Aurora / Neon / SlateDB） | 不可变分片 + 内容寻址 + `StoragePort`（CAS） | 在线高吞吐或弹性云端协同场景使用 `Shared-Log / Cloud-Object Profile` |
| 无主 Gossip + Quorum（如 Dynamo / Cassandra / ScyllaDB） | 原则 1 + `QuorumArbiter`；以显式多前驱与 `Conflict Receipt` 替代静默 LWW 覆盖 | 需要大规模一致性哈希自动扩缩容时，由传输与放置 Profile 实现 |
| 分层联邦 / 多 Cell 隔离 | 原则 5：仲裁作用域与授权链递归组合 | 合规或故障域隔离要求物理边界时，按独立仲裁作用域加独立存储部署 |

#### 0.1.2.4 参考应用映射（验收靶标）

- **ThreadPass：** 会话事件大多为 `monotonic`；`coordinator_designated` 为 `certified`（`owner_lease`——初始协调者指定是空间所有者的创世行为；单仲裁者退化形态的验证规则由应用实例化文档声明）；合并/裁决类事实（`reconciliation_committed`、`result_accepted` 等）为 `certified`（`HumanArbiter`——必须以绑定操作内容的人工确认凭证为证书证据）；默认 `Local-Offline Profile`。
- **WaveVM：** manifest、成员、页 / vCPU 所有权 epoch、迁移与故障切换走 `certified`（`OwnerLeaseArbiter` / `QuorumArbiter`）；热路径走 0.1.2.2 的证明摊销。
- **PASM：** Authority Cell 的 Primary + Epoch + Lease 对应 `OwnerLeaseArbiter`；Persistent Chunk 条件写入对应 `certified`（CAS）；跨 Cell 普通交互对应带唯一事件 ID 的 `monotonic` / `provisional`；永久资产与所有权转移对应 `certified` + Durable 确认；多 Chunk 地形修改对应可恢复 Saga（`provisional` → 证书或补偿）；实时物理与弹道走证明摊销。

#### 0.1.2.5 `Pure Core` 业务无关化要求与通用性验收标准

- `Pure Core` 与 `Profile` 的类型、状态机和字面量不包含具体应用概念（应用信任分级、确认用途、收编来源分类及恢复胶囊业务字段均归属应用层，经 `application_payload` 与不透明字符串传递，并由持续架构门禁强制执行（门禁机制归属各实现））；各应用通过 0.1.3 的应用注册契约挂载命名空间化记录类型，声明 `policy: 'certified'` 即自动触发提交期证书校验。
- **通用性验收标准：** 在 `Pure Core` 零改动的前提下，至少三种异构应用 / Profile 通过同一套 Core DST 与 `Profile Conformance` 测试（覆盖各一致性策略下的网络分区、仲裁者失联、旧 epoch 复活与重配置），即 ThreadPass（`Local-Offline` + `HumanArbiter`）、WaveVM 所有权与故障切换模型（`OwnerLease` / `Quorum` + 证明摊销）、PASM Authority Cell 与持久化模型。三类应用的最小靶标资源、记录类型、仲裁/证明摊销映射、场景矩阵与证据等级见 `docs/specs/heterogeneous-application-targets.md`。

#### 0.1.2.6 正交降档、证据等级与专用引擎性能持平条款

`certified` / `provisional` / `monotonic` / `escrow` 解决的是**分区期与连通期的一致性侧重**；它们不直接回答「同一条操作在证明强度、冲突证据与持久化强度上各付多少代价」。本节将后者拆为按操作类 / 资源类独立声明的三个正交档位，使同一系统内强证据账本与裸奔热路径共存，并使性能持平专用引擎成为可检验的架构要求而非口号。

**1. 三个正交降档维度（按操作类声明，缺省取最高档）：**

| 维度 | 档位（由高到低） | 语义 |
| --- | --- | --- |
| 证明档 `attestation` | `per_record` → `epoch_batch` → `none` | 逐条自证明签名 / 按 epoch 或 tick 边界批量 Merkle 背书（即 0.1.2.2 证明摊销）/ 单一物理信任域内本地定序不验签 |
| 冲突证据档 `conflict_evidence` | `preserve_receipt` → `deterministic` | 保留多前驱并发头并生成 `Conflict Receipt` 进入裁决 / 由 `DeterministicRuleArbiter`（如 HLC 确定性排序）按既定规则裁决，不生成回执、不保留被裁分支的投影位置 |
| 持久档 `durability` | `certified_durable` → `async_buffered` → `ephemeral` | 证书即提交且落盘 / 异步刷盘，崩溃可丢失未冲刷窗口 / 纯内存态，进程终结即消失 |

**证明档只管密码学背书，因果谱系元数据的去留不归它管。** `attestation` 三个档位的唯一语义是签名/背书强度；记录是否维护因果前驱谱系由两个正交因素决定：(a) `conflict_evidence` 档——`preserve_receipt` 按定义必须维护多前驱因果谱系（无签名的完整因果 DAG 是合法且有用的形态），`deterministic` 不要求；(b) 跨信任域传播需求——凡跨域传播的记录仍按原则 1 携带因果前驱。因此 `attestation: none` 消灭的是签名开销而非谱系本身；只有 `attestation: none` + `conflict_evidence: deterministic` + 单信任域的组合才实现零因果元数据写（此时单一信任域内的本地定序即可充当免费的确定性仲裁次序，无需任何附加谱系）。类型注册的三维度声明连同其组合语义一起构成该类的成本契约，消费方不得按单维度推断成本。

**`per_record` 的语义裁决为「出生时背书」（attestation-at-birth）：** 记录自存在之初即被背书覆盖、不存在未背书中间态窗口，即满足 `per_record` 强度；背书载体是逐记录独立签名还是覆盖该记录的事务级签名（如 commit-intent proof 之于批内记录）不影响档位归属。字面「逐记录 envelope」解释被否决——它会把一切批量背书系统（乃至 Git 的 commit 签名）全部降级，打击面过大且无安全收益；真正的判别量是「未背书窗口存在与否」而非签名粒度。

**2. 降级不改变记录的逻辑格式，只改变其物理开销。** 三个维度全取最低档的类，其记录仍属同一命名空间化类型体系、可用同一套工具链检视与重放；Profile 可在物理表示上省略对该类恒为常量或恒缺的字段（schema 派生省略），前提是重建语义确定性不变、且类型注册信息足以还原逻辑格式。逻辑同格式保证降档/升档只是改注册声明，不迁移数据、不换骨架。

**3. 冲突证据档的红线——禁止静默吞并。** `deterministic` 档的合法语义是「裁决规则是类型注册时显式声明的确定性函数，败者之不被投影是规则的确定性结果」，而非「后到者静默覆盖先到者」。追加日志本体不删除任何记录；被规则裁出的分支仍以原记录形式留存于日志，仅失去投影位置。**该留存义务按持久档衰减：** `certified_durable` 与 `async_buffered` 的类在其实际存续的日志范围内承担完整留存义务（`async_buffered` 未冲刷窗口内无论胜负一并丢失，不构成违反）；`ephemeral` 的类不持有持久日志，留存义务对之为空——此时红线的全部约束重量落在规则的注册期显式性与第 5 条的污染隔离上，`ephemeral` + `deterministic` 组合的合法性仅凭「规则显式声明 + 类语义容忍丢弃」维持，实现不得借零开销名义引入未声明的隐式覆盖。任何实现若使一条已接受记录在无显式确定性规则依据的情况下从投影与历史（以其持久档为限）中消失，即违反本范式；「LWW」仅在作为 `DeterministicRuleArbiter` 的 HLC 排序规则显式声明时才是合法实例，且其适用前提是该类语义上允许丢弃被覆盖值（如缓存、遥测最新值），不允许时类型注册必须选择 `preserve_receipt`。**适用域显式扩展声明：** 0.1.2.1 原则 4 将 `DeterministicRuleArbiter` 限定于「经证明满足 `I-Confluence` 的域」；本节将其适用域显式扩展至「语义上容忍丢弃被覆盖值的类」（正当性来源是数据丢失的语义可接受性而非合流不变量），两类正当性均须在类型注册时声明依据何者。

**4. 存量类型过渡条款。** 本节引入前已注册的类型须在审计中补登三维度声明；补登完成前，其实际证据等级按 `unknown` 对待——消费方不得因「缺省取最高档」而把未经审计的存量类型当作最高档证据信赖，实现方亦不得借缺省规则宣称其具备从未声明的强度。

**5. 证据等级诚实标注与污染隔离。** 记录的证据等级由其类的档位组合确定，低证据等级记录（`attestation: none`、或 `durability` 非 `certified_durable`、或未经证书的 `epoch_batch` 中间态）适用诚实状态契约的全部义务，并额外遵守：

- `certified` 操作的证书签发、Escrow 额度扣减与仲裁输入，不得将低证据等级记录当作可信因果依赖；可以引用其存在性，但引用方必须在证据中显式标注所依赖对象的证据等级。
- `fsck` 与恢复重建不得将低证据等级记录表述为不可篡改历史；`ephemeral` 记录本就不进入持久化恢复闭包。
- `attestation: none` 仅在单一物理信任域内有效；记录一旦需要跨信任域传播，出口边界必须重新背书（升级纳入 epoch 批量证明或逐条签名），或显式标注为未认证观测由接收方按 `unknown` 级保真留存。

**6. 专用引擎性能持平条款。** 对三个维度均取最低档的操作类，Profile 的热路径**必须能够实现为**不做任何超出等价专用引擎（如内存 KV、遥测摄取器、实时物理步进器）为同一操作所做工作的额外运行时开销——无逐条签名、无因果元数据写、无同步 fsync、无强制记录封套拷贝；语义层对该类是编译期 / 注册期元数据，不是运行期工作。此要求的成立依据是：降档后该类逐字节执行的硬件操作与专用引擎相同，剩余差异仅为抽象层间接性，在具备编译期单态化能力的 Profile（如 C/C++/Rust 实现）中可消至零。同时适用以下纪律：

- 持平是**可证伪的工程主张而非架构口号**：任何文档或对外陈述宣称某 Profile 在某负载上持平或接近某专用引擎，必须附同硬件、同负载、同耐久性配置下的对比基准证据；无证据不得宣称，证据过期或条件变更须重新测量。**对比基准必须测量系统级共存负载下的热路径**（同进程内其他类的 epoch 批量证明、日志 GC、`fsck` 扫描等背景开销按代表性配置开启），孤立微基准不构成持平证据。允许多个实现档位并存，「不说赶超、起码持平」的实现路径是先把额外开销降到可测量噪声内，再以基准数据证明。
- 持平比较的前提是**同档对比**：专用引擎不提供的能力（自证明、因果追踪、证书持久化）恰是降档剥离的东西；本架构的价值不在于在最低档「免费」获得这些能力，而在于同一系统内不同操作类可按需选择档位、同一类可随需求升降档而不换骨架不迁数据。
- 中间档（如 `epoch_batch` + `certified_durable`）的开销不以持平为目标，其开销上限与批量参数归属各 Profile 的验收契约，以实测为准。

**7. 与既有条款的关系。** 本节不放宽 0.1.2.1 的任何原则：`monotonic` 类的 CALM/`I-Confluence` 守卫、`certified` 类的证书门槛、传播无关正确性在各自适用范围内原样有效——`attestation: none` 的类按定义不跨信任域传播，故不与原则 1 冲突；原则 2 的「同一验证路径」约束的是进入跨域或持久化语义的事实，低档位记录在升级或标注后才进入该路径。升档（如从 `none` 升为 `epoch_batch`）不改变类型的逻辑记录格式，只追加证明与持久化义务。

### 0.1.3 Core 通用词汇、应用注册契约与通用投影

为落实 0.1.2.5 的业务无关化硬要求，`Pure Core` 与 `Pluggable Profile` 的代码、记录字段与磁盘布局一律使用下表的**通用名**。应用层名只出现在应用壳（CLI / Web / Prompt / 应用文档）中。各下游应用文档描述其应用时沿用各自的应用层名，并在各自文档中声明与通用名的一一映射。范式只规范通用名与含义：

| Core 通用名 | 含义 |
| --- | --- |
| `namespace_id` | 一组协作空间所在的命名空间 |
| `space_id` | 一个独立协作空间（拥有自己的锚点 DAG、Journal 与协调权威） |
| `lineage_id` | 空间内一条规范谱系 |
| `anchor_id` | 谱系上的已发布状态锚点 |
| `coordinator_lineage_id` / `coordinator_designated` | 空间内被指定为最高协调权威的谱系及其创世事实 |
| `record` / `record_type` | 通用自证明记录；类型由应用注册 |
| `merge_receipt` | 多来源合并回执框架；回执内容由应用定义 |
| `external_binding` / `binding_epoch` | 外部工作副本的单一活跃绑定及其 fencing 世代 |

跨谱系信箱、`Capability + Escrow` 授权链、Coordinator Journal、事务清单与终结证书、一致性策略表与 `ArbiterPort` 属于通用原语，留在 `Pure Core`。

**应用注册契约（Record Type Registration）：** 每个应用以命名空间化的全限定类型名（如 `threadpass:human_message`、`threadpass:transcript_locator`、`wavevm:page_owner_certified`、`pasm:cell_primary_certified`）向 `Pure Core` 注册其全部记录类型。每个类型必须声明以下六项：
1. **结构校验：** 负载的确定性校验函数。
2. **一致性策略：** 按 0.1.2.1 第 3 条声明的 `OperationPolicy`。
3. **脱敏器：** 入库前对负载执行的脱敏或规范化。
4. **证据提取：** 从负载中取出需原子消耗的 `ConfirmationProof` nonce 和需校验的 `ArbitrationCertificate`。
5. **投影器：** 见下文“通用投影”。
6. **可选渲染器：** 供应用壳展示。

未注册类型的本地写入一律拒绝。来自其他设备的未知类型记录按 `unknown` 保真留存，但永不投影、永不授信。

**通用投影（Generic Projection）：** Profile 只提供一个通用投影库，键为 `(space_id, projection_name, key)`，值为确定性 JSON。投影器是纯函数，输入为记录与该键当前值，输出为对投影键的写入或删除。约束如下：
- **重建即重放：** `fsck` 重建按因果序重放全部已认证记录。
- **结果与重放顺序无关：** `monotonic` 类型的投影必须满足交换律、结合律与幂等。`certified` 类型的投影必须按记录携带的 epoch 与证书裁决，不得以重放先后决定结果。同一资源出现相同 epoch 的两份不同证书时，判为冲突并隔离，不得静默忽略任一份。
- **Profile 内不得出现任何按应用类型分支的逻辑：** 例如对 `transcript_locator`、`host_binding`、`workspace_manifest`、信箱投影的专门处理，均须迁入应用注册的脱敏器、证据提取与投影器。

**代码布局原则：** 实现应按核心 / 配置档 / 应用三层组织代码——通用内核、通用存储与传输、应用专属的类型注册/投影器/壳各自分离；应用可同仓分层或独立仓库以依赖包方式引用 `Pure Core`。具体目录命名归属各实现自由。

**存储格式指纹：** 存储根目录记录当前持久化后端与目录结构、及已注册记录类型语义（domain/namespace/type、策略与注册钩子形状）的哈希作为格式指纹；指纹不符时，程序拒绝打开并提示在干净目录重新 `init` / `adopt`。
