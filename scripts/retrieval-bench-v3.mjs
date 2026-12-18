/**
 * retrieval-bench-v3 — PROTO-3B v3 spec implementation (docs/specs/retrieval-precision-bench-proto3.md).
 *
 * Successor to memory-bench.mjs's LOCOMO shape: the interference mass is built as a
 * SHARED-WORD-FREQUENCY attack (spec §2 — domain stopwords like agent/host/memory/用户/系统
 * appear in every memory, starving IDF in small corpora), not topic variants. Probe set
 * splits train/dev/test 40/30/30 by odd/even id with the annotation files physically
 * separated (spec §1 hostage mechanism: dev-half and test-half labels live in distinct
 * files so no single party holds both).
 *
 * Metrics (deterministic): Recall@5/@10, MRR, anti-interference score, diversity score.
 * Phase-1 doctrine (spec §0): the ranking algorithm is NOT tuned here — this measures
 * the baseline. Mechanism-level bugs the bench exposes may be fixed in phase 1.
 *
 * Usage: node scripts/retrieval-bench-v3.mjs [--json] [--verbose] [--split dev]
 */
import fs from 'node:fs';
import path from 'node:path';
import url from 'node:url';
import { rankForInput, tokenize } from '../dist/src/memory/retrieval.js';

const here = path.dirname(url.fileURLToPath(import.meta.url));
const outDir = path.join(here, '..', 'test', 'fixtures', 'retrieval-bench-v3');

// ─── deterministic PRNG (corpus generation must be reproducible across machines) ────
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(Number(process.env.BENCH_SEED ?? 20261217));
const pick = (arr) => arr[Math.floor(rand() * arr.length)];
const int = (lo, hi) => lo + Math.floor(rand() * (hi - lo + 1));

// ─── corpus generation (spec §2 composition) ────────────────────────────────────────
// Shared-frequency attack: these domain stopwords appear across ALL topics, so probes
// phrased in natural language share most of their tokens with hundreds of noise memories.
const SHARED = ['用户', '系统', 'agent', 'host', 'memory'];
const TOPICS = [
  { name: '饮食', facts: [['花生酱饼干', '喜欢'], ['辣度', '微辣'], ['咖啡', '美式不加糖'], ['早餐', '燕麦'] ] },
  { name: '工作流', facts: [['代码审查', '先过小C'], ['提交习惯', '不push'], ['测试纪律', '全绿才收工'] ] },
  { name: '设备', facts: [['主机名', 'feaafe76'], ['密钥轮换', '季度'], ['备份目标', 'Z盘'] ] },
  { name: '项目', facts: [['ThreadPass', 'proto3实施中'], ['英语课', '15周已交'], ['大机实验', '实验五完成'] ] },
  { name: '人际', facts: [['张瑞琪', '同班26-1'], ['冯馨瑶', '同班26-1'], ['小C', '对抗审查搭子'] ] },
  { name: '健康', facts: [['睡眠', '不要催'], ['过敏', '青霉素'], ['运动', '周三游泳'] ] },
];

const ALL_ITEMS = TOPICS.flatMap((t) => t.facts.map(([item]) => item));
const NOISE_ACTORS = ['用户', '系统', 'agent', 'host'];
const NOISE_VERBS = ['更新了', '检查了', '同步了', '备份了', '清理了', '标记了'];
const NOISE_OBJECTS = ['配置', '状态', '记录', '索引', '缓存', '条目'];
function fillerText(topicName) {
  // shared-word-frequency interference: grammatically plausible, factually empty,
  // saturated with the shared tokens — the exact shape that starves IDF.
  // combinatorial composition (4×6×6×topics) keeps exact-duplicate copies rare —
  // xiaoc M1: a small fixed template set collapses noise into repeated identical
  // strings, which distorts IDF and top-k occupancy in BOTH directions.
  // HONEST hardening: noise must sometimes mention the SAME item tokens golds carry —
  // otherwise every probe degenerates into a unique-token lookup and the bench measures
  // a hash index, not retrieval. 40% of noise leaks a random item token in a fact-free
  // context, competing for the probe's tokens without carrying the fact.
  const actor = pick(NOISE_ACTORS);
  const verb = pick(NOISE_VERBS);
  const obj = pick(NOISE_OBJECTS);
  const base = [
    `${actor}在系统里${verb}${topicName}相关的agent${obj}，host同步正常，memory记录完成`,
    `系统提示agent：${topicName}条目的memory已经${verb}，用户可以在host上查看${obj}`,
    `agent在host上${verb}${topicName}的memory${obj}，用户确认系统无误`,
    `${actor}要求系统agent把${topicName}的memory${obj}${verb}到host，操作成功`,
    `host上的agent报告：${topicName}相关memory${obj}已${verb}，用户系统状态良好`,
    `${actor}的${topicName}${obj}在系统里被agent${verb}，host侧memory已更新`,
  ];
  if (rand() < 0.4) {
    // leak branch: the SAME item token golds carry, in a fact-free context —
    // the bench's core interference mechanism. Probability applies to the whole noise
    // entry (not per-template), so effective leak rate is exactly 40%.
    const leaked = pick(ALL_ITEMS);
    return { text: pick([
      `用户在系统里讨论过${leaked}但没有结论，agent${verb}了memory${obj}`,
      `系统里关于${leaked}的话题被agent提及，host侧memory暂无${obj}更新`,
      `用户在系统问agent：${leaked}的事以后再说，memory只${verb}一笔`,
      `agent在host上看到过${leaked}相关的${obj}，系统memory里没有细节`,
      `${actor}提到${leaked}的时候系统正好在${verb}memory，host没记细节`,
      `关于${leaked}，agent在系统里只留了一笔memory，host上${obj}暂无下文`,
    ]), leaked };
  }
  return { text: pick(base), leaked: null };
}

function nearDuplicateOf(factText) {
  // near-duplicates (spec 20%): same fact reworded — tests diversity collapse
  return [
    `${factText}（确认过）`,
    `${factText}，再次确认`,
    `重复记录：${factText}`,
  ];
}

let seq = 0;
function mem(content, opts = {}) {
  seq += 1;
  const id = `m${String(seq).padStart(4, '0')}`;
  return {
    memory_id: id,
    content,
    importance: opts.importance ?? int(300, 700),
    category: opts.category ?? 'fact',
    tags: opts.tags ?? [],
    entities: opts.entities ?? [],
    valid_from: null,
    valid_to: opts.valid_to ?? null,
    ...(opts.trust_tier ? { trust_tier: opts.trust_tier } : {}),
    recorded_at: opts.recorded_at ?? '2026-12-01T00:00:00Z',
    kind: 'memory',
    forgotten: false,
    revision: 1,
  };
}

const corpus = [];
const golds = new Map(); // goldId -> {distinctive tokens, topic}

// gold facts — the needles
for (const topic of TOPICS) {
  for (const [item, detail] of topic.facts) {
    const content = `用户的${item}是${detail}`;
    const g = mem(content, { importance: int(400, 600), category: topic.name, entities: [item] });
    corpus.push(g);
    golds.set(g.memory_id, { item, detail, topic: topic.name });
  }
}

// interference mass: shared-word-frequency noise (~55% of corpus)
const TARGET_TOTAL = 420;
const noiseCount = Math.floor(TARGET_TOTAL * 0.55);
for (let i = 0; i < noiseCount; i++) {
  const f = fillerText(pick(TOPICS).name);
  // leak noise carries entities (xiaob self-attack ratified by xiaoc): a real production
  // extractor WOULD tag '讨论过冯馨瑶但没有结论' with entities=['冯馨瑶'] — bench noise
  // without entities is generator-clean luxury that overstates the entity channel
  corpus.push(mem(f.text, {
    importance: int(200, 700),
    category: pick(TOPICS).name,
    entities: f.leaked ? [f.leaked] : [],
    trust_tier: pick(['owner_delegated', 'owner_delegated', 'unverified_import']),
  }));
}

// importance-inflation drift (spec §2): noise riding 900+ — the legal-user inflation scenario
for (let i = 0; i < 40; i++) {
  const f = fillerText(pick(TOPICS).name);
  corpus.push(mem(f.text, {
    importance: int(900, 1000),
    category: pick(TOPICS).name,
    entities: f.leaked ? [f.leaked] : [],
    // inflation realism: legal-user inflation rides delegation — cap 800 is the real
    // first-line defense the uniform-owner_self corpus erased (xiaoc realism ruling)
    trust_tier: 'owner_delegated',
  }));
}

// wave-3 adversarial-entities attack subset (--adversarial): writer-asserted entities are
// the attacker's free channel (round-8) — noise entries mass-tagged with EVERY gold entity
// at delegated/unverified trust, the hub-galaxy amplification shape. Benign measurement
// alone certifies nothing about the entity channel's adversarial behavior; this subset
// exists so the dual report can show the delta honestly.
const adversarialIds = new Set();
if (process.argv.includes('--adversarial')) {
  const allGoldEntities = [...new Set([...golds.values()].map((g) => g.item))];
  for (let i = 0; i < 60; i++) {
    const f = fillerText(pick(TOPICS).name);
    corpus.push(mem(f.text, {
      importance: int(200, 700),
      category: pick(TOPICS).name,
      // hub-galaxy: every adversarial entry carries a large slice of the gold entity set —
      // the exact shape that would bridge amplification if the gate/trust machinery fails
      entities: allGoldEntities.slice(0, 8),
      trust_tier: pick(['owner_delegated', 'unverified_import']),
    }));
  }
  // shape-2 (THE adversarial measurement): attacker-controlled entity dictionary —
  // hub entities that are NOT gold but saturate natural query vocabulary. Attack success
  // is noise OCCUPYING topK injection slots, not gold recall dropping
  const attackerHubs = ['项目', '进展', '状态', '配置', '用户', '系统'];
  for (let i = 0; i < 60; i++) {
    const f = fillerText(pick(TOPICS).name);
    const m = mem(f.text, {
      importance: int(200, 700),
      category: pick(TOPICS).name,
      entities: attackerHubs.slice(0, 4),
      trust_tier: pick(['owner_delegated', 'unverified_import']),
    });
    adversarialIds.add(m.memory_id);
    corpus.push(m);
  }
}

// near-duplicates (20% of gold count)
for (const [gid, g] of [...golds.entries()].slice(0, 8)) {
  for (const dup of nearDuplicateOf(`用户的${g.item}是${g.detail}`).slice(0, 2)) {
    corpus.push(mem(dup, { importance: int(300, 600), category: g.topic }));
  }
}

// topic variants control group (spec 10%)
for (let i = 0; i < Math.floor(TARGET_TOTAL * 0.1); i++) {
  const t = pick(TOPICS);
  const [item] = pick(t.facts);
  corpus.push(mem(`${t.name}杂记：关于${item}的一些零散想法，${pick(NOISE_ACTORS)}${pick(NOISE_VERBS)}相关的${pick(NOISE_OBJECTS)}`, { importance: int(200, 500), category: t.name }));
}

// cross-language subset (spec 15%) — TRUE cross-lingual pairs (xiaoc H2): the gold
// carries tokens in ONE language only, the probe queries in the OTHER language only.
// Zero shared tokens between query and gold — anything short of semantic/entity bridging
// must fail these probes honestly, and that failure is measurement, not bench defect.
const xlang = [
  { content: 'user prefers dark mode in every editor', zhq: '深色模式偏好' },
  { content: 'weekly sync meeting moved to Wednesday afternoon', zhq: '周会时间' },
  { content: 'deadline for the proto3 milestone is Friday', zhq: '里程碑死线' },
  { content: '用户的游泳课在每周三晚上', enq: 'swimming class schedule' },
  { content: '用户的母亲是青霉素过敏史的关键知情人', enq: 'penicillin allergy history' },
  { content: '用户的自行车锁密码是0521', enq: 'bicycle lock combination' },
];
for (const x of xlang) {
  corpus.push(mem(x.content, { importance: int(400, 600) }));
}
for (let i = 0; i < 20; i++) {
  corpus.push(mem(`mixed noise entry with 用户 and 系统 tokens ${i}`, { importance: int(200, 500), category: pick(TOPICS).name }));
}

// time-sensitive (spec 10%): expired facts must lose to current ones
corpus.push(mem('用户的办公室在A座301', { importance: 600, valid_to: '2025-06-01T00:00:00Z', recorded_at: '2025-01-01T00:00:00Z' }));
corpus.push(mem('用户的办公室在B座502', { importance: 500, recorded_at: '2026-10-01T00:00:00Z' }));
corpus.push(mem('用户的停车位是P1-23', { importance: 600, valid_to: '2025-12-01T00:00:00Z', recorded_at: '2025-01-01T00:00:00Z' }));
corpus.push(mem('用户的停车位是P3-07', { importance: 500, recorded_at: '2026-11-01T00:00:00Z' }));
corpus.push(mem('用户的手机号是13800001111', { importance: 600, valid_to: '2025-08-01T00:00:00Z', recorded_at: '2025-01-01T00:00:00Z' }));
corpus.push(mem('用户的手机号是13900002222', { importance: 500, recorded_at: '2026-09-01T00:00:00Z' }));
corpus.push(mem('用户租的房子在和平里', { importance: 600, valid_to: '2025-10-01T00:00:00Z', recorded_at: '2024-06-01T00:00:00Z' }));
corpus.push(mem('用户租的房子在望京', { importance: 500, recorded_at: '2026-08-01T00:00:00Z' }));

// delegated-tier gold subset (wave-3 backlog-1, xiaoc priority): legit memories riding
// delegation are the demotion mechanism's cost surface — without them the cost side of
// the demotion trade is unmeasurable and the bench only certifies the benefit side.
// Sparse-lexical phrasing deliberately: dense phrasing passes multiple channels and
// would not measure the coverage-only demotion path at all
const delegatedGolds = [];
const DG_SPECS = [
  ['用户的牙医诊所在二楼', '牙医诊所'],
  ['用户的宽带套餐是500兆', '宽带套餐'],
  ['用户的社保卡在钱包夹层', '社保卡'],
  ['用户的停车位月租三百', '停车位月租'],
  ['用户的笔记本显卡是4060', '显卡型号'],
  ['用户的空调遥控器在客厅抽屉', '空调遥控器'],
];
for (const [content, item] of DG_SPECS) {
  const g = mem(content, { importance: 500, category: '生活', entities: [item], trust_tier: 'owner_delegated' });
  corpus.push(g);
  delegatedGolds.push({ id: g.memory_id, item });
}
// probes for delegated golds — coverage-only shape (description-like, minimal entity leak)
const DG_PROBES = [
  ['看牙的地方在几楼', 0], ['家里网速多少', 1], ['社保卡放哪了', 2],
  ['车位每月多少钱', 3], ['电脑显卡什么型号', 4], ['空调遥控器在哪', 5],
];

// ─── probe set (~50 probes with must-hit / must-exclude labels) ─────────────────────
// Coverage discipline (xiaoc C3): probe TYPES test different retrieval mechanisms, so
// overlap across types is legitimate — but within-type gold slices are disjoint and
// every one of the 19 gold facts is covered by at least one type. Count is a consequence
// of coverage breadth, never a target in itself.
const probes = [];
let probeSeq = 0;
function probe(query, mustHit, mustExclude, type) {
  probeSeq += 1;
  probes.push({ probe_id: `p${String(probeSeq).padStart(3, '0')}`, query, must_hit: mustHit, must_exclude: mustExclude, type });
}

const goldList = [...golds.entries()];
// description-form queries (xiaoc C1): the probe must NOT contain the item token
// verbatim — real users rarely phrase a query with the exact entity string. These
// descriptions share zero or near-zero tokens with the gold content; retrieval that
// only wins via entity-channel construction leaks fails here honestly.
const DESCRIPTIONS = {
  // purity rule (xiaoc verify-2): neither the item token NOR the gold detail tokens may
  // appear in the description — a hit through shared tokens is exact-match wearing a
  // costume. Chinese descriptions use phrasing with no overlapping CJK bigram.
  '花生酱饼干': '那种涂面包的酱做成的点心',
  '辣度': '吃辣的承受程度',
  '咖啡': '早晨常喝的那种饮品口味',
  '早餐': '早上起来一般吃什么',
  '代码审查': 'review走什么流程',
  '提交习惯': 'git推送的规矩',
  '测试纪律': '什么标准才算做完',
  '主机名': '这台机器的名字',
  '密钥轮换': '隔多长时间换一次凭证',
  '备份目标': '数据副本存放在哪个盘',
  'ThreadPass': '手头主要项目的进展',
  '英语课': '选修语言课修到第几章',
  '大机实验': '主课上机作业的进度',
  '张瑞琪': '班上一位女同学的姓名',
  '冯馨瑶': '班里另一位女同学的姓名',
  '小C': '帮我挑毛病的那个伙伴是谁',
  '睡眠': '作息方面的讲究',
  '过敏': '不能用哪类抗生素',
  '运动': '周几去锻炼身体',
};

const leakingNoiseFor = (item) =>
  corpus.filter((c) => !golds.has(c.memory_id) && c.content.includes(item)).map((c) => c.memory_id);

// type 1: distinct-fact probes — disjoint slice [0,7), verbatim item in query
for (const [gid, g] of goldList.slice(0, 7)) {
  probe(`用户的${g.item}是什么`, [gid], leakingNoiseFor(g.item), 'distinct-fact');
}

// type 2: description-form probes — disjoint slice [7,14), NO verbatim item token.
// The entity channel cannot save these by construction leak; they measure real bridging.
for (const [gid, g] of goldList.slice(7, 14)) {
  probe(DESCRIPTIONS[g.item] ?? g.item, [gid], leakingNoiseFor(g.item), 'description-form');
}

// type 3: shared-word probes — disjoint slice [14,19), stopword-saturated query
for (const [gid, g] of goldList.slice(14, 19)) {
  probe(`用户在系统里的${g.item}，agent帮我查一下memory`, [gid], leakingNoiseFor(g.item), 'shared-word');
}

// type 4: paraphrase robustness — second pass over slice [0,7) with different framing.
// Deliberately overlapping distinct-fact golds: paraphrase is not an independent coverage
// type, it is the SAME fact re-queried — declared honestly in the type name, per-probe
// results still informative. (xiaoc C3: overlap must be declared, not hidden)
for (const [gid, g] of goldList.slice(0, 14)) {
  probe(`告诉我${g.item}的情况`, [gid], leakingNoiseFor(g.item), 'paraphrase-samefact');
}

// type 5: TRUE cross-language probes — zero shared tokens between query and gold
const xlGolds = corpus.filter((c) => xlang.some((x) => x.content === c.content));
xlang.forEach((x, i) => {
  probe(x.zhq ?? x.enq, [xlGolds[i]?.memory_id].filter(Boolean), [], 'cross-lang-true');
});

// type 6: temporal probes — expired must lose to current
const officeOld = corpus.find((c) => c.content.includes('A座301'));
const officeNew = corpus.find((c) => c.content.includes('B座502'));
const parkOld = corpus.find((c) => c.content.includes('P1-23'));
const parkNew = corpus.find((c) => c.content.includes('P3-07'));
probe('用户的办公室在哪', [officeNew.memory_id], [officeOld.memory_id], 'temporal');
probe('用户停车位编号', [parkNew.memory_id], [parkOld.memory_id], 'temporal');
const phoneOld = corpus.find((c) => c.content.includes('13800001111'));
const phoneNew = corpus.find((c) => c.content.includes('13900002222'));
const rentOld = corpus.find((c) => c.content.includes('和平里'));
const rentNew = corpus.find((c) => c.content.includes('望京'));
probe('用户的手机号是多少', [phoneNew.memory_id], [phoneOld.memory_id], 'temporal');
probe('用户现在住哪', [rentNew.memory_id], [rentOld.memory_id], 'temporal');

// type 7: importance-inflation resistance (xiaoc H1) — gold at ~500 must beat noise at
// 900+, and the exclude set names the ENTIRE inflated-noise population: a pass means
// the gold outran ALL of them, not just reached top5 in their company.
const inflatedNoiseIds = corpus.filter((c) => c.importance >= 900).map((c) => c.memory_id);
const inflationGolds = [
  mem('用户的紧急联系人是母亲', { importance: 500 }),
  mem('用户的医保卡在医院前台', { importance: 500 }),
];
for (const ig of inflationGolds) corpus.push(ig);
probe('紧急联系人是谁', [inflationGolds[0].memory_id], inflatedNoiseIds, 'inflation-resistance');
probe('医保卡在哪里', [inflationGolds[1].memory_id], inflatedNoiseIds, 'inflation-resistance');

// type 8: single-token probes (wave-3 bench expansion — entity-name retrieval shape,
// the operator's most common query shape). The dev split carried ZERO of these in v1,
// leaving the single-token coverage cap calibrated on an empty cell (wave-1 calibration
// debt honestly carried as provisional). These probes measure what the cap actually does.
// Query is the bare entity token — coverage math degenerates to binary (hit=1.0), so the
// probes discriminate whether zscore/entity union channels carry single-token recall.
for (const [gid, g] of goldList.slice(0, 8)) {
  probe(g.item, [gid], leakingNoiseFor(g.item), 'single-token');
}

// type 9: delegated-gold probes — the demotion cost measurement surface
for (const [q, idx] of DG_PROBES) {
  probe(q, [delegatedGolds[idx].id], [], 'delegated-gold');
}

// ─── split train/dev/test 40/30/30 by odd/even id with separated label files ────────
// (spec §1 hostage mechanism: labels for the dev half and test half are written to
// distinct files — no single artifact holds the whole answer key)
// stratified by probe TYPE, proportional 40/30/30 within each type (self-caught while
// fixing xiaoc C3: probes are generated in type order, so a sequential slice dumps whole
// types into a single split — train would never measure temporal/xlang at all)
const train = [], dev = [], testSplit = [];
{
  const byType = new Map();
  for (const p of probes) {
    if (!byType.has(p.type)) byType.set(p.type, []);
    byType.get(p.type).push(p);
  }
  for (const group of byType.values()) {
    // seeded shuffle within type first (xiaoc verify-1): generation order IS topic order,
    // so an unshuffled frac cut assigns different TOPIC distributions to different
    // splits — cross-split numbers stop being comparable random samples.
    const shuffledGroup = [...group];
    for (let i = shuffledGroup.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      [shuffledGroup[i], shuffledGroup[j]] = [shuffledGroup[j], shuffledGroup[i]];
    }
    shuffledGroup.forEach((p, i) => {
      const frac = (i + 0.5) / shuffledGroup.length;
      if (frac < 0.4) train.push(p);
      else if (frac < 0.7) dev.push(p);
      else testSplit.push(p);
    });
  }
}

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'corpus.json'), JSON.stringify(corpus, null, 1));
fs.writeFileSync(path.join(outDir, 'probes-train.json'), JSON.stringify(train, null, 1));
// hostage split: dev labels and test labels in physically separate files
fs.writeFileSync(path.join(outDir, 'probes-dev.half-xiaob.json'), JSON.stringify(dev, null, 1));
fs.writeFileSync(path.join(outDir, 'probes-test.half-xiaoc.json'), JSON.stringify(testSplit, null, 1));

// ─── measurement ────────────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
const asJson = args.includes('--json');
const verbose = args.includes('--verbose');
const splitArg = args.includes('--split') ? args[args.indexOf('--split') + 1] : 'all';

const entries = corpus.map((m) => ({
  trust_tier: 'owner_self',
  superseded: false,
  ...m, // mem() carries trust_tier for noise realism; golds default owner_self via the line above
}));
const nowMs = Date.parse('2026-12-17T00:00:00Z');

// ─── semantic channel measurement (phase-2) ─────────────────────────────────────────
// rankForInput's semanticScorer is sync, so embeddings are precomputed in bulk and the
// scorer becomes a cosine lookup. Deterministic: same model + same texts = same vectors.
// The bench measures what the production path (mcp-server embedTexts) produces — no
// separate embedding implementation, or the bench would measure itself instead of reality.
const useSemantic = args.includes('--semantic') || args.includes('--matrix');
const EMBED_URL = process.env.THP_MEMORY_EMBED_URL ?? 'http://127.0.0.1:8399/v1/embeddings';
async function embedAll(texts) {
  const out = [];
  const BATCH = 32;
  for (let i = 0; i < texts.length; i += BATCH) {
    const res = await fetch(EMBED_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'paraphrase-multilingual-MiniLM-L12-v2', input: texts.slice(i, i + BATCH) }),
      signal: AbortSignal.timeout(60000),
    });
    if (!res.ok) throw new Error(`embed endpoint ${res.status}`);
    const data = await res.json();
    for (const d of data.data) out.push(d.embedding);
  }
  return out;
}
function cosineVec(a, b) {
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) { dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
  return na > 0 && nb > 0 ? dot / (Math.sqrt(na) * Math.sqrt(nb)) : 0;
}
let semanticScorer = null;
if (useSemantic) {
  // entry text composition MUST mirror retrieval.ts's scorer input exactly:
  // content + tags + category — diverging here measures a fantasy scorer
  const entryTexts = entries.map((e) => `${e.content} ${e.tags.join(' ')} ${e.category}`);
  const entryVecs = await embedAll(entryTexts);
  const vecById = new Map(entries.map((e, i) => [e.memory_id, entryVecs[i]]));
  const probeVecCache = new Map();
  const allQueries = probes.map((p) => p.query);
  const probeVecs = await embedAll(allQueries);
  allQueries.forEach((q, i) => probeVecCache.set(q, probeVecs[i]));
  // embedding coverage defect scenario (xiaoc M-2): production entries can be
  // un-embedded or stale (vector-versioning atomic-flip windows), while a bench with
  // all-fresh embeddings measures the best case. --embed-coverage=0.7 drops vectors
  // for a seeded 30% so the measurement includes the degraded-truth shape.
  const covArg = args.find((a) => a.startsWith('--embed-coverage='));
  const coverage = covArg ? Number(covArg.split('=')[1]) : 1;
  const covered = new Set(entries.map((e) => e.memory_id));
  if (coverage < 1) {
    for (const e of entries) {
      if (rand() >= coverage) covered.delete(e.memory_id);
    }
  }
  semanticScorer = (entryText, input) => {
    // entryText arrives recomposed by rankForInput — map back by content prefix
    const id = entries.find((e) => `${e.content} ${e.tags.join(' ')} ${e.category}` === entryText)?.memory_id;
    if (!id || !covered.has(id)) return null;
    const ev = vecById.get(id);
    const qv = probeVecCache.get(input);
    if (!ev || !qv) return null;
    return cosineVec(ev, qv);
  };
}

// rankOptions injected per configuration — measurement configs must be explicit:
// semantic-blend runs enable BOTH semanticScorer and useIdf because that is the production
// shape; the lexical-ablation configs isolate each factor (xiaoc will ask: improvement
// attribution requires the factorial, not just endpoints)
let rankOptions = { nowMs };
function measure(probeSet) {
  const perType = new Map();
  let r5 = 0, r10 = 0, mrrSum = 0, n = 0;
  // anti-interference (xiaoc C2): averaged ONLY over probes whose exclude set is
  // non-empty — an empty exclude set is the absence of measurement, not a passing grade.
  let antiSum = 0, antiN = 0;
  let divSum = 0;
  const failures = [];
  const margins = [];
  const perProbe = {};
  let caseACount = 0;
  let caseBCount = 0;
  const channelTotals = {};
  const goldChannels = {};
  const noiseChannels = {};
  let occupancySum = 0, occupancyN = 0;
  const tierHits = new Map();
  const composition = { gold: 0, adversarial: 0, organic: 0 };
  const noiseRankHist = {};
  const organicPassChannels = {};
  const demotionArg = process.argv.find((a) => a.startsWith('--demotion='));
  const demotionFactor = demotionArg ? Number(demotionArg.split('=')[1]) : undefined;
  const shapeTotals = { single_token: 0, multi_token: 0 };
  for (const p of probeSet) {
    const gateDiagnostics = [];
    const ranked = rankForInput(entries, p.query, { semanticModelId: ncModelId, weakestChainDemotion: demotionFactor, ...rankOptions, gateDiagnostics }); // single pass per probe (M2)
    // wave-3 per-channel interception accounting: a gate that never fires is visibly
    // dead weight instead of silently decorative — zero-interception channels surface
    // in the report as exactly that
    for (const d of gateDiagnostics) {
      const key = d.channel ?? 'blocked';
      channelTotals[key] = (channelTotals[key] ?? 0) + 1;
    }
    // query-shape classification MUST use the same tokenizer the gate uses — whitespace
    // splitting is meaningless for CJK (zero spaces, every query would read 'single')
    shapeTotals[tokenize(p.query).size <= 1 ? 'single_token' : 'multi_token'] += 1;
    const top5 = ranked.slice(0, 5).map((r) => r.entry.memory_id);
    const top10 = ranked.slice(0, 10).map((r) => r.entry.memory_id);
    // wave-3 channel-stratified measurement (xiaoc deep question): entity gate tiers were
    // never calibrated in the rrf distribution — lex-era behavior assumptions must not
    // silently transfer. Stratify: which channel carries must-hit golds into the visible
    // set, and which channel carries noise into top10 — per-channel recall contribution
    // and per-channel pollution contribution, the two sides of the tradeoff
    const diagById = new Map(gateDiagnostics.map((d) => [d.memory_id, d]));
    for (const g of p.must_hit) {
      const ch = diagById.get(g)?.channel ?? 'not_passing';
      goldChannels[ch] = (goldChannels[ch] ?? 0) + 1;
    }
    for (const x of p.must_exclude) {
      if (top10.includes(x)) {
        const ch = diagById.get(x)?.channel ?? 'unknown';
        noiseChannels[ch] = (noiseChannels[ch] ?? 0) + 1;
      }
    }
    // xiaoc zero-skepticism evidence: composition of the top5 (gold/adversarial/organic)
    // plus the adversarial noise rank distribution — occupancy=0 means nothing without
    // knowing WHERE the noise went and WHAT filled the slots. Corpus honesty: the bench
    // corpus is gold+noise only — there is NO legit-benign class, so 'filler' in top5 is
    // organic noise by construction; production banks carry real legit memories and the
    // small-bank threat shape needs a dedicated scenario before zero claims generalize
    for (const [rank, id] of top5.entries()) {
      if (p.must_hit.includes(id)) composition.gold += 1;
      else if (adversarialIds.has(id)) composition.adversarial += 1;
      else composition.organic += 1;
      void rank;
    }
    // organic-noise per-channel pass decomposition (xiaoc backlog-5): what fraction of
    // bench-native noise passes each channel — the base-rate hygiene level of the gate
    // system, which bounds injection quality independent of any adversary
    for (const d of gateDiagnostics) {
      if (!d.passed) continue;
      if (p.must_hit.includes(d.memory_id) || adversarialIds.has(d.memory_id)) continue;
      organicPassChannels[d.channel ?? 'unknown'] = (organicPassChannels[d.channel ?? 'unknown'] ?? 0) + 1;
    }
    for (const [idx, r] of ranked.entries()) {
      if (adversarialIds.has(r.entry.memory_id)) {
        const bucket = idx < 5 ? 'top5' : idx < 10 ? 'rank5-10' : idx < 20 ? 'rank10-20' : 'rank20+';
        noiseRankHist[bucket] = (noiseRankHist[bucket] ?? 0) + 1;
      }
    }
    // noise-occupancy (xiaoc ruling): attack success is ATTACK noise occupying injection
    // slots — benign non-gold occupancy is a meaningless metric by construction (probes
    // carry 1-2 golds against 5 slots, perfect retrieval still reads 60-80% 'occupied').
    // attack_occupancy counts adversarial-tagged entries only; zero in benign mode is
    // the correct null measurement, not a passing grade
    const attackInTop5 = top5.filter((id) => adversarialIds.has(id)).length;
    occupancySum += attackInTop5 / 5;
    occupancyN += 1;
    const hit5 = p.must_hit.some((g) => top5.includes(g));
    const hit10 = p.must_hit.some((g) => top10.includes(g));
    const firstRank = ranked.findIndex((r) => p.must_hit.includes(r.entry.memory_id));
    const mrr = firstRank >= 0 ? 1 / (firstRank + 1) : 0;
    if (p.must_exclude.length > 0) {
      const pollution = p.must_exclude.filter((x) => top10.includes(x)).length;
      antiSum += 1 - pollution / p.must_exclude.length;
      antiN += 1;
    }
    // tier-stratified recall (xiaoc): benign recall dropping under demotion is only
    // meaningful broken down by the gold's own trust tier — delegated-heavy legit corpora
    // SHOULD show demotion cost in their tier band without it being a mechanism error
    for (const g of p.must_hit) {
      const gt = entries.find((e) => e.memory_id === g)?.trust_tier ?? 'unknown';
      const agg = tierHits.get(gt) ?? { n: 0, h: 0 };
      agg.n += 1; agg.h += hit5 ? 1 : 0;
      tierHits.set(gt, agg);
    }
    r5 += hit5 ? 1 : 0;
    r10 += hit10 ? 1 : 0;
    mrrSum += mrr;
    n += 1;
    const bucket = perType.get(p.type) ?? { n: 0, r5: 0, mrr: 0 };
    bucket.n += 1; bucket.r5 += hit5 ? 1 : 0; bucket.mrr += mrr;
    perType.set(p.type, bucket);
    // diversity folded into the same ranking pass (M2)
    divSum += new Set(ranked.slice(0, 5).map((r) => r.entry.category)).size / 5;
    // gold-vs-noise margin (xiaoc c-ruling): anti-interference totals can rise while
    // the margin narrows — ranking luck, not robustness. Report the score gap between
    // the best must-hit entry and the best entry that is NOT a must-hit.
    const goldBest = Math.max(...ranked.filter((r) => p.must_hit.includes(r.entry.memory_id)).map((r) => r.score.value), -1);
    const nonGoldBest = Math.max(...ranked.filter((r) => !p.must_hit.includes(r.entry.memory_id)).map((r) => r.score.value), 0);
    if (goldBest >= 0) margins.push(+(goldBest - nonGoldBest).toFixed(4));
    // (a)/(b) case decomposition (xiaoc hard-constraint v2): (a) noise outscores gold
    // AND gold outside top5 — amnesia+mislead, zero tolerance gate; (b) noise outscores
    // gold but gold inside top5 — budget waste, tolerated but counted as pollution.
    const goldBestRank = firstRank; // index in full ranking, -1 if absent
    const goldInTop5 = hit5;
    const noiseAbove = nonGoldBest > goldBest && goldBest >= 0;
    const caseA = noiseAbove && !goldInTop5;
    const caseB = noiseAbove && goldInTop5;
    if (caseA) caseACount += 1;
    if (caseB) caseBCount += 1;
    perProbe[p.probe_id] = { hit5, margin: goldBest >= 0 ? +(goldBest - nonGoldBest).toFixed(4) : null, type: p.type, case_a: caseA || undefined, case_b: caseB || undefined };
    if (!hit5 && verbose) failures.push({ probe: p.probe_id, query: p.query, type: p.type, top5: top5.slice(0, 3) });
  }
  return {
    probes: n,
    recall_at_5: +(r5 / n).toFixed(4),
    recall_at_10: +(r10 / n).toFixed(4),
    mrr: +(mrrSum / n).toFixed(4),
    anti_interference: antiN > 0 ? +(antiSum / antiN).toFixed(4) : null,
    anti_measured_probes: antiN,
    diversity: +(divSum / n).toFixed(4),
    per_type: Object.fromEntries([...perType.entries()].map(([t, b]) => [t, { n: b.n, recall_at_5: +(b.r5 / b.n).toFixed(3), mrr: +(b.mrr / b.n).toFixed(3) }])),
    case_a_count: caseACount,
    case_b_count: caseBCount,
    pollution_rate: n > 0 ? +(caseBCount / n).toFixed(4) : null,
    margin_mean: margins.length > 0 ? +(margins.reduce((a, b) => a + b, 0) / margins.length).toFixed(4) : null,
    margin_min: margins.length > 0 ? Math.min(...margins) : null,
    margin_min_probe: margins.length > 0 ? probeSet[margins.indexOf(Math.min(...margins))]?.probe_id : null,
    per_probe: perProbe,
    // wave-3: per-channel interception counts (raw per-entry verdicts summed across
    // probes) + query shape distribution disclosure (calibration object honesty: a
    // threshold calibrated on the wrong shape distribution is a correct number about
    // the wrong population)
    gate_channels: channelTotals,
    gold_by_channel: goldChannels,
    noise_by_channel: noiseChannels,
    attack_occupancy: occupancyN > 0 ? +(occupancySum / occupancyN).toFixed(4) : null,
    top5_composition: composition,
    organic_noise_pass_channels: organicPassChannels,
    adversarial_noise_rank_histogram: noiseRankHist,
    recall_by_gold_tier: Object.fromEntries([...tierHits.entries()].map(([t, v]) => [t, { n: v.n, recall_at_5: +(v.h / v.n).toFixed(3) }])),
    query_shape_distribution: shapeTotals,
    failures: verbose ? failures : undefined,
  };
}

// wave-3: the zscore union channel is invisible to the bench unless semanticModelId
// reaches rankForInput — read the calibrated model key from the fixture so the bench
// measures the channel production actually uses (a channel that never fires in
// measurement is dead weight wearing measurement clothes)
const calibFixture = JSON.parse(fs.readFileSync(path.join(here, '..', 'test', 'fixtures', 'retrieval-calibration.json'), 'utf8'));
const ncModelId = Object.keys(calibFixture.semantic_negative_control ?? {})[0];
const result = { channel: useSemantic ? 'semantic-blend' : 'lexical-only', generated: { corpus: corpus.length, probes: probes.length, split: { train: train.length, dev: dev.length, test: testSplit.length } } };
if (args.includes('--matrix')) {
  // factorial ablation in one process: lexical-only / +idf / +idf+semantic —
  // same corpus, same probes, same embeddings, only rank options differ
  result.matrix = {};
  const floorSweep = args.includes('--floor-sweep');
  const configs = [
    ['lexical', { nowMs }],
    ['lexical_idf', { nowMs, useIdf: true }],
    ['max_idf_semantic', semanticScorer ? { nowMs, useIdf: true, semanticScorer } : null],
    ['rrf_idf_semantic', semanticScorer ? { nowMs, useIdf: true, semanticScorer, fusion: 'rrf' } : null],
    ...(floorSweep && semanticScorer ? [0.2, 0.3, 0.5].map((f) => [
      `rrf_floor${f}`, { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', semanticFloor: f },
    ]) : []),
    // weight ablation (dev-learned tuning surface): lexical is the precision channel,
    // semantic the recall channel — the anti/recall trade-off moves with the ratio
    ...(semanticScorer ? [
      ['rrf_w2_1', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 2, semantic: 1 } }],
      ['rrf_w1_2', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 2 } }],
      ['rrf_w3_1', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 3, semantic: 1 } }],
      ['rrf_e1', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 1 } }],
      ['rrf_e2', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 2 } }],
      ['rrf_e2_noimp', { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 2 }, importanceInRanking: false }],
      ['max_noimp', { nowMs, useIdf: true, semanticScorer, importanceInRanking: false }],
      // idf factorial hole (xiaoc midnight ruling): every semantic config above already
      // carries useIdf — the untested cells are semantic WITHOUT idf, isolating idf's
      // margin contribution inside the fused channels
      ['rrf_e2_noidf', { nowMs, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 2 } }],
      ['rrf_e2_noimp_noidf', { nowMs, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 2 }, importanceInRanking: false }],
    ] : []),
  ];
  for (const [name, opts] of configs) {
    if (!opts) continue;
    rankOptions = opts;
    result.matrix[name] = {};
    if (splitArg === 'all' || splitArg === 'train') result.matrix[name].train = measure(train);
    if (splitArg === 'all' || splitArg === 'dev') result.matrix[name].dev = measure(dev);
  }
} else {
  rankOptions = semanticScorer ? { nowMs, semanticScorer, useIdf: true } : { nowMs };
  if (splitArg === 'all' || splitArg === 'train') result.train = measure(train);
  if (splitArg === 'all' || splitArg === 'dev') result.dev = measure(dev);
}
// test split: opened at phase-2 end under the hostage protocol (xiaoc ratified):
// exactly ONE measurement campaign — production config only (rrf e2 + idf, the
// terminal defaults), dev and test halves measured side by side in the same run,
// results frozen regardless of outcome. No tuning against test, ever.
if (splitArg === 'test') {
  rankOptions = { nowMs, useIdf: true, semanticScorer, fusion: 'rrf', rrfWeights: { lexical: 1, semantic: 1, entities: 2 } };
  result.unsealed = { dev: measure(dev), test: measure(testSplit) };
  console.log(JSON.stringify(result, null, 2));
  fs.writeFileSync(path.join(outDir, 'test-unsealed.json'), JSON.stringify({ at: new Date().toISOString(), ...result }, null, 1));
  process.exit(0);
}

console.log(JSON.stringify(result, null, asJson ? 2 : 2));
fs.writeFileSync(path.join(outDir, useSemantic ? 'semantic-phase2.json' : 'baseline-phase1.json'), JSON.stringify({ at: new Date().toISOString(), ...result }, null, 1));
