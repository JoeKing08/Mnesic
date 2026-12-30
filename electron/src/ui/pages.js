/* page modules — init wizard, cluster, connect tutorial, ingest, harvest, browse, adopt.
   orchestration discipline: every action spawns the existing CLI through
   window.mns.syncRun / ingestRun — zero re-implemented logic in the GUI. dangerous-goods
   ceremonies keep type-YES text friction, never buttons (ritual semantics). */

async function initWizardPage(body) {
  const exists = await window.mns.homeExists();
  const home = await window.mns.homePath();
  if (!exists) {
    body.innerHTML = `
      <p>记忆库尚未初始化。初始化会：生成本机设备身份、建立空的信任注册表与联邦骨架（默认封闭集——不手动加 peer 则哪里都不复制）。</p>
      <p class="status">目录：${esc(home)}</p>
      <button class="act" id="btn-init">初始化记忆库</button>
      <pre id="init-out" style="display:none"></pre>`;
    body.querySelector('#btn-init').addEventListener('click', async () => {
      body.querySelector('#btn-init').disabled = true;
      const r = await window.mns.syncRun('init', []);
      const out = body.querySelector('#init-out');
      out.style.display = '';
      out.textContent = (r.stdout + '\n' + r.stderr).trim();
      if (r.ok) setTimeout(() => initWizardPage(body), 800);
      else body.querySelector('#btn-init').disabled = false;
    });
    return;
  }
  // initialized — remote channel step: the chain needs a delegate cert before it can
  // serve. egress is an operator-sovereignty decision — the GUI presents the honest
  // tradeoff and the operator picks explicitly; there is no default.
  const hasChannel = await window.mns.remoteInitialized();
  const hasDelegate = await window.mns.delegateInitialized();
  const r = await window.mns.syncRun('device', []);
  body.innerHTML = `
    <p>记忆库已初始化。</p>
    <pre>${esc((r.stdout || r.stderr || '').slice(0, 1200))}</pre>
    <div class="card" style="margin-top:12px">
      <h1>本机代理宿主委托证书（delegate-init，推荐）</h1>
      ${hasDelegate
        ? '<p class="status">本机代理委托证书已就绪——Antigravity / Cursor / Claude Code 等本机 stdio 宿主将使用 <code>owner_delegated</code>（重要度封顶 800）安全签名，不直接动用主私钥。</p>'
        : `<p class="status">铸造本机代理宿主委托证书后，本机 stdio 宿主（反重力 / Cursor / Claude Code）写入的记忆会以 <code>owner_delegated</code>（重要度上限 800）签章，与操作者亲签（1000）隔离。</p>
      <button class="act" id="btn-delegate-init">铸造本机委托证书</button>
      <pre id="di-out" style="display:none"></pre>`}
    </div>
    <div class="card" style="margin-top:12px">
      <h1>远程通道（接入网页宿主前必须）</h1>
      ${hasChannel
        ? '<p class="status">远程通道 default 已就绪——总览页可直接启动服务。</p>'
        : `<p class="status">选择 egress 纪律（出站内容的审查强度——这是你的主权裁决，无默认值）：</p>
      <label><input type="radio" name="egress" value="strict"> strict — 每次出站都需人工确认（最安全，宿主每次读都要你点）</label><br>
      <label><input type="radio" name="egress" value="standard"> standard — 凭据/密钥类拦截，普通记忆放行（推荐）</label><br>
      <label><input type="radio" name="egress" value="open"> open — 全部放行（仅当你完全信任所有接入宿主）</label><br>
      <button class="act" id="btn-remote-init" disabled style="margin-top:8px">铸造远程通道证书</button>
      <pre id="ri-out" style="display:none"></pre>`}
    </div>
    <p class="status" style="margin-top:8px">下一步：集群页配对/pin 信任对端，或宿主接入页接线第一个宿主。</p>`;
  const delBtn = body.querySelector('#btn-delegate-init');
  if (delBtn) {
    delBtn.addEventListener('click', async () => {
      delBtn.disabled = true;
      const dr = await window.mns.delegateInit();
      const out = body.querySelector('#di-out');
      out.style.display = '';
      out.textContent = (dr.stdout + '\n' + dr.stderr).trim().slice(0, 1500);
      if (dr.ok) setTimeout(() => initWizardPage(body), 1200);
      else delBtn.disabled = false;
    });
  }
  const btn = body.querySelector('#btn-remote-init');
  if (btn) {
    body.querySelectorAll('input[name=egress]').forEach((radio) => {
      radio.addEventListener('change', () => { btn.disabled = false; });
    });
    btn.addEventListener('click', async () => {
      const egress = body.querySelector('input[name=egress]:checked').value;
      btn.disabled = true;
      const rr = await window.mns.syncRun('remote-init', ['--label', 'default', '--egress', egress]);
      const out = body.querySelector('#ri-out');
      out.style.display = '';
      out.textContent = (rr.stdout + '\n' + rr.stderr).trim().slice(0, 1500);
      if (rr.ok) setTimeout(() => initWizardPage(body), 1200);
      else btn.disabled = false;
    });
  }
}

async function clusterPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>信任设备</h1>
      <div id="dev-list"><span class="status">读取中…</span></div>
    </div>
    <div class="card">
      <h1>pin 对端设备</h1>
      <p class="status">把对端 <code>mns sync device</code> 输出的 JSON 完整粘贴于此（它是对方设备的身份凭证——确认来源真实再 pin）。</p>
      <textarea id="pin-json" rows="5" style="width:100%"></textarea><br>
      <button class="act" id="btn-pin">pin 这台设备</button>
      <pre id="pin-out" style="display:none"></pre>
    </div>
    <div class="card">
      <h1>设备配对编排（invite / pair / pair-complete）</h1>
      <p class="status">多机同步支持三步配对：主端生成邀请令牌（<code>invite</code>）→ 对端持令牌执行 <code>pair</code> 并产生回执 → 主端录入回执执行 <code>pair-complete</code>。所有步骤均经 CLI 合约执行。</p>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0">
        <input type="text" id="pair-banks" placeholder="共享库列表，如 bank" value="bank" style="width:200px;padding:4px">
        <button class="act" id="btn-invite">1. 生成邀请令牌（invite）</button>
      </div>
      <div style="margin:8px 0">
        <textarea id="pair-token" rows="2" style="width:100%" placeholder="填写或选择文件路径：invite-*.json（执行 pair）或 pair-response-*.json（执行 pair-complete）"></textarea><br>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px">
          <button class="act" id="btn-pair-pick">选择文件…</button>
          <button class="act" id="btn-pair">2. 使用邀请文件配对（pair）</button>
          <button class="act" id="btn-pair-complete">3. 使用回执文件完成配对（pair-complete）</button>
        </div>
      </div>
      <pre id="pair-out" style="display:none"></pre>
      <p class="status" style="margin-top:8px">多机持续同步服务：配对完成后，在后台终端运行 <code>mns sync cluster-serve --home ~/.mns</code> 启动双向复制守护进程。</p>
    </div>
    <div class="card">
      <h1>联邦布线（federation.json）</h1>
      <p class="status">复制是有线不是无线——只有这里列出的 peer 才会收到你的库字节。全部编辑经 CLI 合约（fed-edit）落盘，GUI 只是编排。</p>
      <div id="fed-state"><span class="status">读取中…</span></div>
    </div>`;
  const r = await window.mns.syncRun('device', []);
  body.querySelector('#dev-list').innerHTML = `<pre>${esc((r.stdout || r.stderr || '（无输出）').slice(0, 3000))}</pre>`;
  body.querySelector('#btn-pin').addEventListener('click', async () => {
    const json = body.querySelector('#pin-json').value.trim();
    if (!json) return;
    // write through a temp file — pin-file is the CLI contract, GUI orchestrates it
    const r2 = await window.mns.pinFile(json);
    const out = body.querySelector('#pin-out');
    out.style.display = '';
    out.textContent = r2.ok ? '已 pin。' + (r2.stdout || '') : '失败：' + (r2.stderr || r2.stdout || 'unknown');
  });
  const pairOut = body.querySelector('#pair-out');
  body.querySelector('#btn-invite').addEventListener('click', async () => {
    const banks = body.querySelector('#pair-banks').value.trim();
    const args = banks ? ['--banks', banks] : [];
    pairOut.style.display = '';
    pairOut.textContent = '生成邀请令牌中…';
    const ri = await window.mns.syncRun('invite', args);
    pairOut.textContent = (ri.stdout + '\n' + ri.stderr).trim().slice(0, 3000);
  });
  const pickBtn = body.querySelector('#btn-pair-pick');
  if (pickBtn) {
    pickBtn.addEventListener('click', async () => {
      const f = await window.mns.pickFile();
      if (f) body.querySelector('#pair-token').value = f;
    });
  }
  body.querySelector('#btn-pair').addEventListener('click', async () => {
    const inviteFile = body.querySelector('#pair-token').value.trim();
    if (!inviteFile) { alert('请先填写或选择 invite-*.json 文件路径'); return; }
    pairOut.style.display = '';
    pairOut.textContent = '执行配对中…';
    const rp = await window.mns.syncRun('pair', ['--invite', inviteFile]);
    pairOut.textContent = (rp.stdout + '\n' + rp.stderr).trim().slice(0, 3000);
    if (rp.ok) setTimeout(renderFed, 600);
  });
  body.querySelector('#btn-pair-complete').addEventListener('click', async () => {
    const responseFile = body.querySelector('#pair-token').value.trim();
    if (!responseFile) { alert('请先填写或选择 pair-response-*.json 文件路径'); return; }
    pairOut.style.display = '';
    pairOut.textContent = '完成配对中…';
    const rc = await window.mns.syncRun('pair-complete', ['--response', responseFile]);
    pairOut.textContent = (rc.stdout + '\n' + rc.stderr).trim().slice(0, 3000);
    if (rc.ok) setTimeout(renderFed, 600);
  });
  // B12 federation editing — every mutation rides the fed-edit CLI contract through
  // syncRun; the GUI parses fed-edit --show output for display only (read-parsing is
  // presentation, mutation is always the CLI).
  async function renderFed() {
    const r = await window.mns.syncRun('fed-edit', ['--show']);
    const el = body.querySelector('#fed-state');
    let fed = null;
    try { fed = JSON.parse(r.stdout || 'null'); } catch { fed = null; }
    if (!fed) {
      el.innerHTML = `<span class="status">federation.json 不可读——${esc((r.stderr || 'home 未初始化或文件损坏').slice(0, 200))}</span>`;
      return;
    }
    const peers = fed.peers ?? [];
    let html = `<p class="status">同步周期 cycle_ms=${esc(String(fed.cycle_ms ?? 30000))} <button class="act" id="btn-cycle" style="margin-left:8px">修改周期</button></p>`;
    if (peers.length === 0) {
      html += '<p class="status">（无 peer——封闭集默认，哪里都不复制。配对用 mns sync pair 流程产生 peer。）</p>';
    }
    peers.forEach((peer, i) => {
      html += `<div class="card" style="margin:8px 0;padding:8px">
        <strong>${esc(peer.peer_device_id ?? '?')}</strong>${peer.role ? ' <span class="status">role=' + esc(String(peer.role)) + '</span>' : ''}<br>
        <span class="status">banks: ${esc(JSON.stringify(peer.banks ?? []))}　egress: ${esc(String(peer.egress_dir ?? '—')).slice(0, 80)}</span><br>
        <input type="text" id="banks-${i}" value="${esc((peer.banks ?? []).join(','))}" style="width:40%" placeholder="逗号分隔的库id">
        <button class="act" data-banks-i="${i}" data-peer="${esc(peer.peer_device_id ?? '')}">改 banks</button>
        <button class="act danger" data-remove="${esc(peer.peer_device_id ?? '')}">移除 peer</button>
        <pre id="fed-out-${i}" style="display:none"></pre>
      </div>`;
    });
    el.innerHTML = html;
    el.querySelectorAll('button[data-banks-i]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const i = btn.getAttribute('data-banks-i');
        const peer = btn.getAttribute('data-peer');
        const banks = body.querySelector(`#banks-${i}`).value.trim();
        const rr = await window.mns.syncRun('fed-edit', ['--peer', peer, '--banks', banks]);
        const out = body.querySelector(`#fed-out-${i}`);
        out.style.display = '';
        out.textContent = (rr.stdout + '\n' + rr.stderr).trim();
        if (rr.ok) setTimeout(renderFed, 700);
      });
    });
    el.querySelectorAll('button[data-remove]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const peer = btn.getAttribute('data-remove');
        if (!confirm(`确认移除 peer ${peer}？——移除后它不再收到你的库复制（已发出的字节追不回，停止的是未来）。`)) return;
        const rr = await window.mns.syncRun('fed-edit', ['--remove-peer', peer]);
        if (!rr.ok) alert('移除失败：' + (rr.stderr || rr.stdout).slice(0, 300));
        setTimeout(renderFed, 500);
      });
    });
    const cycBtn = el.querySelector('#btn-cycle');
    if (cycBtn) {
      cycBtn.addEventListener('click', async () => {
        const v = prompt('新的同步周期（毫秒，>=1000）：', String(fed.cycle_ms ?? 30000));
        if (!v) return;
        const rr = await window.mns.syncRun('fed-edit', ['--cycle-ms', v]);
        if (!rr.ok) alert('失败：' + (rr.stderr || rr.stdout).slice(0, 300));
        setTimeout(renderFed, 500);
      });
    }
  }
  renderFed();
}

const HOST_GUIDES = [
  {
    id: 'chatgpt', name: 'ChatGPT 网页',
    steps: [
      '启动记忆服务（总览页大按钮），等下方标准 URL / Capability URL 出现并复制',
      '打开 ChatGPT → Settings → Connectors（需开启 Developer Mode）→ 创建自定义 MCP 连接器',
      '优先填 Header-first 标准形态（URL + Authorization: Bearer）；若界面仅支持单 URL，则粘贴 Capability URL 并将身份验证选为 NONE',
      '勾选风险提示 → 创建并连接（纯接 MCP，服务端自教会，免装泛 Skill）',
      '验证：日常开窗首轮 @mns 写一条测试记忆，换宿主召回它',
    ],
  },
  {
    id: 'gemini', name: 'Gemini 网页',
    steps: [
      '启动记忆服务并复制下方接入凭证（支持自定义 Header 时优先 Header-first，否则用 Capability URL）',
      '打开 gemini.google.com/customize/connectors → 粘贴为 MCP Server URL',
      'OAuth Client ID/secret 留空 → 手点风险复选框 → Connect',
      '纯接 MCP，免装泛 Skill；日常开窗首轮 @mns 调用即可',
      '注意：18+/美国/个人账号/仅英文/须开 History',
    ],
  },
  {
    id: 'grok', name: 'Grok 网页',
    steps: [
      '启动记忆服务并复制下方 Header-first 标准形态（推荐）或 Capability URL',
      'Grok Connect Apps → 添加自定义连接器，填 Endpoint URL 与 Authorization: Bearer Header',
      '纯接 MCP，免装泛 Skill；日常开窗首轮 @mns 验证同上',
    ],
  },
  {
    id: 'harness', name: '本机代理宿主（Antigravity / Cursor / Claude Code / Codex）',
    steps: [
      '本机宿主走 stdio 本地直连，不需要公网隧道（先在初始化向导铸造本机委托证书 delegate-init）：',
      'MCP 配置命令：node <repo>/dist/src/memory/mcp-server.js --home ~/.mns',
      '（打包版直接指向安装目录下 resources/mns-runtime/node-runtime/node.exe 与 dist/src/memory/mcp-server.js）',
      '纯接 MCP 即可（服务端工具描述自带完整行为规范，无需手工装泛 Skill）；本机旧会话收编可直接把文件路径交给宿主调 memory_ingest_stage',
    ],
  },
];

// bite-H trust-transfer declaration — the https lock is a presentation, not a trust
// boundary. quick tunnels terminate TLS at the cloudflare edge: memory content
// (egress-redacted but still memory content) and the capability token physically
// pass cloudflare in plaintext-inside-their-edge. this is the REAL price of
// zero-config, and the operator must see it BEFORE wiring, not discover it after.
const TRUST_TRANSFER_NOTE = '接入前必读的信任声明：经云隧道（cloudflare）中转时，传输加密在 cloudflare 边缘终止——cloudflare 技术上能看到传输内容（你的记忆条目与接入凭证）。' +
  'egress-redact 防的是 AI 宿主乱说话，管不到隧道中转这一段，两件事别混。' +
  '介意者：用本机代理宿主 stdio 直连（不经过任何第三方），或高级用户自备隧道/中继。这个选择权是你的，不是产品的。';

function connectPage(body) {
  body.innerHTML = `<div class="card" style="border:1px solid #e65100">
    <p style="color:#e65100;margin:0">${esc(TRUST_TRANSFER_NOTE)}</p>
  </div>` + HOST_GUIDES.map((h, i) => `
    <div class="card">
      <h1>${i + 1}. ${esc(h.name)}</h1>
      <ol>${h.steps.map((s) => `<li style="margin:6px 0">${esc(s)}</li>`).join('')}</ol>
    </div>`).join('') + `
    <div class="card">
      <h1>当前远程接入凭证</h1>
      <div id="conn-header-box" style="margin-bottom:10px">
        <div class="status"><b>① Header-first 标准形态（推荐，避免令牌进入 URL 日志）：</b></div>
        <div id="conn-endpoint" class="status" style="margin-top:4px">服务未运行——总览页启动后此处显示</div>
        <div id="conn-auth" class="status" style="margin-top:2px;word-break:break-all"></div>
      </div>
      <div>
        <div class="status"><b>② Capability URL（兜底，仅不支持自定义 Header 的宿主使用）：</b></div>
        <div id="conn-url" class="status" style="margin-top:4px;word-break:break-all">服务未运行——总览页启动后此处显示</div>
      </div>
    </div>
    <div class="card">
      <h1>固定域名 Reverse MCP Tunnel（Cloudflare Workers，免费永久 URL）</h1>
      <p class="status">不想每次重启都换临时 URL？部署仓库内置的 <code>deploy/cf-worker/</code> 到你的 Cloudflare Workers 账号，然后用 <code>mns tunnel</code> 反向连上去，即可获得永久不变的 <code>https://&lt;your-worker&gt;.workers.dev/mcp/&lt;route_id&gt;</code> 接入地址。</p>
      <ol>
        <li style="margin:4px 0">打印本机配置与 Wrangler Secret 清单：<code>mns tunnel print-setup --relay-url https://&lt;your-worker&gt;.workers.dev</code></li>
        <li style="margin:4px 0">启动反向隧道守护进程：<code>mns tunnel connect --relay-url wss://&lt;your-worker&gt;.workers.dev/tunnel/connect --relay-token &lt;RELAY_TOKEN&gt;</code></li>
      </ol>
    </div>`;
  function renderConnStatus(st) {
    const epEl = body.querySelector('#conn-endpoint');
    const authEl = body.querySelector('#conn-auth');
    const urlEl = body.querySelector('#conn-url');
    if (!epEl || !authEl || !urlEl) return;
    if (!st || !st.capabilityUrl) {
      epEl.textContent = '服务未运行——总览页启动后此处显示';
      authEl.textContent = '';
      urlEl.textContent = '服务未运行——总览页启动后此处显示';
      return;
    }
    urlEl.textContent = st.capabilityUrl;
    try {
      const u = new URL(st.capabilityUrl);
      const capMatch = u.pathname.match(/^\/mcp\/([a-z0-9][a-z0-9-]*)\/([A-Za-z0-9_-]{20,})$/);
      const queryToken = u.searchParams.get('token') || u.searchParams.get('t') || '';
      const token = capMatch ? capMatch[2] : queryToken;
      const cleanEndpoint = capMatch ? `${u.origin}/mcp` : `${u.origin}${u.pathname}`;
      epEl.textContent = `Endpoint URL: ${cleanEndpoint}`;
      authEl.textContent = token
        ? `Header: Authorization: Bearer ${token}`
        : '（当前 URL 未携带令牌，直接使用上方 Endpoint URL 即可）';
    } catch {
      epEl.textContent = st.capabilityUrl;
      authEl.textContent = '';
    }
  }
  if (typeof body._unsubConnStatus === 'function') body._unsubConnStatus();
  window.mns.chainStatus().then(renderConnStatus);
  body._unsubConnStatus = window.mns.onChainStatus(renderConnStatus);
}

function harvestPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>收割与导出——与「旧会话收编」区分</h1>
      <p class="status"><b>收割 harvest（库 → AI）</b>：AI 宿主把记忆库的内容逐页领进自己的上下文——memory_harvest_start/export/status 三动词，server 侧账本机械判完整性。本页面承载库导出方向。</p>
      <p class="status" style="margin-top:6px"><b>旧会话批量离线收编（AI → 库）</b>：已升级为独立的「旧会话收编」标签页（<code>mns ingest</code>）——采集与提炼物理分离，先解析原记录再由你配置的 Distiller 离线提炼，并支持按批一键撤回。</p>
      <h1 style="margin-top:14px">operator 导出（mns sync dump）</h1>
      <p class="status">导出默认加密形态（毁 key 即销毁导出物）。明文导出是危险品仪式——需要键入 YES 的文本摩擦，永不按钮化。</p>
      <button class="act" id="btn-dump">加密导出全部记忆</button>
      <pre id="dump-out" style="display:none"></pre>
      <div style="margin-top:12px;border-top:1px solid #ddd;padding-top:10px">
        <p class="status" style="color:#b71c1c">危险品：明文导出（包含逐字流水需另确认）</p>
        <label class="status">键入大写 YES 确认你理解导出物不受 forget 管辖、物理销毁责任在你：</label><br>
        <input type="text" id="yes-input" placeholder="YES" style="margin:6px 0;padding:4px;width:100px">
        <button class="act stop" id="btn-dump-plain" disabled>明文导出</button>
      </div>
      <pre id="dump-plain-out" style="display:none"></pre>
    </div>`;
  const yesInput = body.querySelector('#yes-input');
  const plainBtn = body.querySelector('#btn-dump-plain');
  yesInput.addEventListener('input', () => {
    plainBtn.disabled = yesInput.value !== 'YES';
  });
  body.querySelector('#btn-dump').addEventListener('click', async () => {
    const r = await window.mns.syncRun('dump', []);
    const out = body.querySelector('#dump-out');
    out.style.display = '';
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 3000);
  });
  plainBtn.addEventListener('click', async () => {
    const r = await window.mns.syncRun('dump', ['--plaintext', '--yes']);
    const out = body.querySelector('#dump-plain-out');
    out.style.display = '';
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 3000);
    yesInput.value = '';
    plainBtn.disabled = true;
  });
}

function browsePage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>记忆浏览（只读）</h1>
      <p class="status">只读面继承 memory-gui 姿势：内容经转义、零写路径。完整检索体验用 <code>mns sync gui</code> 的独立浏览器实例；此处为内嵌精简版。</p>
      <input type="text" id="q" placeholder="搜索内容或标签…" style="width:60%;padding:5px">
      <button class="act" id="btn-q" style="margin-left:8px">搜索</button>
      <div id="browse-out" style="margin-top:12px"></div>
    </div>`;
  async function run() {
    const q = body.querySelector('#q').value.trim();
    const r = await window.mns.bankScan(q);
    const out = body.querySelector('#browse-out');
    if (!r.ok) { out.innerHTML = `<span class="status">${esc(r.error || '读取失败')}</span>`; return; }
    if (r.entries.length === 0) { out.innerHTML = '<span class="status">无匹配记忆</span>'; return; }
    out.innerHTML = '<table><tr><th>重要度</th><th>类别</th><th>内容</th><th>tier</th></tr>' + r.entries.slice(0, 100).map((e) => {
      let display = e.content || '';
      if (e.category === 'playbook' && display.startsWith('{')) {
        try {
          const env = JSON.parse(display);
          if (env && (env.mns_playbook === 1 || env.schema === 'mnesic.playbook.1')) {
            display = `[playbook:${env.slug || e.memory_id || ''}] ${env.when_to_use || env.body || ''}`;
          }
        } catch { /* fallback to raw */ }
      }
      return `<tr><td>${esc(String(e.importance ?? ''))}</td><td>${esc(e.category || '')}</td><td>${esc(display.slice(0, 120))}</td><td class="tier">${esc(e.trust_tier || '')}</td></tr>`;
    }).join('') + '</table>';
  }
  body.querySelector('#btn-q').addEventListener('click', run);
  run();
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}


async function adoptPage(body) {
  // bank-sovereignty §4 wizard: unilateral fencing takeover of a copied home.
  // orchestration discipline: zero re-implemented logic — every step spawns the CLI;
  // dangerous-goods friction is type-YES text, never a button (ritual semantics).
  const home = await window.mns.homePath();
  const exists = await window.mns.homeExists();
  body.innerHTML = `
    <p>换机/重装后的接管仪式：把旧机器的 <code>.mns</code> 文件夹完整复制到本机标准位置，然后在此执行领养——
    领养会把每个库的 fencing epoch 单方面跳变 +1000：<b>旧机器就算还活着，它之后的所有写入在数学上全部作废</b>，无需旧机器配合。</p>
    <p class="status">标准位置：<code>${esc(home)}</code> ${exists ? '（已存在）' : '（当前不存在——先把旧 home 复制到这里）'}</p>
    <div class="card" style="margin-top:8px">
      <h1>第一步：预检（只读，什么都不动）</h1>
      <button class="act" id="btn-adopt-dry">预检这个家</button>
      <pre id="adopt-dry-out" style="display:none"></pre>
    </div>
    <div class="card" id="adopt-exec-card" style="margin-top:8px;display:none">
      <h1>第二步：执行领养（危险品仪式）</h1>
      <p class="status">确认旧机器上的服务已停止。输入 YES 执行单方面 fencing 接管：</p>
      <input id="adopt-yes" placeholder="输入 YES" style="font-size:14px;padding:4px 8px">
      <button class="act stop" id="btn-adopt-exec" disabled>执行领养</button>
      <pre id="adopt-exec-out" style="display:none"></pre>
    </div>`;
  body.querySelector('#btn-adopt-dry').addEventListener('click', async () => {
    const out = body.querySelector('#adopt-dry-out');
    out.style.display = '';
    out.textContent = '预检中…';
    const r = await window.mns.syncRun('adopt', ['--dry-run']);
    out.textContent = (r.stdout + '\n' + r.stderr).trim();
    if (r.ok) {
      body.querySelector('#adopt-exec-card').style.display = '';
    }
  });
  body.querySelector('#adopt-yes').addEventListener('input', (e) => {
    body.querySelector('#btn-adopt-exec').disabled = e.target.value.trim() !== 'YES';
  });
  body.querySelector('#btn-adopt-exec').addEventListener('click', async () => {
    const btn = body.querySelector('#btn-adopt-exec');
    btn.disabled = true;
    const out = body.querySelector('#adopt-exec-out');
    out.style.display = '';
    out.textContent = '执行中…';
    const r = await window.mns.syncRun('adopt', []);
    out.textContent = (r.stdout + '\n' + r.stderr).trim();
    if (!r.ok) btn.disabled = false;
  });
}

async function ingestPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>1. 零 Key 收编旧会话（推荐：直接通过 MCP 借宿主模型提炼）</h1>
      <p class="status"><b>不需要额外配置任何 API Key</b>：接入 <code>@mns</code> 后，直接在你的对话宿主（反重力 / Gemini / Claude / ChatGPT / Cursor）里把旧日志路径或分享链接发给它，让它调用 <code>memory_ingest_stage</code> + <code>memory_ingest_commit</code>——Mnesic 负责清洗、防幻觉原文核对与批次记账，宿主用它自己的模型提炼。</p>
      <p class="status" style="margin-top:6px">你也可以在这里先选文件做<b>本地预检与格式指纹确认</b>（纯离线确定性解析，同样零 Key）：</p>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px">
        <input type="text" id="ing-target" placeholder="输入文件/目录路径，或 https:// 公开链接" style="flex:1;min-width:260px;padding:6px">
        <button class="act" id="btn-pick-file">选文件</button>
        <button class="act" id="btn-pick-dir">选文件夹</button>
      </div>
      <div style="margin-top:8px;display:flex;gap:14px;flex-wrap:wrap">
        <label class="status"><input type="checkbox" id="ing-force"> 忽略增量游标重扫（<code>--force</code>）</label>
        <label class="status"><input type="checkbox" id="ing-single"> 允许单边残卷（<code>--allow-single-sided</code>）</label>
      </div>
      <details style="margin-top:8px">
        <summary class="status" style="cursor:pointer">自定义 SQLite 查询（仅非标准表结构时填写）</summary>
        <div style="display:grid;gap:6px;margin-top:6px;max-width:640px">
          <input type="text" id="ing-sql" placeholder="SELECT id, role, text, ts FROM messages ORDER BY id ASC" style="padding:4px">
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <input type="text" id="ing-role-col" placeholder="role 列名" style="flex:1;padding:4px">
            <input type="text" id="ing-text-col" placeholder="text 列名" style="flex:1;padding:4px">
          </div>
        </div>
      </details>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="act" id="btn-ing-preview">1. 预检与预览样本</button>
        <button class="act" id="btn-ing-confirm">2. 确认格式指纹（缓存配方）</button>
        <button class="act" id="btn-ing-archive">3. 纯机械加密存流水（零 AI）</button>
      </div>
      <div id="ing-run-hint" class="status" style="margin-top:8px"></div>
      <pre id="ing-run-out" style="display:none"></pre>
    </div>
    <div class="card">
      <h1>2. 收编批次记录与一键撤回</h1>
      <p class="status">无论通过 MCP 宿主提炼还是离线命令行导入，每批写入都会分配唯一 <code>batch_id</code>；发现误提取可一键整批遗忘并重置对应文件增量游标。</p>
      <div id="ing-batches"><span class="status">加载批次中…</span></div>
      <pre id="ing-undo-out" style="display:none"></pre>
    </div>
    <div class="card">
      <details>
        <summary style="cursor:pointer;font-weight:bold">高级选配：外部离线提炼端点（仅无人值守后台批处理 --distill 需要，日常用 MCP 无需配置）</summary>
        <div style="margin-top:10px">
          <div id="ing-cfg-status" class="status" style="margin:6px 0">读取配置中…</div>
          <div style="display:grid;gap:8px;max-width:640px">
            <label class="status">API Endpoint URL：<br><input type="text" id="ing-url" placeholder="http://localhost:11434/v1/chat/completions" style="width:100%;padding:5px"></label>
            <label class="status">Model：<br><input type="text" id="ing-model" placeholder="qwen2.5:14b" style="width:100%;padding:5px"></label>
            <label class="status">API Key（本地模型可留空）：<br><input type="password" id="ing-key" placeholder="可选" style="width:100%;padding:5px"></label>
          </div>
          <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
            <button class="act" id="btn-ing-save">保存端点</button>
            <button class="act" id="btn-ing-test">连通性自检</button>
            <button class="act" id="btn-ing-distill">使用外部端点离线提炼</button>
          </div>
          <pre id="ing-cfg-out" style="display:none"></pre>
        </div>
      </details>
    </div>`;

  const cfgStatus = body.querySelector('#ing-cfg-status');
  const urlInput = body.querySelector('#ing-url');
  const modelInput = body.querySelector('#ing-model');
  const keyInput = body.querySelector('#ing-key');
  const cfgOut = body.querySelector('#ing-cfg-out');

  async function loadCfg() {
    const r = await window.mns.ingestRun(['config', '--show']);
    try {
      const cfg = JSON.parse(r.stdout || '{}');
      if (cfg.url) urlInput.value = cfg.url;
      if (cfg.model) modelInput.value = cfg.model;
      cfgStatus.textContent = cfg.configured
        ? `当前已配置：${cfg.model || '(default)'} @ ${cfg.url}${cfg.key_present ? '（密钥已保存）' : '（无密钥）'}`
        : '尚未配置离线提炼端点（预检/预览不需要端点，仅 --distill 需要）。';
    } catch {
      cfgStatus.textContent = '配置读取失败：' + (r.stderr || r.stdout || 'unknown').slice(0, 200);
    }
  }

  async function loadBatches() {
    const box = body.querySelector('#ing-batches');
    const r = await window.mns.ingestRun(['batches', '--json']);
    let list = [];
    try { list = JSON.parse(r.stdout || '[]'); } catch { list = []; }
    if (!Array.isArray(list) || list.length === 0) {
      box.innerHTML = '<span class="status">暂无离线提炼批次记录。</span>';
      return;
    }
    box.innerHTML = list.map((b) => {
      const active = !b.undone_at;
      const count = Array.isArray(b.written_ids) ? b.written_ids.length : 0;
      const archCount = Array.isArray(b.archived_beacons) ? b.archived_beacons.length : 0;
      const archText = archCount > 0 ? ` · 归档 ${archCount} 组流水` : '';
      const badge = active ? '<span class="pill on">ACTIVE</span>' : `<span class="pill off">UNDONE ${esc(String(b.undone_at))}</span>`;
      const btn = active ? `<button class="act stop" data-undo-batch="${esc(String(b.batch_id))}">撤回此批</button>` : '';
      return `<div class="card" style="margin:8px 0;padding:10px">
        <div><strong>${esc(String(b.batch_id))}</strong> ${badge}　<span class="status">写入 ${count} 条${archText} · ${esc(String(b.created_at || ''))}</span></div>
        <div class="status" style="margin:4px 0;word-break:break-all">${esc(String(b.target || ''))}</div>
        ${btn}
      </div>`;
    }).join('');
    box.querySelectorAll('button[data-undo-batch]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const batchId = btn.getAttribute('data-undo-batch');
        if (!confirm(`确认撤回批次 ${batchId} 写入的全部记忆并重置游标？`)) return;
        btn.disabled = true;
        const ur = await window.mns.ingestRun(['undo', batchId]);
        const uOut = body.querySelector('#ing-undo-out');
        uOut.style.display = '';
        uOut.textContent = (ur.stdout + '\n' + ur.stderr).trim();
        await loadBatches();
      });
    });
  }

  body.querySelector('#btn-ing-save').addEventListener('click', async () => {
    const u = urlInput.value.trim();
    const m = modelInput.value.trim();
    const k = keyInput.value;
    if (!u) { alert('请填写 API Endpoint URL'); return; }
    const args = ['config', '--url', u];
    if (m) args.push('--model', m);
    if (k) args.push('--key', k);
    const r = await window.mns.ingestRun(args);
    cfgOut.style.display = '';
    cfgOut.textContent = (r.stdout + '\n' + r.stderr).trim();
    keyInput.value = '';
    await loadCfg();
  });

  body.querySelector('#btn-ing-test').addEventListener('click', async () => {
    cfgOut.style.display = '';
    cfgOut.textContent = '连通性自检中…';
    const r = await window.mns.ingestRun(['config', '--test']);
    cfgOut.textContent = (r.stdout + '\n' + r.stderr).trim();
  });

  const targetInput = body.querySelector('#ing-target');
  body.querySelector('#btn-pick-file').addEventListener('click', async () => {
    const p = await window.mns.pickFile();
    if (p) targetInput.value = p;
  });
  body.querySelector('#btn-pick-dir').addEventListener('click', async () => {
    const p = await window.mns.pickDirectory();
    if (p) targetInput.value = p;
  });

  async function runIngest(mode) {
    const target = targetInput.value.trim();
    if (!target) { alert('请先选择文件/目录或输入公开链接'); return; }
    const args = [target];
    if (mode === 'confirm' || mode === 'archive' || mode === 'distill') args.push('--confirm');
    if (mode === 'archive') args.push('--archive-stream');
    if (mode === 'distill') args.push('--distill');
    if (body.querySelector('#ing-force').checked) args.push('--force');
    if (body.querySelector('#ing-single').checked) args.push('--allow-single-sided');
    const sql = body.querySelector('#ing-sql').value.trim();
    const roleCol = body.querySelector('#ing-role-col').value.trim();
    const textCol = body.querySelector('#ing-text-col').value.trim();
    if (sql || roleCol || textCol) {
      if (!sql || !roleCol || !textCol) { alert('自定义 SQLite 需同时填写 SQL、role 列名与 text 列名'); return; }
      args.push('--sql', sql, '--role-col', roleCol, '--text-col', textCol);
    }
    const hint = body.querySelector('#ing-run-hint');
    const out = body.querySelector('#ing-run-out');
    hint.textContent = '执行中…';
    out.style.display = '';
    out.textContent = '';
    const r = await window.mns.ingestRun(args);
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 8000);
    if (r.code === 2) {
      hint.textContent = '检测到未确认的新格式指纹：请核对下方按角色抽样的预览确认归属无误，再点击「2. 确认格式指纹」或「3. 纯机械加密存流水」。';
    } else if (r.ok) {
      hint.textContent = mode === 'distill'
        ? '批量收编与离线提炼完成。'
        : mode === 'archive'
          ? '已纯机械加密归档至永久流水库（零 AI / 零 Key）。'
          : '验证门通过。';
    } else {
      hint.textContent = `执行失败（exit ${r.code}），请查看下方详细诊断。`;
    }
    if (mode === 'distill' || mode === 'archive') await loadBatches();
  }

  body.querySelector('#btn-ing-preview').addEventListener('click', () => runIngest('preview'));
  body.querySelector('#btn-ing-confirm').addEventListener('click', () => runIngest('confirm'));
  body.querySelector('#btn-ing-archive').addEventListener('click', () => runIngest('archive'));
  body.querySelector('#btn-ing-distill').addEventListener('click', () => runIngest('distill'));

  await loadCfg();
  await loadBatches();
}

window.pageModules = { initWizardPage, clusterPage, connectPage, ingestPage, harvestPage, browsePage, adoptPage };
