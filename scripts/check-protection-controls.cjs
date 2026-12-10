/* eslint-disable @typescript-eslint/no-require-imports -- Exercise real TSX without adding a test dependency. */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const Module = require('node:module');
const { pathToFileURL } = require('node:url');
const assert = require('node:assert/strict');
const test = require('node:test');
const ts = require('typescript');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const root = path.resolve(__dirname, '..');
const nativeResolve = Module._resolveFilename;
Module._resolveFilename = function(id, parent, ...rest) {
  return nativeResolve.call(this, id.startsWith('@/') ? path.join(root, 'src', id.slice(2)) : id, parent, ...rest);
};
for (const extension of ['.ts', '.tsx']) {
  require.extensions[extension] = (module, filename) => module._compile(ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
  }).outputText, filename);
}
const { ProtectionWorkspace } = require(path.join(root, 'src/components/detector/ProtectionWorkspace.tsx'));
const { AppUpdateDialog } = require(path.join(root, 'src/components/detector/AppUpdateNotice.tsx'));
const { ReleaseNotes } = require(path.join(root, 'src/components/detector/ReleaseNotes.tsx'));
const { verificationScores } = require(path.join(root, 'src/detection/verification-score.ts'));
const workspace = (phase, props = {}) => {
  const html = renderToStaticMarkup(React.createElement(ProtectionWorkspace, {
    locale: 'zh', connected: true, busy: false, report: { phase, enabled: phase === 'active', issues: [], history: [] },
    browser: [], claude: [], signals: [], scores: verificationScores([], []), baseline: null, geo: null, target: null,
    cards: null, filter: 'all', search: '', ...props,
  }));
  return html;
};
const button = (phase, props = {}) => workspace(phase, props).match(/<button[^>]*class="repair-button workspace-power"[^>]*>[^<]*<\/button>/)[0];

test('左侧工作台保留自建节点推荐入口', () => {
  const sidebar = workspace('idle').match(/<aside class="workspace-sidebar">([\s\S]+?)<\/aside>/)?.[1];
  assert.equal(sidebar?.includes('自建节点推荐'), true);
});

test('虚拟网卡未就绪时显示一键开启横幅并阻止启动防护', () => {
  const report = { phase: 'idle', enabled: false, tun: { state: 'missing' }, issues: [], history: [] };
  const html = workspace('idle', { report });
  assert.match(html, /role="alert"><strong>虚拟网卡未开启或尚未接管路由/);
  assert.match(html, /一键开启虚拟网卡/);
  assert.match(button('idle', { report }), /\bdisabled\b/);
  assert.doesNotMatch(workspace('idle', { report: { ...report, tun: { state: 'ready' } } }), /一键开启虚拟网卡/);
  const errorHtml = workspace('idle', { report: { ...report, tun: { state: 'error', error: '路由查询命令执行超时' } } });
  assert.match(errorHtml, /无法确认虚拟网卡路由/);
  assert.match(errorHtml, /诊断详情：路由查询命令执行超时/);
});

test('侧栏提供更新入口与当前版本，未检查时不宣称已是最新或可更新', () => {
  const html = workspace('idle');
  assert.match(html, /class="workspace-text-link workspace-update__button" aria-haspopup="dialog"/);
  assert.match(html, /检查更新/);
  assert.match(html, new RegExp(`workspace-update__version">v${require('../package.json').version.replaceAll('.', '\\.')}`));
  assert.doesNotMatch(html, /可更新|当前无需更新/);
});

test('更新弹窗仅在匹配安装包可用时提供下载，版本说明不执行 HTML', () => {
  const report = { currentVersion: '0.1.3', latestVersion: '0.2.0', status: 'available',
    downloadUrl: 'https://github.com/community/EnvGuardCC/releases/download/v0.2.0/EnvGuardCC-Setup-0.2.0.exe',
    releaseUrl: 'https://github.com/community/EnvGuardCC/releases/tag/v0.2.0', notes: '<script>run()</script>',
  };
  const render = value => renderToStaticMarkup(React.createElement(AppUpdateDialog, { locale: 'zh', report: value, busy: false, failed: false }));
  const html = render(report);
  assert.match(html, /发现新版本 v0.2.0/);
  assert.ok(html.includes(`href="${report.downloadUrl}"`));
  assert.match(html, /等待配置恢复完成/);
  assert.doesNotMatch(html, /<script>/);
  for (const status of ['pending', 'unsupported', 'current', 'no-release']) {
    assert.doesNotMatch(render({ ...report, status }), /下载新版本/);
  }
});

test('真实发布说明渲染为标题、列表与行内代码，不再显示 Markdown 标记', () => {
  const notes = fs.readFileSync(path.join(root, 'docs/releases/v0.1.3.md'), 'utf8');
  const html = renderToStaticMarkup(React.createElement(ReleaseNotes, { baseUrl: 'https://github.com/AACS111/EnvGuardCC/releases/tag/v0.1.3' }, notes));
  assert.match(html, /<h1>EnvGuardCC 0\.1\.3<\/h1>/);
  assert.match(html, /<h2>下载与安装<\/h2>/);
  assert.match(html, /<h2>验证范围<\/h2>/);
  assert.match(html, /<ul>\s*<li>桌面宿主/);
  assert.match(html, /<code>EnvGuardCC-Setup-0\.1\.3\.exe<\/code>/);
  assert.doesNotMatch(html, /# EnvGuardCC|## 下载与安装|`EnvGuardCC-Setup/);
});

test('发布说明支持 GFM 表格、任务列表、引用、代码块和安全链接', () => {
  const notes = '**修复**与~~旧行为~~\n\n> 升级说明\n\n1. 下载\n2. 安装\n\n- [x] 完成\n\n| 平台 | 状态 |\n| --- | --- |\n| Mac | 支持 |\n\n```sh\npnpm build\n```\n\n[反馈](../../issues/1)';
  const html = renderToStaticMarkup(React.createElement(ReleaseNotes, { baseUrl: 'https://github.com/community/EnvGuardCC/releases/tag/v0.2.0' }, notes));
  for (const tag of ['strong', 'del', 'blockquote', 'ol', 'table', 'th', 'td', 'pre']) assert.ok(html.includes(`<${tag}`), tag);
  assert.match(html, /type="checkbox" disabled="" checked=""/);
  assert.match(html, /<code class="language-sh">pnpm build\n<\/code>/);
  assert.match(html, /href="https:\/\/github.com\/community\/EnvGuardCC\/issues\/1" target="_blank" rel="noreferrer"/);
});

test('Markdown 不执行原始 HTML，不生成危险协议链接或自动请求外部图片', () => {
  const notes = '<script>alert(1)</script>\n\n<img src="https://tracking.example/pixel" onerror="alert(2)">\n\n[脚本](javascript:alert%281%29) [数据](data:text/html,hello) [凭据](https://user:password@example.com)\n\n![说明图](https://tracking.example/image.png)';
  const html = renderToStaticMarkup(React.createElement(ReleaseNotes, {}, notes));
  assert.doesNotMatch(html, /<script|<img|onerror|href="(?:javascript:|data:)|user:password|tracking\.example/);
  assert.match(html, /说明图/);
});

test('更新检查失败与限流可见，不冒充无需更新；英文界面有对应提示', () => {
  for (const [locale, expected] of [['zh', 'GitHub 请求受限'], ['en', 'GitHub is limiting requests']]) {
    const html = renderToStaticMarkup(React.createElement(AppUpdateDialog, {
      locale, report: { currentVersion: '0.1.3', status: 'error', error: 'rate-limit' }, busy: false, failed: true,
    }));
    assert.ok(html.includes(expected));
    assert.match(html, /role="alert"/);
    assert.doesNotMatch(html, /当前无需更新|No update is needed|下载新版本|Download update/);
  }
});

test('Windows 与 IANA 时区按同一地区比较，真实不匹配仍提醒', () => {
  const report = { phase: 'active', enabled: true, issues: [], history: [], systemTimezone: 'Korea Standard Time' };
  assert.doesNotMatch(workspace('active', { report, target: { timezone: 'Asia/Seoul' } }), /系统时区是/);
  assert.match(workspace('active', { report, target: { timezone: 'America/New_York' } }), /系统时区是/);
});

test('启动期间不把旧目标当成时区故障，完成后优先使用已应用目标', () => {
  const report = { phase: 'starting', enabled: false, issues: [], history: [], systemTimezone: 'Korea Standard Time', target: { timezone: 'Asia/Shanghai' } };
  assert.doesNotMatch(workspace('starting', { report }), /系统时区是/);
  assert.doesNotMatch(workspace('idle', { report: { ...report, phase: 'idle' } }), /系统时区是/);
  assert.doesNotMatch(workspace('active', { report: { ...report, phase: 'active', enabled: true, target: { timezone: 'Asia/Seoul' } }, target: { timezone: 'Asia/Shanghai' } }), /系统时区是/);
  assert.match(workspace('active', { report: { ...report, phase: 'active', enabled: true, systemTimezone: null, systemTimezoneError: 'read failed' } }), /暂时无法读取系统时区/);
});

test('关闭请求期间保持加载并允许用户重试', () => {
  for (const phase of ['active', 'idle']) {
    const html = button(phase, { powerAction: 'stop' });
    assert.doesNotMatch(html, /disabled=""/);
    assert.match(html, /aria-busy="true"/);
    assert.match(html, />重试关闭<\/button>/);
  }
  assert.doesNotMatch(button('idle'), /disabled=""/);
  assert.match(button('idle'), />启动环境防护<\/button>/);
  assert.doesNotMatch(button('active'), /disabled=""/);
  assert.match(button('active'), />关闭环境防护<\/button>/);
});

test('启停和检测分阶段显示，保护按钮始终保留操作入口', () => {
  for (const powerAction of ['start', 'stop']) {
    const html = workspace('active', { powerAction, busy: true, checking: true });
    assert.doesNotMatch(html, /检测中…/);
    assert.match(html, />检测<\/button>/);
  }
  for (const phase of ['starting', 'stopping']) {
    assert.doesNotMatch(workspace(phase, { checking: true }), /检测中…/);
  }
  for (const phase of ['active', 'idle']) {
    const props = { busy: true, checking: true };
    assert.match(workspace(phase, props), /aria-busy="true"[^>]*>检测中…<\/button>/);
    const power = button(phase, props);
    assert.doesNotMatch(power, /disabled=""/);
    assert.match(power, /aria-busy="false"/);
    assert.ok(power.includes(phase === 'active' ? '>关闭环境防护</button>' : '>启动环境防护</button>'));
  }
});

test('后台检测不改变检测按钮文案，不禁用保护；主动检测仅锁本按钮', () => {
  const report = { phase: 'active', enabled: true, testing: true, issues: [], history: [] };
  for (const checking of [false, true]) {
    const html = workspace('active', { report, checking, busy: false });
    assert.doesNotMatch(button('active', { report, checking, busy: false }), /disabled=""/);
    if (checking) assert.match(html, /disabled="" aria-busy="true"[^>]*>检测中…<\/button>/);
    else { assert.match(html, />检测<\/button>/); assert.doesNotMatch(html, /检测中…/); }
  }
});

test('下降提醒使用固定文案，持续低分不因百分比变化反复播报', () => {
  const report = { phase: 'active', enabled: true, issues: [], history: [], alarm: true };
  assert.equal(workspace('active', { report: { ...report, scoreDropPercent: 40 } }), workspace('active', { report: { ...report, scoreDropPercent: 60 } }));
  assert.match(workspace('active', { report }), /下降至少40%/);
});

test('出口变化后仍显示关闭保护，先关闭再启动以重新适配', () => {
  const report = { phase: 'restart_required', enabled: true, issues: [], history: [], testState: 'stale' };
  assert.match(button('restart_required', { report }), />关闭环境防护<\/button>/);
  assert.doesNotMatch(button('restart_required', { report }), /disabled=""/);
  assert.match(button('restart_required', { report, powerAction: 'start' }), />启动中<\/button>/);
  assert.doesNotMatch(button('restart_required', { report, powerAction: 'start' }), /disabled=""/);
});

test('启动和关闭期间按钮可重试，同时保留可访问的加载状态', () => {
  for (const [phase, label] of [['starting', '启动中'], ['stopping', '重试关闭']]) {
    const html = button(phase);
    assert.doesNotMatch(html, /disabled=""/);
    assert.match(html, /aria-busy="true"/);
    assert.ok(html.includes(`>${label}</button>`));
  }
});

test('保护控制只有一个按钮和两种文案，部分验证不新增状态，恢复失败仍可重试关闭', () => {
  for (const enabled of [true, false]) {
    const report = { phase: 'partial', enabled, issues: ['浏览器未验证'], history: [] };
    const html = workspace('partial', { report });
    assert.doesNotMatch(html, /部分生效|Partially verified|workspace-state/);
    assert.match(button('partial', { report }), new RegExp(`data-enabled="${enabled}"`));
    assert.ok(button('partial', { report }).includes(enabled ? '>关闭环境防护</button>' : '>启动环境防护</button>'));
    assert.match(html, /浏览器未验证/);
    assert.equal((html.match(/class="repair-button workspace-power"/g) ?? []).length, 1);
  }
  const report = { phase: 'restore_failed', enabled: false, issues: ['恢复失败'], history: [] };
  assert.doesNotMatch(button('restore_failed', { report }), /disabled=""/);
  assert.match(button('restore_failed', { report }), />关闭环境防护<\/button>/);
  assert.match(workspace('idle', { connected: false }), /本机服务未连接/);
  assert.doesNotMatch(button('idle', { connected: false }), /disabled=""/);
});

test('单按钮文案与动作一致，节点变化和恢复失败时点击关闭不会误启动', () => {
  const jsxRuntime = require('react/jsx-runtime');
  const nativeJsx = jsxRuntime.jsx;
  let click;
  jsxRuntime.jsx = (type, props, ...rest) => {
    if (type === 'button' && props.className === 'repair-button workspace-power') click = props.onClick;
    return nativeJsx(type, props, ...rest);
  };
  try {
    for (const phase of ['idle', 'active', 'partial', 'restart_required', 'restore_failed']) {
      let action;
      const report = { phase, enabled: ['active', 'partial', 'restart_required'].includes(phase), issues: [], history: [] };
      workspace(phase, { report, onToggle: () => { action = 'start'; }, onStop: () => { action = 'stop'; } });
      click();
      assert.equal(action, phase === 'idle' ? 'start' : 'stop');
    }
  } finally { jsxRuntime.jsx = nativeJsx; }
});

test('保护操作等待配置锁，重复浏览器同步共享进行中的结果', { timeout: 15000 }, async t => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'checkcc-stop-lock-'));
  const previous = process.env.CHECKCC_STATE_DIR;
  const previousGateway = process.env.CHECKCC_GATEWAY_URL;
  let releaseGateway, gatewaySeen;
  let holdGateway = false;
  const gateway = http.createServer((_request, response) => {
    const reply = () => { response.writeHead(200, { 'Content-Type': 'application/json' }); response.end(JSON.stringify({ version: 1, cloak: { enabled: false, updatedAt: 'one' } })); };
    if (holdGateway) { holdGateway = false; releaseGateway = reply; gatewaySeen?.(); }
    else reply();
  });
  await new Promise(resolve => gateway.listen(0, '127.0.0.1', resolve));
  process.env.CHECKCC_GATEWAY_URL = 'http://127.0.0.1:' + gateway.address().port;
  process.env.CHECKCC_STATE_DIR = stateDir;
  const { startRepairHelper } = await import(pathToFileURL(path.join(root, 'scripts/local-repair.mjs')));
  const createGuard = ({ gatekeeper }) => ({ engage: async () => {}, release: async () => {}, shutdown: gatekeeper.stop, isEnabled: () => true });
  const helper = await startRepairHelper(0, { createGuard });
  let held;
  t.after(async () => {
    held?.end(); releaseGateway?.();
    await helper.closeRuntime();
    gateway.closeAllConnections();
    await new Promise(resolve => gateway.close(resolve));
    if (previousGateway === undefined) delete process.env.CHECKCC_GATEWAY_URL; else process.env.CHECKCC_GATEWAY_URL = previousGateway;
    helper.server.closeAllConnections();
    await new Promise(resolve => helper.server.close(resolve));
    if (previous === undefined) delete process.env.CHECKCC_STATE_DIR; else process.env.CHECKCC_STATE_DIR = previous;
    fs.rmSync(stateDir, { recursive: true, force: true });
  });
  const headers = { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'Content-Type': 'application/json' };
  const session = await (await fetch(helper.url + '/session', { headers })).json();
  const lightweight = await (await fetch(helper.url + '/session?tokenOnly=1', { headers })).json();
  assert.deepEqual(lightweight, { token: session.token });
  assert.equal((await fetch(helper.url + '/session?tokenOnly=1')).status, 403);
  headers['X-CheckCC-Token'] = session.token;
  const inactive = await fetch(helper.url + '/protection', { method: 'POST', headers, body: JSON.stringify({ action: 'resume' }) });
  assert.equal(inactive.status, 200); assert.equal((await inactive.json()).enabled, false);
  const requestSeen = () => new Promise(resolve => helper.server.once('request', resolve));
  const heldSeen = requestSeen();
  const heldResult = new Promise((resolve, reject) => {
    held = http.request(helper.url + '/environment', { method: 'POST', headers }, response => {
      response.resume(); response.on('end', () => resolve(response.statusCode));
    });
    held.on('error', reject);
    held.flushHeaders();
  });
  await heldSeen;
  const stopSeen = requestSeen();
  let finished = false;
  const post = (endpoint, body) => fetch(helper.url + endpoint, { method: 'POST', headers, body: JSON.stringify(body) });
  const stopping = post('/protection', { action: 'stop' }).then(response => { finished = true; return response; });
  await stopSeen;
  const duplicateSeen = requestSeen();
  const duplicate = post('/protection', { action: 'stop' });
  await duplicateSeen;
  assert.equal((await post('/browser-cloak', {})).status, 409);
  assert.equal(finished, false, 'restoration must wait for the running operation');
  held.end(JSON.stringify({ policy: { country: 'KR' } }));
  assert.equal(await heldResult, 400);
  const stopped = await stopping;
  assert.equal(stopped.status, 200);
  assert.equal((await stopped.json()).phase, 'idle');
  assert.equal((await duplicate).status, 200, '重复关闭也可重试，但必须等待系统写入结束');
  holdGateway = true;
  const seen = new Promise(resolve => { gatewaySeen = resolve; });
  const firstSync = post('/browser-cloak', { force: true });
  await seen;
  const secondSeen = requestSeen();
  const secondSync = post('/browser-cloak', { force: true });
  await secondSeen;
  releaseGateway(); releaseGateway = null;
  const [first, second] = await Promise.all([firstSync, secondSync]);
  assert.equal(first.status, 200); assert.equal(second.status, 200);
  assert.deepEqual(await first.json(), await second.json());
});

function protectionHook(t, request) {
  const states = [], effects = [];
  let wake;
  const nativeLoad = Module._load;
  const hookPath = path.join(root, 'src/components/detector/useProtection.ts');
  delete require.cache[hookPath];
  Module._load = function(id, ...args) {
    if (id === 'react') return {
      useState: value => { const index = states.push(value) - 1; return [value, next => { states[index] = next; }]; },
      useRef: current => ({ current }), useCallback: fn => fn, useEffect: fn => effects.push(fn),
    };
    if (id === '@/detection/protection') return { protectionRequest: request };
    if (id === '@/detection/protection-connection.mjs') return { watchProtectionConnection: fn => { wake = fn; return () => {}; } };
    return nativeLoad.call(this, id, ...args);
  };
  let hook;
  try { hook = require(hookPath).useProtection(); }
  finally { Module._load = nativeLoad; delete require.cache[hookPath]; }
  const originalTimeout = global.setTimeout, originalInterval = global.setInterval;
  let cleanups;
  try {
    global.setTimeout = () => 0; global.setInterval = () => 0;
    cleanups = effects.map(effect => effect());
  } finally { global.setTimeout = originalTimeout; global.setInterval = originalInterval; }
  t.after(() => cleanups.forEach(cleanup => cleanup?.()));
  return { ...hook, wake: (resume = true) => wake({ resume }), state: () => ({ report: states[0], connected: states[1], error: states[2], busy: states[3] }) };
}

test('页面重开读取保护意愿，自动恢复保护并清除错误', async t => {
  const calls = [];
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => {
    calls.push(action);
    return action === 'resume' ? active : { enabled: false, desiredEnabled: true, phase: 'idle' };
  });
  await hook.refresh();
  assert.deepEqual(calls, [undefined, 'resume']);
  assert.deepEqual(hook.state(), { report: active, connected: true, error: '', busy: false });
});

test('重连失败按退避间隔重试，成功后解除重连状态', async t => {
  const originalNow = Date.now;
  let now = 1000, attempts = 0;
  Date.now = () => now; t.after(() => { Date.now = originalNow; });
  let report = { enabled: false, desiredEnabled: true, phase: 'idle', testState: 'pending' };
  const hook = protectionHook(t, async action => {
    if (action === 'resume') {
      attempts++;
      report = { ...report, enabled: attempts > 1, phase: attempts === 1 ? 'idle' : 'active', testState: attempts === 1 ? 'failed' : 'passed', testError: attempts === 1 ? 'network not ready' : null };
    }
    return report;
  });
  await hook.refresh(); assert.equal(hook.state().error, 'network not ready');
  now += 1000; await hook.refresh(); assert.equal(attempts, 1);
  now += 3000; await hook.refresh(); assert.equal(attempts, 2);
  assert.equal(hook.state().error, ''); assert.equal(hook.state().busy, false);
  await hook.refresh(); assert.equal(attempts, 2);
});

test('服务恢复或普通检测失败时保护仍启用，只读刷新不重新应用配置或锁按钮', async t => {
  let offline = true, attempts = 0;
  const report = { enabled: true, desiredEnabled: true, phase: 'partial', testState: 'failed' };
  const hook = protectionHook(t, async action => {
    if (offline) throw new TypeError('fetch failed');
    if (action === 'resume') attempts++;
    return report;
  });
  await hook.refresh(); assert.equal(hook.state().connected, false);
  offline = false; hook.wake(false);
  await new Promise(resolve => setImmediate(resolve));
  hook.wake(false); await hook.refresh(); assert.equal(attempts, 0);
  assert.equal(hook.state().busy, false);
  assert.equal(hook.state().connected, true); assert.equal(hook.state().error, '');
});

test('手动关闭成功后忽略先前轮询的旧结果，唤醒不重新开启', async t => {
  let release, hold = true, attempts = 0;
  const inactive = { enabled: false, desiredEnabled: false, phase: 'idle' };
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => {
    if (action === 'stop') return inactive;
    if (action === 'resume') { attempts++; return active; }
    if (hold) return new Promise(resolve => { release = resolve; });
    return inactive;
  });
  const poll = hook.refresh(); await hook.act('stop'); release(active); await poll;
  assert.equal(hook.state().report.enabled, false); assert.equal(attempts, 0);
  hold = false; hook.wake(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(attempts, 0); assert.equal(hook.state().report.enabled, false);
});

test('休眠唤醒时保护仍显示开启，也重新建立网络并适配环境', async t => {
  let attempts = 0;
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => { if (action === 'resume') attempts++; return active; });
  await hook.refresh(); assert.equal(attempts, 0);
  hook.wake(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(attempts, 1, '开启状态不能跳过唤醒恢复');
  await hook.refresh(); assert.equal(attempts, 1, '普通轮询不重复适配');
});

test('唤醒时网络未就绪且保护仍开启，继续重试直至恢复', async t => {
  const originalNow = Date.now;
  let now = 1000, attempts = 0;
  Date.now = () => now; t.after(() => { Date.now = originalNow; });
  let report = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => {
    if (action === 'resume') {
      attempts++;
      report = { ...report, phase: attempts > 1 ? 'active' : 'partial', testState: attempts > 1 ? 'passed' : 'failed', testError: attempts > 1 ? null : 'network not ready' };
    }
    return report;
  });
  await hook.refresh(); hook.wake(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(attempts, 1);
  assert.equal(hook.state().error, 'network not ready');
  now += 1000; await hook.refresh(); assert.equal(attempts, 1);
  now += 3000; await hook.refresh(); assert.equal(attempts, 2);
  assert.equal(hook.state().error, '');
});

test('真正唤醒会取消睡眠前未结束的检测，立即请求恢复', async t => {
  let attempts = 0;
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => {
    if (action === 'resume') { attempts++; return active; }
    return { ...active, testing: true };
  });
  await hook.refresh(); assert.equal(attempts, 0, '普通刷新不打断检测');
  hook.wake(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(attempts, 1);
});

test('恢复过程中再次上线，旧响应不能吞掉新网络的恢复请求', async t => {
  let attempts = 0, release;
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed' };
  const hook = protectionHook(t, async action => {
    if (action === 'resume') {
      attempts++;
      if (attempts === 1) return new Promise(resolve => { release = resolve; });
    }
    return active;
  });
  await hook.refresh(); hook.wake(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(attempts, 1);
  hook.wake(); release(active); await new Promise(resolve => setImmediate(resolve));
  await hook.refresh(); assert.equal(attempts, 2);
  await hook.refresh(); assert.equal(attempts, 2, '成功覆盖最新网络后不重复适配');
});

test('虚拟网卡尚未就绪时不反复请求 resume 报错，就绪后立即自动恢复', async t => {
  let attempts = 0;
  let tunState = 'missing';
  const active = { enabled: true, desiredEnabled: true, phase: 'active', testState: 'passed', tun: { state: 'ready' } };
  const hook = protectionHook(t, async action => {
    if (action === 'resume') { attempts++; return active; }
    return { enabled: false, desiredEnabled: true, phase: 'idle', tun: { state: tunState } };
  });
  await hook.refresh();
  assert.equal(attempts, 0, 'TUN 未就绪时不应触发 resume');
  assert.equal(hook.state().error, '', 'TUN 未就绪时不应叠加重复报错');
  tunState = 'ready';
  await hook.refresh();
  assert.equal(attempts, 1, 'TUN 就绪后下一次轮询应立即恢复');
  assert.equal(hook.state().report.enabled, true);
});


test('设置弹窗移除网络出口手动配置卡片，仅保留出口监测与相关策略', () => {
  assert.doesNotMatch(workspace('active'), /id="tab-network"|id="external-proxy-address"/);
  const { WorkspaceSettingsDialog } = require(path.join(root, 'src/components/detector/WorkspaceSettingsDialog.tsx'));
  const html = renderToStaticMarkup(React.createElement(WorkspaceSettingsDialog, { locale: 'zh', connected: true, busy: false }));
  assert.doesNotMatch(html, /<h3>网络出口<\/h3>/);
  assert.doesNotMatch(html, /扫描本机端口/);
  assert.doesNotMatch(html, /id="external-proxy-address"/);
  assert.match(html, /代理与出口对照/);
  assert.match(html, /检测出口/);
  assert.doesNotMatch(html, /启用 TUN|自建节点推荐/);
});

test('概览显示当前出口端口，系统路由时不显示端口', () => {
  const shown = workspace('active', { proxyAddress: 'socks5://[::1]:10809' });
  assert.match(shown, /网络出口[\s\S]*?>端口 10809</);
  assert.doesNotMatch(workspace('active', { proxyAddress: null }), />端口 \d+/);
});

test('设置在本机服务断开时显示连接错误状态，连接正常时不冗余展示状态条', () => {
  const { WorkspaceSettingsDialog } = require(path.join(root, 'src/components/detector/WorkspaceSettingsDialog.tsx'));
  const settings = connected => renderToStaticMarkup(React.createElement(WorkspaceSettingsDialog, { locale: 'zh', connected, busy: false }));
  assert.doesNotMatch(settings(true), /class="workspace-proxy-status"/);
  assert.match(settings(false), /class="workspace-proxy-status"[^>]*data-tone="error"[^>]*>[\s\S]*?本机服务未连接/);
});

test('桌面行为开关集中在设置弹窗，网页模式不冒充可修改系统登录项', () => {
  assert.doesNotMatch(workspace('active'), /开机自启动|启动后自动开启保护|workspace-preferences/);
  const {WorkspaceSettingsDialog} = require(path.join(root, 'src/components/detector/WorkspaceSettingsDialog.tsx'));
  const html = renderToStaticMarkup(React.createElement(WorkspaceSettingsDialog, { locale: 'zh', connected: true, busy: false, report: { enabled: true, monitoring: true, intervalMs: 300000 }, network: { locale: 'zh', report: null, busy: false }, dismissedNoticeCount: 0 }));
  assert.doesNotMatch(html, /关闭窗口后保持后台运行|settings-panel-browser|选择浏览器/);
  for (const label of ['开机自启动', '启动后自动开启保护']) {
    assert.ok(html.includes(label));
    assert.ok(html.includes('aria-label="' + label + '" disabled'));
  }
});

test('应用启动自动开启保护后立即补一轮检测，首屏不会停在尚未检测', () => {
  const source = fs.readFileSync(path.join(root, 'scripts/local-repair.mjs'), 'utf8');
  const startup = source.slice(source.indexOf("if (body.action === 'startup')"), source.indexOf("if (body.action === 'test')"));
  assert.match(startup, /protection\.start\(origin\)/, '启动策略必须真正开启保护');
  assert.match(startup, /protection\.retest\(\)/, '自动启动没有页面参与，必须补一轮检测才能产生得分');
});

test('概览顶部环境防护状态图在开启与关闭保护时展示明显不同的视觉状态', () => {
  const offHtml = workspace('idle', { proxyAddress: 'http://127.0.0.1:7890' });
  assert.match(offHtml, /workspace-flow workspace-flow--guard workspace-flow--globe"[^>]*data-active="false"/);
  assert.match(offHtml, /class="gflow-canvas"/);
  assert.match(offHtml, /class="gflow-clock-time"/);
  assert.match(offHtml, /Claude 直连已阻断/);
  assert.match(offHtml, /保持本机原始时区/);

  const onHtml = workspace('active', {
    proxyAddress: 'http://127.0.0.1:7890',
    geo: { ip: '192.204.46.177', countryName: '美国', city: 'Los Angeles', timezone: 'America/Los_Angeles' },
    report: {
      phase: 'active',
      enabled: true,
      issues: [],
      history: [],
      systemTimezone: 'Pacific Standard Time',
      target: { ip: '192.204.46.177', countryName: '美国', city: 'Los Angeles', timezone: 'America/Los_Angeles', language: 'en-US' },
    },
  });
  assert.match(onHtml, /workspace-flow workspace-flow--guard workspace-flow--globe"[^>]*data-active="true"/);
  assert.match(onHtml, /Los Angeles · 已与出口同步/);
  assert.match(onHtml, /受保护通道已就绪/);
  assert.match(onHtml, /环境防护链路已激活/);
});

test('设置弹窗提供 Clash / FlClash 防分裂覆写规则生成与预览，且不含私有节点名', () => {
  const { WorkspaceSettingsDialog } = require(path.join(root, 'src/components/detector/WorkspaceSettingsDialog.tsx'));
  const html = renderToStaticMarkup(React.createElement(WorkspaceSettingsDialog, {
    locale: 'zh', connected: true, busy: false, dismissedNoticeCount: 0,
  }));
  assert.match(html, /FlClash \/ Clash 防分裂覆写规则/);
  assert.match(html, /value="CLAUDE-PIN"/);
  assert.match(html, /一键复制 YAML 规则片段/);
  assert.match(html, /一键复制 FlClash JS 覆写脚本/);
  assert.match(html, /AND,\(\(NETWORK,UDP\),\(DST-PORT,443\),\(DOMAIN-SUFFIX,claude\.ai\)\),REJECT/);
  assert.match(html, /DOMAIN-SUFFIX,claudemcpcontent\.com,CLAUDE-PIN/);
  assert.doesNotMatch(html, /启用 TUN|自建节点推荐|关闭窗口后保持后台运行|settings-panel-browser|选择浏览器/);
});

test('检测到非受管 Claude Desktop 时概览展示可忽略的警告横幅，未检测到时不展示', () => {
  const idleClean = workspace('idle');
  assert.doesNotMatch(idleClean, /非 EGCC 受管启动/);

  const flagged = workspace('active', {
    report: {
      phase: 'active',
      enabled: true,
      issues: [],
      history: [],
      unmanagedClaudeDesktop: {
        detected: true,
        hasZhCnLang: true,
        count: 1,
        message: '检测到非 EGCC 受管启动的 Claude Desktop（含中文语言参数 --lang=zh-CN），建议先退出后通过 EnvGuardCC 受管启动，以对齐出口地区与语言环境。',
      },
    },
  });
  assert.match(flagged, /class="workspace-alert-summary" data-tone="warning"/);
  assert.match(flagged, /非 EGCC 受管启动的 Claude Desktop/);
  assert.match(flagged, /--lang=zh-CN/);
  assert.match(flagged, /class="workspace-alert__dismiss"/);
});

test('Claude 恢复初始化弹窗支持安全加载渲染与 MSIX/WSL 文案挂载', () => {
  const { ClaudeResetDialog } = require(path.join(root, 'src/components/detector/ClaudeResetDialog.tsx'));
  const html = renderToStaticMarkup(React.createElement(ClaudeResetDialog, {
    locale: 'zh',
    open: true,
    onClose: () => {},
  }));
  assert.match(html, /Claude 恢复初始化/);
  assert.match(html, /claude-reset-dialog/);
});

test('概览卡片挂载 Claude 受管启动按钮，未开启保护时禁用、开启保护后可点击', () => {
  const idleHtml = workspace('idle');
  assert.match(idleHtml, /<div class="workspace-browser-actions">[\s\S]*?启动保护浏览器[\s\S]*?选择浏览器[\s\S]*?aria-describedby="claude-launch-status"[^>]*>Claude 启动<\/button>/);
  const idleBtn = idleHtml.match(/<button[^>]*aria-describedby="claude-launch-status"[^>]*>[^<]*<\/button>/)?.[0];
  assert.ok(idleBtn, 'idle 状态应渲染 Claude 启动按钮');
  assert.match(idleBtn, /\bdisabled\b/);

  const activeHtml = workspace('active');
  const activeBtn = activeHtml.match(/<button[^>]*aria-describedby="claude-launch-status"[^>]*>[^<]*<\/button>/)?.[0];
  assert.ok(activeBtn, 'active 状态应渲染 Claude 启动按钮');
  assert.doesNotMatch(activeBtn, /\bdisabled\b/);
});

test('设置弹窗采用左侧纵向标签页，防护与自动化排在最上面并默认选中', () => {
  const { WorkspaceSettingsDialog } = require(path.join(root, 'src/components/detector/WorkspaceSettingsDialog.tsx'));
  const html = renderToStaticMarkup(React.createElement(WorkspaceSettingsDialog, {
    locale: 'zh', connected: true, busy: false, dismissedNoticeCount: 0,
  }));
  assert.match(html, /class="repair-dialog workspace-settings workspace-settings--tabbed"/);
  assert.match(html, /class="workspace-settings__layout"[\s\S]*?class="workspace-settings__nav"[\s\S]*?aria-orientation="vertical"/);
  const guardIdx = html.indexOf('id="settings-tab-guard"');
  const networkIdx = html.indexOf('id="settings-tab-network"');
  const appIdx = html.indexOf('id="settings-tab-app"');
  assert.ok(guardIdx > 0 && networkIdx > guardIdx && appIdx > networkIdx, '标签顺序应为 防护与自动化 -> 网络与代理 -> 桌面与关于');
  assert.match(html, /id="settings-tab-guard"[^>]*aria-selected="true"/);
  assert.match(html, /id="settings-tab-network"[^>]*aria-selected="false"/);
  assert.match(html, /id="settings-tab-app"[^>]*aria-selected="false"/);
});

