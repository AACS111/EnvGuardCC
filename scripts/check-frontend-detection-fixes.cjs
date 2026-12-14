/* eslint-disable @typescript-eslint/no-require-imports -- Exercise real TS/TSX modules in node:test without adding dependencies. */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const Module = require('node:module');
const assert = require('node:assert/strict');
const test = require('node:test');
const ts = require('typescript');
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const yaml = require('yaml');
require('react/jsx-runtime');

const root = path.resolve(__dirname, '..');

function registerTsLoader() {
  const nativeResolve = Module._resolveFilename;
  Module._resolveFilename = function (id, parent, ...rest) {
    return nativeResolve.call(this, id.startsWith('@/') ? path.join(root, 'src', id.slice(2)) : id, parent, ...rest);
  };
  for (const extension of ['.ts', '.tsx']) {
    require.extensions[extension] = (module, filename) => {
      const code = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
        compilerOptions: {
          module: ts.ModuleKind.CommonJS,
          target: ts.ScriptTarget.ES2020,
          jsx: ts.JsxEmit.ReactJSX,
          esModuleInterop: true,
        },
      }).outputText;
      module._compile(code, filename);
    };
  }
}

registerTsLoader();

function findAll(node, predicate, out = []) {
  if (node == null || typeof node === 'boolean') return out;
  if (Array.isArray(node)) {
    for (const child of node) findAll(child, predicate, out);
    return out;
  }
  if (typeof node === 'object') {
    if (predicate(node)) out.push(node);
    if (node.props && 'children' in node.props) findAll(node.props.children, predicate, out);
  }
  return out;
}

const settle = () => new Promise((r) => setTimeout(r, 20));

function collectText(node) {
  if (node == null || typeof node === 'boolean') return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(collectText).join('');
  if (typeof node === 'object' && node.props && 'children' in node.props) return collectText(node.props.children);
  return '';
}

function mountWithMockReact(t, modulePath, stubs = {}) {
  const nativeLoad = Module._load;
  const slots = [];
  const cleanups = [];
  const pendingEffects = [];
  let cursor = 0;

  const reactMock = {
    ...React,
    useState(initial) {
      const idx = cursor++;
      if (!(idx in slots)) {
        slots[idx] = typeof initial === 'function' ? initial() : initial;
      }
      const setState = (updater) => {
        slots[idx] = typeof updater === 'function' ? updater(slots[idx]) : updater;
      };
      return [slots[idx], setState];
    },
    useRef(initial) {
      const idx = cursor++;
      if (!(idx in slots)) slots[idx] = { current: initial };
      return slots[idx];
    },
    useCallback(fn) {
      return fn;
    },
    useMemo(fn) {
      const idx = cursor++;
      slots[idx] = fn();
      return slots[idx];
    },
    useEffect(effect, deps) {
      const idx = cursor++;
      const prevDeps = slots[idx];
      const changed = !prevDeps || !deps || deps.length !== prevDeps.length || deps.some((d, i) => !Object.is(d, prevDeps[i]));
      if (changed) {
        slots[idx] = deps;
        pendingEffects.push({ idx, effect });
      }
    },
    useSyncExternalStore(_sub, getSnap) {
      return getSnap();
    },
  };

  delete require.cache[modulePath];
  Module._load = function (id, ...args) {
    if (id === 'react') return reactMock;
    if (Object.prototype.hasOwnProperty.call(stubs, id)) return stubs[id];
    return nativeLoad.call(this, id, ...args);
  };
  let mod;
  try {
    mod = require(modulePath);
  } finally {
    Module._load = nativeLoad;
    delete require.cache[modulePath];
  }

  t.after(() => {
    for (const fn of cleanups.splice(0)) {
      if (typeof fn === 'function') fn();
    }
  });

  return {
    mod,
    render(Component, props = {}) {
      cursor = 0;
      const tree = Component(props);
      if (tree && typeof tree === 'object' && tree.type === 'dialog' && tree.props?.ref && !tree.props.ref.current) {
        tree.props.ref.current = { open: false, showModal() { this.open = true; }, close() { this.open = false; } };
      }
      return tree;
    },
    async flushEffects() {
      const batch = pendingEffects.splice(0);
      for (const item of batch) {
        if (typeof cleanups[item.idx] === 'function') cleanups[item.idx]();
        cleanups[item.idx] = item.effect();
      }
      await new Promise((r) => setTimeout(r, 0));
    },
  };
}

test('userAgentData Proxy 保持 WebIDL 内部槽位接收器，不触发 Illegal invocation 且支持 toJSON', async () => {
  const { runtimePolicyScript, restoreRuntimePolicy } = await import('../src/detection/runtime-policy.mjs');
  const brandList = Object.freeze([{ brand: 'Chromium', version: '132' }]);
  const internalSlotOwner = new WeakSet();
  class FakeNavigatorUAData {
    constructor() {
      internalSlotOwner.add(this);
    }
    get brands() {
      if (!internalSlotOwner.has(this)) throw new TypeError('Illegal invocation');
      return brandList;
    }
    get mobile() {
      if (!internalSlotOwner.has(this)) throw new TypeError('Illegal invocation');
      return false;
    }
    get platform() {
      if (!internalSlotOwner.has(this)) throw new TypeError('Illegal invocation');
      return 'Linux';
    }
    async getHighEntropyValues(hints) {
      if (!internalSlotOwner.has(this)) throw new TypeError('Illegal invocation');
      return { brands: brandList, mobile: false, platform: 'Linux', hints };
    }
    toJSON() {
      if (!internalSlotOwner.has(this)) throw new TypeError('Illegal invocation');
      return { brands: brandList, mobile: false, platform: 'Linux' };
    }
  }
  const uad = new FakeNavigatorUAData();
  class FakeNavigator {
    get userAgentData() { return uad; }
    get languages() { return ['zh-CN']; }
    get language() { return 'zh-CN'; }
    get userAgent() { return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'; }
  }
  const nav = new FakeNavigator();
  const context = vm.createContext({
    Navigator: FakeNavigator,
    navigator: nav,
    Intl,
    Date,
    Symbol,
    Object,
    Array,
    Set,
    Proxy,
    Reflect,
    Promise,
    JSON,
    Number,
    Math,
    String,
    Boolean,
  });
  const result = vm.runInContext(runtimePolicyScript({ uaPlatform: 'Windows' }), context);
  assert.equal(result.uaPlatform, 'Windows');
  assert.deepEqual(context.navigator.userAgentData.brands, brandList);
  assert.equal(context.navigator.userAgentData.mobile, false);
  assert.equal(context.navigator.userAgentData.platform, 'Windows');
  assert.equal(context.navigator.userAgentData.valueOf().platform, 'Windows');
  const high = await context.navigator.userAgentData.getHighEntropyValues(['architecture']);
  assert.equal(high.platform, 'Windows');
  assert.deepEqual(
    JSON.parse(JSON.stringify(context.navigator.userAgentData.toJSON())),
    { brands: [{ brand: 'Chromium', version: '132' }], mobile: false, platform: 'Windows' },
  );
  vm.runInContext(`(${restoreRuntimePolicy.toString()})()`, context);
  assert.equal(context.navigator.userAgentData.platform, 'Linux');
});

test('browser-probes 支持数字 ASN 并准确计算 consistentCountry 的 true / false / null', async (t) => {
  const { collectBrowserIpIntel } = require(path.join(root, 'src/detection/browser-probes.ts'));
  const nativeFetch = global.fetch;
  let scenario = 'agree';
  global.fetch = async (url) => {
    const payloads = {
      agree: {
        'https://ipwho.is/': { ip: '1.1.1.1', country_code: 'US', city: 'Los Angeles', connection: { asn: 15169, org: 'Residential ISP' }, timezone: { id: 'America/Los_Angeles' } },
        'https://ipapi.co/json/': { ip: '1.1.1.1', country_code: 'US', city: 'Los Angeles', asn: 'AS15169', org: 'Residential ISP', timezone: 'America/Los_Angeles' },
        'https://ipinfo.io/json': { status: 429 },
      },
      disagree: {
        'https://ipwho.is/': { ip: '1.1.1.1', country_code: 'US', city: 'LA', connection: { asn: 15169, org: 'Residential ISP' }, timezone: { id: 'America/Los_Angeles' } },
        'https://ipapi.co/json/': { ip: '1.1.1.1', country_code: 'CA', city: 'Toronto', asn: 'AS15169', org: 'Residential ISP', timezone: 'America/Toronto' },
        'https://ipinfo.io/json': { status: 429 },
      },
      single: {
        'https://ipwho.is/': { ip: '1.1.1.1', country_code: 'US', city: 'LA', connection: { asn: 15169, org: 'Residential ISP' }, timezone: { id: 'America/Los_Angeles' } },
        'https://ipapi.co/json/': { status: 503 },
        'https://ipinfo.io/json': { status: 503 },
      },
    };
    const item = payloads[scenario][url];
    if (item.status) return { ok: false, status: item.status };
    return { ok: true, status: 200, json: async () => item };
  };
  t.after(() => { global.fetch = nativeFetch; });

  const agree = await collectBrowserIpIntel('zh');
  assert.equal(agree.primary?.asn, 'AS15169');
  assert.equal(agree.consistentCountry, true);

  scenario = 'disagree';
  const disagree = await collectBrowserIpIntel('zh');
  assert.equal(disagree.consistentCountry, false);

  scenario = 'single';
  const single = await collectBrowserIpIntel('zh');
  assert.equal(single.consistentCountry, null);
});

test('clash-override 对包含冒号的节点名生成合法可解析 YAML', async () => {
  const { buildClashOverrideRules } = await import('../src/detection/clash-override.mjs');
  const result = buildClashOverrideRules({ targetGroup: 'US: Los Angeles | 01' });
  const parsed = yaml.parse(result.yaml);
  assert.deepEqual(parsed.rules, result.rules);
});

test('readBrowsers 在 403 时清空旧令牌并通过 /session?tokenOnly=1 刷新后重试一次', async (t) => {
  const nativeFetch = global.fetch;
  const nativeWindow = global.window;
  let sessionCalls = 0;
  const browserTokensSeen = [];
  global.window = {
    __CHECKCC_PORTS__: { helper: 3001, gateway: 3010 },
    __CHECKCC_TOKEN__: 'stale-runtime-token',
  };
  global.fetch = async (url, init = {}) => {
    if (String(url).endsWith('/session?tokenOnly=1')) {
      sessionCalls++;
      return { ok: true, status: 200, json: async () => ({ token: 'fresh-session-token' }) };
    }
    if (String(url).endsWith('/browsers')) {
      const tok = init.headers?.['X-CheckCC-Token'];
      browserTokensSeen.push(tok);
      if (tok === 'stale-runtime-token') {
        return { ok: false, status: 403, json: async () => ({ error: '会话已失效' }) };
      }
      return { ok: true, status: 200, json: async () => ({ browsers: [], excluded: [], preferred: null, active: null }) };
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  t.after(() => { global.fetch = nativeFetch; global.window = nativeWindow; });

  const runtimePath = path.join(root, 'src/detection/environment-runtime.ts');
  delete require.cache[runtimePath];
  const { readBrowsers } = require(runtimePath);
  const [catalogA, catalogB] = await Promise.all([readBrowsers(), readBrowsers()]);
  assert.deepEqual(browserTokensSeen, ['stale-runtime-token', 'stale-runtime-token', 'fresh-session-token', 'fresh-session-token']);
  assert.equal(sessionCalls, 1, '并发 403 仅应触发一次 /session?tokenOnly=1 刷新');
  assert.deepEqual(catalogA, { browsers: [], excluded: [], preferred: null, active: null });
  assert.deepEqual(catalogB, { browsers: [], excluded: [], preferred: null, active: null });
});

test('ClaudeResetDialog 干净重置后也进入新环境检查清单，并展示检查错误', async (t) => {
  const nativeDoc = global.document;
  const nativeHtmlEl = global.HTMLElement;
  global.document = { activeElement: null };
  global.HTMLElement = class {};
  t.after(() => { global.document = nativeDoc; global.HTMLElement = nativeHtmlEl; });

  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/ClaudeResetDialog.tsx'), {
    '@/detection/anti-ban': {
      checkPostResetRequest: async () => { throw new Error('post-reset check failed'); },
      rotatePostResetProfileRequest: async () => ({}),
      snapshotPostResetRequest: async () => ({}),
      updateExitPolicyRequest: async () => ({}),
    },
    './RepairDialog': { isDialogBackdropEvent: () => false },
  });
  const { ClaudeResetDialog } = harness.mod;

  let completedCalled = false;
  let closedCalled = false;
  const preview = {
    previewToken: 'tok-1',
    categories: {
      browser: { paths: ['/tmp/b'], items: [{ kind: 'path', label: 'b', detail: '/tmp/b' }], runningProcesses: [] },
      claudeDesktop: { paths: [], items: [], runningProcesses: [] },
      claudeCode: { paths: [], items: [], runningProcesses: [] },
    },
    manualReminders: [],
  };
  const props = {
    locale: 'zh',
    onClose: () => { closedCalled = true; },
    onComplete: () => { completedCalled = true; },
    previewReset: async () => preview,
    executeReset: async () => ({ complete: true, cleared: ['/tmp/b'], manualReminders: [], message: '已清理 1 项' }),
  };

  harness.render(ClaudeResetDialog, props);
  await harness.flushEffects();
  let tree = harness.render(ClaudeResetDialog, props);
  const confirmBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('确认清理'))[0];
  assert.ok(confirmBtn, '应渲染确认清理按钮');

  confirmBtn.props.onClick();
  await settle();
  assert.equal(completedCalled, false, '有检查清单步骤时不应跳过直接关闭');
  tree = harness.render(ClaudeResetDialog, props);
  assert.ok(collectText(tree).includes('新环境检查清单'), '干净重置后必须展示新环境检查清单');

  await harness.flushEffects();
  tree = harness.render(ClaudeResetDialog, props);
  assert.ok(collectText(tree).includes('post-reset check failed'), 'checkPostResetRequest 失败应显示错误信息');

  const doneBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('我已了解，完成'))[0];
  doneBtn.props.onClick();
  assert.equal(completedCalled, true);
  assert.equal(closedCalled, false);
});

test('BrowserPickerDialog 在 onLink 抛出异常时展示错误而非虚假成功，Detector 向其透传异常', async (t) => {
  const nativeDoc = global.document;
  const nativeHtmlEl = global.HTMLElement;
  global.document = { activeElement: null };
  global.HTMLElement = class {};
  t.after(() => { global.document = nativeDoc; global.HTMLElement = nativeHtmlEl; });

  const detectorSrc = fs.readFileSync(path.join(root, 'src/components/detector/Detector.tsx'), 'utf8');
  assert.match(detectorSrc, /onLink=\{async \(\) => \{ await linkBrowser\(\{ rethrow: true \}\); \}\}/);

  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/BrowserPickerDialog.tsx'), {
    '@/detection/environment-runtime': {
      readBrowsers: async () => ({
        browsers: [{ id: 'chrome', name: 'Chrome', family: 'chromium', supported: true, installed: true, path: 'chrome.exe' }],
        excluded: [],
        preferred: 'chrome',
        active: { id: 'chrome', name: 'Chrome', path: 'chrome.exe' },
      }),
      saveBrowsers: async (pref) => ({
        browsers: [{ id: 'chrome', name: 'Chrome', family: 'chromium', supported: true, installed: true, path: 'chrome.exe' }],
        excluded: pref.excluded ?? [],
        preferred: pref.preferred ?? null,
        active: { id: 'chrome', name: 'Chrome', path: 'chrome.exe' },
      }),
    },
    './RepairDialog': { isDialogBackdropEvent: () => false },
  });
  const { BrowserPickerDialog } = harness.mod;
  const props = {
    locale: 'zh',
    busy: false,
    onClose: () => {},
    onSaved: () => {},
    onLink: async () => { throw new Error('受管浏览器启动失败'); },
  };
  harness.render(BrowserPickerDialog, props);
  await harness.flushEffects();
  let tree = harness.render(BrowserPickerDialog, props);
  const linkBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('用这个接入'))[0];
  linkBtn.props.onClick();
  await settle();
  tree = harness.render(BrowserPickerDialog, props);
  const text = collectText(tree);
  assert.ok(text.includes('受管浏览器启动失败'));
  assert.ok(!text.includes('已按所选浏览器接入'));
});

test('useProtection 在 act() 失败且 finally 触发 refresh() 时保留粘性操作错误', async (t) => {
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/useProtection.ts'), {
    '@/detection/protection': {
      protectionRequest: async (action) => {
        if (action === 'start') throw new Error('启动保护失败：UAC 拒绝');
        return { enabled: false, desiredEnabled: false, phase: 'idle', issues: [], history: [] };
      },
    },
    '@/detection/protection-connection.mjs': {
      watchProtectionConnection: () => () => {},
    },
    '@/detection/page-visibility': {
      isAppWindowHidden: () => false,
      subscribeAppVisibility: () => () => {},
    },
  });
  const { useProtection } = harness.mod;
  let state = harness.render(useProtection, undefined);
  await harness.flushEffects();

  await assert.rejects(() => state.act('start'), /启动保护失败：UAC 拒绝/);
  // Give the finally-scheduled refresh() microtasks a chance to settle.
  await new Promise((r) => setTimeout(r, 20));
  state = harness.render(useProtection, undefined);
  assert.equal(state.error, '启动保护失败：UAC 拒绝', '普通轮询 refresh() 不得清空刚刚发生的 act() 失败提示');

  // If stop times out and later refresh observes idle, clear the stale stop error.
  let reportState = { enabled: true, desiredEnabled: true, phase: 'active', issues: [], history: [] };
  const stopHarness = mountWithMockReact(t, path.join(root, 'src/components/detector/useProtection.ts'), {
    '@/detection/protection': {
      protectionRequest: async (action) => {
        if (action === 'stop') throw new Error('关闭超时');
        return reportState;
      },
    },
    '@/detection/protection-connection.mjs': { watchProtectionConnection: () => () => {} },
    '@/detection/page-visibility': { isAppWindowHidden: () => false, subscribeAppVisibility: () => () => {} },
  });
  let stopState = stopHarness.mod.useProtection();
  await stopHarness.flushEffects();
  await assert.rejects(() => stopState.act('stop'), /关闭超时/);
  await new Promise((r) => setTimeout(r, 20));
  reportState = { enabled: false, desiredEnabled: false, phase: 'idle', issues: [], history: [] };
  await stopState.refresh();
  stopState = stopHarness.render(stopHarness.mod.useProtection, undefined);
  assert.equal(stopState.error, '');

  // Failed restart while backend remains active must preserve the restart error across refresh().
  const restartHarness = mountWithMockReact(t, path.join(root, 'src/components/detector/useProtection.ts'), {
    '@/detection/protection': {
      protectionRequest: async (action) => {
        if (action === 'restart') throw new Error('重启失败：端口被占用');
        return { enabled: true, desiredEnabled: true, phase: 'active', issues: [], history: [] };
      },
    },
    '@/detection/protection-connection.mjs': { watchProtectionConnection: () => () => {} },
    '@/detection/page-visibility': { isAppWindowHidden: () => false, subscribeAppVisibility: () => () => {} },
  });
  let restartState = restartHarness.render(restartHarness.mod.useProtection, undefined);
  await restartHarness.flushEffects();
  await assert.rejects(() => restartState.act('restart'), /重启失败：端口被占用/);
  await new Promise((r) => setTimeout(r, 20));
  restartState = restartHarness.render(restartHarness.mod.useProtection, undefined);
  assert.equal(restartState.error, '重启失败：端口被占用');
});

test('ProtectionWorkspace 在保护降级/熔断时诚实渲染告警角标并禁用 Claude 启动按钮', () => {
  const { ProtectionWorkspace } = require(path.join(root, 'src/components/detector/ProtectionWorkspace.tsx'));
  const { verificationScores } = require(path.join(root, 'src/detection/verification-score.ts'));
  const baseProps = {
    locale: 'zh',
    connected: true,
    busy: false,
    browser: [],
    claude: [],
    signals: [],
    scores: verificationScores([], []),
    baseline: null,
    geo: null,
    target: null,
    cards: null,
    filter: 'all',
    search: '',
    onFilter: () => {},
    onSearch: () => {},
    onToggle: () => {},
    onStop: () => {},
    onMonitor: () => {},
    onRefresh: () => {},
    onSelect: () => {},
    onEnableTun: async () => {},
    proxyAddress: null,
    onProxyAddress: () => {},
    onProxyChanged: () => {},
  };

  const degradedHtml = renderToStaticMarkup(React.createElement(ProtectionWorkspace, {
    ...baseProps,
    report: {
      phase: 'active',
      enabled: true,
      issues: [],
      history: [],
      tun: { state: 'missing' },
    },
  }));
  assert.match(degradedHtml, /class="netcore-pill" data-tone="danger">防护存在异常</);
  assert.match(degradedHtml, /保护已开启，但虚拟网卡未就绪/);
  const launchBtn = degradedHtml.match(/<button[^>]*aria-describedby="claude-launch-status"[^>]*>[^<]*<\/button>/)?.[0];
  assert.ok(launchBtn);
  assert.match(launchBtn, /\bdisabled\b/);

  const guardErrHtml = renderToStaticMarkup(React.createElement(ProtectionWorkspace, {
    ...baseProps,
    report: {
      phase: 'active',
      enabled: true,
      issues: [],
      history: [],
      tun: { state: 'ready', guardError: 'WFP bind failed' },
    },
  }));
  assert.match(guardErrHtml, /class="netcore-pill" data-tone="danger">防护存在异常</);
  const guardLaunchBtn = guardErrHtml.match(/<button[^>]*aria-describedby="claude-launch-status"[^>]*>[^<]*<\/button>/)?.[0];
  assert.ok(guardLaunchBtn);
  assert.match(guardLaunchBtn, /\bdisabled\b/);

  const tzMismatchHtml = renderToStaticMarkup(React.createElement(ProtectionWorkspace, {
    ...baseProps,
    report: {
      phase: 'active',
      enabled: true,
      issues: [],
      history: [],
      systemTimezone: 'China Standard Time',
      target: { timezone: 'America/Los_Angeles' },
    },
  }));
  assert.match(tzMismatchHtml, /class="netcore-pill" data-tone="danger">防护存在异常</);
  const tzLaunchBtn = tzMismatchHtml.match(/<button[^>]*aria-describedby="claude-launch-status"[^>]*>[^<]*<\/button>/)?.[0];
  assert.ok(tzLaunchBtn);
  assert.match(tzLaunchBtn, /\bdisabled\b/);
});

test('ClaudeDesktopLaunch 使用 tokenOnly 并在首次状态未轮询前按 macOS standard 模式走 open', async (t) => {
  const tokenUrls = [];
  const postPayloads = [];
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/ClaudeDesktopLaunch.tsx'), {
    '@/detection/local-helper': {
      helperUrl: 'http://127.0.0.1:3001',
      getRuntimeToken: () => undefined,
      helperRequest: async (reqPath) => {
        tokenUrls.push(reqPath);
        return { token: 'tok-only' };
      },
    },
    '@/detection/page-visibility': {
      isAppWindowHidden: () => true,
      subscribeAppVisibility: () => () => {},
    },
  });
  const nativeFetch = global.fetch;
  global.fetch = async (_url, init = {}) => {
    if ((init.method ?? 'GET') === 'GET') {
      return { ok: true, status: 200, json: async () => ({ version: 1, mode: 'standard', state: 'idle', error: null, gateway: null }) };
    }
    const parsed = JSON.parse(init.body);
    postPayloads.push(parsed);
    return { ok: true, status: 200, json: async () => ({ version: 1, mode: 'standard', state: 'opened', error: null, gateway: null }) };
  };
  t.after(() => { global.fetch = nativeFetch; });

  const { ClaudeDesktopLaunch } = harness.mod;
  const props = { locale: 'zh', connected: true, protectionEnabled: true };
  harness.render(ClaudeDesktopLaunch, props);
  await harness.flushEffects();
  const tree = harness.render(ClaudeDesktopLaunch, props);
  const btn = findAll(tree, (el) => el.type === 'button')[0];
  btn.props.onClick();
  await settle();

  assert.deepEqual(tokenUrls, ['/session?tokenOnly=1']);
  assert.deepEqual(postPayloads, [{ action: 'open' }]);
});

test('AutoMetadataScrubSettings 在断开/加载/失败/未运行状态下诚实呈现，不伪装成已开启监听', async (t) => {
  const { AutoMetadataScrubSettings } = require(path.join(root, 'src/components/detector/AutoMetadataScrubSettings.tsx'));
  const disconnectedHtml = renderToStaticMarkup(React.createElement(AutoMetadataScrubSettings, { locale: 'zh', connected: false }));
  assert.match(disconnectedHtml, /本机服务未连接/);
  assert.doesNotMatch(disconnectedHtml, /checked=""|监听中/);

  const settingsUpdates = [];
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/AutoMetadataScrubSettings.tsx'), {
    '@/detection/anti-ban': {
      metadataScrubStatusRequest: async () => ({
        gateway: null,
        clipboard: { supported: true, autoClipboard: true, keepIcc: false, active: false, scrubbedCount: 0, bytesRemoved: 0, lastScrubbedAt: null, lastRemoved: [], lastError: 'watcher crashed' },
      }),
      updateMetadataScrubSettingsRequest: async (patch) => {
        settingsUpdates.push(patch);
        return {
          clipboard: { supported: true, autoClipboard: Boolean(patch.autoClipboard), keepIcc: false, active: Boolean(patch.autoClipboard), scrubbedCount: 0, bytesRemoved: 0, lastScrubbedAt: null, lastRemoved: [], lastError: null },
        };
      },
    },
  });
  const { AutoMetadataScrubSettings: Hooked } = harness.mod;
  harness.render(Hooked, { locale: 'zh', connected: true });
  await harness.flushEffects();
  let tree = harness.render(Hooked, { locale: 'zh', connected: true });
  const text = collectText(tree);
  assert.ok(text.includes('网关状态未知'));
  assert.ok(text.includes('已开启但监听未运行'));
  assert.ok(text.includes('watcher crashed'));

  const retryBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('重试监听'))[0];
  assert.ok(retryBtn);
  retryBtn.props.onClick();
  await settle();
  assert.deepEqual(settingsUpdates, [{ autoClipboard: true }]);

  // Disconnecting must invalidate cached status so reconnecting renders loading before fresh fetch completes.
  harness.render(Hooked, { locale: 'zh', connected: false });
  tree = harness.render(Hooked, { locale: 'zh', connected: true });
  assert.ok(collectText(tree).includes('正在读取清洗状态'));
});

test('ExternalProxyPanel 在探活返回 unavailable 或抛出异常时清空 saveNotice', async (t) => {
  let probeReply = {
    state: 'unavailable',
    address: 'http://127.0.0.1:7890',
    source: 'custom',
    settings: { mode: 'custom', address: 'http://127.0.0.1:7890', hasAuth: false },
    exit: null,
    directExit: null,
    history: { windowHours: 24, samples: 0, changes: 0 },
  };
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/ExternalProxyPanel.tsx'), {
    '@/detection/external-proxy': {
      proxyRequest: async (payload) => {
        if (payload?.action === 'save') {
          return {
            state: 'ready',
            address: 'http://127.0.0.1:7890',
            source: 'custom',
            settings: { mode: 'custom', address: 'http://127.0.0.1:7890', hasAuth: false },
            exit: null,
            directExit: null,
            history: { windowHours: 24, samples: 0, changes: 0 },
          };
        }
        return probeReply;
      },
    },
    '@/detection/page-visibility': {
      isAppWindowHidden: () => true,
      subscribeAppVisibility: () => () => {},
    },
  });
  const { ExternalProxyPanel } = harness.mod;
  const props = { locale: 'zh', connected: true, busy: false, monitoring: false, onChanged: () => {}, onAddress: () => {} };

  let tree = harness.render(ExternalProxyPanel, props);
  const customBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('自定义代理地址'))[0];
  customBtn.props.onClick();
  tree = harness.render(ExternalProxyPanel, props);
  const input = findAll(tree, (el) => el.type === 'input')[0];
  input.props.onChange({ target: { value: 'http://127.0.0.1:7890' } });
  tree = harness.render(ExternalProxyPanel, props);
  const saveBtn = findAll(tree, (el) => el.type === 'button' && collectText(el).includes('保存并检测'))[0];

  saveBtn.props.onClick();
  await settle();
  tree = harness.render(ExternalProxyPanel, props);
  assert.ok(!collectText(tree).includes('代理设置已生效'));
  assert.ok(!collectText(tree).includes('代理设置已保存，正在检测出口'));

  probeReply = { ...probeReply, state: 'ready' };
  const harnessThrow = mountWithMockReact(t, path.join(root, 'src/components/detector/ExternalProxyPanel.tsx'), {
    '@/detection/external-proxy': {
      proxyRequest: async (payload) => {
        if (payload?.action === 'save') {
          return {
            state: 'ready',
            address: 'http://127.0.0.1:7890',
            source: 'custom',
            settings: { mode: 'custom', address: 'http://127.0.0.1:7890', hasAuth: false },
            exit: null,
            directExit: null,
            history: { windowHours: 24, samples: 0, changes: 0 },
          };
        }
        throw new Error('probe timeout');
      },
    },
    '@/detection/page-visibility': {
      isAppWindowHidden: () => true,
      subscribeAppVisibility: () => () => {},
    },
  });
  const { ExternalProxyPanel: PanelThrow } = harnessThrow.mod;
  let treeThrow = harnessThrow.render(PanelThrow, props);
  findAll(treeThrow, (el) => el.type === 'button' && collectText(el).includes('自定义代理地址'))[0].props.onClick();
  treeThrow = harnessThrow.render(PanelThrow, props);
  findAll(treeThrow, (el) => el.type === 'input')[0].props.onChange({ target: { value: 'http://127.0.0.1:7890' } });
  treeThrow = harnessThrow.render(PanelThrow, props);
  findAll(treeThrow, (el) => el.type === 'button' && collectText(el).includes('保存并检测'))[0].props.onClick();
  await settle();
  treeThrow = harnessThrow.render(PanelThrow, props);
  const textThrow = collectText(treeThrow);
  assert.ok(textThrow.includes('probe timeout'));
  assert.ok(!textThrow.includes('代理设置已保存，正在检测出口'));
});

test('GuardSitesSettings 在保存失败时不清空用户草稿输入', async (t) => {
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/GuardSitesSettings.tsx'), {
    '@/detection/guard-sites': {
      guardSitesRequest: async (patch) => {
        if (patch) throw new Error('无效域名：bad domain');
        return {
          presets: ['claude'],
          customDomains: [],
          lockOnExit: true,
          blockIpv6: true,
          blockStunDnsUdp: true,
          allowDesktopDebug: false,
          availablePresets: [],
        };
      },
    },
  });
  const { GuardSitesSettings } = harness.mod;
  const props = { locale: 'zh', connected: true, busy: false };
  harness.render(GuardSitesSettings, props);
  await harness.flushEffects();
  let tree = harness.render(GuardSitesSettings, props);
  const input = findAll(tree, (el) => el.type === 'input' && el.props['aria-label'] === '添加自定义保护域名')[0];
  input.props.onChange({ target: { value: 'bad.example.com' } });
  tree = harness.render(GuardSitesSettings, props);
  const addBtn = findAll(tree, (el) => el.type === 'button' && collectText(el) === '添加')[0];
  await addBtn.props.onClick();
  await new Promise((r) => setTimeout(r, 0));
  tree = harness.render(GuardSitesSettings, props);
  const inputAfter = findAll(tree, (el) => el.type === 'input' && el.props['aria-label'] === '添加自定义保护域名')[0];
  assert.equal(inputAfter.props.value, 'bad.example.com');
  assert.ok(collectText(tree).includes('无效域名：bad domain'));
});

function mockFetchWindow(t, fetchImpl, runtimeToken) {
  const prevFetch = globalThis.fetch;
  const prevWindowDesc = Object.getOwnPropertyDescriptor(globalThis, 'window');
  globalThis.fetch = fetchImpl;
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    writable: true,
    value: runtimeToken === undefined ? {} : { __CHECKCC_TOKEN__: runtimeToken },
  });
  t.after(() => {
    globalThis.fetch = prevFetch;
    if (prevWindowDesc) Object.defineProperty(globalThis, 'window', prevWindowDesc);
    else delete globalThis.window;
  });
}

test('PR3 回归: repairLocalGuardService 复用运行时令牌或降级拉取 /session 令牌', async (t) => {
  const { repairLocalGuardService } = require(path.join(root, 'src/detection/protection.ts'));
  const calls = [];
  mockFetchWindow(t, async (url, init) => {
    calls.push({ url, method: init?.method, headers: init?.headers || {} });
    if (url.endsWith('/session?tokenOnly=1')) {
      return new Response(JSON.stringify({ token: 'fallback-token-123' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({ ok: true, service: 'ready' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  });

  const res1 = await repairLocalGuardService();
  assert.deepEqual(res1, { ok: true, service: 'ready' });
  assert.equal(calls.length, 2);
  assert.match(calls[0].url, /\/session\?tokenOnly=1$/);
  assert.match(calls[1].url, /\/local-guard\/service$/);
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].headers['X-CheckCC-Token'], 'fallback-token-123');

  calls.length = 0;
  globalThis.window.__CHECKCC_TOKEN__ = 'injected-token-456';
  const res2 = await repairLocalGuardService();
  assert.deepEqual(res2, { ok: true, service: 'ready' });
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/local-guard\/service$/);
  assert.equal(calls[0].headers['X-CheckCC-Token'], 'injected-token-456');
});

test('PR3 回归: helperRequest 与 protectionRequest 在非 JSON 502 响应时返回 HTTP 状态而非 SyntaxError', async (t) => {
  const { helperRequest } = require(path.join(root, 'src/detection/local-helper.ts'));
  const { protectionRequest } = require(path.join(root, 'src/detection/protection.ts'));
  mockFetchWindow(t, async () => new Response('<html>502 Bad Gateway</html>', {
    status: 502,
    headers: { 'Content-Type': 'text/html' },
  }), 'tok-1');

  await assert.rejects(() => helperRequest('/protection'), (err) => {
    assert.equal(err.message, 'HTTP 502');
    assert.equal(err instanceof SyntaxError, false);
    return true;
  });
  await assert.rejects(() => protectionRequest('status'), (err) => {
    assert.equal(err.message, 'HTTP 502');
    assert.equal(err instanceof SyntaxError, false);
    return true;
  });
});

test('PR3 回归: anti-ban 请求优先复用注入令牌并在缺失时降级读取 /session', async (t) => {
  const { accountProfilesAction, updateExitPolicyRequest } = require(path.join(root, 'src/detection/anti-ban.ts'));
  const seenUrls = [];
  const seenTokens = [];
  mockFetchWindow(t, async (url, init) => {
    seenUrls.push(url);
    if (url.endsWith('/session?tokenOnly=1')) {
      return new Response(JSON.stringify({ token: 'fallback-anti-ban' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    seenTokens.push(init?.headers?.['X-CheckCC-Token']);
    return new Response(JSON.stringify({ mode: 'country', activeId: 'default', profiles: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }, 'injected-anti-ban');

  await updateExitPolicyRequest({ mode: 'country' });
  assert.equal(seenUrls.some((u) => u.includes('/session?tokenOnly=1')), false);
  assert.deepEqual(seenTokens, ['injected-anti-ban']);

  seenUrls.length = 0;
  seenTokens.length = 0;
  delete globalThis.window.__CHECKCC_TOKEN__;
  await accountProfilesAction({ action: 'verify-exit', id: 'default' });
  assert.equal(seenUrls.filter((u) => u.includes('/session?tokenOnly=1')).length, 1);
  assert.deepEqual(seenTokens, ['fallback-anti-ban']);
});

test('PR3 回归: evaluateWebrtcExitConsistency 规范化 IPv6 与双栈出口地址比较', () => {
  const { evaluateWebrtcExitConsistency } = require(path.join(root, 'src/detection/browser-scan.ts'));
  assert.equal(evaluateWebrtcExitConsistency(['2001:0DB8:0000:0000:0000:0000:0000:0001'], { ipv4: null, ipv6: '2001:db8::1', primary: null }), true);
  assert.equal(evaluateWebrtcExitConsistency(['203.0.113.5', '2001:db8::9'], { ipv4: '203.0.113.5', ipv6: '2001:0db8::9', primary: null }), true);
  assert.equal(evaluateWebrtcExitConsistency(['198.51.100.7'], { ipv4: '203.0.113.5', ipv6: null, primary: null }), false);
  assert.equal(evaluateWebrtcExitConsistency(['203.0.113.5'], null), null);
});

test('PR3 回归: useProtection 仅在初始状态读取 TimeoutError 标为断连，follow-up resume 超时保留已连接态', async (t) => {
  const prevWindow = globalThis.window;
  globalThis.window = globalThis.window || {};
  t.after(() => {
    globalThis.window = prevWindow;
  });

  // Scenario A: GET /protection succeeds, follow-up resume throws TimeoutError -> stays connected
  const followUpHarness = mountWithMockReact(t, path.join(root, 'src/components/detector/useProtection.ts'), {
    '@/detection/protection': {
      protectionRequest: async (action) => {
        if (action === 'resume') throw new DOMException('timeout', 'TimeoutError');
        return { enabled: false, desiredEnabled: true, phase: 'idle', issues: [], history: [], tun: { state: 'ready' } };
      },
    },
    '@/detection/protection-connection.mjs': { watchProtectionConnection: () => () => {} },
    '@/detection/page-visibility': { isAppWindowHidden: () => false, subscribeAppVisibility: () => () => {} },
  });
  let stateA = followUpHarness.render(followUpHarness.mod.useProtection, undefined);
  await followUpHarness.flushEffects();
  await settle();
  stateA = followUpHarness.render(followUpHarness.mod.useProtection, undefined);
  assert.equal(stateA.connected, true);
  assert.equal(stateA.error, 'timeout');

  // Scenario B: initial GET /protection throws TimeoutError -> marks disconnected
  const initialHarness = mountWithMockReact(t, path.join(root, 'src/components/detector/useProtection.ts'), {
    '@/detection/protection': {
      protectionRequest: async () => {
        throw new DOMException('timeout', 'TimeoutError');
      },
    },
    '@/detection/protection-connection.mjs': { watchProtectionConnection: () => () => {} },
    '@/detection/page-visibility': { isAppWindowHidden: () => false, subscribeAppVisibility: () => () => {} },
  });
  let stateB = initialHarness.render(initialHarness.mod.useProtection, undefined);
  await initialHarness.flushEffects();
  await settle();
  stateB = initialHarness.render(initialHarness.mod.useProtection, undefined);
  assert.equal(stateB.connected, false);
});

test('PR3 回归: ProtectionWorkspace 在熔断且本地防误连存在 guardError 时不宣称防误连已合闸或已拦截直连', async (t) => {
  const prevWindow = globalThis.window;
  globalThis.window = {
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    scrollTo() {},
    addEventListener() {},
    removeEventListener() {},
  };
  t.after(() => {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  });
  const harness = mountWithMockReact(t, path.join(root, 'src/components/detector/ProtectionWorkspace.tsx'), {
    '@/detection/anti-ban': {
      exitPolicyRequest: async () => ({ mode: 'country', anchor: { countryCode: 'US' }, circuitBreak: { active: true, reason: 'country drift' } }),
      confirmExitAnchorRequest: async () => ({ mode: 'country', anchor: { countryCode: 'US' }, circuitBreak: null }),
      accountProfilesRequest: async () => ({ activeId: 'default', profiles: [] }),
    },
    '@/detection/page-visibility': { isAppWindowHidden: () => true, subscribeAppVisibility: () => () => {} },
  });
  const { ProtectionWorkspace } = harness.mod;
  const { verificationScores } = require(path.join(root, 'src/detection/verification-score.ts'));
  const props = {
    locale: 'zh',
    connected: true,
    busy: false,
    browser: [],
    claude: [],
    signals: [],
    scores: verificationScores([], []),
    baseline: null,
    geo: null,
    target: null,
    cards: null,
    filter: 'all',
    search: '',
    onFilter: () => {},
    onSearch: () => {},
    onToggle: () => {},
    onStop: () => {},
    onMonitor: () => {},
    onRefresh: () => {},
    onSelect: () => {},
    onEnableTun: async () => {},
    proxyAddress: null,
    onProxyAddress: () => {},
    onProxyChanged: () => {},
    report: {
      phase: 'idle',
      enabled: false,
      target: null,
      issues: [],
      history: [],
      lastTestAt: null,
      nextTestAt: null,
      runId: null,
      score: null,
      alarm: false,
      monitoring: false,
      intervalMs: 60000,
      tun: { state: 'ready', guardError: 'WFP bind failed', guardPending: false },
    },
  };
  harness.render(ProtectionWorkspace, props);
  await harness.flushEffects();
  const tree = harness.render(ProtectionWorkspace, props);
  const rendered = collectText(tree);
  assert.ok(rendered.includes('本地拦截状态待确认') || rendered.includes('本地防误连状态待确认'));
  assert.equal(rendered.includes('防误连已合闸'), false);
  assert.equal(rendered.includes('防误连已自动合闸'), false);
  assert.equal(rendered.includes('已拦截直连'), false);
  assert.equal(rendered.includes('已合闸拦截'), false);
});
