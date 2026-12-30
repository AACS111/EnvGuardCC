/* eslint-disable @typescript-eslint/no-require-imports -- Load real TS/TSX modules in memory without extra test dependencies. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const ts = require('typescript');

const root = path.resolve(__dirname, '..');
const nativeResolve = Module._resolveFilename;
Module._resolveFilename = function (id, parent, ...rest) {
  return nativeResolve.call(
    this,
    id.startsWith('@/') ? path.join(root, 'src', id.slice(2)) : id,
    parent,
    ...rest,
  );
};
require.extensions['.ts'] = (mod, filename) => {
  const { outputText } = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
    fileName: filename,
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  });
  mod._compile(outputText, filename);
};
require.extensions['.tsx'] = (mod, filename) => {
  const { outputText } = ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
    fileName: filename,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  });
  mod._compile(outputText, filename);
};

// Pre-load React + jsx-runtime before any custom mocks.
const React = require('react');
require('react/jsx-runtime');
const { act, createElement, StrictMode } = React;
const { createRoot } = require('react-dom/client');
const { renderToStaticMarkup } = require('react-dom/server');

function createDomEnv() {
  class El extends EventTarget {
    constructor(tag, doc, type = 1) {
      super();
      this.tagName = tag.toUpperCase();
      this.nodeName = this.tagName;
      this.nodeType = type;
      this.style = {};
      this.ownerDocument = doc;
      this.childNodes = [];
      this.parentNode = null;
      this.attrs = {};
      this.nodeValue = '';
      this._text = '';
      this.open = false;
    }
    appendChild(child) {
      if (child.parentNode) child.parentNode.removeChild(child);
      this.childNodes.push(child);
      child.parentNode = this;
      return child;
    }
    insertBefore(child, before) {
      if (child.parentNode) child.parentNode.removeChild(child);
      const idx = before ? this.childNodes.indexOf(before) : -1;
      if (idx >= 0) this.childNodes.splice(idx, 0, child);
      else this.childNodes.push(child);
      child.parentNode = this;
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      child.parentNode = null;
      return child;
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    removeAttribute(k) { delete this.attrs[k]; }
    get firstChild() { return this.childNodes[0] || null; }
    get lastChild() { return this.childNodes.at(-1) || null; }
    get nextSibling() {
      const list = this.parentNode?.childNodes;
      return list ? list[list.indexOf(this) + 1] || null : null;
    }
    get options() {
      const collect = (node) => [node, ...node.childNodes.flatMap(collect)];
      return collect(this).filter((node) => node.tagName === 'OPTION');
    }
    get textContent() {
      return this.nodeType === 3 ? this.nodeValue : this._text + this.childNodes.map((n) => n.textContent).join('');
    }
    set textContent(value) {
      this.childNodes = [];
      this._text = String(value);
    }
    focus() { if (this.ownerDocument) this.ownerDocument.activeElement = this; }
    showModal() { this.open = true; }
    close() { this.open = false; }
    getBoundingClientRect() { return { left: 0, right: 500, top: 0, bottom: 500, width: 500, height: 500 }; }
    getContext() { return null; }
    get props() {
      const key = Object.keys(this).find((k) => k.startsWith('__reactProps'));
      return key ? this[key] : {};
    }
  }

  const prev = {
    IS_REACT_ACT_ENVIRONMENT: global.IS_REACT_ACT_ENVIRONMENT,
    HTMLElement: global.HTMLElement,
    Node: global.Node,
    document: global.document,
    window: global.window,
  };
  global.IS_REACT_ACT_ENVIRONMENT = true;
  global.HTMLElement = El;
  global.Node = El;
  const doc = new El('document', null, 9);
  doc.createElement = (tag) => new El(tag, doc);
  doc.createTextNode = (value) => Object.assign(new El('#text', doc, 3), { nodeValue: String(value) });
  doc.documentElement = doc.createElement('html');
  doc.body = doc.createElement('body');
  doc.activeElement = doc.body;
  const win = Object.assign(new EventTarget(), {
    document: doc,
    HTMLElement: El,
    HTMLIFrameElement: class extends El {},
    location: { protocol: 'https:' },
    screen: { width: 1366, height: 720, colorDepth: 24 },
    localStorage: {
      _map: new Map(),
      getItem(k) { return this._map.get(k) ?? null; },
      setItem(k, v) { this._map.set(k, String(v)); },
    },
    setInterval,
    clearInterval,
    matchMedia: () => Object.assign(new EventTarget(), { matches: false }),
  });
  doc.defaultView = win;
  global.document = doc;
  global.window = win;

  const scan = (el) => [el, ...el.childNodes.flatMap(scan)];
  async function mount(Component, initialProps) {
    const container = doc.createElement('div');
    const rootInstance = createRoot(container);
    let props = { ...initialProps };
    const render = async (patch = {}) => {
      props = { ...props, ...patch };
      await act(async () => {
        rootInstance.render(createElement(Component, props));
      });
    };
    await render();
    const all = (tag) => scan(container).filter((n) => n.tagName === tag.toUpperCase());
    const findBtn = (label) => {
      const btn = all('button').find((n) => n.textContent === label);
      assert.ok(btn, `Button "${label}" not found in "${container.textContent}"`);
      return btn;
    };
    const click = async (label) => {
      const btn = findBtn(label);
      assert.ok(!btn.props.disabled, `Button "${label}" unexpectedly disabled`);
      await act(async () => {
        await btn.props.onClick?.({});
      });
    };
    const unmount = async () => act(async () => { rootInstance.unmount(); });
    return { container, render, all, findBtn, click, unmount };
  }

  return {
    mount,
    restore() {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete global[k];
        else global[k] = v;
      }
    },
  };
}

function loadWithMocks(relPath, mocks = {}) {
  const filename = path.join(root, relPath);
  const source = fs.readFileSync(filename, 'utf8');
  const { outputText } = ts.transpileModule(source, {
    fileName: filename,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  });
  const mod = { exports: {} };
  const req = (id) => {
    if (Object.hasOwn(mocks, id)) return mocks[id];
    if (id.startsWith('./') || id.startsWith('../')) {
      const resolved = path.resolve(path.dirname(filename), id);
      return require(resolved);
    }
    return require(id);
  };
  new Function('exports', 'require', 'module', outputText)(mod.exports, req, mod);
  return mod.exports;
}

test('client-engine hardens isPublicIp, caps signalsScore at 100, and treats unavailable canvas fonts as unknown', () => {
  const { isPublicIp, signalsScore, collectBrowserSignals } = require(path.join(root, 'src/detection/client-engine.ts'));
  const { detectorLocaleText } = require(path.join(root, 'src/detection/locale.ts'));

  // Non-public IPv4 (Clash TUN, CGNAT, loopback, link-local, multicast, leading-zero, out-of-range)
  for (const addr of ['198.18.0.1', '198.19.255.254', '100.64.0.1', '100.127.255.254', '224.0.0.1', '255.255.255.255', '010.0.0.1', '256.1.1.1', '']) {
    assert.equal(isPublicIp(addr), false, `${addr} should not be public`);
  }
  assert.equal(isPublicIp('8.8.8.8'), true);
  assert.equal(isPublicIp('100.63.255.254'), true);

  // Non-public & malformed IPv6
  for (const addr of ['::', '::1', '::127.0.0.1', '::192.168.1.1', '::1::2', '::12345', '10.0.0.1::', '2606:4700:8.8.8.8::', '0:0:0:0:0:ffff:7f00:1', '64:ff9b::127.0.0.1', '2001:db8::1', 'fe80::1%eth0', 'fe90::1', 'febf::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:7f00:0001', '::ffff:198.18.0.1', 'not:an:ip']) {
    assert.equal(isPublicIp(addr), false, `${addr} should not be public`);
  }
  assert.equal(isPublicIp('2606:4700:4700::1111'), true);
  assert.equal(isPublicIp('::ffff:8.8.8.8'), true);
  assert.equal(isPublicIp('64:ff9b::8.8.8.8'), true);

  // Cap signalsScore at 100
  const highSignals = [
    { id: 'timezone', contribution: 26 },
    { id: 'country', contribution: 20 },
    { id: 'webrtcLeak', contribution: 19 },
    { id: 'chineseFonts', contribution: 16 },
    { id: 'multiSourceConsistency', contribution: 15 },
    { id: 'exitType', contribution: 13 },
  ];
  assert.equal(signalsScore(highSignals), 100);

  // Canvas unavailable -> chineseFonts & vendorFonts become unknown/unavailable instead of false pass
  const origDoc = global.document;
  global.document = { createElement: () => ({ getContext: () => null }) };
  try {
    const snap = {
      languages: ['en-US'],
      timezone: 'America/New_York',
      locale: 'en-US',
      userAgent: 'Mozilla/5.0 Chrome/130.0',
      platform: 'Linux',
      brands: 'Chromium',
      hardwareConcurrency: 8,
      deviceMemory: 8,
      screen: '1920x1080',
      colorDepth: 24,
      touchPoints: 0,
    };
    const res = collectBrowserSignals('auto', detectorLocaleText.zh, undefined, snap);
    const cf = res.signals.find((s) => s.id === 'chineseFonts');
    const vf = res.signals.find((s) => s.id === 'vendorFonts');
    assert.equal(cf.assessment, 'unknown');
    assert.equal(cf.observation, 'unavailable');
    assert.equal(vf.assessment, 'unknown');
    assert.equal(vf.observation, 'unavailable');
  } finally {
    if (origDoc === undefined) delete global.document;
    else global.document = origDoc;
  }
});

test('browser-scan, repair-options, scoring, gateway-check, single-signal, simulation-evidence & plugin fixes', async () => {
  const probes = require(path.join(root, 'src/detection/browser-probes.ts'));
  const { runBrowserScan } = require(path.join(root, 'src/detection/browser-scan.ts'));
  const { repairChoices } = require(path.join(root, 'src/detection/repair-options.ts'));
  const { evaluateAccess } = require(path.join(root, 'src/detection/scoring.ts'));
  const { buildGatewayCheck } = require(path.join(root, 'src/detection/gateway-check.ts'));
  const { mergePointCheckSignals } = require(path.join(root, 'src/detection/single-signal.ts'));
  const { simulationSignals } = require(path.join(root, 'src/detection/simulation-evidence.ts'));
  const { browserEnvironmentPlugin } = require(path.join(root, 'src/detection/plugins/browser-environment.ts'));
  const { detectorLocaleText } = require(path.join(root, 'src/detection/locale.ts'));
  const { detectionConfig } = require(path.join(root, 'src/detection/config/index.ts'));
  const { REGION_PROFILES } = require(path.join(root, 'src/regions/index.ts'));

  // 1. browser-scan IP-intel allowlist, ipCountryRisk clean pass, proxyCountry mismatch, exitType AS8075
  const origIp = probes.collectBrowserIpIntel;
  const origReach = probes.collectBrowserReachability;
  const origGeo = probes.probeGeolocation;
  const origWebrtc = probes.probeWebrtc;
  try {
    let ipCalls = 0;
    probes.collectBrowserIpIntel = async () => {
      ipCalls += 1;
      return {
        primary: { ip: '20.1.2.3', countryCode: 'US', countryName: '美国', regionName: 'Virginia', city: 'Ashburn', asn: 'AS8075', org: 'Microsoft Corporation' },
        sources: [{ source: 'a', countryCode: 'US' }, { source: 'b', countryCode: 'GB' }],
        okSources: ['a', 'b'],
        countries: ['US', 'GB'],
        ipv4: '20.1.2.3',
        ipv6: null,
        consistentCountry: false,
      };
    };
    probes.collectBrowserReachability = async () => null;
    probes.probeGeolocation = async () => ({ supported: false, permission: 'unknown', latitude: null, longitude: null, accuracy: null, error: null });
    probes.probeWebrtc = async () => ({ supported: false, candidates: 0, publicIps: [], hostCount: 0, srflxCount: 0, mdnsCount: 0, error: null });

    for (const id of ['proxyCountry', 'multiSourceConsistency', 'ipSourceCount', 'countrySet', 'ipCountryRisk', 'exitType']) {
      const prevCalls = ipCalls;
      const scan = await runBrowserScan('auto', 'zh', detectorLocaleText.zh, id);
      assert.equal(ipCalls, prevCalls + 1, `${id} should trigger IP intel`);
      assert.equal(scan.signals.length, 1);
    }

    const full = await runBrowserScan('auto', 'zh', detectorLocaleText.zh);
    const byId = Object.fromEntries(full.signals.map((s) => [s.id, s]));
    assert.equal(byId.ipCountryRisk.assessment, 'ok');
    assert.equal(byId.ipCountryRisk.value, '中低风险国家');
    assert.equal(byId.proxyCountry.assessment, 'warning');
    assert.equal(byId.exitType.assessment, 'warning');
    assert.match(byId.exitType.value, /机房网络/);

    // 3 agreeing US sources pass even if upstream consistentCountry is null; Akamai without ASN scores as datacenter
    probes.collectBrowserIpIntel = async () => ({
      primary: { ip: '45.79.1.1', countryCode: 'US', countryName: '美国', regionName: 'California', city: 'Fremont', asn: null, org: 'Akamai Technologies, Inc.' },
      sources: [{ source: 'a', countryCode: 'US' }, { source: 'b', countryCode: 'US' }, { source: 'c', countryCode: 'US' }],
      okSources: [{ source: 'a', countryCode: 'US' }, { source: 'b', countryCode: 'US' }, { source: 'c', countryCode: 'US' }],
      countries: ['US'],
      ipv4: '45.79.1.1',
      ipv6: null,
      consistentCountry: null,
    });
    const scanAgree = await runBrowserScan('auto', 'zh', detectorLocaleText.zh);
    const agreeById = Object.fromEntries(scanAgree.signals.map((s) => [s.id, s]));
    assert.equal(agreeById.proxyCountry.assessment, 'ok');
    assert.equal(agreeById.multiSourceConsistency.assessment, 'ok');
    assert.equal(agreeById.exitType.assessment, 'warning');
    assert.equal(agreeById.exitType.contribution, 13);

    // Numeric ASN 63949 also classifies as Akamai / Linode datacenter; 0 ok sources yields unknown ipSourceCount
    probes.collectBrowserIpIntel = async () => ({
      primary: { ip: '45.79.1.1', countryCode: 'US', countryName: '美国', regionName: null, city: null, asn: 63949, org: 'Some Generic Org' },
      sources: [{ source: 'a', error: 'ERR' }, { source: 'b', error: 'ERR' }, { source: 'c', error: 'ERR' }],
      okSources: [],
      countries: [],
      ipv4: null,
      ipv6: null,
      consistentCountry: null,
    });
    const scanZero = await runBrowserScan('auto', 'zh', detectorLocaleText.zh);
    const zeroById = Object.fromEntries(scanZero.signals.map((s) => [s.id, s]));
    assert.equal(zeroById.ipSourceCount.value, '0 / 3');
    assert.equal(zeroById.ipSourceCount.assessment, 'unknown');
    assert.equal(zeroById.exitType.assessment, 'warning');
    assert.equal(zeroById.exitType.contribution, 13);

    // Fastly, AWS, Aliyun without ASN still score as datacenter; IPv6 case-insensitive ASN lookup succeeds
    for (const orgName of ['Fastly, Inc.', 'AWS', 'Aliyun']) {
      probes.collectBrowserIpIntel = async () => ({
        primary: { ip: '1.2.3.4', countryCode: 'US', countryName: '美国', regionName: null, city: null, asn: null, org: orgName },
        sources: [{ source: 'a', countryCode: 'US' }],
        okSources: [{ source: 'a', countryCode: 'US' }],
        countries: ['US'],
        ipv4: '1.2.3.4',
        ipv6: null,
        consistentCountry: null,
      });
      const orgScan = await runBrowserScan('auto', 'zh', detectorLocaleText.zh);
      const exitSig = orgScan.signals.find((s) => s.id === 'exitType');
      assert.equal(exitSig.assessment, 'warning', `${orgName} should warn`);
      assert.equal(exitSig.contribution, 13, `${orgName} should score 13`);
    }

    probes.collectBrowserIpIntel = async () => ({
      primary: { ip: '2600:3c00::ab', countryCode: 'US', countryName: '美国', regionName: null, city: null, asn: null, org: 'Example Org' },
      sources: [{ source: 'a', ip: '2600:3c00::ab', countryCode: 'US' }, { source: 'b', ip: '2600:3c00:0:0:0:0:0:AB', countryCode: 'US', asn: 'AS63949' }],
      okSources: [{ source: 'a', ip: '2600:3c00::ab', countryCode: 'US' }, { source: 'b', ip: '2600:3c00:0:0:0:0:0:AB', countryCode: 'US', asn: 'AS63949' }],
      countries: ['US'],
      ipv4: null,
      ipv6: '2600:3c00::ab',
      consistentCountry: true,
    });
    const v6AsnScan = await runBrowserScan('auto', 'zh', detectorLocaleText.zh);
    const v6ExitSig = v6AsnScan.signals.find((s) => s.id === 'exitType');
    assert.equal(v6ExitSig.assessment, 'warning');
    assert.equal(v6ExitSig.contribution, 13);
  } finally {
    probes.collectBrowserIpIntel = origIp;
    probes.collectBrowserReachability = origReach;
    probes.probeGeolocation = origGeo;
    probes.probeWebrtc = origWebrtc;
  }

  // 2. repair-options: CN target scored non-zero, non-win32 keeps Asia/Hong_Kong, 家宽 matched
  const cnTarget = { countryCode: 'CN', countryName: '中国' };
  const countryOpts = repairChoices({ id: 'country', value: '中国', contribution: 20, assessment: 'warning' }, cnTarget);
  assert.ok(countryOpts.find((c) => c.match === 'target').contribution > 0);
  const hkOpts = repairChoices({ id: 'timezone', value: 'Asia/Hong_Kong', contribution: 16, assessment: 'warning' }, null, 'darwin');
  assert.equal(hkOpts.find((c) => c.value === 'Asia/Hong_Kong').current, true);
  const resChoice = repairChoices({ id: 'exitType', value: '疑似家宽', contribution: 0, assessment: 'ok' }).find((c) => /Residential/.test(c.value));
  assert.equal(resChoice.current, true);

  // 3. scoring includesLower does not false-match empty string or random substrings ("ha" / "an")
  const cnProfile = REGION_PROFILES.find((p) => p.code === 'cn');
  assert.ok(cnProfile);
  const weirdLocale = evaluateAccess({ region: 'cn', languages: ['ha', 'an', ''], locale: 'ha', source: 'browser' });
  const langSig = weirdLocale.signals.find((s) => s.id === 'language');
  const locSig = weirdLocale.signals.find((s) => s.id === 'locale');
  assert.equal(weirdLocale.score, 0);
  assert.equal(langSig?.contribution ?? 0, 0);
  assert.equal(locSig?.contribution ?? 0, 0);

  // 4. gateway-check maps apiReachability when enabled
  const origEnabled = detectionConfig.signals.apiReachability.enabled;
  detectionConfig.signals.apiReachability.enabled = true;
  try {
    const gw = buildGatewayCheck({
      version: 1,
      upstream: 'https://api.anthropic.com/',
      platform: 'win32',
      profileError: null,
      profile: null,
      transport: 'node-native-direct',
      proxyEnvironmentDetected: false,
      rewrites: 0,
      previewHeaders: {},
      lastRequest: null,
      lastFailure: null,
      probes: {
        claude: { status: 200, elapsedMs: 10 },
        anthropic: { status: 200, elapsedMs: 10 },
        api: { status: 401, elapsedMs: 25 },
      },
    }, 'zh');
    const apiSig = gw.signals.find((s) => s.id === 'apiReachability');
    assert.match(apiSig.value, /HTTP 401/);
  } finally {
    detectionConfig.signals.apiReachability.enabled = origEnabled;
  }

  // 5. single-signal merges testedSignals even when sample arg is omitted
  const prevCheck = {
    cloak: { updatedAt: 'c1' },
    report: { profile: { updatedAt: 'p1' } },
    signals: [{ id: 'country', value: '美国', assessment: 'ok', contribution: 0 }],
  };
  const nextCheck = {
    cloak: { updatedAt: 'c1' },
    report: { profile: { updatedAt: 'p1' }, testedSignals: ['country'] },
    signals: [{ id: 'country', value: '中国', assessment: 'error', contribution: 20 }],
  };
  const merged = mergePointCheckSignals(prevCheck, nextCheck);
  assert.equal(merged.find((s) => s.id === 'country').value, '中国');

  // 6. simulation-evidence executes overlay cleanly, skips failed signal & missing elapsedMs, preserves current error, and clears stale prior-config failure
  const live = { enabled: true, updatedAt: '2026-10-23T02:00:00Z', target: { language: 'en-US', locale: 'en', updatedAt: '2026-10-23T02:00:00Z' } };
  const nativeRows = [
    { id: 'claudeTrigger', label: 'Status', value: 'Upstream failure: ECONNRESET', assessment: 'error', contribution: 0, weight: 1, score: 0, source: 'gateway', testedAt: '2026-10-23T02:05:00Z' },
    { id: 'httpLanguage', label: 'HTTP Lang', value: 'en-US', assessment: 'unknown', contribution: 0, weight: 1, score: 0, source: 'gateway' },
    { id: 'requestHeaders', label: 'Headers', value: 'Awaiting', assessment: 'unknown', contribution: 0, weight: 1, score: 0, source: 'gateway' },
    { id: 'claudeLatency', label: 'Latency', value: 'Not measured', assessment: 'unknown', contribution: 0, weight: 1, score: 0, source: 'gateway' },
  ];
  const simJob = {
    version: 1,
    kind: 'local-simulation-only',
    state: 'failed',
    running: false,
    profileUpdatedAt: '2026-10-23T02:00:00Z',
    cloakUpdatedAt: '2026-10-23T02:00:00Z',
    target: live.target,
    signalResults: {
      language: { state: 'passed' },
      requestHeaders: { state: 'failed' },
    },
    messageProbe: {
      viaLiveGateway: true,
      status: 200,
      bodyUnchanged: true,
      headersIntegrity: true,
      sentLanguage: 'en-US',
      receivedLanguage: 'en-US',
      sentLocale: 'en',
      receivedLocale: 'en',
      receivedHeaders: { 'accept-language': 'en-US' },
    },
  };
  const mergedSim = simulationSignals(nativeRows, simJob, live, 'en');
  assert.equal(mergedSim.find((s) => s.id === 'httpLanguage').sampleKind, 'simulation');
  assert.equal(mergedSim.find((s) => s.id === 'httpLanguage').assessment, 'ok');
  assert.equal(mergedSim.find((s) => s.id === 'claudeTrigger').assessment, 'error');
  assert.equal(mergedSim.find((s) => s.id === 'requestHeaders').assessment, 'unknown');
  assert.equal(mergedSim.find((s) => s.id === 'claudeLatency').assessment, 'unknown');

  // Stale lastFailure before profile/cloak update does not block new simulation pass
  const staleGatewayReport = {
    version: 1,
    upstream: 'https://api.anthropic.com/',
    platform: 'win32',
    profileError: null,
    profile: { language: 'en-US', locale: 'en', timezone: 'America/New_York', updatedAt: '2026-10-23T02:00:00Z' },
    previewHeaders: { 'accept-language': 'en-US', 'x-checkcc-target-locale': 'en' },
    transport: 'node-native-direct',
    proxyEnvironmentDetected: false,
    rewrites: 0,
    lastRequest: null,
    lastFailure: { at: '2026-10-23T01:00:00Z', error: 'ECONNRESET' },
    cloak: live,
  };
  const clearedReportSignals = buildGatewayCheck(staleGatewayReport, 'en').signals;
  assert.equal(clearedReportSignals.find((s) => s.id === 'claudeTrigger').assessment, 'unknown');
  const staleRows = [
    { id: 'claudeTrigger', label: 'Status', value: 'Upstream failure: ECONNRESET', assessment: 'error', contribution: 0, weight: 1, score: 0, source: 'gateway', testedAt: '2026-10-23T01:00:00Z' },
    { id: 'httpLanguage', label: 'HTTP Lang', value: 'en-US', assessment: 'unknown', contribution: 0, weight: 1, score: 0, source: 'gateway' },
  ];
  const recoveredSim = simulationSignals(staleRows, { ...simJob, state: 'passed' }, live, 'en');
  assert.equal(recoveredSim.find((s) => s.id === 'claudeTrigger').sampleKind, 'simulation');
  assert.equal(recoveredSim.find((s) => s.id === 'claudeTrigger').assessment, 'ok');

  // Pre-cloak HTTP 200 followed by ECONNRESET then cloak toggle must not resurrect pre-toggle pass
  const preCloakReport = {
    ...staleGatewayReport,
    lastRequest: {
      profileUpdatedAt: '2026-10-23T02:00:00Z',
      startedAt: '2026-10-23T00:00:00Z',
      status: 200,
      elapsedMs: 25,
      headers: { 'accept-language': 'en-US', 'x-checkcc-target-locale': 'en' },
      originalHeaders: { 'accept-language': 'en-US' },
      tls: null,
    },
    lastFailure: { at: '2026-10-23T01:00:00Z', error: 'ECONNRESET' },
    cloak: live,
  };
  const postToggle = buildGatewayCheck(preCloakReport, 'en');
  assert.equal(postToggle.verifiedRequest, false);
  assert.equal(postToggle.signals.find((s) => s.id === 'claudeTrigger').assessment, 'unknown');

  // 7. SignalTable distinguishes Simulated pass from Native pass
  const { SignalTable } = require(path.join(root, 'src/components/detector/SignalTable.tsx'));
  const simSample = { id: 'claudeTrigger', label: 'Status', value: 'Simulated message received · HTTP 200', assessment: 'ok', contribution: 0, score: 0, weight: 1, cloaked: false, sampleKind: 'simulation', testedAt: '2026-01-01T00:00:00Z' };
  const tableHtml = renderToStaticMarkup(createElement(SignalTable, { signals: [simSample], browser: [], claude: [simSample], locale: 'en', onSelect: () => {} }));
  assert.match(tableHtml, /Simulated pass/);
  assert.doesNotMatch(tableHtml, /Native pass/);

  // 8. browser-environment plugin forwards context.browser
  const customBrowser = { languages: ['ko-KR'], timezone: 'Asia/Seoul', locale: 'ko-KR', userAgent: 'Mozilla/5.0 Chrome/130', platform: 'MacIntel', brands: 'Chromium', hardwareConcurrency: 8, deviceMemory: 8, screen: '1440x900', colorDepth: 24, touchPoints: 0 };
  const pluginResult = await browserEnvironmentPlugin.run({ region: 'auto', text: detectorLocaleText.en, config: detectionConfig, browser: customBrowser });
  assert.equal(pluginResult.find((s) => s.id === 'language').value, 'ko-KR');
});

test('exit-geo attaches catch handlers so failed fallback sources never trigger unhandledRejection', async () => {
  const { fetchExitGeo } = require(path.join(root, 'src/detection/exit-geo.ts'));
  const origFetch = global.fetch;
  let unhandled = false;
  const onUnhandled = () => { unhandled = true; };
  process.on('unhandledRejection', onUnhandled);
  global.fetch = async (url) => {
    if (String(url).includes('ipwho.is')) {
      return {
        ok: true,
        json: async () => ({ ip: '1.1.1.1', country_code: 'US', city: 'Los Angeles', region: 'California', timezone: { id: 'America/Los_Angeles' }, connection: { asn: 13335, org: 'Cloudflare' } }),
      };
    }
    throw new Error('fallback down');
  };
  try {
    const geo = await fetchExitGeo('en');
    assert.equal(geo.countryCode, 'US');
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(unhandled, false);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    global.fetch = origFetch;
  }
});

test('AccountProfilesDialog prevents list-refresh race target hijacking, clears stale verified exit, and rejects mismatched bound IP', async () => {
  const dom = createDomEnv();
  try {
    const p = (id, boundExitIp = null) => ({ id, name: `Profile ${id}`, builtin: false, claudeConfigDir: `/tmp/${id}`, clashGroup: null, clashNode: null, boundExitIp });
    const a = p('A');
    const b = p('B', '1.2.3.4');
    const before = { activeId: 'B', profiles: [b] };
    const afterCreate = { created: a, activeId: 'B', profiles: [b, a] };
    let resolveInit;
    const initPromise = new Promise((resolve) => { resolveInit = resolve; });
    const writes = [];
    let verifyIp = '5.6.7.8';

    const { AccountProfilesDialog } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => initPromise,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          writes.push(payload);
          if (payload.action === 'create') return afterCreate;
          if (payload.action === 'verify-exit') return { exit: { primary: { ip: verifyIp, countryCode: 'US' } } };
          return afterCreate;
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });

    const m = await dom.mount(AccountProfilesDialog, {
      locale: 'en',
      connected: true,
      mode: { kind: 'create' },
      initialState: before,
      onClose: () => {},
    });

    await act(async () => { m.all('input')[0].props.onChange({ target: { value: 'Profile A' } }); });
    await m.click('Add account');
    assert.equal(m.all('h2')[0].textContent, 'Profile A');
    await m.click('Delete');

    // Resolve stale initial list load containing only B — must be ignored!
    await act(async () => { resolveInit(before); });
    assert.equal(m.all('h2')[0].textContent, 'Profile A');

    // Switch dialog cleanly to profile B to test exit verification mismatch
    await m.click('Cancel');
    const mB = await dom.mount(AccountProfilesDialog, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'B' },
      initialState: { activeId: 'B', profiles: [b] },
      onClose: () => {},
    });
    await mB.click('Verify exit IP');
    assert.match(mB.container.textContent, /Exit IP mismatch: bound 1\.2\.3\.4, measured 5\.6\.7\.8/);
    assert.doesNotMatch(mB.container.textContent, /Verified exit:/);

    await mB.unmount();
    await m.unmount();

    // Regression: verify-exit before initial list resolves does NOT drop the initial fetch,
    // awaits the fresh boundExitIp ('8.8.8.8'), subsequent rename preserves '8.8.8.8', and IPv6 compare is case-insensitive
    let resolveFresh;
    const freshPromise = new Promise((resolve) => { resolveFresh = resolve; });
    const cachedProfile = p('C', '1.1.1.1');
    const serverProfile = p('C', '8.8.8.8');
    const cWrites = [];
    let cVerifyIp = '8.8.8.8';
    const { AccountProfilesDialog: AccountProfilesDialogRace } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => freshPromise,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          cWrites.push(payload);
          if (payload.action === 'verify-exit') return { exit: { primary: { ip: cVerifyIp, countryCode: 'US' } } };
          if (payload.action === 'update') {
            return {
              activeId: 'C',
              profiles: [{ ...serverProfile, name: payload.name, boundExitIp: payload.boundExitIp }],
            };
          }
          return { activeId: 'C', profiles: [serverProfile] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });

    const mC = await dom.mount(AccountProfilesDialogRace, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'C' },
      initialState: { activeId: 'C', profiles: [cachedProfile] },
      onClose: () => {},
    });

    // Click verify BEFORE freshPromise resolves, then resolve freshPromise while verify is active
    const verifyBtn = mC.findBtn('Verify exit IP');
    await act(async () => {
      const clickPromise = verifyBtn.props.onClick({});
      resolveFresh({ activeId: 'C', profiles: [serverProfile] });
      await clickPromise;
    });
    assert.match(mC.container.textContent, /Verified exit: 8\.8\.8\.8/);
    assert.doesNotMatch(mC.container.textContent, /Exit IP mismatch/);

    // Subsequent edit of name must submit '8.8.8.8', not stale '1.1.1.1'
    await mC.click('Edit');
    await act(async () => { mC.all('input')[0].props.onChange({ target: { value: 'Renamed C' } }); });
    await mC.click('Save');
    const updateWrite = cWrites.find((w) => w.action === 'update');
    assert.ok(updateWrite);
    assert.equal(updateWrite.boundExitIp, '8.8.8.8');
    await mC.unmount();

    // Equivalent compressed/expanded IPv6 bound exit verification passes
    const v6Profile = p('V6', '2600:3c00::ab');
    cVerifyIp = '2600:3c00:0:0:0:0:0:AB';
    const { AccountProfilesDialog: AccountProfilesDialogV6 } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: async () => ({ activeId: 'V6', profiles: [v6Profile] }),
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          if (payload.action === 'verify-exit') return { exit: { primary: { ip: cVerifyIp, countryCode: 'US' } } };
          return { activeId: 'V6', profiles: [v6Profile] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mV6 = await dom.mount(AccountProfilesDialogV6, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'V6' },
      initialState: { activeId: 'V6', profiles: [v6Profile] },
      onClose: () => {},
    });
    await mV6.click('Verify exit IP');
    assert.match(mV6.container.textContent, /Verified exit: 2600:3c00:0:0:0:0:0:AB/);
    assert.doesNotMatch(mV6.container.textContent, /Exit IP mismatch/);
    await mV6.unmount();

    // Regression: entering Edit BEFORE initial list resolves and renaming ONLY name preserves newer server clash node & boundExitIp
    let resolveEditRace;
    const editRacePromise = new Promise((resolve) => { resolveEditRace = resolve; });
    const cachedEdit = p('E', null);
    const freshEdit = { ...p('E', '8.8.8.8'), clashGroup: 'G', clashNode: 'N' };
    const editWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogEditRace } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => editRacePromise,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          editWrites.push(payload);
          return {
            activeId: 'E',
            profiles: [{ ...freshEdit, name: payload.name, clashGroup: payload.clashGroup, clashNode: payload.clashNode, boundExitIp: payload.boundExitIp }],
          };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mE = await dom.mount(AccountProfilesDialogEditRace, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'E' },
      initialState: { activeId: 'E', profiles: [cachedEdit] },
      onClose: () => {},
    });
    await mE.click('Edit');
    await act(async () => {
      resolveEditRace({ activeId: 'E', profiles: [freshEdit] });
    });
    await act(async () => { mE.all('input')[0].props.onChange({ target: { value: 'Only rename' } }); });
    await mE.click('Save');
    const eUpdate = editWrites.find((w) => w.action === 'update');
    assert.ok(eUpdate);
    assert.equal(eUpdate.name, 'Only rename');
    assert.equal(eUpdate.clashGroup, 'G');
    assert.equal(eUpdate.clashNode, 'N');
    assert.equal(eUpdate.boundExitIp, '8.8.8.8');
    await mE.unmount();

    // Regression: Save while initial load is in flight locks concurrent Save & Cancel, snapshots draft values, and refuses Save if initial load fails
    let resolveFailRace;
    let rejectFailRace;
    let raceMode = 'double-save';
    const failRaceFactory = () => new Promise((resolve, reject) => {
      resolveFailRace = resolve;
      rejectFailRace = reject;
    });
    const raceWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogLock } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: failRaceFactory,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          raceWrites.push(payload);
          return {
            activeId: 'F',
            profiles: [{ ...p('F', '8.8.8.8'), name: payload.name, clashGroup: payload.clashGroup, clashNode: payload.clashNode, boundExitIp: payload.boundExitIp }],
          };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });

    // Double-Save during initial load submits once, ignores second click, and preserves fresh server IP
    const mLock1 = await dom.mount(AccountProfilesDialogLock, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'F' },
      initialState: { activeId: 'F', profiles: [p('F', null)] },
      onClose: () => {},
    });
    await mLock1.click('Edit');
    await act(async () => { mLock1.all('input')[0].props.onChange({ target: { value: 'Safe Lock' } }); });
    const saveBtn1 = mLock1.findBtn('Save');
    await act(async () => {
      const p1 = saveBtn1.props.onClick({});
      const p2 = saveBtn1.props.onClick({});
      resolveFailRace({ activeId: 'F', profiles: [p('F', '8.8.8.8')] });
      await Promise.all([p1, p2]);
    });
    assert.equal(raceWrites.length, 1);
    assert.equal(raceWrites[0].boundExitIp, '8.8.8.8');
    await mLock1.unmount();

    // Failed initial load refuses Save so stale cache cannot overwrite server state
    raceWrites.length = 0;
    raceMode = 'fail-load';
    void raceMode;
    const mLock2 = await dom.mount(AccountProfilesDialogLock, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'F' },
      initialState: { activeId: 'F', profiles: [p('F', null)] },
      onClose: () => {},
    });
    await mLock2.click('Edit');
    await act(async () => { mLock2.all('input')[0].props.onChange({ target: { value: 'Should Reject' } }); });
    const saveBtn2 = mLock2.findBtn('Save');
    await act(async () => {
      const pSave = saveBtn2.props.onClick({});
      rejectFailRace(new Error('network down'));
      await pSave;
    });
    assert.equal(raceWrites.length, 0);
    assert.match(mLock2.container.textContent, /Failed to sync latest profile settings/);
    await mLock2.unmount();

    // Regression: disconnect/reconnect while saveEdit is awaiting initial load cancels Save cleanly instead of using stale stateRef
    raceWrites.length = 0;
    const mLock3 = await dom.mount(AccountProfilesDialogLock, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'F' },
      initialState: { activeId: 'F', profiles: [p('F', null)] },
      onClose: () => {},
    });
    await mLock3.click('Edit');
    await act(async () => { mLock3.all('input')[0].props.onChange({ target: { value: 'Cancel On Unmount' } }); });
    const saveBtn3 = mLock3.findBtn('Save');
    let pendingSavePromise;
    await act(async () => {
      pendingSavePromise = saveBtn3.props.onClick({});
    });
    await mLock3.render({ connected: false });
    await act(async () => {
      resolveFailRace({ activeId: 'F', profiles: [p('F', '8.8.8.8')] });
      await pendingSavePromise;
    });
    assert.equal(raceWrites.length, 0);
    await mLock3.unmount();

    // Regression: verifyProfileExit refuses stale cached bound IP after failed initial load,
    // and refuses deleted profile without falling back to render-captured profile
    const verifyFailWrites = [];
    let failInitial = true;
    const { AccountProfilesDialog: AccountProfilesDialogVerifyGuard } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: async () => {
          if (failInitial) throw new Error('initial list failed');
          return { activeId: 'B', profiles: [p('B', '8.8.8.8')] };
        },
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          verifyFailWrites.push(payload);
          return { exit: { primary: { ip: '8.8.8.8', countryCode: 'US' } } };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mVFail = await dom.mount(AccountProfilesDialogVerifyGuard, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'A' },
      initialState: { activeId: 'A', profiles: [p('A', '1.1.1.1')] },
      onClose: () => {},
    });
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
    await mVFail.click('Verify exit IP');
    assert.match(mVFail.container.textContent, /Failed to sync latest profile settings/);
    assert.doesNotMatch(mVFail.container.textContent, /Verified exit:/);
    assert.doesNotMatch(mVFail.container.textContent, /Exit IP mismatch/);
    await mVFail.unmount();

    // Deleted profile on server is rejected by verifyProfileExit cleanly
    failInitial = false;
    let resolveDeletedList;
    const deletedPromise = new Promise((resolve) => { resolveDeletedList = resolve; });
    const { AccountProfilesDialog: AccountProfilesDialogDeleted } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => deletedPromise,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async () => ({ exit: { primary: { ip: '8.8.8.8', countryCode: 'US' } } }),
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mDel = await dom.mount(AccountProfilesDialogDeleted, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'A' },
      initialState: { activeId: 'A', profiles: [p('A', '1.1.1.1'), p('B', '8.8.8.8')] },
      onClose: () => {},
    });
    const delVerifyBtn = mDel.findBtn('Verify exit IP');
    await act(async () => {
      const vp = delVerifyBtn.props.onClick({});
      resolveDeletedList({ activeId: 'B', profiles: [p('B', '8.8.8.8')] });
      await vp;
    });
    assert.match(mDel.container.textContent, /This profile no longer exists/);
    assert.doesNotMatch(mDel.container.textContent, /8\.8\.8\.8 \(US\)/);
    await mDel.unmount();

    // 1. StrictMode double-mount keeps Save and Verify working
    const strictWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogStrict } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: async () => ({ activeId: 'S', profiles: [p('S', '8.8.8.8')] }),
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          strictWrites.push(payload);
          if (payload.action === 'verify-exit') return { exit: { primary: { ip: '8.8.8.8', countryCode: 'US' } } };
          return { activeId: 'S', profiles: [{ ...p('S', '8.8.8.8'), name: payload.name }] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const StrictWrapper = (props) => createElement(StrictMode, null, createElement(AccountProfilesDialogStrict, props));
    const mStrict = await dom.mount(StrictWrapper, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'S' },
      initialState: { activeId: 'S', profiles: [p('S', '8.8.8.8')] },
      onClose: () => {},
    });
    await mStrict.click('Verify exit IP');
    assert.match(mStrict.container.textContent, /Verified exit: 8\.8\.8\.8/);
    await mStrict.click('Edit');
    await act(async () => { mStrict.all('input')[0].props.onChange({ target: { value: 'Strict Renamed' } }); });
    await mStrict.click('Save');
    assert.equal(strictWrites.filter((w) => w.action === 'update').length, 1);
    await mStrict.unmount();

    // 2. Disconnect during concurrent verify-exit + initial load drops stale verify response; Save stays disabled when disconnected
    let resolveConcList;
    let resolveConcVerify;
    const concListPromise = new Promise((resolve) => { resolveConcList = resolve; });
    const concVerifyPromise = new Promise((resolve) => { resolveConcVerify = resolve; });
    const concWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogConc } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => concListPromise,
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          concWrites.push(payload);
          if (payload.action === 'verify-exit') return concVerifyPromise;
          return { activeId: 'K', profiles: [p('K', '8.8.8.8')] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mConc = await dom.mount(AccountProfilesDialogConc, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'K' },
      initialState: { activeId: 'K', profiles: [p('K', '8.8.8.8')] },
      onClose: () => {},
    });
    const concVerifyBtn = mConc.findBtn('Verify exit IP');
    let vpConc;
    await act(async () => {
      vpConc = concVerifyBtn.props.onClick({});
    });
    await mConc.render({ connected: false });
    await act(async () => {
      resolveConcList({ activeId: 'K', profiles: [p('K', '1.1.1.1')] });
      resolveConcVerify({ exit: { primary: { ip: '8.8.8.8', countryCode: 'US' } } });
      await vpConc;
    });
    assert.doesNotMatch(mConc.container.textContent, /Verified exit:/);
    await mConc.unmount();

    // 3. Stale write response resolving after disconnect + reconnect does NOT invalidate the new connection's fresh list
    let listCall = 0;
    let resolveReconnList;
    const reconnListPromise = new Promise((resolve) => { resolveReconnList = resolve; });
    let resolveOldWrite;
    const oldWritePromise = new Promise((resolve) => { resolveOldWrite = resolve; });
    const reconnWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogReconn } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: () => {
          listCall += 1;
          return listCall === 1 ? Promise.resolve({ activeId: 'R', profiles: [p('R', '1.1.1.1')] }) : reconnListPromise;
        },
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          reconnWrites.push(payload);
          if (payload.action === 'update' && reconnWrites.length === 1) return oldWritePromise;
          return { activeId: 'R', profiles: [{ ...p('R', payload.boundExitIp ?? '8.8.8.8'), name: payload.name }] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mReconn = await dom.mount(AccountProfilesDialogReconn, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'R' },
      initialState: { activeId: 'R', profiles: [p('R', '1.1.1.1')] },
      onClose: () => {},
    });
    await mReconn.click('Edit');
    await act(async () => { mReconn.all('input')[0].props.onChange({ target: { value: 'OldConn Rename' } }); });
    const rSaveBtn = mReconn.findBtn('Save');
    let oldSavePromise;
    await act(async () => { oldSavePromise = rSaveBtn.props.onClick({}); });
    await mReconn.render({ connected: false });
    await mReconn.render({ connected: true });
    await act(async () => {
      resolveOldWrite({ activeId: 'R', profiles: [p('R', '1.1.1.1')] });
      await oldSavePromise;
    });
    await act(async () => {
      resolveReconnList({ activeId: 'R', profiles: [p('R', '8.8.8.8')] });
    });
    assert.match(mReconn.container.textContent, /8\.8\.8\.8/);
    await mReconn.click('Cancel');
    await mReconn.click('Edit');
    await act(async () => { mReconn.all('input')[0].props.onChange({ target: { value: 'NewConn Rename' } }); });
    await mReconn.click('Save');
    assert.equal(reconnWrites[reconnWrites.length - 1].boundExitIp, '8.8.8.8');
    await mReconn.unmount();

    // 4. Successful bind-current-exit clears initialLoadFailedRef so subsequent Save & Verify succeed
    const recWrites = [];
    const { AccountProfilesDialog: AccountProfilesDialogRecover } = loadWithMocks('src/components/detector/AccountProfilesDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/anti-ban': {
        accountProfilesRequest: async () => { throw new Error('temporary list error'); },
        clashProxiesRequest: async () => ({ available: true, controller: null, groups: [] }),
        accountProfilesAction: async (payload) => {
          recWrites.push(payload);
          if (payload.action === 'bind-current-exit') {
            return {
              activeId: 'G',
              profiles: [p('G', '8.8.8.8')],
              verifiedExit: { ip: '8.8.8.8', countryCode: 'US' },
            };
          }
          if (payload.action === 'verify-exit') return { exit: { primary: { ip: '8.8.8.8', countryCode: 'US' } } };
          return { activeId: 'G', profiles: [{ ...p('G', payload.boundExitIp), name: payload.name }] };
        },
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './LocalIdentityCard': { LocalIdentityCard: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const mRec = await dom.mount(AccountProfilesDialogRecover, {
      locale: 'en',
      connected: true,
      mode: { kind: 'profile', profileId: 'G' },
      initialState: { activeId: 'G', profiles: [p('G', null)] },
      onClose: () => {},
    });
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
    await mRec.click('Bind current exit IP');
    await mRec.click('Verify exit IP');
    assert.match(mRec.container.textContent, /Verified exit: 8\.8\.8\.8/);
    await mRec.click('Edit');
    await act(async () => { mRec.all('input')[0].props.onChange({ target: { value: 'Recovered G' } }); });
    await mRec.click('Save');
    const recUpdate = recWrites.find((w) => w.action === 'update');
    assert.ok(recUpdate);
    assert.equal(recUpdate.boundExitIp, '8.8.8.8');
    await mRec.unmount();
  } finally {
    dom.restore();
  }
});

test('RepairDialog refuses OS timezone mutation when protectionEnabled is false, preserves restore entry, and updates label', async () => {
  const dom = createDomEnv();
  try {
    const helperCalls = [];
    let rechecked = 0;
    const { RepairDialog } = loadWithMocks('src/components/detector/RepairDialog.tsx', {
      '@/detection/local-helper': {
        helperRequest: async (endpoint, token, body) => {
          helperCalls.push({ endpoint, token, body });
          if (endpoint === '/session') {
            return { token: 't', platform: 'win32', timezone: 'China Standard Time', canRestore: true, capabilities: { timezoneWrite: true } };
          }
          return { timezone: 'Korea Standard Time', canRestore: false };
        },
      },
      '@/detection/use-repair-target': { useRepairTarget: () => null, notifyRepairTargetChange: () => {} },
      '@/detection/repair-target': { saveRepairTarget: () => {} },
      '@/detection/environment-actions': { choiceRuntimePolicy: () => null },
      '@/detection/environment-runtime': { applyEnvironment: async () => ({ results: [] }) },
    });

    const sig = { id: 'timezone', label: 'Timezone', value: 'Asia/Shanghai', score: 1, weight: 26, contribution: 26, assessment: 'warning', source: 'browser' };
    const m = await dom.mount(RepairDialog, {
      signal: sig,
      browser: sig,
      signals: [sig],
      locale: 'en',
      loading: false,
      protectionEnabled: false,
      target: { countryCode: 'KR', countryName: 'South Korea', timezone: 'Asia/Seoul', windowsTimezone: 'Korea Standard Time', language: 'ko-KR', locale: 'ko-KR' },
      onClose: () => {},
      onRecheck: async () => { rechecked += 1; },
      onApplyGateway: async () => {},
    });
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
    await m.click('Retest');
    assert.equal(rechecked, 1);
    assert.equal(helperCalls.some((c) => c.endpoint === '/timezone'), false);
    await m.unmount();

    // Native claudeTrigger error delegates Retest to onRuntimeRecheck instead of failing single-signal simulation
    let singleCalls = 0;
    let runtimeCalls = 0;
    const triggerErrSig = { id: 'claudeTrigger', label: 'Status', value: 'Upstream failure: ECONNRESET', score: 0, weight: 0, contribution: 0, assessment: 'error', source: 'gateway', environment: 'claude' };
    const mTrigger = await dom.mount(RepairDialog, {
      signal: triggerErrSig,
      claude: triggerErrSig,
      signals: [triggerErrSig],
      locale: 'en',
      loading: false,
      protectionEnabled: true,
      onClose: () => {},
      onRecheck: async () => { singleCalls += 1; },
      onRuntimeRecheck: async () => { runtimeCalls += 1; },
      onApplyGateway: async () => {},
    });
    await mTrigger.click('Retest');
    assert.equal(runtimeCalls, 1);
    assert.equal(singleCalls, 0);
    await mTrigger.unmount();
  } finally {
    dom.restore();
  }
});

test('AppUpdateNotice preserves error code on failed recheck, ExitPolicySettings blocks reconnect overwrite, NegativeProbesPanel clears stale cards', async () => {
  const dom = createDomEnv();
  try {
    // 1. AppUpdateNotice preserves rate-limit error message when keeping previously available update
    let updateCall = 0;
    const { AppUpdateNotice } = loadWithMocks('src/components/detector/AppUpdateNotice.tsx', {
      '../../../package.json': { version: '0.3.6' },
      '@/detection/app-updates': {
        hasDesktopUpdater: () => false,
        readDesktopUpdateStatus: async () => null,
        startDesktopAppUpdate: async () => null,
        cancelDesktopAppUpdate: async () => ({ cancelled: false }),
        dismissDesktopUpdateOutcome: async () => ({ dismissed: true }),
        readAppUpdate: async () => {
          updateCall += 1;
          if (updateCall === 1) {
            return { currentVersion: '0.3.6', status: 'available', latestVersion: '0.4.0', platform: 'win32', arch: 'x64', releaseUrl: 'https://example.com', checkedAt: '2026-01-01T00:00:00Z' };
          }
          return { currentVersion: '0.3.6', status: 'error', error: 'rate-limit', platform: 'win32', arch: 'x64', checkedAt: '2026-01-01T00:01:00Z' };
        },
      },
      './RepairDialog': { isDialogBackdropEvent: () => false },
      './WorkspaceIcon': { WorkspaceIcon: () => null },
      './ReleaseNotes': { ReleaseNotes: ({ children }) => createElement('div', null, children) },
    });
    const u = await dom.mount(AppUpdateNotice, { locale: 'en', connected: true });
    await act(async () => { await new Promise((r) => setTimeout(r, 15)); });
    await u.click('UpdatesUpdate available');
    await act(async () => { await new Promise((r) => setTimeout(r, 15)); });
    assert.match(u.container.textContent, /GitHub is limiting requests/);
    await u.unmount();

    // 2. ExitPolicySettings blocks interaction while initial reconnect request is still loading
    let resolvePolicy;
    const { ExitPolicySettings } = loadWithMocks('src/components/detector/ExitPolicySettings.tsx', {
      '@/detection/anti-ban': {
        exitPolicyRequest: () => new Promise((r) => { resolvePolicy = r; }),
        updateExitPolicyRequest: async (patch) => ({ mode: patch.mode ?? 'any', autoCircuitBreak: true, closeBrowserOnBreak: false, anchor: null, circuitBreak: null }),
        confirmExitAnchorRequest: async () => ({ mode: 'city', autoCircuitBreak: true, closeBrowserOnBreak: false, anchor: null, circuitBreak: null }),
      },
    });
    const ep = await dom.mount(ExitPolicySettings, { locale: 'en', connected: true, busy: false });
    assert.match(ep.container.textContent, /Loading exit policy/);
    await act(async () => { resolvePolicy({ mode: 'any', autoCircuitBreak: true, closeBrowserOnBreak: false, anchor: null, circuitBreak: null }); });
    assert.match(ep.container.textContent, /Exit anchor mode/);
    await ep.unmount();

    // 3. NegativeProbesPanel clears previous green cards on failure
    let probeCall = 0;
    const { NegativeProbesPanel } = loadWithMocks('src/components/detector/NegativeProbesPanel.tsx', {
      '@/detection/anti-ban': {
        runNegativeProbesRequest: async () => {
          probeCall += 1;
          if (probeCall === 1) {
            return {
              checkedAt: '2026-01-01T00:00:00Z',
              probes: {
                ipv6DirectLeak: { status: 'blocked', detail: 'IPv6 blocked' },
                directDnsStunUdp: { status: 'blocked', detail: 'UDP blocked' },
                localProxyPortExposure: { status: 'blocked', detail: 'Loopback clean' },
              },
            };
          }
          throw new Error('probe service down');
        },
      },
    });
    const np = await dom.mount(NegativeProbesPanel, { locale: 'en', connected: true });
    await np.click('Run Negative Probes');
    assert.match(np.container.textContent, /Blocked \/ Clean/);
    await np.click('Run Negative Probes');
    assert.match(np.container.textContent, /probe service down/);
    assert.doesNotMatch(np.container.textContent, /Blocked \/ Clean/);
    await np.unmount();
  } finally {
    dom.restore();
  }
});

test('HealthReportDialog, ProtectionFlow, ClaudeSubscriptionDialog, and useSimulation fixes', async () => {
  const dom = createDomEnv();
  try {
    // 1. HealthReportDialog invalidates stale domainCheck on report refresh & distinguishes 0 samples/0 accounts
    const { HealthReportDialog } = loadWithMocks('src/components/detector/HealthReportDialog.tsx', {
      '@/detection/local-helper': { copyText: async () => true },
      '@/detection/session-monitor': {
        formatMonitorDuration: () => '0s',
        resetSessionMonitorHistory: async () => {},
        runRiskDomainCheck: async () => ({
          checkedAt: '2026-01-01T00:00:00Z',
          items: [{ domain: 'api.anthropic.com', status: 'tun_fakeip', detail: 'TUN ok' }],
        }),
      },
      './ClaudeAccountCheckSection': { ClaudeAccountCheckSection: () => null },
      './RepairDialog': { isDialogBackdropEvent: () => false },
    });
    const baseData = (generatedAt) => ({
      report: {
        generatedAt,
        verdict: 'clean',
        summary: 'ok',
        localFindings: [],
        passedChecks: [],
        interceptions: { counts: { total: 0, gatekeeper: 0, firewall_quic: 0, firewall_guard: 0, direct_bypass: 0 }, items: [] },
        externalFactorsNote: 'note',
        markdown: '# report',
      },
      snapshot: {
        durationMs: 0,
        exitChangeCount: 0,
        exitTrail: [],
        tunDropCount: 0,
        tunState: 'ready',
        quicBlockedPrograms: 1,
        claudeProcessCount: 0,
        claudeProcessPeak: 0,
        fingerprintAccountsSeen: 0,
      },
    });
    const hd = await dom.mount(HealthReportDialog, { locale: 'en', loading: false, error: '', data: baseData('t1'), onRefresh: () => {}, onClose: () => {} });
    assert.match(hd.container.textContent, /No samples/);
    assert.match(hd.container.textContent, /None detected/);
    await hd.click('Run check');
    assert.match(hd.container.textContent, /Checked/);
    await hd.render({ data: baseData('t2') });
    assert.doesNotMatch(hd.container.textContent, /Checked/);
    await hd.unmount();

    // 2. ProtectionFlow does not claim Synced when targetTimezone is null or timezoneMismatch is true
    const { ProtectionFlow } = require(path.join(root, 'src/components/detector/ProtectionFlow.tsx'));
    const noTzHtml = renderToStaticMarkup(createElement(ProtectionFlow, {
      locale: 'en', connected: true, protectionEnabled: true, starting: false, stopping: false,
      timezoneMismatch: false, hasError: false, exitLabel: null, exitCity: null, exitCountryCode: null,
      targetTimezone: null, systemTimezone: 'Asia/Shanghai', onOpenProxy: () => {}, onOpenTests: () => {}, onOpenCompare: () => {},
    }));
    assert.match(noTzHtml, /Target timezone unavailable/);
    assert.doesNotMatch(noTzHtml, /Synced/);
    const pfSrc = fs.readFileSync(path.join(root, 'src/components/detector/ProtectionFlow.tsx'), 'utf8');
    assert.doesNotMatch(pfSrc, /if \(s\.motion \|\| s\.dragging\) scheduleFrame\(\)/);

    // 3. ClaudeSubscriptionDialog drops stale locale responses
    const q = [];
    const { ClaudeSubscriptionDialog } = loadWithMocks('src/components/detector/ClaudeSubscriptionDialog.tsx', {
      './RepairDialog': { isDialogBackdropEvent: () => false },
      '@/detection/claude-subscriptions': {
        readClaudeSubscriptions: async (_force, zh) => {
          let resolve;
          const promise = new Promise((r) => { resolve = r; });
          q.push({ zh, resolve });
          return promise;
        },
        formatPlanLabel: (i) => i.name,
        formatSelectionClipboard: () => '',
        formatSubscriptionPrice: (i) => String(i.priceNumber),
        summarizeSubscriptionSelection: () => ({ selectedItems: [], totalText: '' }),
      },
    });
    const sub = await dom.mount(ClaudeSubscriptionDialog, { locale: 'en', onClose: () => {} });
    await act(async () => { await new Promise((r) => setTimeout(r, 15)); });
    await sub.render({ locale: 'zh-CN' });
    await act(async () => { await new Promise((r) => setTimeout(r, 15)); });
    assert.deepEqual(q.map((item) => item.zh), [false, true]);
    const mkSnap = (name, price) => ({ status: 'ok', items: [{ id: '1', name, priceNumber: price }], groups: [{ name: 'plan', items: [{ id: '1', name, priceNumber: price }] }] });
    await act(async () => { q[1].resolve(mkSnap('NewPlan', 22)); });
    assert.match(sub.container.textContent, /NewPlan/);
    await act(async () => { q[0].resolve(mkSnap('OldPlan', 11)); });
    assert.match(sub.container.textContent, /NewPlan/);
    assert.doesNotMatch(sub.container.textContent, /OldPlan/);
    await sub.unmount();

    // 4. useSimulation clears reading.current when run() starts
    const useSimSrc = fs.readFileSync(path.join(root, 'src/components/detector/useSimulation.ts'), 'utf8');
    assert.match(useSimSrc, /posting\.current = true;\s*reading\.current = null;/);
  } finally {
    dom.restore();
  }
});
