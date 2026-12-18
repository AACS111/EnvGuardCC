import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { lstat, mkdir, mkdtemp, open, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  DEFAULT_PROFILE_ID,
  createAccountProfile,
  resolveProfileProxy,
  validateProfileProxyUrl,
} from './account-profiles.mjs';
import { createClaudeLocaleSettings } from './claude-locale-settings.mjs';
import { createClaudeProxySettings } from './claude-proxy-settings.mjs';
import { EnvironmentRuntime } from './environment-runtime.mjs';
import { BrowserCloakController } from './browser-cloak.mjs';
import {
  confirmExitAnchor,
  evaluateAndBindExitPolicy,
  evaluateExitPolicy,
  readExitPolicy,
  recordExitCircuitBreak,
  updateExitPolicySettings,
} from './exit-policy-store.mjs';
import { createProtectionService } from './protection-service.mjs';
import { saveProxySettings } from './proxy-settings.mjs';

function makeLocalRepairRuntimeDeps(stateDir, exitRef) {
  const runtime = {
    clients: new Map([['web', {}]]),
    policy: {},
    enabled: false,
    load: async () => {},
    async apply(policy) { this.policy = policy; return { results: [{ state: 'verified' }] }; },
    async probeBrowserHeaders() { return { state: 'verified' }; },
    async restore() { this.policy = {}; return { results: [] }; },
    async close() { this.policy = {}; return { results: [] }; },
  };
  const browserCloak = new BrowserCloakController(runtime, { intervalMs: 1000000 });
  let gateway = { cloak: { enabled: false }, profile: null };
  browserCloak.gatewayState = async () => gateway;
  const calls = { engage: 0, release: 0, blockProxy: 0 };
  const localGuard = {
    isEnabled: () => true,
    engage: async () => { calls.engage += 1; },
    release: async () => { calls.release += 1; },
    blockProxy: async () => { calls.blockProxy += 1; },
  };
  const tun = {
    status: () => ({ state: 'ready' }),
    refresh: async () => ({ state: 'ready' }),
  };
  const session = createProtectionService({
    stateDir,
    runtime,
    browserCloak,
    localGuard,
    tun,
    platform: 'win32',
    detectExit: async () => exitRef.current,
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    gatewayRequest: async (urlPath, data) => {
      if (urlPath === '/__checkcc/cloak') gateway = { cloak: { enabled: data.enabled }, profile: data.target ?? null };
      return gateway;
    },
  });
  session.test = async () => ({ state: 'passed' });
  return { session, calls, runtime };
}

test('protection-service triggers circuitBreak on mainland_cn (including conflict), blocks start/resume and hydrates recover(), and fails closed on anchor persistence error', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-prot-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const exitRef = { current: { primary: { ip: '1.2.4.8', countryCode: 'CN', timezone: 'Asia/Shanghai' } } };
  const { session, calls } = makeLocalRepairRuntimeDeps(dir, exitRef);
  t.after(() => session.stop());

  // 1. mainland_cn must trigger circuit break BEFORE assertClaudeSupportedExit
  await assert.rejects(() => session.start('http://localhost:3000'), /Claude 不支持的地区：CN/);
  assert.ok(calls.engage >= 1);
  assert.ok(calls.blockProxy >= 1);
  assert.equal(calls.release, 0);
  assert.equal(session.isCircuitBreakActive(), true);
  assert.equal((await readExitPolicy(dir)).circuitBreak?.active, true);

  // 1b. P1-1: switching back to compliant US exit cannot start OR resume while circuitBreak is active
  exitRef.current = { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } };
  await assert.rejects(() => session.start('http://localhost:3000'), /硬熔断/);
  await session.startupPreference(true);
  await assert.rejects(() => session.resume('http://localhost:3000'), /硬熔断/);
  await session.startupPreference(false);
  assert.equal(calls.release, 0);

  // 1b-2. P1-1: active session that hit CN retains circuitBreak and refuses to re-release on resume
  const activeDir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-resume-'));
  t.after(() => rm(activeDir, { recursive: true, force: true }));
  const activeExit = { current: { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } } };
  const activeRun = makeLocalRepairRuntimeDeps(activeDir, activeExit);
  t.after(() => activeRun.session.stop());
  await activeRun.session.start('http://localhost:3000');
  assert.equal(activeRun.calls.release, 1);
  activeExit.current = { primary: { ip: '1.2.4.8', countryCode: 'CN', timezone: 'Asia/Shanghai' } };
  const tripped = await activeRun.session.resume('http://localhost:3000');
  assert.match(tripped.testError || '', /Claude 不支持的地区：CN/);
  assert.equal(activeRun.session.isCircuitBreakActive(), true);
  activeExit.current = { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } };
  const blockedResume = await activeRun.session.resume('http://localhost:3000');
  assert.match(blockedResume.testError || '', /硬熔断/);
  assert.equal(activeRun.calls.release, 1);

  // 1c. P1-1: fresh instance calling recover() hydrates persisted circuitBreakActive
  const restarted = makeLocalRepairRuntimeDeps(dir, exitRef);
  t.after(() => restarted.session.stop());
  await restarted.session.recover();
  assert.equal(restarted.session.isCircuitBreakActive(), true);
  await assert.rejects(() => restarted.session.start('http://localhost:3000'), /硬熔断/);

  // 2. If exit-policy.json was corrupted / unpersisted, { circuitBreak: {} } CANNOT clear unpersistedCircuitBreak; explicit clearAnchor:true can
  await writeFile(path.join(dir, 'exit-policy.json'), '{invalid-json', 'utf8');
  await assert.rejects(() => session.triggerExitCircuitBreak({ violation: 'drift', reason: 'corrupt test' }));
  assert.equal(session.isCircuitBreakActive(), true);
  await updateExitPolicySettings(dir, { mode: 'country', clearAnchor: true });
  await session.updateExitPolicy({ circuitBreak: {} });
  assert.equal(session.isCircuitBreakActive(), true);
  await assert.rejects(() => session.start('http://localhost:3000'), /硬熔断/);
  await session.updateExitPolicy({ mode: 'country', clearAnchor: true });
  assert.equal(session.isCircuitBreakActive(), false);

  // 2b. P1-02: US-anchored session drifting to unsupported RU triggers circuit break cleanly
  exitRef.current = { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } };
  await session.start('http://localhost:3000');
  exitRef.current = { primary: { ip: '87.250.250.242', countryCode: 'RU', timezone: 'Europe/Moscow' } };
  const ruReport = await session.resume('http://localhost:3000');
  assert.match(ruReport.testError || '', /Claude 不支持的地区：RU/);
  assert.equal(session.isCircuitBreakActive(), true);
  await session.confirmExitAnchor({ ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles' });
  assert.equal(session.isCircuitBreakActive(), false);
  await session.stop();

  // 2c. P2-1: consistentCountry === false with CN primary still triggers circuit break
  exitRef.current = { consistentCountry: false, primary: { ip: '1.2.4.8', countryCode: 'CN', timezone: 'Asia/Shanghai' } };
  await assert.rejects(() => session.start('http://localhost:3000'), /Claude 不支持的地区：CN/);
  assert.equal(session.isCircuitBreakActive(), true);
  await session.confirmExitAnchor({ ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles' });
  assert.equal(session.isCircuitBreakActive(), false);

  // 3. ensureExitAnchorBound / evaluateAndBindExitPolicy failure must fail closed and keep guard/breaker locked
  await updateExitPolicySettings(dir, { mode: 'country', clearAnchor: true });
  exitRef.current = { primary: { ip: '203.0.113.50', countryCode: 'US', timezone: 'America/Los_Angeles' } };
  if (process.platform === 'win32') {
    const lockHandle = await open(path.join(dir, 'exit-policy.json'), 'r');
    try {
      await assert.rejects(() => session.start('http://localhost:3000'));
      assert.equal(session.report().enabled, false);
      assert.equal(session.isCircuitBreakActive(), true);
    } finally {
      await lockHandle.close();
    }
  }
});

test('exit-policy and exit-policy-store enforce region/city completeness and reject CN/unsupported confirmExitAnchor', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-policy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Unknown country codes (e.g. 'USA') must be rejected cleanly rather than treated as supported
  const unknownCode = evaluateExitPolicy(
    { mode: 'any', anchor: null },
    { ip: '203.0.113.1', countryCode: 'USA' },
  );
  assert.equal(unknownCode.allowed, false);
  assert.equal(unknownCode.violation, 'unsupported_region');

  // Missing region in region mode refuses release
  const missingRegion = evaluateExitPolicy(
    { mode: 'region', anchor: null },
    { ip: '203.0.113.1', countryCode: 'US', region: null },
  );
  assert.equal(missingRegion.allowed, false);
  assert.equal(missingRegion.violation, 'missing_region');

  // Missing city in city mode refuses release
  const missingCity = evaluateExitPolicy(
    { mode: 'city', anchor: null },
    { ip: '203.0.113.1', countryCode: 'JP', city: null },
  );
  assert.equal(missingCity.allowed, false);
  assert.equal(missingCity.violation, 'missing_city');

  // Stored anchor without region in region mode or missing countryCode in non-any mode is rejected
  await writeFile(path.join(dir, 'exit-policy.json'), JSON.stringify({
    mode: 'region',
    anchor: { ip: '203.0.113.1', countryCode: 'US', region: null },
  }), 'utf8');
  await assert.rejects(() => readExitPolicy(dir), /exit-policy|损坏|失败/);
  await writeFile(path.join(dir, 'exit-policy.json'), JSON.stringify({
    mode: 'country',
    anchor: { ip: '203.0.113.1' },
  }), 'utf8');
  await assert.rejects(() => readExitPolicy(dir), /exit-policy|损坏|失败/);

  // Atomic evaluateAndBindExitPolicy binds atomically and enforces active circuitBreak
  await updateExitPolicySettings(dir, { mode: 'country', clearAnchor: true });
  const atomicBound = await evaluateAndBindExitPolicy(dir, { ip: '203.0.113.1', countryCode: 'US' });
  assert.equal(atomicBound.allowed, true);
  assert.equal(atomicBound.anchor?.countryCode, 'US');
  const driftAfterBind = await evaluateAndBindExitPolicy(dir, { ip: '203.0.113.99', countryCode: 'JP' });
  assert.equal(driftAfterBind.allowed, false);
  assert.equal(driftAfterBind.violation, 'country_drift');

  await confirmExitAnchor(dir, { ip: '203.0.113.1', countryCode: 'US' });
  await assert.rejects(() => updateExitPolicySettings(dir, { mode: 'region' }), /缺少州\/省/);
  await assert.rejects(() => updateExitPolicySettings(dir, { mode: 'city' }), /缺少城市/);

  // confirmExitAnchor must refuse CN or unsupported country and NOT clear existing circuitBreak
  await recordExitCircuitBreak(dir, { violation: 'country_drift', reason: 'drifted' });
  const blockedEval = await evaluateAndBindExitPolicy(dir, { ip: '203.0.113.1', countryCode: 'US' });
  assert.equal(blockedEval.allowed, false);
  assert.equal(blockedEval.violation, 'circuit_break_active');
  await assert.rejects(() => confirmExitAnchor(dir, { ip: '1.2.4.8', countryCode: 'CN' }), /中国大陆|CN/);
  assert.equal((await readExitPolicy(dir)).circuitBreak?.active, true);
  await assert.rejects(() => confirmExitAnchor(dir, { ip: '87.250.250.242', countryCode: 'RU' }), /不在 Claude 支持范围内/);
  assert.equal((await readExitPolicy(dir)).circuitBreak?.active, true);
});

test('account-profiles normalizes socks5h to socks5 and EnvironmentRuntime isolates multiple OAuth account slots safely', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-oauth-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  assert.equal(validateProfileProxyUrl('socks5h://127.0.0.1:7891'), 'socks5://127.0.0.1:7891');
  const created = await createAccountProfile(dir, { name: 'Socks5h Test', proxyUrl: 'socks5h://127.0.0.1:7891' });
  const profile = created.profiles.find((p) => p.name === 'Socks5h Test');
  assert.equal(profile.proxyUrl, 'socks5://127.0.0.1:7891');
  assert.equal(resolveProfileProxy({ proxyUrl: 'socks5h://127.0.0.1:7892' }, null).url.href, 'socks5://127.0.0.1:7892');

  // Verify EnvironmentRuntime isolates multi-account OAuth launches and injects stopProcess cleanly (no real taskkill)
  const stoppedPids = [];
  const rt = new EnvironmentRuntime({
    stateDir: dir,
    networkProxy: null,
    allowDesktopDebug: false,
    stopProcess: async (child) => {
      if (child?.pid) stoppedPids.push(child.pid);
      if (child && child.exitCode === null) {
        child.exitCode = 0;
        child.emit('exit', 0);
      }
    },
  });
  const mainChild = Object.assign(new EventEmitter(), {
    pid: 991001,
    exitCode: null,
    signalCode: null,
    kill() { this.exitCode = 0; this.emit('exit', 0); return true; },
  });
  const mainInst = {
    kind: 'web',
    profileDir: path.join(dir, 'protected-web'),
    networkKey: null,
    child: mainChild,
    client: { closed: false, send: async () => {}, disconnect() {} },
    proxyRelay: null,
    sessions: new Map(),
    tasks: new Set(),
  };
  rt.clients.set('web', mainInst);
  rt.managedBrowser = async () => ({ id: 'edge', path: process.execPath });
  let nextPid = 992001;
  rt.spawnProcess = () => {
    const child = Object.assign(new EventEmitter(), {
      pid: nextPid++,
      exitCode: null,
      signalCode: null,
      kill() { this.exitCode = 0; this.emit('exit', 0); return true; },
      unref() {},
      stdio: [null, null, null, Object.assign(new EventEmitter(), { write() {}, end() {} }), Object.assign(new EventEmitter(), { setEncoding() {} })],
    });
    child.stdio[3].write = (raw) => {
      const msg = JSON.parse(raw.slice(0, -1));
      if (msg.method === 'Target.setAutoAttach') {
        queueMicrotask(() => {
          child.stdio[4].emit('data', JSON.stringify({ id: msg.id, result: {} }) + '\0');
        });
      } else if (msg.method === 'Target.createTarget') {
        queueMicrotask(() => {
          child.stdio[4].emit('data', JSON.stringify({
            method: 'Target.attachedToTarget',
            params: { sessionId: 's1', targetInfo: { type: 'page', targetId: 't1' } },
          }) + '\0');
          child.stdio[4].emit('data', JSON.stringify({ id: msg.id, result: { targetId: 't1' } }) + '\0');
        });
      } else {
        queueMicrotask(() => {
          child.stdio[4].emit('data', JSON.stringify({ id: msg.id, result: { identifier: '1', result: { value: {} } } }) + '\0');
        });
      }
    };
    return child;
  };
  rt.headless = true;

  const oauthA = await rt.launch('web', 'http://localhost:3000', {
    incognito: true,
    profileDir: path.join(dir, 'oauth-incognito', DEFAULT_PROFILE_ID),
  });
  const oauthB = await rt.launch('web', 'http://localhost:3000', {
    incognito: true,
    profileDir: path.join(dir, 'oauth-incognito', profile.id),
  });
  assert.equal(oauthA.kind, `web-oauth-${DEFAULT_PROFILE_ID}`);
  assert.equal(oauthB.kind, `web-oauth-${profile.id}`);
  assert.equal(rt.clients.get('web'), mainInst);
  assert.equal(rt.clients.get(oauthA.kind), oauthA);
  assert.equal(rt.clients.get(oauthB.kind), oauthB);
  const inspected = await rt.inspectCurrent();
  assert.equal(inspected.results.some((r) => r.target.startsWith('web-oauth')), false);
  // P1-09: apply() must not drop OAuth instance when OAuth uses a distinct profile proxy vs global null (TUN)
  oauthA.networkKey = 'socks5://127.0.0.1:7901';
  const applied = await rt.apply({ languages: ['ja-JP'], locale: 'ja-JP' }, 'http://localhost:3000', ['web', oauthA.kind]);
  assert.equal(rt.clients.has(oauthA.kind), true);
  assert.equal(applied.results.some((r) => r.target.startsWith('web-oauth')), false);
  // P1-08: inspectClaudeAccount rejects cached 'web' instance whose profileDir does not match requested profileDir
  mainInst.profileDir = path.join(dir, 'profiles', 'account-a', 'browser');
  await assert.rejects(
    () => rt.inspectClaudeAccount({ tunReady: true, profileDir: path.join(dir, 'profiles', 'account-b', 'browser') }),
    /其他账号配置目录/,
  );
  // P1-06: beforeSpawn hook prevents spawnProcess from running when aborted
  let spawnedAfterAbort = false;
  const origSpawn = rt.spawnProcess;
  rt.spawnProcess = (...args) => { spawnedAfterAbort = true; return origSpawn(...args); };
  await assert.rejects(
    () => rt.launch('web', 'http://localhost:3000', {
      incognito: true,
      profileDir: path.join(dir, 'oauth-incognito', 'aborted'),
      beforeSpawn: () => { throw new Error('aborted before spawn'); },
    }),
    /aborted before spawn/,
  );
  assert.equal(spawnedAfterAbort, false);
  rt.spawnProcess = origSpawn;

  const restored = await rt.restore({ persist: false });
  assert.equal(restored.results.some((r) => r.target.startsWith('web-oauth')), false);
  await rt.close();
  assert.equal(rt.clients.size, 0);
  assert.deepEqual(stoppedPids.sort((a, b) => a - b), [991001, 992001, 992002]);

  // P1-10: close() surfaces OAuth stop failure in results instead of swallowing silently
  const failRt = new EnvironmentRuntime({
    stateDir: dir,
    stopProcess: async () => { throw new Error('oauth close timeout'); },
  });
  failRt.clients.set('web-oauth-fail', {
    kind: 'web-oauth-fail',
    child: { pid: 993001, exitCode: null, signalCode: null },
    client: null,
    proxyRelay: null,
    sessions: new Map(),
    tasks: new Set(),
  });
  const failClose = await failRt.close();
  assert.equal(failClose.results.some((r) => r.target === 'web-oauth-fail' && r.state === 'failed' && r.detail.includes('oauth close timeout')), true);
});

test('claude-proxy-settings and claude-locale-settings share file lock cleanly and handle dangling/active symlinks', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-settings-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // 1. Dangling directory junction with NO backup: restore() succeeds cleanly, apply() still refuses
  const missingTarget = path.join(dir, 'missing-target');
  const danglingDir = path.join(dir, 'dangling-claude-dir');
  await symlink(missingTarget, danglingDir, 'junction');
  const proxyMgrDangling = createClaudeProxySettings({ stateDir: dir, configDir: danglingDir });
  const localeMgrDangling = createClaudeLocaleSettings({ stateDir: dir, configDir: danglingDir });
  await proxyMgrDangling.restore();
  await localeMgrDangling.restore();
  await assert.rejects(() => proxyMgrDangling.apply('http://127.0.0.1:7890'), /悬空符号链接/);
  await assert.rejects(() => localeMgrDangling.apply('en-US'), /悬空符号链接/);

  // 2. Active symlink (junction) target preservation + concurrent proxy/locale write serialization
  const realDir = path.join(dir, 'real-claude-dir');
  const aliasDir = path.join(dir, 'alias-claude-dir');
  await mkdir(realDir, { recursive: true });
  await symlink(realDir, aliasDir, 'junction');
  const sharedState = path.join(dir, 'state');
  const proxyMgr = createClaudeProxySettings({ stateDir: sharedState, configDir: aliasDir });
  const localeMgr = createClaudeLocaleSettings({ stateDir: sharedState, configDir: aliasDir });
  await Promise.all([
    proxyMgr.apply('http://127.0.0.1:7890'),
    localeMgr.apply('ja-JP'),
  ]);
  assert.equal((await lstat(aliasDir)).isSymbolicLink(), true);
  const realSettings = path.join(await realpath(aliasDir), 'settings.json');
  const combined = JSON.parse(await readFile(realSettings, 'utf8'));
  assert.equal(combined.env.HTTP_PROXY, 'http://127.0.0.1:7890');
  assert.equal(combined.env.LANG, 'ja_JP.UTF-8');
  await Promise.all([proxyMgr.restore(), localeMgr.restore()]);
  assert.equal((await lstat(aliasDir)).isSymbolicLink(), true);
});

test('local-repair routes block desktop/oauth/confirm-anchor during circuitBreak and serialize account switch', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-repair-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Configure unreachable loopback proxy so confirm-anchor fails fast cleanly without external network requests
  await saveProxySettings(dir, { mode: 'custom', address: 'http://127.0.0.1:1' });
  await recordExitCircuitBreak(dir, { violation: 'country_drift', reason: 'test circuit break' });
  const guardCalls = [];
  const prevStateEnv = process.env.CHECKCC_STATE_DIR;
  process.env.CHECKCC_STATE_DIR = dir;
  let startRepairHelper;
  try {
    ({ startRepairHelper } = await import(`./local-repair.mjs?pr2-route-test-${Date.now()}`));
  } finally {
    if (prevStateEnv === undefined) delete process.env.CHECKCC_STATE_DIR;
    else process.env.CHECKCC_STATE_DIR = prevStateEnv;
  }

  const helper = await startRepairHelper(0, {
    createGuard: () => ({
      isEnabled: () => true,
      getLockOnExit: () => true,
      getBlockIpv6: () => true,
      getBlockStunDnsUdp: () => true,
      inspect: async () => ({ enabled: true, state: 'active' }),
      engage: async () => { guardCalls.push('engage'); },
      release: async () => { guardCalls.push('release'); },
      syncQuicGuard: async () => { guardCalls.push('syncQuicGuard'); },
      setBlockIpv6: async () => {},
      setBlockStunDnsUdp: async () => {},
      blockProxy: async () => {},
      shutdown: async () => {},
    }),
    createTun: () => ({
      status: () => ({ state: 'ready' }),
      refresh: async () => ({ state: 'ready' }),
      stop: async () => {},
    }),
  });

  let token = null;
  t.after(async () => {
    if (token) {
      await fetch(`${helper.url}/shutdown`, {
        method: 'POST',
        headers: { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'X-CheckCC-Token': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ stopServer: true }),
      }).catch(() => {});
    }
    if (helper.server?.listening) {
      helper.server.closeAllConnections?.();
      await new Promise((resolve) => helper.server.close(resolve));
    }
  });

  const baseHeaders = { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'Content-Type': 'application/json' };
  const session = await (await fetch(`${helper.url}/session`, { headers: baseHeaders })).json();
  token = session.token;
  const authHeaders = { ...baseHeaders, 'X-CheckCC-Token': token };

  // Refresh protection's cached exit policy so circuitBreakActive === true
  const policyRes = await fetch(`${helper.url}/exit-policy`, { headers: authHeaders });
  assert.equal(policyRes.status, 200);
  assert.equal((await policyRes.json()).circuitBreak?.active, true);

  // P1-03: browser-cloak, environment (non-restore), account-check, and launch-oauth must refuse 409 while circuit break is active
  for (const [route, payload] of [
    ['/account-profiles', { action: 'launch-oauth', id: DEFAULT_PROFILE_ID }],
    ['/session-monitor/account-check', {}],
    ['/browser-cloak', { launch: true }],
    ['/environment', { policy: {} }],
  ]) {
    const res = await fetch(`${helper.url}${route}`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(payload),
    });
    assert.equal(res.status, 409, `${route} expected 409 during circuit break`);
    assert.match((await res.json()).error, /硬熔断/);
  }
  const restoreEnvRes = await fetch(`${helper.url}/environment/restore`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({}),
  });
  assert.equal(restoreEnvRes.status, 200);

  // Forged US body.exit must be ignored by confirm-anchor (always samples live exit via CHECKCC_PROXY; fails cleanly without clearing breaker)
  const prevProxyEnv = process.env.CHECKCC_PROXY;
  process.env.CHECKCC_PROXY = 'http://127.0.0.1:1';
  try {
    const confirmForgedRes = await fetch(`${helper.url}/exit-policy`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ action: 'confirm-anchor', exit: { ip: '203.0.113.10', countryCode: 'US' } }),
    });
    assert.equal(confirmForgedRes.status, 400);
    assert.equal((await readExitPolicy(dir)).circuitBreak?.active, true);
  } finally {
    if (prevProxyEnv === undefined) delete process.env.CHECKCC_PROXY;
    else process.env.CHECKCC_PROXY = prevProxyEnv;
  }

  // Account switch updates activeId and custom proxy cleanly
  const created = await (await fetch(`${helper.url}/account-profiles`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ action: 'create', name: 'Profile B', proxyUrl: 'socks5h://127.0.0.1:7901' }),
  })).json();
  const profileB = created.profiles.find((p) => p.name === 'Profile B');
  assert.equal(profileB.proxyUrl, 'socks5://127.0.0.1:7901');
  const switched = await (await fetch(`${helper.url}/account-profiles`, {
    method: 'POST',
    headers: authHeaders,
    body: JSON.stringify({ action: 'switch', id: profileB.id }),
  })).json();
  assert.equal(switched.activeId, profileB.id);

  // GET/POST browsers and POST guard-sites must never call syncQuicGuard while circuit break is active
  guardCalls.length = 0;
  await fetch(`${helper.url}/browsers`, { headers: authHeaders });
  await fetch(`${helper.url}/browsers`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ preferredId: 'edge' }) });
  await fetch(`${helper.url}/guard-sites`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ blockIpv6: false }) });
  assert.equal(guardCalls.includes('syncQuicGuard'), false);
});

test('P1-02/P1-04/P1-10: unsupported BY drift, corrupt policy CN runtime.close, and failed runtime.close reporting', async (t) => {
  // P1-02: BY drift on anchored policy triggers circuitBreak instead of throwing early in targetFromExit
  const byDir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-by-'));
  t.after(() => rm(byDir, { recursive: true, force: true }));
  const byExit = { current: { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } } };
  const byRun = makeLocalRepairRuntimeDeps(byDir, byExit);
  t.after(() => byRun.session.stop());
  let byCloses = 0;
  const origByClose = byRun.runtime.close.bind(byRun.runtime);
  byRun.runtime.close = async () => { byCloses++; return origByClose(); };
  await updateExitPolicySettings(byDir, { mode: 'country', clearAnchor: true, closeBrowserOnBreak: true });
  await byRun.session.start('http://localhost:3000');
  byExit.current = { primary: { ip: '178.124.0.10', countryCode: 'BY' } };
  const byDrift = await byRun.session.resume('http://localhost:3000');
  assert.match(byDrift.testError || '', /Claude 不支持的地区：BY/);
  assert.equal(byRun.session.isCircuitBreakActive(), true);
  assert.equal((await readExitPolicy(byDir)).circuitBreak?.active, true);
  assert.ok(byCloses >= 1);

  // P1-04: Corrupt exit-policy.json + CN exit still calls runtime.close()
  const corruptDir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-corrupt-cn-'));
  t.after(() => rm(corruptDir, { recursive: true, force: true }));
  const corruptExit = { current: { primary: { ip: '1.2.4.8', countryCode: 'CN', timezone: 'Asia/Shanghai' } } };
  const corruptRun = makeLocalRepairRuntimeDeps(corruptDir, corruptExit);
  t.after(() => corruptRun.session.stop());
  let corruptCloses = 0;
  const origCorruptClose = corruptRun.runtime.close.bind(corruptRun.runtime);
  corruptRun.runtime.close = async () => { corruptCloses++; return origCorruptClose(); };
  await writeFile(path.join(corruptDir, 'exit-policy.json'), '{corrupt-json', 'utf8');
  await assert.rejects(() => corruptRun.session.start('http://localhost:3000'));
  assert.ok(corruptCloses >= 1);
  assert.equal(corruptRun.session.isCircuitBreakActive(), true);

  // P1-10: Failed runtime.close() during triggerExitCircuitBreak is recorded in session.report().issues even after session.stop
  const issueDir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-close-issue-'));
  t.after(() => rm(issueDir, { recursive: true, force: true }));
  const issueExit = { current: { primary: { ip: '203.0.113.50', countryCode: 'US', region: 'California', city: 'Los Angeles', timezone: 'America/Los_Angeles' } } };
  const issueRun = makeLocalRepairRuntimeDeps(issueDir, issueExit);
  t.after(() => issueRun.session.stop());
  await issueRun.session.start('http://localhost:3000');
  issueRun.runtime.close = async () => ({
    results: [{ target: 'web', state: 'failed', detail: 'simulated browser kill timeout' }],
  });
  await issueRun.session.triggerExitCircuitBreak(
    { violation: 'country_drift', reason: 'close failure test' },
    { closeBrowser: true, stopSession: true },
  );
  const report = issueRun.session.report();
  assert.ok(report.issues.some((msg) => msg.includes('simulated browser kill timeout')));
});

test('P1-06: EnvironmentRuntime.close aborts in-flight launch and prevents zombie client registration', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-inflight-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const stoppedPids = [];
  let releaseSpawn;
  const spawnedReady = new Promise((resolve) => { releaseSpawn = resolve; });
  const rt = new EnvironmentRuntime({
    stateDir: dir,
    headless: false,
    networkProxy: null,
    browserPathProvider: async () => ({ id: 'chrome', path: 'C:\\Fake\\chrome.exe' }),
    spawnProcess: () => {
      const child = new EventEmitter();
      child.pid = 77701;
      child.exitCode = null;
      child.unref = () => {};
      setImmediate(releaseSpawn);
      return child;
    },
    stopProcess: async (child) => {
      stoppedPids.push(child?.pid);
      if (child) {
        child.exitCode = 0;
        child.emit('exit', 0, null);
      }
    },
  });

  const launchPromise = rt.launch('web', 'http://localhost:3000', { reuseExisting: false });
  const launchRejection = assert.rejects(launchPromise, /受控环境已关闭，启动已中止/);
  await spawnedReady;
  await rt.close();
  await launchRejection;
  assert.equal(stoppedPids.includes(77701), true);
  assert.equal(rt.clients.size, 0);
});

async function startMockCdpServer(onMethod) {
  const sockets = new Set();
  const sendWsText = (socket, jsonObj) => {
    const payload = Buffer.from(JSON.stringify(jsonObj), 'utf8');
    const header = payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, (payload.length >> 8) & 0xff, payload.length & 0xff]);
    socket.write(Buffer.concat([header, payload]));
  };
  let port = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/json/version') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/browser/mock-1` }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  server.on('upgrade', (req, socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        }
        const masked = (buf[1] & 0x80) !== 0;
        const need = offset + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        const mask = masked ? buf.subarray(offset, offset + 4) : null;
        const payload = Buffer.from(buf.subarray(offset + (masked ? 4 : 0), need));
        buf = buf.subarray(need);
        if (mask) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
        }
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (opcode === 0x1) {
          const msg = JSON.parse(payload.toString('utf8'));
          onMethod(msg, (reply) => sendWsText(socket, reply), socket);
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = server.address().port;
  return {
    port,
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

test('Round 4 hardening: canLaunch breaker gate, failing stopProcess reporting, and reuse WS close safety', async (t) => {
  // 1. canLaunch blocks initial & mid-flight launch before spawnProcess runs
  const dir1 = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-r4-gate-'));
  t.after(() => rm(dir1, { recursive: true, force: true }));
  let spawnCount = 0;
  let gateOpen = true;
  const gatedRt = new EnvironmentRuntime({
    stateDir: dir1,
    headless: false,
    networkProxy: null,
    canLaunch: () => gateOpen,
    browserPathProvider: async () => {
      gateOpen = false;
      return { id: 'chrome', path: 'C:\\Fake\\chrome.exe' };
    },
    spawnProcess: () => {
      spawnCount++;
      return new EventEmitter();
    },
  });
  await assert.rejects(() => gatedRt.launch('web', 'http://localhost:3000', { reuseExisting: false }), /硬熔断/);
  assert.equal(spawnCount, 0);

  // 2. stopProcess failure during in-flight close() surfaces in restored.results instead of silently disappearing
  const dir2 = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-r4-stoperr-'));
  t.after(() => rm(dir2, { recursive: true, force: true }));
  let releaseSpawn2;
  const spawned2 = new Promise((resolve) => { releaseSpawn2 = resolve; });
  const stopFailRt = new EnvironmentRuntime({
    stateDir: dir2,
    headless: false,
    networkProxy: null,
    browserPathProvider: async () => ({ id: 'chrome', path: 'C:\\Fake\\chrome.exe' }),
    spawnProcess: () => {
      const child = new EventEmitter();
      child.pid = 77702;
      child.exitCode = null;
      child.unref = () => {};
      setImmediate(releaseSpawn2);
      return child;
    },
    stopProcess: async () => {
      throw new Error('forced kill failure');
    },
  });
  const lp2 = stopFailRt.launch('web', 'http://localhost:3000', { reuseExisting: false });
  const lp2Reject = assert.rejects(lp2, /受控环境已关闭，启动已中止/);
  await spawned2;
  const restored2 = await stopFailRt.close();
  await lp2Reject;
  assert.ok(restored2.results.some((r) => r.target === 'web' && r.state === 'failed' && r.detail.includes('forced kill failure')));

  // 3. Reuse handshake failure + delayed WS close never crashes via null client TypeError
  const dir3 = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-r4-wsclose-'));
  t.after(() => rm(dir3, { recursive: true, force: true }));
  const profile3 = path.join(dir3, 'protected-web');
  await mkdir(profile3, { recursive: true });
  let delayedSocket = null;
  const cdpFailServer = await startMockCdpServer((msg, reply, sock) => {
    if (msg.method === 'Target.setAutoAttach') {
      delayedSocket = sock;
      reply({ id: msg.id, error: { message: 'forced autoAttach failure' } });
    }
  });
  t.after(() => cdpFailServer.close());
  await writeFile(path.join(profile3, 'checkcc-debug.json'), JSON.stringify({ port: cdpFailServer.port, networkKey: null }), 'utf8');
  const wsCloseRt = new EnvironmentRuntime({
    stateDir: dir3,
    headless: false,
    networkProxy: null,
    browserPathProvider: async () => {
      throw new Error('stop after reuse fallback');
    },
  });
  await assert.rejects(() => wsCloseRt.launch('web', 'http://localhost:3000'), /stop after reuse fallback/);
  delayedSocket?.destroy();
  await new Promise((resolve) => setTimeout(resolve, 30));

  // 4. In-flight reuse close() sends Browser.close before tearing down the socket
  const dir4 = await mkdtemp(path.join(tmpdir(), 'egcc-pr2-r4-reuseclose-'));
  t.after(() => rm(dir4, { recursive: true, force: true }));
  const profile4 = path.join(dir4, 'protected-web');
  await mkdir(profile4, { recursive: true });
  const receivedMethods = [];
  let releaseAutoAttach;
  const autoAttachStarted = new Promise((resolve) => { releaseAutoAttach = resolve; });
  const cdpHoldServer = await startMockCdpServer((msg, reply) => {
    receivedMethods.push(msg.method);
    if (msg.method === 'Target.setAutoAttach') {
      releaseAutoAttach();
    } else if (msg.method === 'Browser.close') {
      reply({ id: msg.id, result: {} });
    }
  });
  t.after(() => cdpHoldServer.close());
  await writeFile(path.join(profile4, 'checkcc-debug.json'), JSON.stringify({ port: cdpHoldServer.port, networkKey: null }), 'utf8');
  const reuseRt = new EnvironmentRuntime({
    stateDir: dir4,
    headless: false,
    networkProxy: null,
  });
  const reuseLaunch = reuseRt.launch('web', 'http://localhost:3000');
  const reuseReject = assert.rejects(reuseLaunch, /受控环境已关闭，启动已中止|环境连接已关闭/);
  await autoAttachStarted;
  await reuseRt.close();
  await reuseReject;
  assert.equal(receivedMethods.includes('Browser.close'), true);
  assert.equal(reuseRt.clients.size, 0);
});
