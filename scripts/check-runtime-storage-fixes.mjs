import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import os from 'node:os';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

import {
  clearStaleManaged,
  DebugConnection,
  EnvironmentRuntime,
} from './environment-runtime.mjs';
import { BrowserCloakController } from './browser-cloak.mjs';
import { createProtectionService } from './protection-service.mjs';
import { isManagedBrowserRunning } from './claude-reset.mjs';
import { ProtectionSession } from './protection-session.mjs';
import {
  buildHealthReport,
  createSessionMonitor,
  detectBypassSockets,
  isPublicIpAddress,
} from './session-monitor.mjs';
import {
  createClipboardAutoScrubber,
  scrubJpeg,
  scrubPdf,
  scrubPng,
} from './metadata-scrubber.mjs';
import {
  createAccountProfile,
  loadAccountProfiles,
  rotateAccountProfile,
  updateAccountProfile,
} from './account-profiles.mjs';
import { ensureExitAnchorBound } from './exit-policy-store.mjs';
import { createGoogleOAuthService, openExternalUrl } from './google-oauth.mjs';
import { readPreResetExitSnapshot, recordExit, recordPreResetExitSnapshot } from './exit-history.mjs';
import { saveBrowserPreference } from './browser-catalog.mjs';
import { readWindowsTimezone } from './windows-timezone.mjs';
import { readAutomaticTimezone } from './system-timezone.mjs';
import { inspectClaudeProcesses } from './unmanaged-claude-detector.mjs';
import { createSimulationRunner } from './simulation-runner.mjs';
import { normalizeCustomDomain } from './guard-sites.mjs';
import { findPortOwner } from './local-ports.mjs';

test('PR-C #1: DebugConnection fast-fails when closed, clearStaleManaged checks identity & headful skips local-tab downgrade', async (t) => {
  const conn = new DebugConnection(() => {}, () => {});
  conn.disconnect();
  await assert.rejects(() => conn.send('Browser.getVersion'), /环境连接已关闭/);

  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-rt-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pidFile = path.join(dir, 'managed-web.pid');
  await writeFile(pidFile, '54321', 'utf8');

  // Profile path substring check must not kill sibling profiles or unrelated processes.
  await writeFile(pidFile, '54321', 'utf8');
  let killed = [];
  await clearStaleManaged(pidFile, {
    profile: path.join(dir, 'protected-web'),
    isAlive: () => true,
    inspectProcess: async () => `chrome.exe --user-data-dir="${path.join(dir, 'protected-web-other')}"`,
    killPid: (pid) => { killed.push(pid); },
  });
  assert.deepEqual(killed, []);
  assert.equal(existsSync(pidFile), false);

  // Real managed browser PID IS terminated cleanly.
  await writeFile(pidFile, '54322', 'utf8');
  let alive = true;
  await clearStaleManaged(pidFile, {
    profile: path.join(dir, 'protected-web'),
    isAlive: () => alive,
    inspectProcess: async () => `chrome.exe --user-data-dir="${path.join(dir, 'protected-web')}"`,
    killPid: (pid) => { killed.push(pid); alive = false; },
  });
  assert.deepEqual(killed, [54322]);

  // Headful runtime without local tab skips downgrading browser cloak state,
  // whereas an existing local tab that fails probing must NOT skip.
  const runtime = new EnvironmentRuntime({ stateDir: dir, headless: false });
  runtime.clients.set('web', {
    kind: 'web',
    origin: 'http://localhost:3000',
    client: { send: async () => ({ result: { value: null } }) },
    sessions: new Map([['s1', { type: 'page' }]]),
  });
  const probe = await runtime.probeBrowserHeaders('http://127.0.0.1:3010');
  assert.equal(probe.state, 'unverified');
  assert.equal(probe.skippedNoLocalTab, true);

  runtime.clients.get('web').client = {
    send: async (_m, params) => {
      if (params?.expression?.includes('/__checkcc/browser-probe')) throw new Error('timeout');
      return { result: { value: true } };
    },
  };
  const failedLocalProbe = await runtime.probeBrowserHeaders('http://127.0.0.1:3010');
  assert.equal(failedLocalProbe.skippedNoLocalTab, undefined);

  const mockRuntime = {
    clients: new Map([['web', {}]]),
    enabled: true,
    policy: {},
    load: async () => {},
    apply: async () => ({ policy: {}, results: [{ target: 'web', state: 'verified', detail: 'ok', pages: 1 }], appliedAt: 'now' }),
    probeBrowserHeaders: async () => probe,
    suspend: async () => ({ results: [] }),
  };
  const cloak = new BrowserCloakController(mockRuntime, { intervalMs: 1000000 });
  cloak.gatewayState = async () => ({
    version: 1,
    cloak: { enabled: true, updatedAt: 't1' },
    profile: { updatedAt: 't1', language: 'en', locale: 'en-US' },
    proxy: { mode: 'system-route', source: 'tun', address: null },
  });
  const report = await cloak.sync('http://localhost:3000', { launch: false, force: true });
  await cloak.close();
  assert.equal(report.results.find((r) => r.target === 'web')?.state, 'verified');

  // skipGuardShutdown prevents double engage/release in restore().
  let guardCalls = 0;
  const service = createProtectionService({
    stateDir: dir,
    runtime: {
      clients: new Map(),
      policy: {},
      enabled: false,
      load: async () => {},
      close: async () => ({ results: [] }),
      restore: async () => ({ results: [] }),
    },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      getLockOnExit: () => true,
      engage: async () => { guardCalls++; },
      release: async () => { guardCalls++; },
    },
    gatewayRequest: async () => ({ cloak: { enabled: false }, profile: null }),
  });
  await service.restore({ baseline: {}, runtimeEnabled: false, policy: {}, profile: null, gatewayEnabled: false }, 'http://localhost:3000', {
    shutdown: true,
    skipGuardShutdown: true,
  });
  assert.equal(guardCalls, 0);
});

test('PR-C #2 & #3: isManagedBrowserRunning checks process identity & gateway-message-probe catches request abort', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-reset-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'managed-web.pid'), String(process.pid), 'utf8');

  const running = await isManagedBrowserRunning({
    stateDir: dir,
    verifyPid: async () => false,
  });
  assert.equal(running, false);

  const probeSource = await readFile(fileURLToPath(new URL('./gateway-message-probe.mjs', import.meta.url)), 'utf8');
  assert.match(probeSource, /for await \(const chunk of request\)/);
  assert.match(probeSource, /\} catch \{\s*if \(!response\.destroyed\) response\.destroy\(\);/);
});

test('PR-C #4: ProtectionSession stop runs restorePending on savePreference failure & resume cancels cleanly', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-ps-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let restored = 0;
  let hangDetect = false;
  let releaseDetect;
  const detectGate = new Promise((resolve) => { releaseDetect = resolve; });
  let failPref = false;

  const session = new ProtectionSession({
    stateDir: dir,
    intervalMs: 100000,
    detect: async () => {
      if (hangDetect) await detectGate;
      return { ip: '203.0.113.10', countryCode: 'US', language: 'en', locale: 'en-US', timezone: 'America/New_York' };
    },
    snapshot: async () => ({ ok: true }),
    apply: async () => [],
    restore: async () => { restored++; return []; },
    test: async () => ({ state: 'passed' }),
  });

  await session.start('http://localhost:3000');
  hangDetect = true;
  const resumePromise = session.resume('http://localhost:3000');
  failPref = true;
  session.savePreference = async () => {
    if (failPref) throw new Error('disk full');
  };
  await assert.rejects(() => session.stop(), /disk full/);
  assert.equal(restored, 1);
  releaseDetect();
  await resumePromise;
});

test('PR-C #5: session-monitor filters CGNAT/multicast, accepts non-198.18 TUN IPs, cleans timers & handles array interceptions', async (t) => {
  assert.equal(isPublicIpAddress('100.64.0.1'), false);
  assert.equal(isPublicIpAddress('100.127.255.254'), false);
  assert.equal(isPublicIpAddress('224.0.0.1'), false);
  assert.equal(isPublicIpAddress('240.0.0.1'), false);
  assert.equal(isPublicIpAddress('ff02::1'), false);
  assert.equal(isPublicIpAddress('100.128.0.1'), true);

  const bypasses = await detectBypassSockets({
    platform: 'win32',
    listInterfaces: () => ({}),
    run: async () => ({
      stdout: JSON.stringify({
        sockets: [
          { proto: 'TCP', local: '172.30.0.2:1234', localIp: '172.30.0.2', remote: '1.1.1.1', port: 443, pid: 10 },
          { proto: 'TCP', local: '192.168.1.50:5555', localIp: '192.168.1.50', remote: '8.8.8.8', port: 443, pid: 10 },
        ],
        tunIps: ['172.30.0.2'],
      }),
    }),
  });
  assert.equal(bypasses.length, 1);
  assert.equal(bypasses[0].remote, '8.8.8.8');

  const report = buildHealthReport({
    interceptions: [
      { type: 'firewall_quic', target: '1.1.1.1:443', proto: 'UDP', at: '2026-01-01T00:00:00Z', detail: 'blocked' },
    ],
  });
  assert.equal(report.interceptions.items.length, 1);
  assert.equal(report.interceptions.counts.firewall_quic, 1);

  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-sm-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let resolveSample;
  let markSampleEntered;
  const sampleEntered = new Promise((resolve) => { markSampleEntered = resolve; });
  const monitor = createSessionMonitor({
    stateDir: dir,
    intervalMs: 50,
    sampleSnapshot: () => {
      markSampleEntered();
      return new Promise((resolve) => { resolveSample = resolve; });
    },
    inspectHistory: async () => ({ totalEvents: 3 }),
    inspectBootWake: async () => ({ hasSleep: true }),
  });
  const startPromise = monitor.startSession();
  await sampleEntered;
  const stopPromise = monitor.stopSession({ reason: 'manual' });
  await stopPromise;
  resolveSample({ currentExit: { ip: '203.0.113.5', countryCode: 'US' }, environmentConflicts: [{ id: 'c1', detail: 'x' }] });
  await startPromise;
  assert.equal(monitor.snapshot().active, false);

  await monitor.refreshHistory();
  await monitor.resetHistory();
  const afterReset = monitor.snapshot();
  assert.equal(afterReset.claudeHistory, undefined);
  assert.equal(afterReset.bootWake, undefined);
  assert.deepEqual(afterReset.environmentConflicts, []);
});

test('PR-C #6: metadata-scrubber strips PNG iCCP, JPEG trailers & progressive APP1, PDF nested parens/streams/outlines & serializes watcher', async () => {
  // Minimal PNG with iCCP + IEND
  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, 'ascii'), data, Buffer.alloc(4)]);
  };
  const pngWithIcc = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makeChunk('IHDR', Buffer.alloc(13)),
    makeChunk('iCCP', Buffer.from('sRGB\0\0x')),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
  assert.equal(scrubPng(pngWithIcc, { keepIcc: true }).bytesRemoved, 0);
  assert.ok(scrubPng(pngWithIcc, { keepIcc: false }).bytesRemoved > 0);

  // JPEG with SOS + second scan APP1 + EOI + trailing metadata
  const app1Payload = Buffer.from('Exif\0\0Secret', 'latin1');
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(app1Payload.length + 2);
  const sosHeader = Buffer.from([0xff, 0xda, 0x00, 0x04, 0x11, 0x22, 0xaa, 0xff, 0x00, 0xbb]);
  const eoi = Buffer.from([0xff, 0xd9]);
  const trailer = Buffer.from('TRAILING_XMP_DATA', 'latin1');
  const jpeg = Buffer.concat([Buffer.from([0xff, 0xd8]), sosHeader, Buffer.from([0xff, 0xe1]), app1Len, app1Payload, eoi, trailer]);
  const jpegClean = scrubJpeg(jpeg);
  assert.ok(!jpegClean.cleanBuffer.includes(Buffer.from('Secret', 'latin1')));
  assert.ok(!jpegClean.cleanBuffer.includes(trailer));
  assert.ok(jpegClean.cleanBuffer.includes(Buffer.from([0xaa, 0xff, 0x00, 0xbb])));

  // PDF with nested parens, binary stream, XMP XML stream, /Outlines /Title bookmark & title containing "/Parent"
  const pdfText = `%PDF-1.4
1 0 obj
<< /Producer (Adobe (R) Distiller) /Title (Doc Secret /Parent Title) >>
endobj
2 0 obj
<< /Title (Chapter One) /Parent 3 0 R /Dest [4 0 R /Fit] >>
endobj
5 0 obj
<< /Length 25 >>
stream
/Author (InsideBinary!)
endstream
endobj
6 0 obj
<< /Type /Metadata /Subtype /XML /Length 42 >>
stream
<x:xmpmeta>UserSecretTimezone</x:xmpmeta>
endstream
endobj
%%EOF`;
  const pdfClean = scrubPdf(Buffer.from(pdfText, 'latin1')).cleanBuffer.toString('latin1');
  assert.ok(!pdfClean.includes('Adobe (R) Distiller'));
  assert.ok(!pdfClean.includes('Doc Secret /Parent Title'));
  assert.ok(!pdfClean.includes('UserSecretTimezone'));
  assert.ok(pdfClean.includes('/Title (Chapter One)'));
  assert.ok(pdfClean.includes('/Author (InsideBinary!)'));

  // Clipboard scrubber serializes concurrent updates without losing final state,
  // and queued false -> true transitions must NOT cancel true.
  let starts = 0;
  let stops = 0;
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-clip-ser-'));
  const scrubber = createClipboardAutoScrubber({
    stateDir: dir,
    customWatcher: () => {
      starts++;
      return () => { stops++; };
    },
  });
  await Promise.all([
    scrubber.updateSettings({ autoClipboard: true }),
    scrubber.updateSettings({ autoClipboard: false }),
  ]);
  assert.equal(scrubber.status().active, false);
  assert.equal(starts, stops);

  await Promise.all([
    scrubber.updateSettings({ autoClipboard: false }),
    scrubber.updateSettings({ autoClipboard: true }),
  ]);
  assert.equal(scrubber.status().active, true);
  scrubber.stop();
  assert.equal(starts, stops);
  await rm(dir, { recursive: true, force: true });
});

test('PR-C #7 & #8: account-profiles fail-closed + partial clash patch + serialized concurrent exit-policy writes', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-store-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const { created } = await createAccountProfile(dir, {
    name: 'Acct',
    clashGroup: 'ProxyGroup',
    clashNode: 'US-1',
  });
  const updated = await updateAccountProfile(dir, created.id, { clashNode: 'JP-2' });
  assert.equal(updated.updated.clashGroup, 'ProxyGroup');
  assert.equal(updated.updated.clashNode, 'JP-2');

  // Corrupt or JSON null account-profiles.json fails closed instead of silently resetting to empty default.
  await writeFile(path.join(dir, 'account-profiles.json'), 'null', 'utf8');
  await assert.rejects(() => loadAccountProfiles(dir), { code: 'ACCOUNT_PROFILES_CORRUPTED' });
  await writeFile(path.join(dir, 'account-profiles.json'), '{broken json', 'utf8');
  await assert.rejects(() => loadAccountProfiles(dir), { code: 'ACCOUNT_PROFILES_CORRUPTED' });

  // Concurrent rotations must never lose created profiles.
  const dir2 = await mkdtemp(path.join(os.tmpdir(), 'egcc-rot-fix-'));
  t.after(() => rm(dir2, { recursive: true, force: true }));
  await Promise.all([
    rotateAccountProfile(dir2, { baseName: 'R1' }),
    rotateAccountProfile(dir2, { baseName: 'R2' }),
  ]);
  const all = await loadAccountProfiles(dir2);
  assert.equal(all.profiles.length, 3);

  // ensureExitAnchorBound rejects static mode without IP.
  await writeFile(path.join(dir2, 'exit-policy.json'), JSON.stringify({ mode: 'static', anchor: null }), 'utf8');
  await assert.rejects(() => ensureExitAnchorBound(dir2, { countryCode: 'US' }), /静态出口模式/);
});

test('PR-C #9 & #10: google-oauth hardening, openExternalUrl error safety & UUID tmp cleanup', async (t) => {
  // openExternalUrl attaches error listener so child error does not throw uncaughtException.
  const fakeChild = new EventEmitter();
  fakeChild.unref = () => {};
  assert.equal(openExternalUrl('https://example.com', { run: () => fakeChild }), true);
  fakeChild.emit('error', new Error('ENOENT'));

  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-oauth-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Concurrent callbacks deterministically yield 409 on duplicate while token exchange is in flight.
  await writeFile(path.join(dir, 'google-oauth-config.json'), '{corrupt', 'utf8');
  let markTokenEntered;
  const tokenEntered = new Promise((resolve) => { markTokenEntered = resolve; });
  let releaseToken;
  const tokenGate = new Promise((resolve) => { releaseToken = resolve; });
  const service = createGoogleOAuthService({
    stateDir: dir,
    env: {},
    endpoints: { auth: 'https://accounts.google.com/o/oauth2/v2/auth', token: 'http://127.0.0.1:9/token', userinfo: 'http://127.0.0.1:9/userinfo' },
    openBrowser: () => false,
    requestJson: async (url) => {
      if (url.endsWith('/token')) {
        markTokenEntered();
        await tokenGate;
        const hdr = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
        // Missing nonce should be rejected strictly.
        const pl = Buffer.from(JSON.stringify({ sub: '123', aud: '1234567890-abc.apps.googleusercontent.com' })).toString('base64url');
        return { status: 200, data: { access_token: 'tok', id_token: `${hdr}.${pl}.sig` } };
      }
      return { status: 200, data: { sub: '123', email: 'a@b.com' } };
    },
  });
  t.after(() => service.close());

  const saved = await service.saveConfig({ clientId: '1234567890-abc.apps.googleusercontent.com', clientSecret: 'sec-123' });
  assert.equal(saved.config.configured, true);
  const flow = await service.startFlow({ open: false });
  const authUrl = new URL(flow.flow.authUrl);
  const state = authUrl.searchParams.get('state');
  const redirectUri = authUrl.searchParams.get('redirect_uri');

  const req1Promise = fetch(`${redirectUri}?code=c1&state=${encodeURIComponent(state)}`);
  await tokenEntered;
  const r2 = await fetch(`${redirectUri}?code=c1&state=${encodeURIComponent(state)}`);
  assert.equal(r2.status, 409);
  releaseToken();
  const r1 = await req1Promise;
  assert.equal(r1.status, 500);

  // exit-history & browser-catalog serialized + no stray .tmp files.
  await Promise.all([
    recordExit(dir, '203.0.113.10', { now: 1000, countryCode: 'US' }),
    recordPreResetExitSnapshot(dir, { extraIps: ['203.0.113.11'], now: 1000 }),
    saveBrowserPreference(dir, { preferred: 'chrome' }),
  ]);
  const snap = await readPreResetExitSnapshot(dir);
  assert.ok(snap.ips.includes('203.0.113.10') && snap.ips.includes('203.0.113.11'));
  const files = await readdir(dir);
  assert.equal(files.some((f) => f.endsWith('.tmp')), false);
});

test('PR-C #11: timezone fast-fail on 0xC0000142, registry _dstoff & macOS missing auto-timezone', async () => {
  let runs = 0;
  await assert.rejects(
    readWindowsTimezone({
      platform: 'win32',
      run: async () => {
        runs++;
        throw Object.assign(new Error('DLL init failed'), { code: 3221225794 });
      },
    }),
    { code: 'WIN_SESSION_SHUTTING_DOWN' },
  );
  assert.equal(runs, 1);

  const zone = await readWindowsTimezone({
    platform: 'win32',
    run: async (file) => {
      if (file.endsWith('tzutil.exe')) return { stdout: '' };
      return {
        stdout: '    TimeZoneKeyName    REG_SZ    Pacific Standard Time\r\n    DynamicDaylightTimeDisabled    REG_DWORD    0x1\r\n',
      };
    },
  });
  assert.equal(zone, 'Pacific Standard Time_dstoff');

  const autoTz = await readAutomaticTimezone({
    run: async () => {
      throw Object.assign(new Error('Command failed'), {
        stderr: 'The domain/default pair of (/Library/Preferences/com.apple.timezone.auto, Active) does not exist',
      });
    },
  });
  assert.equal(autoTz, false);
});

test('PR-C #12: fallback claude detector, internal multi-label suffix & IPv6 local-ports', async () => {
  const res = inspectClaudeProcesses(
    [
      { ProcessId: 100, ParentProcessId: 0, Name: 'Claude.exe', CommandLine: 'Claude.exe --user-data-dir="C:\\State\\managed-claude-desktop"' },
      { ProcessId: 101, ParentProcessId: 0, Name: 'Claude.exe', CommandLine: '', Fallback: true },
    ],
    { stateDir: 'C:\\State' },
  );
  assert.equal(res.detected, false);
  assert.equal(res.desktopRunning, true);

  const runner = createSimulationRunner();
  runner.dispose();
  assert.equal(runner.snapshot({ profile: { updatedAt: '1' }, cloak: { enabled: true, updatedAt: '1' } }).state, 'idle');

  assert.throws(() => normalizeCustomDomain('printer.home.arpa'), /不允许添加本机或内网域名/);

  let commands = [];
  const owner = await findPortOwner(39090, {
    platform: 'win32',
    exec: async (_cmd, args) => {
      commands.push(args.join(' '));
      if (args.includes('TCP')) return '  TCP    127.0.0.1:7890    0.0.0.0:0    LISTENING    111';
      return '  TCP    [::1]:39090    [::]:0    LISTENING    9988';
    },
  });
  assert.equal(owner, 9988);
  assert.equal(commands.length, 2);
});
