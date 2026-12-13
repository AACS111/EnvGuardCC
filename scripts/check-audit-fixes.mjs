import assert from 'node:assert/strict';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createGateway, setCloak } from './claude-gateway.mjs';
import { createDesktopGateway } from './desktop-gateway.mjs';
import { DesktopLocale } from './desktop-locale.mjs';
import { createClaudeLocaleSettings } from './claude-locale-settings.mjs';
import { loadAccountProfiles, resolveProfileProxy } from './account-profiles.mjs';
import { createLocalGatekeeper } from './local-gatekeeper.mjs';
import {
  applyHostsBlock,
  buildVerifiedElevatedLauncher,
  buildWindowsFirewallRules,
  buildWindowsFirewallScript,
  buildWindowsHostsWriteScript,
  classifyHostsError,
  createLocalGuard,
  createWindowsGuardWorkerClient,
  formatPowerShellExecError,
  hasHostsBlock,
  runPowerShellScriptViaStdin,
} from './local-guard.mjs';
import { createGuardWorkerServer, isAllowedWorkerInfoFile, writeHostsFile } from './local-guard-worker.mjs';
import { proxyInfo } from './gateway-proxy.mjs';
import { readMacTunRoutes } from './macos-tun.mjs';
import { validateClashTargetGroup } from '../src/detection/clash-override.mjs';
import { collectNegativeProbes, parseStunMappedAddress } from './gateway-diagnostics.mjs';
import { createSessionMonitor, detectBypassSockets } from './session-monitor.mjs';
import { ProtectionSession } from './protection-session.mjs';
import { createProtectionService } from './protection-service.mjs';
import { BrowserCloakController } from './browser-cloak.mjs';
import { DebugConnection, EnvironmentRuntime } from './environment-runtime.mjs';
import {
  confirmExitAnchor,
  readExitPolicy,
  updateExitPolicySettings,
} from './exit-policy-store.mjs';
import { detectWindowsIpv6DirectRoute } from './windows-tun.mjs';

test('P0-1: createGateway 在启用 authToken 与 allowedOrigin 时拒绝任意 localhost 与无令牌请求', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-gw-auth-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const token = randomBytes(32).toString('hex');
  const gateway = createGateway({
    stateDir: dir,
    profileFile: path.join(dir, 'region-profile.json'),
    authToken: token,
    allowedOrigin: 'http://127.0.0.1:3030',
    isTunReady: () => true,
  });
  await new Promise((resolve) => gateway.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { gateway.closeAllConnections?.(); gateway.close(resolve); }));
  const base = `http://127.0.0.1:${gateway.address().port}`;

  // 1. 错误 Origin（任意 localhost 端口）被拒绝
  const badOrigin = await fetch(`${base}/__checkcc/status`, {
    headers: { Origin: 'http://localhost:8080', 'X-CheckCC-Client': 'gateway-ui', 'X-CheckCC-Token': token },
  });
  assert.equal(badOrigin.status, 403);

  // 2. 正确 Origin 但缺少 Token 被拒绝
  const noToken = await fetch(`${base}/__checkcc/status`, {
    headers: { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'gateway-ui' },
  });
  assert.equal(noToken.status, 403);

  // 3. 正确 Origin + 正确 Token 放行
  const okRes = await fetch(`${base}/__checkcc/status`, {
    headers: { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'gateway-ui', 'X-CheckCC-Token': token },
  });
  assert.equal(okRes.status, 200);

  // 4. browser-probe 只读回显端点在精确 Origin 下无需 Token 仍可工作
  const probeRes = await fetch(`${base}/__checkcc/browser-probe`, {
    headers: { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'gateway-ui' },
  });
  assert.equal(probeRes.status, 200);
});

test('P0-2 & P0-4: Guard Worker 拒绝任意非受管 hosts 内容、校验 infoFile，且 hosts EPERM 时仍执行防火墙规则', async (t) => {
  const token = randomBytes(32).toString('hex');
  assert.equal(isAllowedWorkerInfoFile('C:\\state\\guard-worker-1.config.json', 'C:\\state\\guard-worker-1.info.json'), true);
  assert.equal(isAllowedWorkerInfoFile('C:\\state\\guard-worker-1.config.json', 'C:\\Windows\\System32\\evil.dll'), false);
  assert.equal(isAllowedWorkerInfoFile('C:\\state\\guard-worker-1.config.json', 'C:\\state\\..\\evil.json'), false);

  let firewallCalls = 0;
  let hostsContentOnDisk = '127.0.0.1 localhost\r\n';
  let throwEperm = false;
  const worker = createGuardWorkerServer({
    token,
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    readText: async () => hostsContentOnDisk,
    writeText: async (_file, content) => {
      if (throwEperm) throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
      hostsContentOnDisk = content;
    },
    runFirewall: async () => { firewallCalls++; },
  });
  const { port } = await worker.listen(0);
  t.after(() => worker.close());

  const postApply = (body) => fetch(`http://127.0.0.1:${port}/apply`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-EnvGuard-Worker-Token': token },
    body: JSON.stringify(body),
  });

  // 1. 任意非受管内容被拒绝
  const badRes = await postApply({ action: 'engage', hostsContent: '1.2.3.4 evil.com\r\n' });
  assert.equal(badRes.status, 400);
  assert.equal(firewallCalls, 0);

  // 2. 合法受管区块写入成功
  const validHosts = applyHostsBlock('', ['claude.ai']);
  const okRes = await postApply({ action: 'engage', hostsContent: validHosts, programs: ['C:\\app\\Claude.exe'] });
  assert.equal(okRes.status, 200);
  assert.equal(firewallCalls, 1);
  assert.ok(hostsContentOnDisk.includes('127.0.0.1 localhost'));
  assert.ok(hostsContentOnDisk.includes('0.0.0.0 claude.ai'));

  // 3. 火绒锁 hosts 抛 EPERM 时，防火墙规则仍必须执行，且返回明确错误提示
  throwEperm = true;
  const epermRes = await postApply({ action: 'release', hostsContent: '', quicPrograms: ['C:\\app\\Claude.exe'] });
  assert.equal(epermRes.status, 400);
  const epermBody = await epermRes.json();
  assert.match(epermBody.error, /防火墙规则已生效.*hosts 失败/);
  assert.equal(firewallCalls, 2);
});

test('P1-2: parseStunMappedAddress 解析 XOR-MAPPED-ADDRESS 并在出口不一致时检出 exposed', async () => {
  // 构造 RFC 5389 Binding Success Response，XOR-MAPPED-ADDRESS = 203.0.113.55
  const magic = [0x21, 0x12, 0xa4, 0x42];
  const ip = [203, 0, 113, 55];
  const xorIp = ip.map((b, i) => b ^ magic[i]);
  const msg = Buffer.from([
    0x01, 0x01, 0x00, 0x0c,
    ...magic,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    0x00, 0x20, 0x00, 0x08,
    0x00, 0x01, 0x12, 0x34,
    ...xorIp,
  ]);
  assert.equal(parseStunMappedAddress(msg), '203.0.113.55');

  const mismatched = await collectNegativeProbes({
    tunReady: true,
    expectedExitIp: '198.51.100.10',
    probeIpv6Direct: async () => ({ error: 'ENETUNREACH' }),
    probeUdpDns: async () => ({ reachable: false, error: 'UDP_TIMEOUT' }),
    probeStun: async () => ({ reachable: true, mappedIp: '203.0.113.55', error: null }),
    probeLocalProxyPorts: async () => [],
  });
  assert.equal(mismatched.probes.directDnsStunUdp.status, 'exposed');
  assert.equal(mismatched.probes.directDnsStunUdp.stunDirectReachable, true);

  const matched = await collectNegativeProbes({
    tunReady: true,
    expectedExitIp: '203.0.113.55',
    probeIpv6Direct: async () => ({ error: 'ENETUNREACH' }),
    probeUdpDns: async () => ({ reachable: false, error: 'UDP_TIMEOUT' }),
    probeStun: async () => ({ reachable: true, mappedIp: '203.0.113.55', error: null }),
    probeLocalProxyPorts: async () => [],
  });
  assert.equal(matched.probes.directDnsStunUdp.status, 'blocked');
});

test('P1-2: detectBypassSockets 排除本端为 TUN IP (198.18.0.1) 的合法连接，仅报告真实直连绕行', async () => {
  const fakeOutput = JSON.stringify([
    { proto: 'TCP', local: '198.18.0.1:50001', localIp: '198.18.0.1', remote: '160.79.104.10', port: 443, pid: 100 },
    { proto: 'TCP', local: '192.168.3.8:50002', localIp: '192.168.3.8', remote: '160.79.104.10', port: 443, pid: 100 },
  ]);
  const findings = await detectBypassSockets({
    platform: 'win32',
    run: async () => ({ stdout: fakeOutput }),
  });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].local, '192.168.3.8:50002');
});

test('P2-2: ProtectionSession.recover() 隔离损坏的 JSON 文件并降级启动', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-corrupt-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'protection-preference.json'), '{broken json', 'utf8');
  await writeFile(path.join(dir, 'protection-session.json'), '{"truncated":', 'utf8');
  const session = new ProtectionSession({
    stateDir: dir,
    snapshot: async () => ({}),
    apply: async () => [],
    restore: async () => [],
    detect: async () => ({}),
    test: async () => ({}),
  });
  const report = await session.recover();
  assert.equal(report.phase, 'idle');
  const files = await readdir(dir);
  assert.ok(files.some((name) => name.startsWith('protection-session.json.corrupted.')));
  assert.ok(files.some((name) => name.startsWith('protection-preference.json.corrupted.')));
});

test('P0-3: detectWindowsIpv6DirectRoute 识别非 TUN 网卡的公网 IPv6 直连路由', async () => {
  const exposed = await detectWindowsIpv6DirectRoute({
    probeIpv6: async () => '2409:8a55:1234::1',
    listInterfaces: () => ({
      WLAN: [{ address: '2409:8a55:1234::1', family: 'IPv6', internal: false }],
    }),
  });
  assert.equal(exposed.exposed, true);
  assert.equal(exposed.adapterName, 'WLAN');

  const viaTun = await detectWindowsIpv6DirectRoute({
    probeIpv6: async () => '2606:4700::1',
    listInterfaces: () => ({
      Mihomo: [{ address: '2606:4700::1', family: 'IPv6', internal: false }],
    }),
  });
  assert.equal(viaTun.exposed, false);
});

test('回归: createProtectionService 不传 mock gatewayRequest 时可经精确 Origin + authToken 正常调用真实网关', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-prot-realgw-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const token = randomBytes(32).toString('hex');
  const allowedOrigin = 'http://127.0.0.1:3030';
  const gw = createGateway({
    stateDir: dir,
    profileFile: path.join(dir, 'region-profile.json'),
    authToken: token,
    allowedOrigin,
  });
  await new Promise((resolve) => gw.listen(0, '127.0.0.1', resolve));
  const prevGatewayUrl = process.env.CHECKCC_GATEWAY_URL;
  process.env.CHECKCC_GATEWAY_URL = `http://127.0.0.1:${gw.address().port}`;
  t.after(async () => {
    if (prevGatewayUrl === undefined) delete process.env.CHECKCC_GATEWAY_URL;
    else process.env.CHECKCC_GATEWAY_URL = prevGatewayUrl;
    await new Promise((resolve) => { gw.closeAllConnections?.(); gw.close(resolve); });
  });

  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    platform: 'win32',
    authToken: token,
    defaultOrigin: () => allowedOrigin,
  });
  const started = await service.start(allowedOrigin);
  assert.equal(started.enabled, true);
  const stopped = await service.stop({ shutdown: true });
  assert.equal(stopped.enabled, false);
});

test('Round-2 回归: buildWindowsFirewallScript 在 engage 清理 WFP 且相同 hosts 用 SHA256 比对；verified launcher 包含 SHA-256 校验', async (t) => {
  const engage = buildWindowsFirewallRules({ action: 'engage', programs: ['C:\\Apps\\Claude.exe'] }).join('\n');
  assert.ok(engage.includes('EnvGuardTunFirewall'));
  assert.ok(engage.includes('[EnvGuardTunFirewall]::Update([string[]]@()'));

  const script = buildWindowsFirewallScript({
    action: 'release',
    programs: [],
    hostsPath: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
    hostsContent: '127.0.0.1 localhost\n',
  });
  assert.ok(script.includes('$egccSame'));
  assert.ok(script.includes('[System.Security.Cryptography.SHA256]::Create()'));
  assert.ok(script.includes('$egccSha.ComputeHash([System.IO.File]::ReadAllBytes($hostsPath))'));
  assert.ok(script.includes('[System.IO.File]::SetAttributes($hostsPath'));
  assert.ok(script.includes('[System.IO.File]::WriteAllBytes($hostsPath, $bytes)'));

  const launcher = buildVerifiedElevatedLauncher('C:\\temp\\test.ps1', 'A'.repeat(64));
  const m = /-EncodedCommand','([A-Za-z0-9+/=]+)'/.exec(launcher);
  assert.ok(m);
  const decodedInner = Buffer.from(m[1], 'base64').toString('utf16le');
  assert.ok(decodedInner.includes('SHA256'));
  assert.ok(decodedInner.includes('A'.repeat(64)));

  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-mac-noop-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let macCalls = 0;
  const macGuard = createLocalGuard({
    stateDir: dir,
    platform: 'darwin',
    hostsPath: path.join(dir, 'hosts'),
    configureMacGuard: async () => { macCalls++; return true; },
  });
  await macGuard.shutdown();
  assert.equal(macCalls, 0);
});

test('Round-2 回归: protection-service 在 release/remediate 竞态下保持合闸且不复用过期 epoch', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-epoch-race-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let firstStarted;
  let finishFirst;
  const waitFirstStart = new Promise((resolve) => { firstStarted = resolve; });
  const holdFirst = new Promise((resolve) => { finishFirst = resolve; });
  let engageCount = 0;
  let actualEngaged = false;
  const localGuard = {
    isEnabled: () => true,
    engage: async ({ canEngage = () => true } = {}) => {
      const idx = ++engageCount;
      if (idx === 1) {
        firstStarted();
        await holdFirst;
      }
      if (canEngage()) actualEngaged = true;
      return { active: actualEngaged };
    },
    release: async () => { actualEngaged = false; return { active: false }; },
    blockProxy: async () => {},
  };
  let tunState = 'ready';
  const tun = { status: () => ({ state: tunState }), refresh: async () => ({ state: tunState }) };
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    currentZone: async () => 'UTC',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.1', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    localGuard,
    tun,
    platform: 'win32',
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });

  // 1. Invalid remediateDirectBypass while TUN is ready must not disturb an active armGuard() engage
  const armP = service.armGuard();
  await waitFirstStart;
  const skipped = await service.remediateDirectBypass([{ remote: '160.79.104.10', port: 443 }]);
  assert.equal(skipped.skipped, true);
  finishFirst();
  await armP;
  assert.equal(actualEngaged, true);
  assert.equal(engageCount, 1);

  // 2. When TUN is ready and service.start() runs afterApply->releaseGuard() mid-remediateDirectBypass,
  // releaseEpoch advances so the stale in-flight remediateDirectBypass must not mark guardArmed = true.
  const dir2 = await mkdtemp(path.join(tmpdir(), 'egcc-epoch-real-'));
  t.after(() => rm(dir2, { recursive: true, force: true }));
  let guard2EngageIdx = 0;
  let remediateEntered;
  let releaseRemediate;
  const waitRemediateEnter = new Promise((resolve) => { remediateEntered = resolve; });
  const holdRemediate = new Promise((resolve) => { releaseRemediate = resolve; });
  let bypassCanEngageResult = null;
  let service2TunState = 'missing';
  const guard2 = {
    isEnabled: () => true,
    engage: async ({ canEngage = () => true } = {}) => {
      const idx = ++guard2EngageIdx;
      if (idx === 2) {
        remediateEntered();
        await holdRemediate;
        bypassCanEngageResult = Boolean(canEngage());
        return { active: bypassCanEngageResult };
      }
      return { active: Boolean(canEngage()) };
    },
    release: async () => ({ active: false }),
    blockProxy: async () => {},
  };
  const service2 = createProtectionService({
    stateDir: dir2,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, apply: async () => ({ results: [], requestProbe: { state: 'verified' } }), restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    currentZone: async () => 'UTC',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.1', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    localGuard: guard2,
    tun: { status: () => ({ state: service2TunState }), refresh: async () => ({ state: service2TunState }) },
    platform: 'win32',
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });
  await service2.armGuard();
  const staleBypassP = service2.remediateDirectBypass([{ remote: '160.79.104.10', port: 443 }]);
  await waitRemediateEnter;
  service2TunState = 'ready';
  await service2.start('http://127.0.0.1:3030');
  releaseRemediate();
  const staleBypassRes = await staleBypassP;
  assert.equal(staleBypassRes.skipped, true);
  assert.equal(bypassCanEngageResult, false);
  await service2.stop({ preserveIntent: false });
  service2.stopTunWatch?.();
});

test('Round-2 回归: local-gatekeeper 经 SOCKS5 上游转发普通 HTTP（不直连泄漏），stop() 在 reg 恢复失败时仍关闭端口', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-gk-socks-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const socksConnects = [];
  let seenHeaders = null;
  const targetServer = http.createServer((req, res) => { seenHeaders = req.headers; res.end('via-socks-http'); });
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const netMod = await import('node:net');
  const socksServer = netMod.createServer((socket) => {
    socket.once('data', () => {
      socket.write(Buffer.from([0x05, 0x00]));
      socket.once('data', (reqBuf) => {
        const atyp = reqBuf[3];
        let host = '';
        let portOffset = 4;
        if (atyp === 1) {
          host = `${reqBuf[4]}.${reqBuf[5]}.${reqBuf[6]}.${reqBuf[7]}`;
          portOffset = 8;
        } else if (atyp === 3) {
          const len = reqBuf[4];
          host = reqBuf.subarray(5, 5 + len).toString('utf8');
          portOffset = 5 + len;
        }
        const port = reqBuf.readUInt16BE(portOffset);
        socksConnects.push(`${host}:${port}`);
        const up = netMod.connect(port, host, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          socket.pipe(up);
          up.pipe(socket);
        });
        up.on('error', () => socket.destroy());
      });
    });
  });
  await new Promise((resolve) => socksServer.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    socksServer.closeAllConnections?.();
    await new Promise((r) => socksServer.close(r));
    targetServer.closeAllConnections?.();
    await new Promise((r) => targetServer.close(r));
  });

  const targetPort = targetServer.address().port;
  const gatekeeper = createLocalGatekeeper({
    stateDir: dir,
    takeoverSystemProxy: false,
    resolveUpstream: () => ({ url: new URL(`socks5://127.0.0.1:${socksServer.address().port}`) }),
  });
  const { port } = await gatekeeper.start(0);
  t.after(() => gatekeeper.stop());
  const body = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'GET',
      path: `http://127.0.0.1:${targetPort}/ping`,
      headers: { Host: `127.0.0.1:${targetPort}`, 'Proxy-Authorization': 'Basic dXNlcjpzZWNyZXQ=' },
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.once('end', () => resolve({ status: res.statusCode, text }));
    });
    req.once('error', reject);
    req.end();
  });
  assert.equal(body.status, 200);
  assert.equal(body.text, 'via-socks-http');
  assert.equal(socksConnects.length, 1);
  assert.equal(seenHeaders['proxy-authorization'], undefined);

  const gkDir = await mkdtemp(path.join(tmpdir(), 'egcc-gk-stop-'));
  t.after(() => rm(gkDir, { recursive: true, force: true }));
  const brokenGk = createLocalGatekeeper({
    stateDir: gkDir,
    platform: 'win32',
    takeoverSystemProxy: false,
    run: () => { throw new Error('reg failed'); },
  });
  await brokenGk.start(0);
  await writeFile(
    path.join(gkDir, 'gatekeeper-backup.json'),
    JSON.stringify({ version: 1, platform: 'win32', gatekeeperAddress: 'http://127.0.0.1:4444', original: { proxyEnable: false, proxyServer: null } }),
  );
  await assert.rejects(() => brokenGk.stop(), /reg failed/);
  assert.equal(brokenGk.status().running, false);
});

test('Round-2 回归: desktop-gateway 拒绝 [::] 与 [::ffff:127.0.0.1] 回环 SSRF，且凭据含 % 不崩溃', async (t) => {
  const relay = createDesktopGateway({ proxy: { url: new URL('http://user:100%@127.0.0.1:65535') } });
  await new Promise((resolve) => relay.server.listen(0, '127.0.0.1', resolve));
  t.after(() => relay.close());
  const netMod = await import('node:net');
  const port = relay.server.address().port;

  for (const auth of ['[::]:3010', '[::ffff:127.0.0.1]:3010', '[::7f00:1]:3010', '0.0.0.0:3010']) {
    const sock = netMod.connect(port, '127.0.0.1');
    await new Promise((resolve) => sock.once('connect', resolve));
    const reply = new Promise((resolve) => sock.once('data', resolve));
    sock.write(`CONNECT ${auth} HTTP/1.1\r\nHost: ${auth}\r\n\r\n`);
    assert.match(String(await reply), /400 Bad Request/);
    sock.destroy();
  }

  const sock2 = netMod.connect(port, '127.0.0.1');
  await new Promise((resolve) => sock2.once('connect', resolve));
  const reply2 = new Promise((resolve) => sock2.once('data', resolve));
  sock2.write('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
  assert.match(String(await reply2), /502 Bad Gateway/);
  sock2.destroy();
});

test('Round-2 回归: claude-gateway >32MiB chunked POST /v1/messages 正常流式转发，并传递 tunReady', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-gw-large-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let receivedBytes = 0;
  let upstreamTransferEncoding = null;
  let upstreamContentLength = undefined;
  const upstream = http.createServer((req, res) => {
    upstreamTransferEncoding = req.headers['transfer-encoding'] ?? null;
    upstreamContentLength = req.headers['content-length'];
    req.on('data', (c) => { receivedBytes += c.length; });
    req.once('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, receivedBytes }));
    });
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const prevUpstream = process.env.CHECKCC_UPSTREAM;
  process.env.CHECKCC_UPSTREAM = `http://127.0.0.1:${upstream.address().port}`;
  await writeFile(
    path.join(dir, 'region-profile.json'),
    JSON.stringify({ updatedAt: new Date().toISOString(), target: { language: 'en-US', locale: 'en-US' } }),
  );
  const tunDir = await mkdtemp(path.join(tmpdir(), 'egcc-gw-tunstatus-'));
  t.after(() => rm(tunDir, { recursive: true, force: true }));
  await writeFile(path.join(tunDir, 'external-proxy.json'), JSON.stringify({ mode: 'custom', address: 'http://127.0.0.1:7890' }), 'utf8');
  const gw = createGateway({
    stateDir: dir,
    upstreamBase: `http://127.0.0.1:${upstream.address().port}`,
    profileFile: path.join(dir, 'region-profile.json'),
    isTunReady: () => true,
  });
  await new Promise((resolve) => gw.listen(0, '127.0.0.1', resolve));
  const tunGw = createGateway({
    stateDir: tunDir,
    profileFile: path.join(dir, 'region-profile.json'),
    isTunReady: () => true,
  });
  await new Promise((resolve) => tunGw.listen(0, '127.0.0.1', resolve));
  const nonTunGw = createGateway({
    stateDir: tunDir,
    profileFile: path.join(dir, 'region-profile.json'),
    isTunReady: () => false,
  });
  await new Promise((resolve) => nonTunGw.listen(0, '127.0.0.1', resolve));
  let savedCloakEnabled = false;
  t.after(async () => {
    setCloak(savedCloakEnabled);
    if (prevUpstream === undefined) delete process.env.CHECKCC_UPSTREAM;
    else process.env.CHECKCC_UPSTREAM = prevUpstream;
    nonTunGw.closeAllConnections?.();
    await new Promise((r) => nonTunGw.close(r));
    tunGw.closeAllConnections?.();
    await new Promise((r) => tunGw.close(r));
    gw.closeAllConnections?.();
    await new Promise((r) => gw.close(r));
    upstream.closeAllConnections?.();
    await new Promise((r) => upstream.close(r));
  });
  const statusBefore = await (await fetch(`http://127.0.0.1:${tunGw.address().port}/__checkcc/status`, {
    headers: { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'gateway-ui' },
  })).json();
  const statusNonTun = await (await fetch(`http://127.0.0.1:${nonTunGw.address().port}/__checkcc/status`, {
    headers: { Origin: 'http://127.0.0.1:3030', 'X-CheckCC-Client': 'gateway-ui' },
  })).json();
  savedCloakEnabled = statusBefore.cloak.enabled;
  assert.equal(statusBefore.transport, 'node-native-direct');
  assert.equal(statusBefore.proxy.mode, 'direct');
  assert.equal(statusNonTun.transport, 'node-native-proxy');
  assert.equal(statusNonTun.proxy.source, 'custom');
  assert.equal(statusNonTun.proxy.address, 'http://127.0.0.1:7890');
  setCloak(true);

  const chunk = Buffer.alloc(1024 * 1024, 0x61);
  const totalChunks = 33;
  const expectedBytes = chunk.length * totalChunks;
  const res = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: gw.address().port,
      method: 'POST',
      path: '/v1/messages',
      headers: { 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' },
    }, (r) => {
      let text = '';
      r.on('data', (c) => { text += c; });
      r.once('end', () => resolve({ status: r.statusCode, json: JSON.parse(text) }));
    });
    req.once('error', reject);
    for (let i = 0; i < totalChunks; i++) req.write(chunk);
    req.end();
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.receivedBytes, expectedBytes);
  assert.equal(upstreamTransferEncoding, 'chunked');
  assert.equal(upstreamContentLength, undefined);
});

test('Round-2 回归: BrowserCloakController cached 后 launch:true 启动浏览器，EnvironmentRuntime TUN 模式禁用 QUIC 且出错清理', async (t) => {
  const applyCalls = [];
  let inspectCalls = 0;
  const runtime = {
    clients: new Map(),
    policy: {},
    enabled: true,
    load: async () => {},
    apply: async (_p, _o, kinds) => {
      applyCalls.push([...kinds]);
      return { results: kinds.map((k) => ({ target: k, state: 'verified', pages: 1 })) };
    },
    inspectCurrent: async () => { inspectCalls++; return { results: [] }; },
    probeBrowserHeaders: async () => ({ state: 'verified' }),
    suspend: async () => ({ results: [] }),
  };
  const fakeState = {
    version: 1,
    cloak: { enabled: true, updatedAt: '2026-12-01T00:00:00Z' },
    profile: { language: 'en-US', locale: 'en-US', updatedAt: '2026-12-01T00:00:00Z' },
    proxy: { mode: 'system', source: 'system', address: null },
  };
  const controller = new BrowserCloakController(runtime, { intervalMs: 60_000 });
  controller.gatewayState = async () => fakeState;
  await controller.sync('http://127.0.0.1:3000', { launch: false, force: true });
  assert.equal(applyCalls.length, 1);
  assert.deepEqual(applyCalls[0], []);

  await controller.sync('http://127.0.0.1:3000', { launch: true });
  assert.equal(applyCalls.length, 2);
  assert.deepEqual(applyCalls[1], ['web']);
  assert.equal(inspectCalls, 0);
  await controller.close();
  assert.equal(controller.timer, null);

  // Must remain restartable after close()!
  const restarted = await controller.sync('http://127.0.0.1:3000', { launch: true, force: true });
  assert.equal(restarted.enabled, true);
  assert.equal(applyCalls.length, 3);
  await controller.close();

  // EnvironmentRuntime TUN mode (networkProxy: null) disables QUIC & non-proxied WebRTC UDP, and inspectClaudeAccount cleans up on mismatch
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-envrt-tun-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let capturedArgs = null;
  let closedCalled = false;
  const envRt = new EnvironmentRuntime({
    stateDir: dir,
    headless: false,
    networkProxy: null,
    browserPathProvider: async () => 'C:\\fake\\chrome.exe',
    spawnProcess: (_exe, args) => {
      capturedArgs = args;
      const fakeChild = { pid: 99999, exitCode: 1, unref() {}, on() {}, once() {} };
      return fakeChild;
    },
  });
  await assert.rejects(() => envRt.launch('web', 'http://127.0.0.1:3000'), /受管浏览器未开放脚本接入/);
  assert.ok(Array.isArray(capturedArgs));
  assert.ok(capturedArgs.includes('--no-proxy-server'));
  assert.ok(capturedArgs.includes('--disable-quic'));
  assert.ok(capturedArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));

  let killed = false;
  const { EventEmitter } = await import('node:events');
  const mismatchRt = new EnvironmentRuntime({ stateDir: dir, networkProxy: null });
  mismatchRt.load = async () => {};
  mismatchRt.launch = async () => {
    const fakeChild = Object.assign(new EventEmitter(), {
      pid: 43210,
      exitCode: null,
      signalCode: null,
      kill() { killed = true; this.exitCode = 0; this.emit('exit', 0); return true; },
    });
    const inst = {
      kind: 'web',
      reused: false,
      networkKey: 'http://127.0.0.1:9999',
      child: fakeChild,
      client: { closed: false, send: async () => { closedCalled = true; }, disconnect() {} },
      proxyRelay: { close: async () => {} },
      sessions: new Map(),
      tasks: new Set(),
    };
    mismatchRt.clients.set('web', inst);
    return inst;
  };
  await assert.rejects(() => mismatchRt.inspectClaudeAccount({ tunReady: true, autoLaunch: true }), /未绑定到当前保护通道/);
  assert.equal(closedCalled, true);
  assert.equal(killed, true);
  assert.equal(mismatchRt.clients.has('web'), false);
});

test('Round-2 回归: exit-policy-store 损坏失败关闭并可显式恢复、account-profiles 暴露无效默认代理、DesktopLocale 切换配置先还原旧目录', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-state-robust-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  await writeFile(path.join(dir, 'exit-policy.json'), '{"mode":"static","anchor":{"ip":"not-an-ip"}}', 'utf8');
  await assert.rejects(() => readExitPolicy(dir), /exit-policy|损坏|失败/);
  await assert.rejects(() => confirmExitAnchor(dir, {}), /缺少有效的出口信息/);
  await assert.rejects(() => confirmExitAnchor(dir, { ip: 'not-an-ip', countryCode: 'US' }), /格式无效/);
  await assert.rejects(() => confirmExitAnchor(dir, { ip: '203.0.113.10', countryCode: 'US' }), /exit-policy|损坏|失败/);
  await assert.rejects(() => updateExitPolicySettings(dir, { closeBrowserOnBreak: true }), /exit-policy|损坏|失败/);
  await assert.rejects(() => readExitPolicy(dir), /exit-policy|损坏|失败/);
  const recovered = await updateExitPolicySettings(dir, { mode: 'country', clearAnchor: true });
  assert.equal(recovered.mode, 'country');
  await writeFile(path.join(dir, 'exit-policy.json'), '{"mode":"static","anchor":{"countryCode":"US"}}', 'utf8');
  await assert.rejects(() => readExitPolicy(dir), /exit-policy|损坏|失败/);
  await updateExitPolicySettings(dir, { mode: 'country', clearAnchor: true });
  await confirmExitAnchor(dir, { ip: '203.0.113.10', countryCode: 'US' });
  assert.equal((await readExitPolicy(dir)).anchor.countryCode, 'US');

  await writeFile(path.join(dir, 'account-profiles.json'), JSON.stringify({
    activeId: 'default',
    profiles: [{ id: 'default', name: '默认', proxyUrl: 'http://example.com:7890' }],
  }), 'utf8');
  const profiles = await loadAccountProfiles(dir);
  assert.equal(profiles.profiles[0].proxyUrl, null);
  assert.ok(profiles.profiles[0].proxyError);
  assert.throws(() => resolveProfileProxy(profiles.profiles[0], null), /账号配置代理无效/);
  const { updateAccountProfile } = await import('./account-profiles.mjs');
  const afterRename = await updateAccountProfile(dir, 'default', { name: '重命名' });
  assert.ok(afterRename.profiles[0].proxyError);
  const afterClear = await updateAccountProfile(dir, 'default', { proxyUrl: null });
  assert.equal(afterClear.profiles[0].proxyError, undefined);
  assert.equal((await loadAccountProfiles(dir)).profiles[0].proxyError, undefined);

  const profA = path.join(dir, 'profileA');
  const profB = path.join(dir, 'profileB');
  const dl = new DesktopLocale(dir, { profileDir: profA });
  await dl.apply('ja-JP');
  assert.equal(JSON.parse(await readFile(path.join(profA, 'config.json'), 'utf8')).locale, 'ja-JP');
  dl.setProfileDir(profB);
  await dl.apply('ko-KR');
  const afterA = JSON.parse(await readFile(path.join(profA, 'config.json'), 'utf8'));
  const afterB = JSON.parse(await readFile(path.join(profB, 'config.json'), 'utf8'));
  assert.equal(Object.hasOwn(afterA, 'locale'), false);
  assert.equal(afterB.locale, 'ko-KR');
  await dl.restore();
});

test('Round-3 回归: desktop-gateway IPv6/0.x/CONNECT 重绑定拦截、gatekeeper 上游失败关闭、熔断不复用跳过条件及会话隔离', async (t) => {
  const netMod = await import('node:net');
  let reachedVictim = false;
  const victim = http.createServer((_req, res) => {
    reachedVictim = true;
    res.writeHead(200);
    res.end('victim');
  });
  await new Promise((resolve) => victim.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => victim.close(resolve)));

  // 1. Direct mode: 0.1.2.3, uncompressed [0:0:0:0:0:ffff:127.0.0.1], HTTP DNS rebind & CONNECT DNS rebind
  const dg = createDesktopGateway({
    proxy: null,
    lookup: async () => [{ address: '::ffff:127.0.0.1', family: 6 }],
  });
  await new Promise((resolve) => dg.server.listen(0, '127.0.0.1', resolve));
  t.after(() => dg.close());
  const dgPort = dg.server.address().port;

  for (const auth of [`0.1.2.3:${victim.address().port}`, `[0:0:0:0:0:ffff:127.0.0.1]:${victim.address().port}`, `[0:0:0:0:0:ffff:7f00:1]:${victim.address().port}`]) {
    const sock = netMod.connect(dgPort, '127.0.0.1');
    await new Promise((resolve) => sock.once('connect', resolve));
    const reply = new Promise((resolve) => sock.once('data', resolve));
    sock.write(`CONNECT ${auth} HTTP/1.1\r\nHost: ${auth}\r\n\r\n`);
    assert.match(String(await reply), /400 Bad Request/);
    sock.destroy();
  }

  const httpBlocked = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: dgPort,
      method: 'GET',
      path: `http://rebind.example.test:${victim.address().port}/probe`,
    }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end();
  });
  assert.equal(httpBlocked, 400);
  assert.equal(dg.snapshot().lastConnection?.error, 'LOOPBACK_BLOCKED');

  const connectSock = netMod.connect(dgPort, '127.0.0.1');
  await new Promise((resolve) => connectSock.once('connect', resolve));
  const connectReply = new Promise((resolve) => connectSock.once('data', resolve));
  connectSock.write(`CONNECT rebind.example.test:${victim.address().port} HTTP/1.1\r\nHost: rebind.example.test:${victim.address().port}\r\n\r\n`);
  assert.match(String(await connectReply), /400 Bad Request/);
  connectSock.destroy();

  // 2. Proxy mode must NOT call local lookup (zero local DNS leak) while still blocking literal loopback
  let proxyLookupCalls = 0;
  let proxyDialed = false;
  const fakeUpstreamProxy = http.createServer((_req, res) => { proxyDialed = true; res.end('ok'); });
  fakeUpstreamProxy.on('connect', (_req, clientSock) => {
    proxyDialed = true;
    clientSock.end('HTTP/1.1 200 Connection Established\r\n\r\n');
  });
  await new Promise((resolve) => fakeUpstreamProxy.listen(0, '127.0.0.1', resolve));
  t.after(() => { fakeUpstreamProxy.closeAllConnections?.(); return new Promise((resolve) => fakeUpstreamProxy.close(resolve)); });
  const dgProxy = createDesktopGateway({
    proxy: { url: new URL(`http://127.0.0.1:${fakeUpstreamProxy.address().port}`) },
    lookup: async () => {
      proxyLookupCalls++;
      return [{ address: '0:0:0:0:0:ffff:127.0.0.1', family: 6 }];
    },
  });
  await new Promise((resolve) => dgProxy.server.listen(0, '127.0.0.1', resolve));
  t.after(() => dgProxy.close());
  const proxyDomainSock = netMod.connect(dgProxy.server.address().port, '127.0.0.1');
  await new Promise((resolve) => proxyDomainSock.once('connect', resolve));
  const proxyDomainReply = new Promise((resolve) => proxyDomainSock.once('data', resolve));
  proxyDomainSock.write('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
  assert.match(String(await proxyDomainReply), /200 Connection Established/);
  proxyDomainSock.destroy();
  assert.equal(proxyLookupCalls, 0);
  assert.equal(proxyDialed, true);

  const proxyLiteralSock = netMod.connect(dgProxy.server.address().port, '127.0.0.1');
  await new Promise((resolve) => proxyLiteralSock.once('connect', resolve));
  const proxyLiteralReply = new Promise((resolve) => proxyLiteralSock.once('data', resolve));
  proxyLiteralSock.write(`CONNECT 127.0.0.1:${victim.address().port} HTTP/1.1\r\nHost: 127.0.0.1:${victim.address().port}\r\n\r\n`);
  assert.match(String(await proxyLiteralReply), /400 Bad Request/);
  proxyLiteralSock.destroy();
  assert.equal(reachedVictim, false);

  // 3. local-gatekeeper fails closed (502) when resolveUpstream throws
  const gkDir = await mkdtemp(path.join(tmpdir(), 'egcc-gk-failclosed-'));
  t.after(() => rm(gkDir, { recursive: true, force: true }));
  const failGk = createLocalGatekeeper({
    stateDir: gkDir,
    takeoverSystemProxy: false,
    resolveUpstream: () => { throw new Error('broken upstream'); },
  });
  const { port: gkPort } = await failGk.start(0);
  t.after(() => failGk.stop());
  const gkHttpStatus = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: gkPort,
      method: 'GET',
      path: `http://127.0.0.1:${victim.address().port}/probe`,
    }, (res) => { res.resume(); resolve(res.statusCode); });
    req.once('error', reject);
    req.end();
  });
  assert.equal(gkHttpStatus, 502);
  const gkConnSock = netMod.connect(gkPort, '127.0.0.1');
  await new Promise((resolve) => gkConnSock.once('connect', resolve));
  const gkConnReply = new Promise((resolve) => gkConnSock.once('data', resolve));
  gkConnSock.write(`CONNECT 127.0.0.1:${victim.address().port} HTTP/1.1\r\nHost: 127.0.0.1:${victim.address().port}\r\n\r\n`);
  assert.match(String(await gkConnReply), /502 Bad Gateway/);
  gkConnSock.destroy();
  assert.equal(reachedVictim, false);

  // 4. Hard circuit-break must NOT coalesce onto conditional remediateDirectBypass and must trip on corrupt_policy
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-ps-guard-cancel-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let engageCalls = 0;
  let releaseFirst;
  let notifyFirstEntered;
  const onFirstEntered = new Promise((resolve) => { notifyFirstEntered = resolve; });
  const fakeGuard = {
    isEnabled: () => true,
    engage: async () => {
      engageCalls++;
      if (engageCalls === 1) {
        notifyFirstEntered();
        await new Promise((resolve) => { releaseFirst = resolve; });
      }
      return { active: true };
    },
    release: async () => ({ active: false }),
    blockProxy: async () => {},
  };
  let tunState = 'missing';
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    currentZone: async () => 'UTC',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.1', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    localGuard: fakeGuard,
    tun: { refresh: async () => ({ state: tunState, error: null }), status: () => ({ state: tunState, error: null }) },
    platform: 'win32',
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });
  t.after(() => service.stopTunWatch?.());
  const p1 = service.remediateDirectBypass([{ remote: '160.79.104.10', port: 443 }]);
  await onFirstEntered;
  tunState = 'ready';
  const pBreak = service.triggerExitCircuitBreak({ violation: 'drift', reason: 'forced test break' }, { stopSession: false });
  releaseFirst();
  const [p1Res] = await Promise.all([p1, pBreak]);
  assert.equal(p1Res.skipped, true);
  assert.equal(engageCalls, 2);
  assert.equal(service.report().tun?.guardPending, false);

  const corruptDir = await mkdtemp(path.join(tmpdir(), 'egcc-corrupt-break-'));
  t.after(() => rm(corruptDir, { recursive: true, force: true }));
  await writeFile(path.join(corruptDir, 'exit-policy.json'), '{"mode":"bad"}', 'utf8');
  const corruptService = createProtectionService({
    stateDir: corruptDir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    currentZone: async () => 'UTC',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.1', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    localGuard: fakeGuard,
    tun: { refresh: async () => ({ state: 'ready', error: null }), status: () => ({ state: 'ready', error: null }) },
    platform: 'win32',
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });
  t.after(() => corruptService.stopTunWatch?.());
  await assert.rejects(() => corruptService.start('http://127.0.0.1:3030'), /exit-policy|损坏|失败/);
  assert.ok(corruptService.report().history.some((e) => String(e.message || e).includes('读取出口锚定策略文件失败')));

  // 5. session-monitor startSession awaits prior sampling before resetting state + DebugConnection null frame
  const monDir = await mkdtemp(path.join(tmpdir(), 'egcc-mon-overlap-'));
  t.after(() => rm(monDir, { recursive: true, force: true }));
  let resolveOldSample;
  const oldSampleGate = new Promise((resolve) => { resolveOldSample = resolve; });
  let sampleSeq = 0;
  const monitor = createSessionMonitor({
    stateDir: monDir,
    intervalMs: 0,
    sampleSnapshot: async () => {
      const idx = ++sampleSeq;
      if (idx === 1) {
        await oldSampleGate;
        return { currentExit: { ip: '198.51.100.222', countryCode: 'JP' }, tunState: 'ready' };
      }
      return { currentExit: { ip: '203.0.113.10', countryCode: 'US' }, tunState: 'ready' };
    },
  });
  const pendingSample = monitor.sampleNow();
  const startPromise = monitor.startSession({ currentExit: { ip: '203.0.113.10', countryCode: 'US' }, tunState: 'ready' });
  resolveOldSample();
  await Promise.all([pendingSample, startPromise]);
  const snap = monitor.snapshot();
  assert.equal(snap.currentExit?.ip, '203.0.113.10');
  assert.equal(snap.exitChangeCount, 0);
  assert.equal(snap.exitTrail.some((e) => e.ip === '198.51.100.222'), false);
  await monitor.stopSession?.({ reason: 'test' });

  const dbg = new DebugConnection(() => {}, () => {});
  assert.doesNotThrow(() => dbg.receive('null'));
});

test('Round-4 回归: 直连中继/网关在 TUN 非就绪时 fail-closed、Worker 崩溃保锁、gateway-proxy/macos-tun/clash-override 防绕行', async (t) => {
  const netMod = await import('node:net');

  // 1. desktop-gateway allowDirect=false fails closed (503) without lookup, and dropActiveConnections severs open direct sockets
  let directAllowed = false;
  let lookupCalls = 0;
  const echoServer = netMod.createServer((sock) => { sock.on('data', (d) => sock.write(d)); });
  await new Promise((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
  t.after(() => { echoServer.closeAllConnections?.(); return new Promise((resolve) => echoServer.close(resolve)); });

  const dgClosed = createDesktopGateway({
    proxy: null,
    allowDirect: () => directAllowed,
    lookup: async () => { lookupCalls++; return [{ address: '93.184.216.34', family: 4 }]; },
  });
  await new Promise((resolve) => dgClosed.server.listen(0, '127.0.0.1', resolve));
  t.after(() => dgClosed.close());

  const httpDenied = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: dgClosed.server.address().port,
      method: 'GET',
      path: 'http://example.com/blocked',
    }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end();
  });
  assert.equal(httpDenied, 503);
  assert.equal(dgClosed.snapshot().lastConnection?.error, 'TUN_NOT_READY');

  const connDeniedSock = netMod.connect(dgClosed.server.address().port, '127.0.0.1');
  await new Promise((resolve) => connDeniedSock.once('connect', resolve));
  const connDeniedReply = new Promise((resolve) => connDeniedSock.once('data', resolve));
  connDeniedSock.write('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n');
  assert.match(String(await connDeniedReply), /503 Service Unavailable/);
  connDeniedSock.destroy();
  assert.equal(lookupCalls, 0);

  // Open direct socket via public-simulated lookup then dropActiveConnections()
  const dgLive = createDesktopGateway({
    proxy: null,
    allowDirect: () => true,
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  // Inject local connect override isn't needed if we verify dropActiveConnections on an active proxy-free/localhost-free connect or verify server.connections -> test with fakeUpstream over direct lookup? Wait: loopback is vetoed, so test dropActiveConnections directly on an accepted HTTP idle socket!
  await new Promise((resolve) => dgLive.server.listen(0, '127.0.0.1', resolve));
  t.after(() => dgLive.close());
  const idleSock = netMod.connect(dgLive.server.address().port, '127.0.0.1');
  await new Promise((resolve) => idleSock.once('connect', resolve));
  await new Promise((resolve) => setTimeout(resolve, 30));
  const idleClosed = new Promise((resolve) => idleSock.once('close', () => resolve(true)));
  dgLive.dropActiveConnections();
  assert.equal(await idleClosed, true);

  // 2. claude-gateway canForwardDirect=false returns 503 for non-loopback upstream when no proxy is active
  const gwDir = await mkdtemp(path.join(tmpdir(), 'egcc-cgw-tun-deny-'));
  t.after(() => rm(gwDir, { recursive: true, force: true }));
  const profileFile = path.join(gwDir, 'region-profile.json');
  await writeFile(profileFile, JSON.stringify({ updatedAt: new Date().toISOString(), target: { language: 'en-US', locale: 'en-US' } }));
  const cgw = createGateway({
    upstreamBase: 'https://example.invalid',
    stateDir: gwDir,
    profileFile,
    isTunReady: () => false,
    selectProxy: () => null,
    canForwardDirect: () => false,
  });
  await new Promise((resolve) => cgw.listen(0, '127.0.0.1', resolve));
  t.after(() => { cgw.closeAllConnections?.(); return new Promise((resolve) => cgw.close(resolve)); });
  const cgwRes = await fetch(`http://127.0.0.1:${cgw.address().port}/v1/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'claude-sonnet', messages: [] }),
  });
  assert.equal(cgwRes.status, 503);

  // 3. local-guard-worker lockOnExit=true re-engages hosts + firewall on parent crash instead of releasing
  const wkDir = await mkdtemp(path.join(tmpdir(), 'egcc-wk-crash-lock-'));
  t.after(() => rm(wkDir, { recursive: true, force: true }));
  const wkHosts = path.join(wkDir, 'hosts');
  await writeFile(wkHosts, '127.0.0.1 localhost\n', 'utf8');
  const wkToken = randomBytes(32).toString('hex');
  let wkParentAlive = true;
  let wkShutdownDone = false;
  const wkActions = [];
  const worker = createGuardWorkerServer({
    token: wkToken,
    hostsPath: wkHosts,
    parentPid: 888888,
    isParentAlive: () => wkParentAlive,
    pollIntervalMs: 25,
    runFirewall: async (opts) => { wkActions.push(opts); },
    onShutdown: () => { wkShutdownDone = true; },
  });
  const { port: wkPort } = await worker.listen(0);
  t.after(() => worker.close().catch(() => {}));
  const engageApply = await fetch(`http://127.0.0.1:${wkPort}/apply`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-EnvGuard-Worker-Token': wkToken },
    body: JSON.stringify({
      action: 'engage',
      programs: ['C:\\Apps\\Claude.exe'],
      lockOnExit: true,
      hostsContent: applyHostsBlock('127.0.0.1 localhost\n', ['claude.ai']),
    }),
  });
  assert.equal(engageApply.status, 200);
  const releaseApply = await fetch(`http://127.0.0.1:${wkPort}/apply`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-EnvGuard-Worker-Token': wkToken },
    body: JSON.stringify({
      action: 'release',
      tunPrograms: ['C:\\Apps\\Claude.exe'],
      lockOnExit: true,
      hostsContent: '127.0.0.1 localhost\n',
    }),
  });
  assert.equal(releaseApply.status, 200);
  assert.equal(hasHostsBlock(await readFile(wkHosts, 'utf8')), false);

  wkParentAlive = false;
  const wkDeadline = Date.now() + 2000;
  while (!wkShutdownDone && Date.now() < wkDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.equal(wkShutdownDone, true);
  assert.equal(wkActions.at(-1)?.action, 'engage');
  assert.deepEqual(wkActions.at(-1)?.programs, ['C:\\Apps\\Claude.exe']);
  assert.equal(hasHostsBlock(await readFile(wkHosts, 'utf8')), true);

  // 4. gateway-proxy loopback check does not treat 127.example.com as loopback
  const fakeProxy = { url: new URL('http://127.0.0.1:7890'), source: 'custom' };
  assert.equal(proxyInfo(new URL('https://127.example.com/v1/messages'), fakeProxy).mode, 'http-connect');
  assert.equal(proxyInfo(new URL('http://127.0.0.1:3010/test'), fakeProxy).mode, 'direct');

  // 5. macos-tun rejects split utun interfaces across probe targets
  const splitMacReady = await readMacTunRoutes({
    run: async (_cmd, args) => {
      if (args.includes('1.1.1.1')) return { stdout: 'interface: utun3\nflags: <UP,DONE,STATIC>\n' };
      if (args.includes('208.67.222.222')) return { stdout: 'interface: utun4\nflags: <UP,DONE,STATIC>\n' };
      return { stdout: 'utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n' };
    },
  });
  assert.equal(splitMacReady, false);

  // 6. clash-override rejects DIRECT / REJECT as targetGroup
  assert.equal(validateClashTargetGroup('DIRECT').valid, false);
  assert.equal(validateClashTargetGroup('reject').valid, false);
  assert.equal(validateClashTargetGroup('DIRECT', { locale: 'en' }).valid, false);
});

test('Round-5 回归: Windows ReadOnly/Hidden hosts 与只读语言配置可正常覆写，worker 继承 lockOnExit 且 syncExitLock 清理失效会话', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-ro-hosts-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  if (process.platform === 'win32') {
    const { execFile } = await import('node:child_process');
    const { promisify } = await import('node:util');
    const execAsync = promisify(execFile);
    const { windowsSystemExecutable } = await import('./windows-timezone.mjs');
    const attribExe = windowsSystemExecutable('attrib.exe');

    // 1a. writeHostsFile clears +r +h on Windows (both rewrite and attributesOnly)
    const wkHosts = path.join(dir, 'hosts-worker');
    await writeFile(wkHosts, '127.0.0.1 localhost\n', 'utf8');
    await execAsync(attribExe, ['+r', '+h', wkHosts], { windowsHide: true });
    await writeHostsFile(wkHosts, '127.0.0.1 localhost\n# updated\n');
    assert.match(await readFile(wkHosts, 'utf8'), /# updated/);
    const { stat } = await import('node:fs/promises');
    await execAsync(attribExe, ['+r', '+h', wkHosts], { windowsHide: true });
    await writeHostsFile(wkHosts, '127.0.0.1 localhost\n# updated\n', { attributesOnly: true });
    assert.equal(((await stat(wkHosts)).mode & 0o200) !== 0, true);
    assert.match(await readFile(wkHosts, 'utf8'), /# updated/);

    // 1b. Generated pure hosts-write PowerShell script clears ReadOnly/Hidden before WriteAllBytes (zero firewall calls, tested via real PS 5.1)
    const psHosts = path.join(dir, 'hosts-ps');
    await writeFile(psHosts, '127.0.0.1 localhost\n', 'utf8');
    await execAsync(attribExe, ['+r', '+h', psHosts], { windowsHide: true });
    const hostsOnlyScript = buildWindowsHostsWriteScript({
      hostsPath: psHosts,
      hostsContent: '127.0.0.1 localhost\n# ps-cleared\n',
    });
    assert.doesNotMatch(hostsOnlyScript, /Remove-NetFirewallRule|New-NetFirewallRule|flushdns/);
    await runPowerShellScriptViaStdin(hostsOnlyScript);
    assert.match(await readFile(psHosts, 'utf8'), /# ps-cleared/);

    // 1c. forceHostsWrite clears ReadOnly even when hosts content hash already matches
    await execAsync(attribExe, ['+r', '+h', psHosts], { windowsHide: true });
    const repairRoScript = buildWindowsHostsWriteScript({
      hostsPath: psHosts,
      hostsContent: '127.0.0.1 localhost\n# ps-cleared\n',
      forceHostsWrite: true,
    });
    await runPowerShellScriptViaStdin(repairRoScript);
    assert.equal(((await stat(psHosts)).mode & 0o200) !== 0, true);
  }

  // 2. DesktopLocale & ClaudeLocaleSettings handle ReadOnly existing files on Windows (atomic rename after chmod)
  const profDir = path.join(dir, 'desktop-prof');
  const dl = new DesktopLocale(dir, { profileDir: profDir });
  await dl.apply('en-US');
  await chmod(path.join(profDir, 'config.json'), 0o444);
  await chmod(path.join(profDir, 'Preferences'), 0o444);
  await dl.apply('ja-JP');
  assert.equal(JSON.parse(await readFile(path.join(profDir, 'config.json'), 'utf8')).locale, 'ja-JP');

  const claudeCfg = path.join(dir, 'claude-cfg');
  const cl = createClaudeLocaleSettings({ stateDir: dir, configDir: claudeCfg });
  await cl.apply('en-US');
  await chmod(path.join(claudeCfg, 'settings.json'), 0o444);
  await cl.apply('ja-JP');
  assert.equal(JSON.parse(await readFile(path.join(claudeCfg, 'settings.json'), 'utf8')).env.LANG, 'ja_JP.UTF-8');

  // 3. createWindowsGuardWorkerClient syncs lockOnExit on spawn and clears dead sessions in syncExitLock
  const workerDir = path.join(dir, 'worker-cli');
  const workerHosts = path.join(dir, 'hosts-sync');
  await writeFile(workerHosts, '127.0.0.1 localhost\n', 'utf8');
  let healthMode = 'alive';
  let capturedConfig = null;
  let exitLockCalls = 0;
  const fakePort = 45678;
  const client = createWindowsGuardWorkerClient({
    stateDir: workerDir,
    hostsPath: workerHosts,
    getLockOnExit: () => true,
    checkElevated: async () => false,
    exec: async () => {
      const cfgName = (await readdir(workerDir)).find((f) => f.endsWith('.config.json'));
      const cfg = JSON.parse(await readFile(path.join(workerDir, cfgName), 'utf8'));
      capturedConfig = cfg;
      await writeFile(cfg.infoFile, JSON.stringify({ port: fakePort, pid: process.pid }), 'utf8');
    },
    requestImpl: async ({ urlPath }) => {
      if (urlPath === '/health') {
        if (healthMode === 'econnreset') throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' });
        return healthMode === 'alive' ? { ok: true } : { ok: false, status: 500 };
      }
      if (urlPath === '/exit-lock') { exitLockCalls++; return { ok: true }; }
      if (urlPath === '/apply') return { ok: true };
      return { ok: true };
    },
  });
  await client.apply({ action: 'engage', programs: [], hostsContent: applyHostsBlock('') });
  assert.equal(capturedConfig?.lockOnExit, true);
  assert.equal(client.hasSession(), true);
  // Transient ECONNRESET must NOT drop session or silently succeed in syncExitLock
  healthMode = 'econnreset';
  await assert.rejects(client.syncExitLock(false), /超时/);
  assert.equal(client.hasSession(), true);
  assert.equal(exitLockCalls, 0);
  healthMode = 'dead';
  await client.syncExitLock(false);
  assert.equal(exitLockCalls, 0);
  assert.equal(client.hasSession(), false);

  // 4. classifyHostsError, formatPowerShellExecError stack stripping, inspectHostsHealth & repairHosts + POST /local-guard
  const psNoise = formatPowerShellExecError(
    Object.assign(new Error('Command failed'), {
      stderr: 'Windows 防火墙规则已生效，但写入 hosts 失败（可能被安全软件锁定）：对路径“C:\\Windows\\System32\\drivers\\etc\\hosts”的访问被拒绝。 所在位置 行:313 字符: 22 + [System.IO.File]::WriteAllBytes($hostsPath, $bytes)',
    }),
  );
  assert.match(psNoise, /防火墙规则已生效/);
  assert.doesNotMatch(psNoise, /所在位置|WriteAllBytes/);

  const classifiedAv = classifyHostsError(new Error(psNoise), { platform: 'win32' });
  assert.equal(classifiedAv.code, 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE');
  assert.equal(classifiedAv.reason, 'security_software');

  const classifiedCancel = classifyHostsError(Object.assign(new Error('canceled'), { code: 1223 }), { platform: 'win32' });
  assert.equal(classifiedCancel.code, 'HOSTS_PERMISSION_DENIED');

  // Generic English "canceled" timeout or non-access ENOSPC must NOT be misclassified as UAC cancel or AV lock
  const classifiedTimeout = classifyHostsError(new Error('The operation was canceled'), { platform: 'win32' });
  assert.notEqual(classifiedTimeout.code, 'HOSTS_PERMISSION_DENIED');
  const classifiedEnospc = classifyHostsError(Object.assign(new Error('Windows 防火墙规则已生效，但写入 hosts 失败：ENOSPC no space left'), { code: 'ENOSPC' }), { platform: 'win32' });
  assert.equal(classifiedEnospc.code, 'HOSTS_WRITE_FAILED');
  assert.notEqual(classifiedEnospc.reason, 'security_software');
  // Non-hosts access error (e.g. firewall rule error) must NOT be mislabeled as HOSTS_*
  const classifiedFirewallEacces = classifyHostsError(Object.assign(new Error('New-NetFirewallRule Access denied'), { code: 'EACCES' }), { platform: 'win32' });
  assert.equal(classifiedFirewallEacces.code, 'GUARD_PERMISSION_DENIED');

  const guardDir = await mkdtemp(path.join(tmpdir(), 'egcc-repair-hosts-'));
  t.after(() => rm(guardDir, { recursive: true, force: true }));
  const testHosts = path.join(guardDir, 'hosts');
  // CRLF line endings must still detect duplicate blocks accurately
  const crlfDup = applyHostsBlock('127.0.0.1 localhost\r\n') + applyHostsBlock('127.0.0.1 localhost\r\n').replace('127.0.0.1 localhost\r\n', '');
  await writeFile(testHosts, crlfDup, 'utf8');
  let simulateAvLock = true;
  let simulateReadOnly = true;
  let simulateReadFail = false;
  const fakeGuard = createLocalGuard({
    stateDir: guardDir,
    platform: 'win32',
    hostsPath: testHosts,
    readText: async (f) => {
      if (simulateReadFail) throw Object.assign(new Error('EACCES read'), { code: 'EACCES' });
      return await readFile(f, 'utf8');
    },
    findTargets: async () => ({ programs: ['C:\\Apps\\Claude.exe'] }),
    checkReadOnly: async () => simulateReadOnly,
    windowsWorker: {
      apply: async ({ hostsContent }) => {
        if (simulateAvLock) {
          throw Object.assign(new Error('Windows 防火墙规则已生效，但写入 hosts 被拒绝（可能被安全软件锁定）：Access is denied'), { code: 'EACCES', isHostsError: true });
        }
        simulateReadOnly = false;
        await writeFile(testHosts, hostsContent, 'utf8');
      },
      shutdown: async () => {},
    },
  });

  const beforeRepair = await fakeGuard.inspect({ expectedBlocked: false });
  assert.equal(beforeRepair.hostsHealth.exists, true);
  assert.equal(beforeRepair.hostsHealth.hasResidualBlock, true);
  assert.equal(beforeRepair.hostsHealth.hasDuplicateBlock, true);
  assert.equal(beforeRepair.hostsHealth.guardBlockCount, 2);
  assert.equal(beforeRepair.hostsHealth.readOnly, true);

  await assert.rejects(
    fakeGuard.repairHosts({ expectedBlocked: false, canUnblock: () => true }),
    (err) => err?.hostsCode === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE' && err?.code === 'EACCES' && /防火墙规则已生效/.test(err.message),
  );
  const afterLocked = await fakeGuard.inspect({ expectedBlocked: false });
  assert.equal(afterLocked.lastErrorCode, 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE');
  assert.equal(afterLocked.hostsHealth.lockReason, 'security_software');

  // Verify repairHosts refuses to unblock when canUnblock returns false (TUN missing)
  await assert.rejects(
    fakeGuard.repairHosts({ expectedBlocked: false, canUnblock: () => false }),
    /虚拟网卡状态已变化/,
  );

  // Verify missing file vs read failure distinction in inspectHostsHealth (EACCES read sets read_denied, not security_software write-lock)
  simulateReadFail = true;
  const readErrState = await fakeGuard.inspect({ expectedBlocked: false });
  assert.equal(readErrState.hostsHealth.exists, null);
  assert.equal(readErrState.hostsHealth.hasGuardBlock, null);
  assert.equal(readErrState.hostsHealth.lockReason, 'read_denied');
  assert.equal(readErrState.hostsHealth.errorCode, 'HOSTS_READ_DENIED');
  assert.match(readErrState.hostsHealth.readError ?? '', /EACCES read/);
  simulateReadFail = false;

  // Verify read-denied hosts during engageGuard STILL applies Windows Firewall rules without wiping hosts
  let firewallRanOnReadFail = null;
  const fwFallbackGuard = createLocalGuard({
    stateDir: guardDir,
    platform: 'win32',
    hostsPath: testHosts,
    readText: async () => { throw Object.assign(new Error('EACCES read'), { code: 'EACCES' }); },
    findTargets: async () => ({ programs: ['C:\\Apps\\Claude.exe'] }),
    runWindowsScript: async (script) => { firewallRanOnReadFail = script; },
  });
  await assert.rejects(
    fwFallbackGuard.engage(),
    (err) => err?.hostsCode === 'HOSTS_LOCKED_BY_SECURITY_SOFTWARE' && /防火墙规则已生效/.test(err.message),
  );
  assert.ok(firewallRanOnReadFail?.includes('New-NetFirewallRule'));
  assert.equal(firewallRanOnReadFail.includes('WriteAllBytes'), false);

  // Verify worker /shutdown waits for in-flight /apply even when release=false (deterministic barriers)
  let finishInFlightApply;
  const holdApply = new Promise((resolve) => { finishInFlightApply = resolve; });
  let markApplyEntered;
  const applyEntered = new Promise((resolve) => { markApplyEntered = resolve; });
  let shutdownOrder = [];
  const drainWorker = createGuardWorkerServer({
    token: 'b'.repeat(64),
    hostsPath: testHosts,
    runFirewall: async () => {
      shutdownOrder.push('apply_start');
      markApplyEntered();
      await holdApply;
      shutdownOrder.push('apply_end');
    },
    isParentAlive: () => true,
    pollIntervalMs: 600_000,
  });
  t.after(async () => {
    finishInFlightApply?.();
    await drainWorker.close().catch(() => {});
  });
  const drainListen = await drainWorker.listen(0);
  const inFlightApplyP = fetch(`http://127.0.0.1:${drainListen.port}/apply`, {
    method: 'POST',
    headers: { 'X-EnvGuard-Worker-Token': 'b'.repeat(64), 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'engage', hostsContent: applyHostsBlock('127.0.0.1 localhost\n'), programs: [] }),
  });
  await applyEntered;
  let shutdownDone = false;
  const shutdownReqEnded = new Promise((resolve) => {
    drainWorker.server.on('request', (req) => {
      if (req.url === '/shutdown') {
        req.once('end', resolve);
      }
    });
  });
  const drainShutdownP = fetch(`http://127.0.0.1:${drainListen.port}/shutdown`, {
    method: 'POST',
    headers: { 'X-EnvGuard-Worker-Token': 'b'.repeat(64), 'Content-Type': 'application/json' },
    body: JSON.stringify({ release: false }),
  }).then((res) => { shutdownDone = true; shutdownOrder.push('shutdown_200'); return res; });
  await shutdownReqEnded;
  await new Promise((resolve) => setTimeout(resolve, 40));
  assert.equal(shutdownDone, false);
  finishInFlightApply();
  await inFlightApplyP;
  const drainShutdownRes = await drainShutdownP;
  assert.equal(drainShutdownRes.status, 200);
  assert.deepEqual(shutdownOrder, ['apply_start', 'apply_end', 'shutdown_200']);
  await drainWorker.close();

  // Verify elevated workerClient + hosts read failure STILL preserves existing hosts and runs firewall-only
  const elevatedHosts = path.join(guardDir, 'elevated-hosts');
  const elevatedSeed = '127.0.0.1 keep-me.example\n';
  await writeFile(elevatedHosts, applyHostsBlock(elevatedSeed), 'utf8');
  let elevatedReadFails = true;
  const capturedElevatedScripts = [];
  const elevatedClient = createWindowsGuardWorkerClient({
    stateDir: guardDir,
    hostsPath: elevatedHosts,
    checkElevated: async () => true,
    readText: async (file) => {
      if (elevatedReadFails) throw Object.assign(new Error('EBUSY locked'), { code: 'EBUSY' });
      return await readFile(file, 'utf8');
    },
    exec: async (_exe, args) => {
      const fileIdx = args.indexOf('-File');
      if (fileIdx >= 0) {
        capturedElevatedScripts.push(await readFile(args[fileIdx + 1], 'utf8'));
      }
      return { stdout: '', stderr: '' };
    },
  });
  await assert.rejects(
    elevatedClient.apply({ action: 'engage', programs: ['C:\\Apps\\Claude.exe'], hostsContent: null, hostsDomains: ['api.anthropic.com'] }),
    (err) => err?.isHostsError === true && err?.code === 'EBUSY' && /防火墙规则已生效/.test(err.message),
  );
  assert.equal(capturedElevatedScripts.length, 1);
  assert.match(capturedElevatedScripts[0], /New-NetFirewallRule/);
  assert.equal(capturedElevatedScripts[0].includes('WriteAllBytes'), false);
  assert.match(await readFile(elevatedHosts, 'utf8'), /keep-me\.example/);

  elevatedReadFails = false;
  await elevatedClient.apply({ action: 'release', programs: [], hostsContent: null });
  assert.equal(capturedElevatedScripts.length, 2);
  assert.match(capturedElevatedScripts[1], /WriteAllBytes/);
  const base64Match = /\$hostsB64\s*=\s*'([^']+)'/.exec(capturedElevatedScripts[1]);
  assert.ok(base64Match);
  const decodedReleaseHosts = Buffer.from(base64Match[1], 'base64').toString('utf8');
  assert.match(decodedReleaseHosts, /keep-me\.example/);
  assert.equal(hasHostsBlock(decodedReleaseHosts), false);

  const missingGuard = createLocalGuard({
    stateDir: guardDir,
    platform: 'win32',
    hostsPath: path.join(guardDir, 'missing-hosts'),
  });
  const missingHealth = await missingGuard.inspectHostsHealth({ expectedBlocked: false });
  assert.equal(missingHealth.exists, false);
  assert.equal(missingHealth.hasGuardBlock, false);
  assert.equal(missingHealth.readError, null);

  simulateAvLock = false;
  const repaired = await fakeGuard.repairHosts({ expectedBlocked: false, canUnblock: () => true });
  assert.equal(repaired.lastError, null);
  assert.equal(repaired.lastErrorCode, null);
  assert.equal(repaired.hostsHealth.hasResidualBlock, false);
  assert.equal(repaired.hostsHealth.hasDuplicateBlock, false);
  assert.equal(repaired.hostsHealth.readOnly, false);
  assert.equal(hasHostsBlock(await readFile(testHosts, 'utf8')), false);

  // 5. POST /local-guard endpoint requires token, rejects disable with 405, and executes repair-hosts (200)
  const repairStateDir = await mkdtemp(path.join(tmpdir(), 'egcc-repair-route-'));
  t.after(() => rm(repairStateDir, { recursive: true, force: true }));
  const routeHosts = path.join(repairStateDir, 'hosts');
  const dupHosts = applyHostsBlock('127.0.0.1 localhost\n') + applyHostsBlock('');
  await writeFile(routeHosts, dupHosts, 'utf8');
  let allowRouteWrite = false;
  let writeMode = 'normal';
  let routeReadOnly = true;
  const emptyMarkerHosts = '127.0.0.1 localhost\n# >>> EnvGuardCC Local Guard START\n# <<< EnvGuardCC Local Guard END\n';
  const prevStateEnv = process.env.CHECKCC_STATE_DIR;
  process.env.CHECKCC_STATE_DIR = repairStateDir;
  let startRepairHelper;
  try {
    ({ startRepairHelper } = await import('./local-repair.mjs?hosts-repair-route-test'));
  } finally {
    if (prevStateEnv === undefined) delete process.env.CHECKCC_STATE_DIR;
    else process.env.CHECKCC_STATE_DIR = prevStateEnv;
  }
  const helper = await startRepairHelper(0, {
    createGuard: ({ stateDir, gatekeeper }) => createLocalGuard({
      stateDir,
      gatekeeper,
      platform: 'darwin',
      hostsPath: routeHosts,
      checkReadOnly: async () => routeReadOnly,
      writePosixHosts: async (file, content) => {
        if (!allowRouteWrite) throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
        if (writeMode === 'rollback-dup') await writeFile(file, dupHosts, 'utf8');
        else if (writeMode === 'rollback-empty') await writeFile(file, emptyMarkerHosts, 'utf8');
        else await writeFile(file, content, 'utf8');
      },
    }),
  });
  let routeSession = null;
  t.after(async () => {
    if (routeSession?.token) {
      await fetch(`${helper.url}/shutdown`, {
        method: 'POST',
        headers: { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'X-CheckCC-Token': routeSession.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ stopServer: true }),
      }).catch(() => {});
    }
    if (helper.server?.listening) {
      helper.server.closeAllConnections?.();
      await new Promise((resolve) => helper.server.close(resolve));
    }
  });
  const baseHeaders = { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'Content-Type': 'application/json' };
  routeSession = await (await fetch(`${helper.url}/session`, { headers: baseHeaders })).json();

  const unauthRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: baseHeaders, body: JSON.stringify({ action: 'repair-hosts' }) });
  assert.equal(unauthRes.status, 403);

  const authHeaders = { ...baseHeaders, 'X-CheckCC-Token': routeSession.token };
  const disableRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ enabled: false }) });
  assert.equal(disableRes.status, 405);

  const protBefore = await (await fetch(`${helper.url}/protection`, { headers: baseHeaders })).json();
  assert.equal(protBefore.hostsHealth?.hasDuplicateBlock, true);
  assert.equal(protBefore.hostsHealth?.guardBlockCount, 2);
  assert.equal(protBefore.hostsHealth?.readOnly, true);

  allowRouteWrite = true;
  routeReadOnly = true;
  const stickyRoRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ action: 'repair-hosts' }) });
  assert.equal(stickyRoRes.status, 409);
  assert.equal((await stickyRoRes.json()).code, 'HOSTS_READONLY');

  routeReadOnly = false;
  writeMode = 'rollback-dup';
  const rollbackRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ action: 'repair-hosts' }) });
  assert.equal(rollbackRes.status, 409);
  const rollbackBody = await rollbackRes.json();
  assert.equal(rollbackBody.ok, false);

  writeMode = 'rollback-empty';
  const emptyRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ action: 'repair-hosts' }) });
  assert.equal(emptyRes.status, 409);
  assert.equal((await emptyRes.json()).ok, false);

  writeMode = 'normal';
  const repairRes = await fetch(`${helper.url}/local-guard`, { method: 'POST', headers: authHeaders, body: JSON.stringify({ action: 'repair-hosts' }) });
  assert.equal(repairRes.status, 200);
  const repairBody = await repairRes.json();
  assert.equal(repairBody.ok, true);
  assert.equal(repairBody.guard.hostsHealth.hasDuplicateBlock, false);
  assert.equal(repairBody.guard.hostsHealth.guardBlockCount, 1);
  assert.equal(repairBody.guard.hostsHealth.readOnly, false);
  assert.equal(repairBody.report.tun?.guardError ?? null, null);
  assert.equal(hasHostsBlock(await readFile(routeHosts, 'utf8')), true);

  // Verify unpersisted circuit break in protection-service survives SUCCEEDING getExitPolicy (active=false on disk) AND concurrent stale reads
  const cbDir = await mkdtemp(path.join(tmpdir(), 'egcc-unpersisted-cb-'));
  t.after(() => rm(cbDir, { recursive: true, force: true }));
  let releaseStaleRead;
  const staleReadGate = new Promise((resolve) => { releaseStaleRead = resolve; });
  let staleReadEntered;
  const staleReadStarted = new Promise((resolve) => { staleReadEntered = resolve; });
  let readCallCount = 0;
  let persistShouldFail = true;
  const cbProt = createProtectionService({
    stateDir: cbDir,
    localGuard: {
      inspect: async () => ({ active: true }),
      engage: async () => ({ active: true }),
      release: async () => ({ active: false }),
      blockProxy: async () => {},
    },
    browserCloak: { sync: async () => ({ errors: [] }) },
    runtime: { probe: async () => ({ ok: true }) },
    readPolicy: async () => {
      const callIdx = ++readCallCount;
      if (callIdx === 1) {
        staleReadEntered();
        await staleReadGate;
        return { mode: 'locked', circuitBreak: { active: false } };
      }
      return { mode: 'locked', circuitBreak: { active: !persistShouldFail } };
    },
    recordCircuitBreak: async () => {
      if (persistShouldFail) throw Object.assign(new Error('EACCES disk locked'), { code: 'EACCES' });
      return { mode: 'locked', circuitBreak: { active: true } };
    },
  });
  // 1) Start slow getExitPolicy BEFORE triggerExitCircuitBreak, resolve it AFTER trigger completes -> stale read must NOT clear break
  const stalePollP = cbProt.getExitPolicy();
  await staleReadStarted;
  persistShouldFail = false;
  await cbProt.triggerExitCircuitBreak({ violation: 'drift', reason: 'test-stale-race' }, { stopSession: false });
  assert.equal(cbProt.isCircuitBreakActive(), true);
  releaseStaleRead();
  const stalePolicy = await stalePollP;
  assert.equal(Boolean(stalePolicy?.circuitBreak?.active), false);
  assert.equal(cbProt.isCircuitBreakActive(), true);

  // 2) Persist failure keeps unpersistedCircuitBreak active even when subsequent getExitPolicy succeeds returning active:false
  persistShouldFail = true;
  await cbProt.triggerExitCircuitBreak({ violation: 'drift', reason: 'test-unpersisted' }, { stopSession: false });
  assert.equal(cbProt.isCircuitBreakActive(), true);
  const freshPolicy = await cbProt.getExitPolicy();
  assert.equal(Boolean(freshPolicy?.circuitBreak?.active), false);
  assert.equal(cbProt.isCircuitBreakActive(), true);
});

test('Batch-3 回归: claude-gateway 多实例隔离 cloak 状态且 saveMetadataScrubSettings 在 rename 失败时清理 .tmp', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-batch3-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const { saveMetadataScrubSettings } = await import('./metadata-scrubber.mjs');
  const prevCloak = setCloak(true);
  t.after(() => setCloak(prevCloak.enabled));

  const profileA = path.join(dir, 'profile-a.json');
  const profileB = path.join(dir, 'profile-b.json');
  const gwA = createGateway({ profileFile: profileA, stateDir: dir });
  const gwB = createGateway({ profileFile: profileB, stateDir: dir });
  await Promise.all([
    new Promise((resolve) => gwA.listen(0, '127.0.0.1', resolve)),
    new Promise((resolve) => gwB.listen(0, '127.0.0.1', resolve)),
  ]);
  t.after(async () => {
    gwA.closeAllConnections?.();
    gwB.closeAllConnections?.();
    await Promise.all([
      new Promise((resolve) => gwA.close(resolve)),
      new Promise((resolve) => gwB.close(resolve)),
    ]);
  });

  const urlA = `http://127.0.0.1:${gwA.address().port}`;
  const urlB = `http://127.0.0.1:${gwB.address().port}`;
  const headers = { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'gateway-ui', 'Content-Type': 'application/json' };
  const offRes = await fetch(`${urlA}/__checkcc/cloak`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ enabled: false }),
  });
  assert.equal(offRes.status, 200);
  assert.equal(gwA.cloakState().enabled, false);
  assert.equal(gwB.cloakState().enabled, true);
  const statusB = await (await fetch(`${urlB}/__checkcc/status`, { headers })).json();
  assert.equal(statusB.metadataScrub.enabled, true);

  // Module-level setCloak still propagates backward-compatibly
  setCloak(false);
  assert.equal(gwB.cloakState().enabled, false);
  setCloak(true);
  assert.equal(gwA.cloakState().enabled, true);
  assert.equal(gwB.cloakState().enabled, true);

  // Simulate rename failure by making target metadata-scrub-settings.json a directory -> .tmp must be cleaned
  const scrubDir = path.join(dir, 'scrub-tmp-dir');
  await mkdir(path.join(scrubDir, 'metadata-scrub-settings.json'), { recursive: true });
  await assert.rejects(saveMetadataScrubSettings(scrubDir, { autoClipboard: true }));
  const leftovers = (await readdir(scrubDir)).filter((f) => f.endsWith('.tmp'));
  assert.deepEqual(leftovers, []);
});
