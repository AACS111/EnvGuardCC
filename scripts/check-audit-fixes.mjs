import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createGateway } from './claude-gateway.mjs';
import { applyHostsBlock } from './local-guard.mjs';
import { createGuardWorkerServer, isAllowedWorkerInfoFile } from './local-guard-worker.mjs';
import { collectNegativeProbes, parseStunMappedAddress } from './gateway-diagnostics.mjs';
import { detectBypassSockets } from './session-monitor.mjs';
import { ProtectionSession } from './protection-session.mjs';
import { createProtectionService } from './protection-service.mjs';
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
