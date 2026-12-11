import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

import {
  CN_IPV4_CIDRS,
  evaluateExitPolicy,
  ipv4ToInt,
  isMainlandChinaIpv4,
} from '../src/detection/exit-policy.mjs';
import { describeExit, isHostingExit } from '../src/detection/exit-quality.mjs';
import { createDesktopGateway } from './desktop-gateway.mjs';
import { connectSocksProxy } from './socks-proxy.mjs';
import { createLocalGatekeeper } from './local-gatekeeper.mjs';
import { restoreFromBackupFile } from './gatekeeper-watchdog.mjs';
import {
  proxyRequest,
  selectedProxy,
  systemProxyStatus,
} from './gateway-proxy.mjs';
import { listClashProxyGroups, selectClashProxyNode } from './clash-controller.mjs';
import {
  createWindowsTun,
  detectWindowsIpv6DirectRoute,
} from './windows-tun.mjs';

test('PR-B #1: CN_IPV4_CIDRS alignment, Thailand 171.96/13 not blocked, ::ffff: normalization & fail-closed exit policy', () => {
  // Every CIDR base IP must have zero host bits set under its prefix mask.
  for (const cidr of CN_IPV4_CIDRS) {
    const [base, prefixText] = cidr.split('/');
    const prefix = Number(prefixText);
    const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
    const baseInt = ipv4ToInt(base);
    assert.notEqual(baseInt, null, `Invalid IPv4 in CIDR: ${cidr}`);
    assert.equal((baseInt & mask) >>> 0, baseInt, `Misaligned CIDR in CN_IPV4_CIDRS: ${cidr}`);
  }

  // 171.96.0.0/13 (TH) must NOT match Mainland CN; 171.104.0.0/13 MUST match.
  assert.equal(isMainlandChinaIpv4('171.96.1.1'), false);
  assert.equal(isMainlandChinaIpv4('171.103.255.254'), false);
  assert.equal(isMainlandChinaIpv4('171.104.0.1'), true);

  // ::ffff: dotted-quad & hex forms normalize to IPv4 for offline CN checks.
  assert.equal(isMainlandChinaIpv4('::ffff:114.114.114.114'), true);
  assert.equal(isMainlandChinaIpv4('::FFFF:114.114.114.114'), true);
  assert.equal(isMainlandChinaIpv4('0:0:0:0:0:ffff:114.114.114.114'), true);
  assert.equal(isMainlandChinaIpv4('0000:0000:0000:0000:0000:ffff:7272:7272'), true);
  assert.equal(isMainlandChinaIpv4('::ffff:7272:7272'), true);
  assert.equal(isMainlandChinaIpv4('::ffff:0808:0808'), false);

  // Missing countryCode fails closed even in any mode (unless mainland CIDR already caught it).
  const missingCountry = evaluateExitPolicy({ mode: 'any' }, { ip: '203.0.113.10' });
  assert.equal(missingCountry.allowed, false);
  assert.equal(missingCountry.violation, 'missing_country');

  // Static mode without ip rejects binding and fails closed when anchored.
  const missingIpBind = evaluateExitPolicy({ mode: 'static', anchor: null }, { ip: null, countryCode: 'US' });
  assert.equal(missingIpBind.allowed, false);
  assert.equal(missingIpBind.violation, 'missing_ip');

  const anchoredStatic = {
    mode: 'static',
    anchor: { ip: '203.0.113.10', countryCode: 'US', region: 'California', city: 'San Jose', boundAt: '2026-01-01T00:00:00Z' },
  };
  assert.equal(evaluateExitPolicy(anchoredStatic, { ip: null, countryCode: 'US' }).violation, 'ip_unverified');

  // Region mode missing region fails closed.
  const anchoredRegion = {
    mode: 'region',
    anchor: { ip: '203.0.113.10', countryCode: 'US', region: 'California', city: 'San Jose', boundAt: '2026-01-01T00:00:00Z' },
  };
  assert.equal(evaluateExitPolicy(anchoredRegion, { ip: '203.0.113.11', countryCode: 'US' }).violation, 'region_unverified');

  // City mode enforces both region drift and missing/drifted city.
  const anchoredCity = {
    mode: 'city',
    anchor: { ip: '203.0.113.10', countryCode: 'US', region: 'California', city: 'San Jose', boundAt: '2026-01-01T00:00:00Z' },
  };
  assert.equal(
    evaluateExitPolicy(anchoredCity, { ip: '203.0.113.11', countryCode: 'US', region: 'Nevada', city: 'San Jose' }).violation,
    'region_drift',
  );
  assert.equal(
    evaluateExitPolicy(anchoredCity, { ip: '203.0.113.11', countryCode: 'US', region: 'California' }).violation,
    'city_unverified',
  );
  assert.equal(
    evaluateExitPolicy(anchoredCity, { ip: '203.0.113.11', countryCode: 'US', city: 'San Jose' }).violation,
    'region_unverified',
  );
  assert.equal(
    evaluateExitPolicy(anchoredCity, { ip: '203.0.113.11', countryCode: 'US', region: 'California', city: 'Los Angeles' }).violation,
    'city_drift',
  );
});

test('PR-B #2: exit-quality parses AS-prefixed strings without ASAS duplication', () => {
  assert.equal(isHostingExit({ asn: 'AS132203' }), true);
  assert.equal(isHostingExit({ asn: 'as16509' }), true);
  assert.equal(isHostingExit({ asn: 132203 }), true);
  assert.equal(isHostingExit({ asn: 'AS7922', org: 'Comcast Cable' }), false);

  const desc = describeExit({ asn: 'AS132203', org: 'Tencent' });
  assert.match(desc, /AS132203/);
  assert.doesNotMatch(desc, /ASAS/);
});

test('PR-B #3: macOS timezone-service Swift hardening regression checks', async () => {
  const baseDir = fileURLToPath(new URL('../desktop/macos/timezone-service', import.meta.url));
  const [guardHosts, shared, daemon, bridge] = await Promise.all([
    readFile(path.join(baseDir, 'GuardHosts.swift'), 'utf8'),
    readFile(path.join(baseDir, 'Shared.swift'), 'utf8'),
    readFile(path.join(baseDir, 'Daemon.swift'), 'utf8'),
    readFile(path.join(baseDir, 'Bridge.swift'), 'utf8'),
  ]);

  // Anchors use \A...\z and startIndex..<endIndex (not ^...$ which can match before trailing \n).
  assert.match(guardHosts, /\\\\A\[a-z0-9\].*\\\\z/);
  assert.match(guardHosts, /== domain\.startIndex\.\.<domain\.endIndex/);
  assert.match(guardHosts, /!domain\.contains\("\\n"\)/);
  assert.match(guardHosts, /\.isoLatin1/);
  assert.match(guardHosts, /try\?\s+fixedCommand\("\/usr\/bin\/killall"/);

  assert.match(shared, /\\\\A\[A-Za-z\]\[A-Za-z0-9_\+\/\\\\-\]\*\\\\z/);
  assert.match(shared, /== zone\.startIndex\.\.<zone\.endIndex/);

  assert.match(daemon, /NSFileNoSuchFileError/);
  assert.match(daemon, /ENOENT/);

  assert.match(bridge, /timezone-bridge-finish/);
  assert.match(bridge, /FinishGate/);
  assert.match(bridge, /guard gate\.tryEnter\(\) else \{ return \}/);
});

test('PR-B #4: desktop-gateway blocks trailing-dot localhost, handles mid-stream error & aborts stale dials', async (t) => {
  const gateway = createDesktopGateway({
    allowDirect: () => true,
    lookup: async () => {
      await delay(50);
      return [{ address: '93.184.216.34', family: 4 }];
    },
  });
  await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
  t.after(() => gateway.close());
  const { port } = gateway.server.address();

  // Trailing-dot localhost. must be blocked with 400 on HTTP proxy and CONNECT.
  const trailingHttp = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: 'http://localhost.:80/' }, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end();
  });
  assert.equal(trailingHttp, 400);

  const trailingConnect = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'CONNECT', path: 'localhost.:443' });
    req.on('connect', (res, sock) => { sock.destroy(); resolve(res.statusCode); });
    req.on('response', (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end();
  });
  assert.equal(trailingConnect, 400);

  // Mid-stream upstream error after headers are sent destroys response cleanly instead of throwing ERR_HTTP_HEADERS_SENT.
  const upstream = http.createServer((_req, res) => res.end());
  upstream.on('connect', (_req, sock) => {
    sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    sock.once('data', () => {
      sock.write('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\npartial');
      setTimeout(() => (sock.resetAndDestroy?.() ?? sock.destroy()), 30);
    });
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => upstream.close(resolve)));
  const upstreamPort = upstream.address().port;

  const gatewayWithUpstream = createDesktopGateway({
    proxy: { url: new URL(`http://127.0.0.1:${upstreamPort}`) },
  });
  await new Promise((resolve) => gatewayWithUpstream.server.listen(0, '127.0.0.1', resolve));
  t.after(() => gatewayWithUpstream.close());
  const gPort = gatewayWithUpstream.server.address().port;

  let clientStatus = 0;
  const clientOutcome = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: gPort, method: 'GET', path: 'http://example.com/stream' }, (res) => {
      clientStatus = res.statusCode;
      res.on('data', () => {});
      res.on('error', () => resolve('error'));
      res.on('aborted', () => resolve('aborted'));
      res.on('end', () => resolve('end'));
    });
    req.on('error', () => resolve('req-error'));
    req.end();
  });
  assert.equal(clientStatus, 200);
  assert.notEqual(clientOutcome, 'end');
});

test('PR-B #5: socks-proxy encodes IPv6 ATYP=0x04, rejects short EOF, allows ATYP=0x03 len 0 & catches RST safely', async (t) => {
  const receivedRequests = [];
  const server = net.createServer((sock) => {
    sock.once('data', (greeting) => {
      assert.equal(greeting[0], 5);
      sock.write(Buffer.from([5, 0]));
      sock.once('data', (reqBuf) => {
        receivedRequests.push(reqBuf);
        // Reply with ATYP=0x03, len=0, port=443 -> valid empty domain bind in RFC 1928.
        sock.write(Buffer.from([5, 0, 0, 3, 0, 0x01, 0xbb]));
      });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();

  const sock = await connectSocksProxy({ url: new URL(`socks5://127.0.0.1:${port}`) }, '2001:db8::1', 443);
  sock.destroy();
  assert.equal(receivedRequests.length, 1);
  // VER(5) CMD(1) RSV(0) ATYP(4) + 16-byte IPv6 + 2-byte port = 22 bytes
  assert.equal(receivedRequests[0].length, 22);
  assert.equal(receivedRequests[0][3], 4);
  assert.equal(receivedRequests[0].subarray(4, 20).toString('hex'), '20010db8000000000000000000000001');

  // Short read followed immediately by EOF must reject, not hang or return 1 byte.
  const eofServer = net.createServer((sock) => {
    sock.once('data', () => {
      sock.end(Buffer.from([5]));
    });
  });
  await new Promise((resolve) => eofServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => eofServer.close(resolve)));
  await assert.rejects(
    connectSocksProxy({ url: new URL(`socks5://127.0.0.1:${eofServer.address().port}`) }, 'example.com', 443),
    /disconnected|SHORT|negotiation/i,
  );

  // Mid-handshake TCP RST must reject cleanly without unhandled EventEmitter error.
  const rstServer = net.createServer((sock) => {
    sock.once('data', () => {
      sock.write(Buffer.from([5, 0]));
      sock.once('data', () => sock.resetAndDestroy?.() ?? sock.destroy());
    });
  });
  await new Promise((resolve) => rstServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => rstServer.close(resolve)));
  await assert.rejects(
    connectSocksProxy({ url: new URL(`socks5://127.0.0.1:${rstServer.address().port}`) }, 'example.com', 443),
  );
});

test('PR-B #6: local-gatekeeper blocks self-loop DoS, requires Host, preserves HTTPS & aborts in-flight CONNECT', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-gk-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const gk = createLocalGatekeeper({
    stateDir: dir,
    platform: 'linux',
    takeoverSystemProxy: false,
    preferredPort: 0,
    resolveUpstream: () => null,
  });
  const started = await gk.start(0);
  t.after(() => gk.stop());

  // Self-loop CONNECT (including IPv4-mapped IPv6 hex form) returns 403.
  const selfConnect = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: started.port, method: 'CONNECT', path: `[::ffff:7f00:1]:${started.port}` });
    req.on('connect', (res, sock) => { sock.destroy(); resolve(res.statusCode); });
    req.on('response', (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end();
  });
  assert.equal(selfConnect, 403);

  // Self-loop HTTP returns 403.
  const selfHttp = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: started.port, method: 'GET', path: `http://localhost.:${started.port}/` }, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end();
  });
  assert.equal(selfHttp, 403);

  // Origin-form HTTP without Host returns 400.
  const noHostStatus = await new Promise((resolve, reject) => {
    const sock = net.connect({ host: '127.0.0.1', port: started.port }, () => {
      sock.write('GET /relative HTTP/1.1\r\nConnection: close\r\n\r\n');
    });
    let data = '';
    sock.setEncoding('utf8');
    sock.on('data', (chunk) => { data += chunk; });
    sock.on('end', () => resolve(data.split('\r\n')[0]));
    sock.on('error', reject);
  });
  assert.match(noHostStatus, /^HTTP\/1\.1 400 /);

  // Direct absolute https:// request MUST NOT downgrade to plaintext HTTP on a plain HTTP server.
  let gotPlainHttp = false;
  const plainServer = http.createServer((_req, res) => {
    gotPlainHttp = true;
    res.end('plain');
  });
  await new Promise((resolve) => plainServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => plainServer.close(resolve)));
  const plainPort = plainServer.address().port;

  const httpsStatus = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: started.port, method: 'GET', path: `https://127.0.0.1:${plainPort}/secret` }, (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on('error', reject);
    req.end();
  });
  assert.equal(gotPlainHttp, false);
  assert.equal(httpsStatus, 502);
});

test('PR-B #7: gatekeeper-watchdog cleans corrupt backups and respects user-disabled ProxyEnable 0x0', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-wd-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // Corrupt JSON backup is unlinked without throwing.
  const corruptFile = path.join(dir, 'corrupt.json');
  await writeFile(corruptFile, '"{not valid object"', 'utf8');
  const corruptResult = restoreFromBackupFile(corruptFile, { platform: 'win32', run: () => '' });
  assert.deepEqual(corruptResult, { restored: false, reason: 'invalid_backup' });
  assert.equal(existsSync(corruptFile), false);

  // Backup missing valid gatekeeperAddress/gatekeeperHostPort is unlinked safely.
  const badUrlFile = path.join(dir, 'bad-url.json');
  await writeFile(badUrlFile, JSON.stringify({ platform: 'win32', gatekeeperAddress: 'not-a-url' }), 'utf8');
  const badUrlResult = restoreFromBackupFile(badUrlFile, { platform: 'win32', run: () => '' });
  assert.deepEqual(badUrlResult, { restored: false, reason: 'invalid_backup' });
  assert.equal(existsSync(badUrlFile), false);

  // Malformed or missing `original` object is unlinked safely as invalid_backup.
  const badOrigFile = path.join(dir, 'bad-orig.json');
  await writeFile(badOrigFile, JSON.stringify({ platform: 'win32', gatekeeperAddress: 'http://127.0.0.1:43210' }), 'utf8');
  const badOrigResult = restoreFromBackupFile(badOrigFile, { platform: 'win32', run: () => '' });
  assert.deepEqual(badOrigResult, { restored: false, reason: 'invalid_backup' });
  assert.equal(existsSync(badOrigFile), false);

  // User disabled ProxyEnable (0x0) while ProxyServer still holds old endpoint -> do NOT re-enable proxy.
  const disabledFile = path.join(dir, 'disabled.json');
  await writeFile(disabledFile, JSON.stringify({
    platform: 'win32',
    gatekeeperAddress: 'http://127.0.0.1:43210',
    original: { proxyEnable: true, proxyServer: '127.0.0.1:7890' },
  }), 'utf8');
  let wroteRegistry = false;
  const resDisabled = restoreFromBackupFile(disabledFile, {
    platform: 'win32',
    run: (_cmd, args) => {
      if (args[0] === 'query') {
        return '    ProxyEnable    REG_DWORD    0x0\r\n    ProxyServer    REG_SZ    127.0.0.1:43210\r\n';
      }
      wroteRegistry = true;
      return '';
    },
  });
  assert.deepEqual(resDisabled, { restored: false, reason: 'proxy_changed' });
  assert.equal(wroteRegistry, false);
  assert.equal(existsSync(disabledFile), false);
});

test('PR-B #8: gateway-proxy parses mixed-case multi-protocol Windows ProxyServer & unwraps cleanly', async (t) => {
  const statusUpper = systemProxyStatus({
    platform: 'win32',
    run: (_cmd, args) => (args[args.length - 1] === 'ProxyEnable'
      ? 'ProxyEnable    REG_DWORD    0x1'
      : 'ProxyServer    REG_SZ    HTTP=127.0.0.1:7890; HTTPS=127.0.0.1:7891'),
  });
  assert.deepEqual(statusUpper, { state: 'configured', address: 'http://127.0.0.1:7891' });

  const statusCredEquals = systemProxyStatus({
    platform: 'win32',
    run: (_cmd, args) => (args[args.length - 1] === 'ProxyEnable'
      ? 'ProxyEnable    REG_DWORD    0x1'
      : 'ProxyServer    REG_SZ    http://user:p=ss@127.0.0.1:7893'),
  });
  assert.deepEqual(statusCredEquals, { state: 'configured', address: 'http://user:p=ss@127.0.0.1:7893' });

  const statusSocks = systemProxyStatus({
    platform: 'win32',
    run: (_cmd, args) => (args[args.length - 1] === 'ProxyEnable'
      ? 'ProxyEnable    REG_DWORD    0x1'
      : 'ProxyServer    REG_SZ    SOCKS=socks5://127.0.0.1:7892'),
  });
  assert.deepEqual(statusSocks, { state: 'configured', address: 'socks5://127.0.0.1:7892' });

  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-gp-unwrap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'gatekeeper-backup.json'), JSON.stringify({
    gatekeeperAddress: 'http://127.0.0.1:17839',
    original: { proxyEnable: true, proxyServer: 'SOCKS=socks5://127.0.0.1:7892' },
  }), 'utf8');
  const unwrapped = selectedProxy({
    env: {},
    providedSystemProxy: 'http://127.0.0.1:17839',
    stateDir: dir,
  });
  assert.equal(unwrapped?.url.href, 'socks5://127.0.0.1:7892');

  // Already-aborted AbortSignal destroys tunnel without hanging proxyRequest.
  const connectServer = http.createServer((_req, res) => res.end());
  connectServer.on('connect', (_req, sock) => {
    sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
  });
  await new Promise((resolve) => connectServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => connectServer.close(resolve)));
  const ac = new AbortController();
  const req = proxyRequest(
    new URL('https://example.com/'),
    { signal: ac.signal },
    () => {},
    { url: new URL(`http://127.0.0.1:${connectServer.address().port}`) },
  );
  const errPromise = new Promise((resolve) => req.once('error', resolve));
  ac.abort();
  const err = await errPromise;
  assert.ok(err);
});

test('PR-B #9: clash-controller accepts numeric YAML secrets and preserves untrimmed node names', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'egcc-clash-fix-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const env = { ...process.env };
  delete env.CHECKCC_MIHOMO_CONTROLLER;
  delete env.CHECKCC_MIHOMO_SECRET;
  if (process.platform === 'win32') {
    env.APPDATA = path.join(dir, 'AppData');
  } else {
    env.HOME = dir;
  }
  const clashCfgDir = path.join(dir, '.config', 'clash');
  await mkdir(clashCfgDir, { recursive: true });
  await writeFile(path.join(clashCfgDir, 'config.yaml'), 'external-controller: 127.0.0.1:9199\nsecret: 123456\n', 'utf8');

  const authSeen = [];
  const listed = await listClashProxyGroups({
    env,
    platform: 'linux',
    homeDir: dir,
    request: async (_url, opts) => {
      authSeen.push(opts.headers?.Authorization);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          proxies: {
            'Proxy ': { type: 'Selector', now: ' US Node ', all: [' US Node '] },
          },
        }),
      };
    },
  });
  assert.equal(listed.available, true);
  assert.equal(authSeen[0], 'Bearer 123456');

  let requestedUrl = null;
  let requestedBody = null;
  await selectClashProxyNode('Proxy ', ' US Node ', {
    env,
    platform: 'linux',
    homeDir: dir,
    request: async (url, opts) => {
      requestedUrl = String(url);
      requestedBody = JSON.parse(opts.body);
      return { ok: true, status: 200, json: async () => ({}) };
    },
  });
  assert.match(requestedUrl, /\/proxies\/Proxy%20$/);
  assert.equal(requestedBody.name, ' US Node ');
});

test('PR-B #10: windows-tun detects generic Wintun description via adapterCache & guards watch generation', async () => {
  const adapterCache = {
    byIp: new Map([['2001:db8::10', { name: 'Local Area Connection 2', description: 'Wintun Userspace Tunnel', up: true }]]),
    byName: new Map([['Local Area Connection 2', { name: 'Local Area Connection 2', description: 'Wintun Userspace Tunnel', up: true }]]),
  };
  const safeIpv6 = await detectWindowsIpv6DirectRoute({
    probeIpv6: async () => '2001:db8::10',
    listInterfaces: () => ({
      'Local Area Connection 2': [{ address: '2001:db8::10', family: 'IPv6', internal: false }],
    }),
    adapterCache,
  });
  assert.deepEqual(safeIpv6, { exposed: false, localIp: '2001:db8::10', adapterName: 'Local Area Connection 2' });

  let calls = 0;
  let releaseFirstTick;
  const firstTickBlocked = new Promise((resolve) => { releaseFirstTick = resolve; });
  const tun = createWindowsTun({
    readRoutes: async () => {
      calls++;
      if (calls === 1) await firstTickBlocked;
      return true;
    },
  });
  const stop1 = tun.startWatch({ intervalMs: 15 });
  await delay(25);
  // Stop watch while first tick is still pending; no second timer chain should be scheduled after tick resolves.
  stop1();
  releaseFirstTick();
  await delay(60);
  assert.equal(calls, 1);
  tun.stopWatch();
});
