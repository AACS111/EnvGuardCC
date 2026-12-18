import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createProtectionService } from './protection-service.mjs';
import { createWindowsTun, readWindowsTunRoutes } from './windows-tun.mjs';

test('Windows 路由须实际经过已启用的 TUN，系统代理和未接管路由的网卡不算就绪', async () => {
  const routes = [
    { name: 'Mihomo', description: 'Wintun Userspace Tunnel', up: true },
    { name: 'Mihomo', description: 'Wintun Userspace Tunnel', up: true },
  ];
  const read = () => readWindowsTunRoutes({ run: async () => ({ stdout: JSON.stringify(routes) }) });
  assert.equal(await read(), true);
  routes[0] = { name: 'Ethernet', description: 'Intel Ethernet', up: true };
  assert.equal(await read(), false);
  routes[0] = { ...routes[1], up: false };
  assert.equal(await read(), false);
});

test('轻量 UDP 路由探测无需启动 PowerShell 即可识别 FlClash / Mihomo / Clash / sing-box / Wintun', async () => {
  let runCalls = 0;
  const run = async () => {
    runCalls++;
    throw new Error('不应调用 PowerShell');
  };

  for (const name of ['FlClash', 'Mihomo', 'Clash', 'sing-tun', 'sing-box', 'Wintun']) {
    const ok = await readWindowsTunRoutes({
      run,
      probeRouteIp: async () => '198.18.0.1',
      listInterfaces: () => ({
        [name]: [{ address: '198.18.0.1', family: 'IPv4', internal: false }],
        WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
      }),
    });
    assert.equal(ok, true, name);
  }
  assert.equal(runCalls, 0);

  // 仅一个探测目标走 TUN、另一个走 WLAN 时不得判定就绪
  const split = await readWindowsTunRoutes({
    run: async () => ({
      stdout: JSON.stringify([
        { name: 'FlClash', description: 'Meta Tunnel #2', up: true, ips: ['198.18.0.1'] },
        { name: 'WLAN', description: 'Realtek WiFi 6', up: true, ips: ['192.168.40.20'] },
      ]),
    }),
    probeRouteIp: async (ip) => (ip === '1.1.1.1' ? '198.18.0.1' : '192.168.40.20'),
    listInterfaces: () => ({
      FlClash: [{ address: '198.18.0.1', family: 'IPv4', internal: false }],
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
    }),
  });
  assert.equal(split, false);

  // 回环地址直接拒绝且不启动 PowerShell
  runCalls = 0;
  const loopback = await readWindowsTunRoutes({
    run,
    probeRouteIp: async () => '127.0.0.1',
    listInterfaces: () => ({
      'Loopback Pseudo-Interface 1': [{ address: '127.0.0.1', family: 'IPv4', internal: true }],
    }),
  });
  assert.equal(loopback, false);
  assert.equal(runCalls, 0);

  // 无可用路由（ENETUNREACH / EHOSTUNREACH）应返回 false 而非抛错成 error
  for (const code of ['ENETUNREACH', 'EHOSTUNREACH']) {
    const unreachable = await readWindowsTunRoutes({
      run,
      probeRouteIp: async () => { throw Object.assign(new Error(code), { code }); },
      listInterfaces: () => ({}),
    });
    assert.equal(unreachable, false);
  }
  assert.equal(runCalls, 0);
});

test('通用网卡名称通过非 CIM 网卡描述识别 Meta Tunnel 并按拓扑缓存', async () => {
  const calls = [];
  let hasMeta = false;
  let routeIp = '192.168.40.20';
  const tun = createWindowsTun({
    env: { SystemRoot: 'C:\\Windows' },
    readRoutes: (opts) => readWindowsTunRoutes({
      ...opts,
      probeRouteIp: async () => routeIp,
      listInterfaces: () => ({
        WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
        ...(hasMeta ? { Meta: [{ address: '198.18.0.1', family: 'IPv4', internal: false }] } : {}),
      }),
      run: async (file, args, execOptions) => {
        calls.push({ file, args, execOptions });
        return {
          stdout: JSON.stringify([
            { name: 'WLAN', description: 'Realtek RTL8852BE WiFi 6', up: true, ips: ['192.168.40.20'] },
            ...(hasMeta ? [{ name: 'Meta', description: 'Meta Tunnel #2', up: true, ips: ['198.18.0.1'] }] : []),
          ]),
        };
      },
    }),
    wait: async () => {},
    logger: () => {},
  });

  assert.equal((await tun.refresh()).state, 'missing');
  assert.equal((await tun.refresh()).state, 'missing');
  assert.equal(calls.length, 1, '网卡拓扑未变化时应复用缓存，避免每轮启动 PowerShell');
  assert.equal(calls[0].file, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.doesNotMatch(calls[0].args.join(' '), /Get-NetAdapter|Find-NetRoute/);
  assert.ok(calls[0].execOptions.timeout >= 8000);

  hasMeta = true;
  routeIp = '198.18.0.1';
  assert.equal((await tun.refresh()).state, 'ready');
  assert.equal(calls.length, 2, '网卡拓扑变化后应立即失效并刷新描述');
});

test('UDP 探测异常时回退到 route print 路由表解析（最长前缀与最小跃点数优先）', async () => {
  const sampleRouteTable = [
    '===========================================================================',
    'IPv4 路由表',
    '===========================================================================',
    '活动路由:',
    '网络目标        网络掩码          网关       接口   跃点数',
    '          0.0.0.0          0.0.0.0     192.168.40.1    192.168.40.20     45',
    '          1.0.0.0        255.0.0.0       198.18.0.2       198.18.0.1      0',
    '        208.0.0.0      240.0.0.0       198.18.0.2       198.18.0.1      0',
    '       10.10.85.0    255.255.255.0         在链路上     10.10.85.178      1',
    '===========================================================================',
  ].join('\r\n');
  const calls = [];
  const ok = await readWindowsTunRoutes({
    env: { SystemRoot: 'D:\\Windows' },
    probeRouteIp: async () => { throw Object.assign(new Error('socket blocked'), { code: 'EACCES' }); },
    listInterfaces: () => ({
      FlClash: [{ address: '198.18.0.1', family: 'IPv4', internal: false }],
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
    }),
    run: async (file, args) => {
      calls.push({ file, args });
      return { stdout: sampleRouteTable };
    },
  });
  assert.equal(ok, true);
  assert.equal(calls[0].file, 'D:\\Windows\\System32\\route.exe');
  assert.deepEqual(calls[0].args, ['print', '-4']);

  // 路由表仅命中默认物理出口时返回 false
  const physicalOnly = await readWindowsTunRoutes({
    probeRouteIp: async () => { throw Object.assign(new Error('socket blocked'), { code: 'EACCES' }); },
    listInterfaces: () => ({
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
    }),
    run: async (file) => {
      if (file.endsWith('route.exe')) {
        return { stdout: '0.0.0.0 0.0.0.0 192.168.40.1 192.168.40.20 45\r\n' };
      }
      return { stdout: JSON.stringify([{ name: 'WLAN', description: 'Realtek WiFi', up: true, ips: ['192.168.40.20'] }]) };
    },
  });
  assert.equal(physicalOnly, false);
});

test('瞬时失败自动重试并记录可读诊断日志，重试耗尽后返回 error 与失败原因', async () => {
  const logs = [];
  const delays = [];
  let attempts = 0;
  const recovering = createWindowsTun({
    readRoutes: async () => {
      attempts++;
      if (attempts < 3) {
        throw Object.assign(new Error('Command failed: powershell.exe ...'), {
          killed: true,
          signal: 'SIGTERM',
          cmd: 'powershell.exe ...',
        });
      }
      return true;
    },
    wait: async (ms) => { delays.push(ms); },
    logger: (...args) => logs.push(args.join(' ')),
  });
  const recovered = await recovering.refresh();
  assert.equal(recovered.state, 'ready');
  assert.equal(recovered.error, undefined);
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [250, 500]);
  assert.equal(logs.length, 2);
  assert.match(logs[0], /第 1\/3 次.*超时/);

  const persistentLogs = [];
  const failing = createWindowsTun({
    readRoutes: async () => { throw new SyntaxError('Unexpected end of JSON input'); },
    wait: async () => {},
    logger: (...args) => persistentLogs.push(args.join(' ')),
  });
  const failed = await failing.refresh();
  assert.equal(failed.state, 'error');
  assert.match(failed.error, /路由输出解析失败.*Unexpected end of JSON input/);
  assert.equal(persistentLogs.length, 3);
});

test('Mihomo 一键开启只使用本机认证接口，并以 Windows 路由复检为准', async () => {
  const calls = [];
  let verified = false;
  const options = {
    env: { CHECKCC_MIHOMO_CONTROLLER: 'http://127.0.0.1:9090', CHECKCC_MIHOMO_SECRET: 'test-secret' },
    readRoutes: async () => verified,
    request: async (url, options) => {
      calls.push([url.pathname, options]);
      return url.pathname === '/version' ? Response.json({ meta: true, version: 'v1.19.0' }) : new Response(null, { status: 204 });
    },
    wait: async () => {},
    logger: () => {},
  };
  const tun = createWindowsTun(options);
  await assert.rejects(tun.enable(), /路由.*未/);
  assert.equal(tun.status().state, 'missing');
  assert.deepEqual(calls.map(([path, options]) => [path, options.method]), [['/version', 'GET'], ['/configs', 'PATCH']]);
  assert.equal(calls[1][1].headers.Authorization, 'Bearer test-secret');
  assert.equal(calls[1][1].redirect, 'error');
  assert.deepEqual(JSON.parse(calls[1][1].body), { tun: { enable: true } });

  verified = true;
  assert.equal((await tun.enable()).state, 'ready');
  assert.equal(calls.length, 2, 'TUN 已就绪时不得重写配置');

  verified = false;
  const remote = createWindowsTun({ ...options, env: { CHECKCC_MIHOMO_CONTROLLER: 'http://192.0.2.2:9090' } });
  await assert.rejects(remote.enable(), /本机回环/);
  assert.equal(calls.length, 2);
});

test('FlClash 等客户端已开启 TUN 时快速放行；9090 不可达时给出清晰引导；路由校验异常不误报控制端口错误', async () => {
  let requests = 0;
  const readyTun = createWindowsTun({
    readRoutes: async () => true,
    request: async () => { requests++; throw new Error('must not connect to 9090'); },
  });
  assert.equal((await readyTun.enable()).state, 'ready');
  assert.equal(requests, 0);

  const logs = [];
  const missingTun = createWindowsTun({
    readRoutes: async () => false,
    request: async () => { throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:9090'), { code: 'ECONNREFUSED' }); },
    logger: (...args) => logs.push(args.join(' ')),
  });
  await assert.rejects(missingTun.enable(), /127\.0\.0\.1:9090[\s\S]*FlClash[\s\S]*自动路由[\s\S]*CHECKCC_MIHOMO_CONTROLLER/);
  assert.equal(logs.length, 1);

  let errorRequests = 0;
  const errorTun = createWindowsTun({
    readRoutes: async () => { throw Object.assign(new Error('access denied'), { code: 'EACCES' }); },
    request: async () => { errorRequests++; return new Response(null, { status: 204 }); },
    wait: async () => {},
    logger: () => {},
  });
  await assert.rejects(errorTun.enable(), /无法确认 Windows 虚拟网卡路由.*EACCES/);
  assert.equal(errorRequests, 0);
});

test('ProtectionService 在虚拟网卡校验报错时保留具体诊断信息', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-error-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified', detail: 'ok' } }), close: async () => {} },
    localGuard: { isEnabled: () => true, engage: async () => {}, release: async () => {}, blockProxy: async () => {} },
    tun: {
      status: () => ({ state: 'error', error: '路由查询命令执行超时' }),
      refresh: async () => ({ state: 'error', error: '路由查询命令执行超时' }),
    },
    platform: 'win32',
    currentZone: async () => 'China Standard Time',
    setZone: async (zone) => zone,
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });

  await assert.rejects(service.start('http://localhost:3000'), /无法确认虚拟网卡路由，请检查 Windows 网络状态（路由查询命令执行超时）/);
  assert.equal(service.report().tun.error, '路由查询命令执行超时');
});

test('本机 Windows 只读验证虚拟网卡路由探测无需 CIM 且快速返回布尔值', { skip: process.platform !== 'win32' }, async () => {
  const started = performance.now();
  const result = await readWindowsTunRoutes();
  const elapsed = performance.now() - started;
  assert.equal(typeof result, 'boolean');
  assert.ok(elapsed < 5000, `Windows 路由校验耗时过高: ${Math.round(elapsed)} ms`);
});

test('TUN 掉线事件驱动毫秒级触发 localGuard.engage()，普通探测超时与网络抖动不误杀，恢复后自动放行', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-watch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let tunUp = true;
  let routeIp = '198.18.0.1';
  let probeTimeoutJitter = false;
  const tun = createWindowsTun({
    probeRouteIp: async () => {
      if (probeTimeoutJitter) {
        throw Object.assign(new Error('UDP 路由探测超时'), { code: 'ETIMEDOUT' });
      }
      return routeIp;
    },
    listInterfaces: () => ({
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
      ...(tunUp ? { FlClash: [{ address: '198.18.0.1', family: 'IPv4', internal: false }] } : {}),
    }),
    run: async (command) => {
      if (String(command).toLowerCase().includes('powershell')) {
        return {
          stdout: JSON.stringify([
            { Name: 'WLAN', InterfaceDescription: 'Intel(R) Wi-Fi 6', Status: 'Up', IPAddress: '192.168.40.20' },
            ...(tunUp ? [{ Name: 'FlClash', InterfaceDescription: 'Meta Tunnel', Status: 'Up', IPAddress: '198.18.0.1' }] : []),
          ]),
        };
      }
      return { stdout: `0.0.0.0 0.0.0.0 192.168.40.1 ${routeIp} 45\r\n` };
    },
    wait: async () => {},
    logger: () => {},
    maxRetries: 0,
  });

  const events = [];
  let blocked = true;
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      engage: async () => { blocked = true; events.push('engage'); },
      release: async (opts = {}) => { blocked = false; events.push({ release: opts }); },
      blockProxy: async () => { blocked = true; events.push('blockProxy'); },
    },
    tun,
    platform: 'win32',
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async endpoint => endpoint === '/__checkcc/simulation' ? { state: 'passed' } : { cloak: { enabled: false } },
    onTunDropped: () => events.push('dropDirectConnections'),
  });
  t.after(() => service.stopTunWatch?.());

  await service.start('http://localhost:3000');
  assert.equal(blocked, false);
  assert.equal(service.report().enabled, true);

  const stopWatch = tun.startWatch({ intervalMs: 15 });
  t.after(() => stopWatch());

  // 1. 严格防误杀：TUN 仍在 Up 且路由未消失，仅发生普通延迟抖动/单次 UDP 探测超时 -> 绝不触发断网阻断
  events.length = 0;
  probeTimeoutJitter = true;
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(blocked, false, '探测超时抖动时不得触发断网阻断');
  assert.equal(service.report().enabled, true);
  assert.equal(tun.status().state, 'ready');
  assert.equal(events.filter(e => e === 'engage').length, 0);
  assert.ok(!events.includes('dropDirectConnections'));
  probeTimeoutJitter = false;

  // 2. TUN 网卡真正断开（FlClash 退出/关闭虚拟网卡）-> 毫秒级触发 localGuard.engage() 并暂停放行
  tunUp = false;
  routeIp = '192.168.40.20';
  const deadlineDrop = Date.now() + 1000;
  while (blocked === false && Date.now() < deadlineDrop) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(blocked, true);
  assert.ok(events.includes('engage'));
  assert.ok(events.includes('dropDirectConnections'));
  assert.equal(tun.status().state, 'missing');
  const deadlineSuspended = Date.now() + 1000;
  while (service.report().enabled && Date.now() < deadlineSuspended) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(service.report().enabled, false);
  assert.equal(service.report().desiredEnabled, true);

  // 3. TUN 恢复就绪后自动复核并恢复放行状态（带 blockQuic: true）
  events.length = 0;
  tunUp = true;
  routeIp = '198.18.0.1';
  const deadlineRecover = Date.now() + 1500;
  while ((blocked === true || !service.report().enabled) && Date.now() < deadlineRecover) {
    await new Promise(resolve => setTimeout(resolve, 15));
  }
  assert.equal(tun.status().state, 'ready');
  assert.equal(service.report().enabled, true);
  assert.equal(blocked, false);
  assert.ok(events.some(e => typeof e === 'object' && e.release?.blockQuic === true));
});

test('TUN 在合闸期间恢复时，复核路由并重新放行同一保护会话', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-quick-recovery-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let state = 'ready';
  let blocked = true;
  let releases = 0;
  let notifyStarted;
  let finishEngage;
  const started = new Promise(resolve => { notifyStarted = resolve; });
  const finishing = new Promise(resolve => { finishEngage = resolve; });
  const service = createProtectionService({
    stateDir: dir,
    platform: 'win32',
    tun: { status: () => ({ state }), refresh: async () => ({ state }) },
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      async engage() {
        if (state === 'missing') {
          notifyStarted();
          await finishing;
        }
      },
      async blockProxy() { blocked = true; },
      async release(options) { assert.ok(options.tunOnly); blocked = false; releases++; },
    },
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles' } }),
    gatewayRequest: async endpoint => endpoint === '/__checkcc/simulation' ? { state: 'passed' } : { cloak: { enabled: false } },
  });
  t.after(() => service.stopTunWatch());
  await service.start('http://localhost:3000');

  state = 'missing';
  const dropping = service.checkTun();
  await started;
  assert.equal(blocked, true);
  state = 'ready';
  finishEngage();
  await dropping;
  await service.checkTun();
  assert.equal(releases, 2);
  assert.equal(blocked, false);
  assert.equal(service.report().enabled, true);
});

test('ProtectionService 在虚拟网卡单次校验异常 (state === error) 时不误触发防误连阻断', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-jitter-error-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let state = 'ready';
  let engageCalls = 0;
  const tun = {
    status: () => (state === 'error' ? { state: 'error', error: '路由查询命令执行超时' } : { state }),
    refresh: async () => tun.status(),
  };
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      engage: async () => { engageCalls++; },
      release: async () => {},
      blockProxy: async () => { engageCalls++; },
    },
    tun,
    platform: 'win32',
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });

  await service.start('http://localhost:3000');
  assert.equal(service.report().enabled, true);
  const armedOnStart = engageCalls;
  assert.equal(armedOnStart, 1);

  state = 'error';
  await service.checkTun();
  assert.equal(engageCalls, armedOnStart, 'state === error 不得误杀正在运行的保护连接');
  assert.equal(service.report().enabled, true);

  state = 'missing';
  await service.checkTun();
  assert.ok(engageCalls > armedOnStart, '确认 state === missing 时才重新合上防误连');
  assert.equal(service.report().enabled, false);
});

test('TUN 掉线回退到缓存中已知物理网卡时零 PowerShell 极速判定 missing，且 remediateDirectBypass 在 TUN 非就绪时强制合闸', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-fastdrop-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let tunUp = true;
  let routeIp = '198.18.0.1';
  let psCalls = 0;
  const adapterCache = { signature: null, updatedAt: 0, byIp: new Map(), byName: new Map() };
  const check = () => readWindowsTunRoutes({
    adapterCache,
    probeRouteIp: async () => routeIp,
    listInterfaces: () => ({
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
      ...(tunUp ? { Meta: [{ address: '198.18.0.1', family: 'IPv4', internal: false }] } : {}),
    }),
    run: async () => {
      psCalls++;
      return {
        stdout: JSON.stringify([
          { name: 'WLAN', description: 'Intel Wi-Fi 6', up: true, ips: ['192.168.40.20'] },
          ...(tunUp ? [{ name: 'Meta', description: 'Meta Tunnel', up: true, ips: ['198.18.0.1'] }] : []),
        ]),
      };
    },
  });

  // 首次通过 PowerShell 建立网卡描述缓存
  assert.equal(await check(), true);
  assert.equal(psCalls, 1);

  // TUN 突然关闭，路由回退到已知的 WLAN 物理网卡 -> 不应再冷启动 PowerShell
  tunUp = false;
  routeIp = '192.168.40.20';
  assert.equal(await check(), false);
  assert.equal(psCalls, 1, '回退到缓存内已知物理网卡时应直接返回 false，零 PowerShell 延迟');

  // remediateDirectBypass：TUN 就绪时跳过，TUN 非就绪时立刻强制刷新目标并合闸
  let tunState = 'ready';
  const engageCalls = [];
  const service = createProtectionService({
    stateDir: dir,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      engage: async (opts) => { engageCalls.push(opts); },
      release: async () => {},
      blockProxy: async () => {},
    },
    tun: { status: () => ({ state: tunState }), refresh: async () => ({ state: tunState }) },
    platform: 'win32',
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async () => ({ cloak: { enabled: false } }),
  });
  const skipped = await service.remediateDirectBypass([{ remote: '160.79.104.10', port: 443 }]);
  assert.equal(skipped.skipped, true);
  assert.equal(engageCalls.length, 0);

  tunState = 'missing';
  const triggered = await service.remediateDirectBypass([{ remote: '160.79.104.10', port: 443 }]);
  assert.equal(triggered.ok, true);
  assert.equal(engageCalls.length, 1);
  assert.equal(engageCalls[0]?.preferCachedTargets, false);

  // 回归：曾缓存为 up: false 的通用名 TUN 网卡在重新启动为 up: true 时，不得被 fast-path 锁死为 missing
  let metaUp = false;
  let metaPsCalls = 0;
  const metaCache = { signature: null, updatedAt: 0, byIp: new Map(), byName: new Map() };
  const checkMeta = () => readWindowsTunRoutes({
    adapterCache: metaCache,
    probeRouteIp: async () => (metaUp ? '198.18.0.1' : '192.168.40.20'),
    listInterfaces: () => ({
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
      ...(metaUp ? { Meta: [{ address: '198.18.0.1', family: 'IPv4', internal: false }] } : {}),
    }),
    run: async () => {
      metaPsCalls++;
      return {
        stdout: JSON.stringify([
          { name: 'WLAN', description: 'Intel Wi-Fi 6', up: true, ips: ['192.168.40.20'] },
          { name: 'Meta', description: 'Meta Tunnel #2', up: metaUp, ips: ['198.18.0.1'] },
        ]),
      };
    },
  });
  assert.equal(await checkMeta(), false);
  assert.equal(metaPsCalls, 1);
  metaUp = true;
  assert.equal(await checkMeta(), true, '通用名 TUN 网卡从 Down 恢复为 Up 时必须刷新缓存并识别就绪');
  assert.equal(metaPsCalls, 2);
});

test('息屏/无路由瞬断 (ENETUNREACH) 经短确认防误报，持续断网时合闸但不记为运行期 TUN 掉线；物理网卡回退仍毫秒级触发', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'checkcc-tun-offline-grace-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  let fakeNow = 1_000_000;
  let mode = 'tun'; // 'tun' | 'offline' | 'physical'
  const tun = createWindowsTun({
    now: () => fakeNow,
    offlineConfirmMs: 1200,
    clockJumpThresholdMs: 4000,
    wakeGraceMs: 10_000,
    probeRouteIp: async () => {
      if (mode === 'offline') throw Object.assign(new Error('network unreachable'), { code: 'ENETUNREACH' });
      return mode === 'tun' ? '198.18.0.1' : '192.168.40.20';
    },
    listInterfaces: () => ({
      WLAN: [{ address: '192.168.40.20', family: 'IPv4', internal: false }],
      ...(mode === 'tun' ? { FlClash: [{ address: '198.18.0.1', family: 'IPv4', internal: false }] } : {}),
    }),
    run: async () => ({
      stdout: JSON.stringify([
        { name: 'WLAN', description: 'Intel Wi-Fi 6', up: true, ips: ['192.168.40.20'] },
        ...(mode === 'tun' ? [{ name: 'FlClash', description: 'Meta Tunnel', up: true, ips: ['198.18.0.1'] }] : []),
      ]),
    }),
    wait: async () => {},
    logger: () => {},
    maxRetries: 0,
  });

  const droppedDetails = [];
  const pausedDetails = [];
  let blocked = true;
  const service = createProtectionService({
    stateDir: dir,
    now: () => fakeNow,
    runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
    browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
    localGuard: {
      isEnabled: () => true,
      engage: async () => { blocked = true; },
      release: async () => { blocked = false; },
      blockProxy: async () => { blocked = true; },
    },
    tun,
    sessionMonitor: {
      notifyTunDropped: async (detail) => { droppedDetails.push(detail); },
      notifyTunPaused: async (detail) => { pausedDetails.push(detail); },
      notifyTunRecovered: async () => {},
    },
    platform: 'win32',
    currentZone: async () => 'Pacific Standard Time',
    setZone: async () => {},
    canTest: () => true,
    detectExit: async () => ({ primary: { ip: '198.51.100.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
    gatewayRequest: async (endpoint) => endpoint === '/__checkcc/simulation' ? { state: 'passed' } : { cloak: { enabled: false } },
  });
  t.after(() => service.stopTunWatch?.());

  await service.start('http://localhost:3000');
  assert.equal(blocked, false);

  const stopWatch = tun.startWatch({ intervalMs: 15 });
  t.after(() => stopWatch());

  // 1. 短暂全网无路由（ENETUNREACH 持续 500ms < 1200ms）后迅速恢复：不中断保护、不报警
  mode = 'offline';
  await new Promise((resolve) => setTimeout(resolve, 45));
  fakeNow += 500;
  await new Promise((resolve) => setTimeout(resolve, 45));
  assert.equal(tun.status().state, 'ready', '短暂 ENETUNREACH 不应触发误杀');
  assert.equal(blocked, false);
  mode = 'tun';
  await new Promise((resolve) => setTimeout(resolve, 45));

  // 2. 持续全网无路由超过 offlineConfirmMs：安全合闸，但归类为 network_offline 暂停，不计入运行期 TUN 掉线
  mode = 'offline';
  await new Promise((resolve) => setTimeout(resolve, 45));
  fakeNow += 1500;
  const offlineDeadline = Date.now() + 1000;
  while (tun.status().state !== 'missing' && Date.now() < offlineDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(tun.status().state, 'missing');
  assert.equal(tun.status().missingReason, 'network_offline');
  const guardDeadline = Date.now() + 1000;
  while (!blocked && Date.now() < guardDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(blocked, true, '持续断网仍须安全合闸');
  const stopDeadline = Date.now() + 1000;
  while (service.report().enabled && Date.now() < stopDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(droppedDetails.length, 0, '纯断网不应误记为运行期 TUN 掉线');
  assert.ok(pausedDetails.length >= 1);

  // 恢复后自动重新放行
  mode = 'tun';
  const recoverDeadline = Date.now() + 1500;
  while ((blocked || !service.report().enabled) && Date.now() < recoverDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(blocked, false);
  assert.equal(service.report().enabled, true);

  // 3. 系统休眠 / Modern Standby 导致的事件循环大跳跃（clock jump）：唤醒瞬间回退到物理网卡仍立即合闸，但不误记 TUN 掉线
  pausedDetails.length = 0;
  droppedDetails.length = 0;
  mode = 'physical';
  fakeNow += 30_000; // 模拟系统休眠 30 秒后唤醒
  const wakeGuardDeadline = Date.now() + 1000;
  while ((!blocked || service.report().enabled) && Date.now() < wakeGuardDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(blocked, true, '唤醒瞬间 TUN 未就绪必须立刻合闸');
  assert.equal(tun.status().wakeTransition, true);
  assert.equal(droppedDetails.length, 0, '休眠唤醒过渡期不得误报 TUN 掉线');
  assert.ok(pausedDetails.length >= 1);

  // 恢复并正常推进时间离开唤醒宽限期（每次推进小于 clockJumpThresholdMs）后，真实物理网卡回退仍必须毫秒级触发并记为 TUN 掉线
  mode = 'tun';
  const recover2Deadline = Date.now() + 1500;
  while ((blocked || !service.report().enabled) && Date.now() < recover2Deadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  for (let i = 0; i < 6; i++) {
    fakeNow += 2500;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  mode = 'physical';
  const realDropDeadline = Date.now() + 1000;
  while (droppedDetails.length === 0 && Date.now() < realDropDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.equal(blocked, true);
  assert.equal(tun.status().missingReason, 'route_fallback');
  assert.equal(droppedDetails.length, 1, '亮屏运行期真实物理网卡回退必须记为 TUN 掉线');
});
