import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createMacTun, readMacTunRoutes } from './macos-tun.mjs';
import { createTestGuard } from './test-fixtures/local-guard.mjs';
import { GUARD_START_MARKER } from './local-guard.mjs';

const route = (name = 'utun8', flags = 'UP,GATEWAY,HOST,DONE,STATIC,IFSCOPE') => `route to: 1.1.1.1\n interface: ${name}\n flags: <${flags}>\n`;
const device = (name = 'utun8', flags = 'UP,POINTOPOINT,RUNNING,MULTICAST') => `${name}: flags=8051<${flags}> mtu 9000\n inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc\n`;

test('macOS 必须两条实际出口路由均经过运行中的 utun，已有网卡或系统代理不能替代', async () => {
  for (const [routes, devices, ready] of [
    [[route(), route()], device(), true],
    [[route('en0'), route('en0')], device(), false],
    [[route(), route('en0')], device(), false],
    [[route(), route()], device('utun8', 'UP,POINTOPOINT'), false],
    [[route(), route()], device('utun8', 'RUNNING,POINTOPOINT'), false],
    [[route(), route()], device('utun8', 'UP,RUNNING'), false],
    [[route('utun8', 'UP,REJECT'), route()], device(), false],
    [[route(), route('utun8', 'UP,BLACKHOLE')], device(), false],
    [[route('utun8', 'GATEWAY,HOST'), route()], device(), false],
    [['', route()], device(), false],
    [[route(), route()], '', false],
  ]) {
    const calls = [];
    const result = await readMacTunRoutes({ run: async (file, args, options) => {
      calls.push([file, args]);
      assert.equal(options.timeout, 4000);
      if (file === '/sbin/route') {
        assert.deepEqual(args.slice(0, 3), ['-n', 'get', '-inet']);
        return { stdout: routes[args[3] === '1.1.1.1' ? 0 : 1] };
      }
      assert.equal(file, '/sbin/ifconfig');
      assert.deepEqual(args, ['utun8']);
      return { stdout: devices };
    } });
    assert.equal(result, ready);
    if (ready) assert.equal(calls.length, 3, '共享接口只读取一次');
  }
});

test('macOS 路由读取失败保持不可用；并发核验共享同一任务，后续可以恢复', async () => {
  const tun = createMacTun({ readRoutes: () => readMacTunRoutes({ run: async () => { throw new Error('route unavailable'); } }) });
  assert.deepEqual(tun.status(), { state: 'checking' });
  const first = tun.refresh();
  assert.equal(first, tun.refresh());
  assert.equal((await first).state, 'error');
  let ready = false;
  const changing = createMacTun({ readRoutes: async () => ready });
  assert.equal((await changing.refresh()).state, 'missing');
  ready = true;
  assert.equal((await changing.refresh()).state, 'ready');
});

test('macOS 一键开启复用本机 Mihomo 接口，接口成功后仍须核验系统路由', async () => {
  const calls = [];
  let ready = false;
  const tun = createMacTun({
    env: { CHECKCC_MIHOMO_CONTROLLER: 'http://127.0.0.1:9090', CHECKCC_MIHOMO_SECRET: 'test-secret' },
    readRoutes: async () => ready,
    request: async (url, options) => {
      calls.push([url, options]);
      return url.pathname === '/version' ? Response.json({ meta: true, version: 'v1.19.0' }) : new Response(null, { status: 204 });
    }, wait: async () => {},
  });
  await assert.rejects(tun.enable(), /macOS 路由仍未确认/);
  assert.deepEqual(calls.map(([url, options]) => [url.hostname, url.pathname, options.method]), [
    ['127.0.0.1', '/version', 'GET'], ['127.0.0.1', '/configs', 'PATCH'],
  ]);
  assert.deepEqual(JSON.parse(calls[1][1].body), { tun: { enable: true } });
  assert.equal(calls[1][1].headers.Authorization, 'Bearer test-secret');
  assert.equal(calls[1][1].redirect, 'error');
  ready = true;
  assert.equal((await tun.enable()).state, 'ready');
  assert.equal(calls.length, 2);
  const remote = createMacTun({ env: { CHECKCC_MIHOMO_CONTROLLER: 'https://example.com' }, readRoutes: async () => false, request: () => assert.fail('不得访问远端接口') });
  await assert.rejects(remote.enable(), /本机回环/);
});

test('macOS 助手实际接入 TUN 门槛：缺少路由不启动保护，单开 TUN 也不能绕过站点准入', { skip: process.platform !== 'darwin' }, async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-mac-tun-api-'));
  const previousState = process.env.CHECKCC_STATE_DIR;
  process.env.CHECKCC_STATE_DIR = stateDir;
  let startRepairHelper;
  try { ({ startRepairHelper } = await import('./local-repair.mjs?mac-tun-api')); }
  finally { if (previousState === undefined) delete process.env.CHECKCC_STATE_DIR; else process.env.CHECKCC_STATE_DIR = previousState; }
  let state = 'missing', armed;
  const guardReady = new Promise(resolve => { armed = resolve; });
  const helper = await startRepairHelper(0, {
    createTun: () => ({ status: () => ({ state }), refresh: async () => ({ state }) }),
    createGuard: options => {
      const guard = createTestGuard(options);
      return { ...guard, engage: async () => { const result = await guard.engage(); armed(); return result; } };
    },
  });
  t.after(async () => {
    await helper.closeRuntime();
    helper.server.closeAllConnections();
    await new Promise(resolve => helper.server.close(resolve));
    await rm(stateDir, { recursive: true, force: true });
  });
  await guardReady;
  const headers = { Origin: 'http://localhost:3000', 'X-CheckCC-Client': 'repair-ui', 'Content-Type': 'application/json' };
  const { token } = await (await fetch(helper.url + '/session?tokenOnly=1', { headers })).json();
  headers['X-CheckCC-Token'] = token;
  const post = async (endpoint, body) => {
    const response = await fetch(helper.url + endpoint, { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: response.status, body: await response.json() };
  };
  let report = await (await fetch(helper.url + '/protection', { headers })).json();
  assert.equal(report.tun.state, 'missing');
  const denied = await post('/protection', { action: 'start' });
  assert.equal(denied.status, 400);
  assert.match(denied.body.error, /虚拟网卡/);
  for (state of ['missing', 'ready']) {
    assert.equal((await post('/claude-desktop', { action: 'open' })).status, 409);
    assert.equal((await post('/browser-cloak', { launch: true })).status, 409);
    assert.equal((await post('/environment', { policy: { fontMode: 'none' } })).status, 409);
    assert.match(await readFile(path.join(stateDir, 'test-hosts'), 'utf8'), new RegExp(GUARD_START_MARKER));
  }
  report = await (await fetch(helper.url + '/protection', { headers })).json();
  assert.equal(report.enabled, false);
});

test('macOS 解析含十六进制标志 (80d1) 的 utun 接口，route not in table 返回 false 而非报错', async () => {
  const hexOk = await readMacTunRoutes({
    run: async (file) => file === '/sbin/route'
      ? { stdout: route('utun3') }
      : { stdout: 'utun3: flags=80d1<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST> mtu 1500\n' },
  });
  assert.equal(hexOk, true);

  const notInTable = await readMacTunRoutes({
    run: async () => {
      throw Object.assign(new Error('Command failed'), { stderr: 'route: writing to routing socket: not in table\n' });
    },
  });
  assert.equal(notInTable, false);
});
