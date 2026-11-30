import assert from 'node:assert/strict';
import test from 'node:test';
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
